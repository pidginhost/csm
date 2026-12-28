package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

func (f *ledgerFixture) longRecord(addr string) (admission.LongRecord, bool) {
	f.t.Helper()
	var r admission.LongRecord
	var found bool
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		r, found = loadLong(tx, f.target(addr))
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return r, found
}

// A verified block counts a strike only while the rule is on. The table
// is created under the long feature bit, survives a reopen, and evicts
// the resident for a new address's strike when full.
func TestAdmissionLedgerVerifiedBlocksCountLongStrikes(t *testing.T) {
	f := liveLedgerFixture(t)
	f.verifiedWith("192.0.2.49", admission.SeverityHigh, time.Hour)
	if _, found := f.longRecord("192.0.2.49"); found {
		t.Fatal("a strike recorded with the rule off")
	}
	schema := f.schema()
	policy := admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour}
	f.l.SetLongPolicy(policy)
	f.verifiedWith("192.0.2.50", admission.SeverityHigh, time.Hour)
	if r, found := f.longRecord("192.0.2.50"); !found || r.Strikes != 1 {
		t.Fatalf("record = %+v, %v; want one strike", r, found)
	}
	if bits, _ := f.metaFeatures(); bits != featureLive|1<<3|featureRangeShare || f.schema() != schema {
		t.Fatalf("features = %#x, schema = %d; want live, long and range share bits at schema %d", bits, f.schema(), schema)
	}
	prev := longRecordLimit
	longRecordLimit = 1
	t.Cleanup(func() { longRecordLimit = prev })
	f.verifiedWith("192.0.2.51", admission.SeverityHigh, time.Hour)
	if _, found := f.longRecord("192.0.2.50"); found {
		t.Fatal("a full table kept the resident for a new address")
	}
	start := f.wall
	f.reopen()
	want := admission.LongRecord{Strikes: 1, WindowStart: start}
	if r, found := f.longRecord("192.0.2.51"); !found || r != want {
		t.Fatalf("record after reopen = %+v, %v; want %+v", r, found, want)
	}
	f.l.SetLongPolicy(policy)
	for _, step := range []struct {
		at     time.Time
		cursor string
		want   admission.LongRecord
	}{
		{start.Add(time.Hour), "second-block", admission.LongRecord{Strikes: 2, WindowStart: start}},
		{start.Add(policy.Interval), "next-window", admission.LongRecord{Strikes: 1, WindowStart: start.Add(policy.Interval)}},
	} {
		f.tickAt(step.at)
		f.nextGeneration()
		root := f.published(evidenceSpec{target: "192.0.2.51", cursor: step.cursor})
		_, id := f.enqueue(f.request("192.0.2.51", root))
		f.finishArrival(id, f.wall.Add(time.Hour), admission.DispositionApplied)
		if r, found := f.longRecord("192.0.2.51"); !found || r != step.want {
			t.Fatalf("%s at capacity = %+v, %v; want %+v", step.cursor, r, found, step.want)
		}
	}
}

// The table counts its transaction's own writes and deletes: a second new
// address in one transaction finds it full and evicts the first. A later
// transaction finds it full again and replaces that record.
func TestAdmissionLedgerLongTableCountsItsOwnWrites(t *testing.T) {
	f := liveLedgerFixture(t)
	policy := admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour}
	f.l.SetLongPolicy(policy)
	prev := longRecordLimit
	longRecordLimit = 1
	t.Cleanup(func() { longRecordLimit = prev })
	put := func(now time.Time, addrs ...string) {
		t.Helper()
		if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
			q, err := f.l.openQueue(tx, now)
			if err != nil {
				return err
			}
			for _, addr := range addrs {
				if err = q.putLong(f.target(addr), admission.LongRecord{}.Strike(now, policy, time.Time{})); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	put(f.wall, "192.0.2.60", "192.0.2.61")
	if got := f.longAddrs(); !slices.Equal(got, []string{"192.0.2.61"}) {
		t.Fatalf("one transaction left %v, want only the second address", got)
	}
	put(f.wall.Add(25*time.Hour), "192.0.2.62")
	if got := f.longAddrs(); !slices.Equal(got, []string{"192.0.2.62"}) {
		t.Fatalf("table holds %v, want the record replaced", got)
	}
}

// A long record is bookkeeping: one that fails to decode never stops a
// verified outcome. Its own address starts over with one strike, and a
// full table deletes it to make room for a new address.
func TestAdmissionLedgerCorruptLongRecordKeepsVerifiedOutcomes(t *testing.T) {
	for _, kind := range []string{"invalid bytes", "nested bucket"} {
		t.Run(kind, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour})
			f.verifiedWith("192.0.2.70", admission.SeverityHigh, time.Hour)
			damage := func(addr string) {
				t.Helper()
				if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
					b := tx.Bucket([]byte(admissionLongBucket))
					key := []byte(f.target(addr).Key())
					if kind == "nested bucket" {
						_, err := b.CreateBucket(key)
						return err
					}
					return b.Put(key, []byte("garbage"))
				}); err != nil {
					t.Fatal(err)
				}
				if r, found := f.longRecord(addr); found {
					t.Fatalf("corrupt record decoded as %+v", r)
				}
			}
			checkBlock := func(addr string) {
				t.Helper()
				a := f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
				if rec, found := f.effectOf(a); !found || !rec.Verified() {
					t.Fatalf("effect = %+v, %v; want a verified block", rec, found)
				}
				if r, found := f.longRecord(addr); !found || r != (admission.LongRecord{WindowStart: f.wall, Strikes: 1}) {
					t.Fatalf("record for %s = %+v, %v; want a fresh strike", addr, r, found)
				}
			}
			damage("192.0.2.71")
			checkBlock("192.0.2.71")
			damage("192.0.2.72")
			prev := longRecordLimit
			longRecordLimit = 3
			t.Cleanup(func() { longRecordLimit = prev })
			checkBlock("192.0.2.73")
			for _, addr := range []string{"192.0.2.70", "192.0.2.71"} {
				if r, found := f.longRecord(addr); !found || r != (admission.LongRecord{WindowStart: f.wall, Strikes: 1}) {
					t.Fatalf("sweep changed live record for %s: %+v, %v", addr, r, found)
				}
			}
			if err := f.db.bolt.View(func(tx *bolt.Tx) error {
				b := tx.Bucket([]byte(admissionLongBucket))
				key := []byte(f.target("192.0.2.72").Key())
				if b.Get(key) != nil || b.Bucket(key) != nil {
					t.Error("the corrupt record survived the sweep")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAdmissionLedgerRefusesUnmarkedLongTable(t *testing.T) {
	f := newLedgerFixture(t)
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucket([]byte(admissionLongBucket))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
		t.Fatalf("opening a long table without its feature bit = %v; want corrupt record", err)
	}
}

func TestAdmissionLedgerDryRunLeavesLongTableAbsent(t *testing.T) {
	f := newLedgerFixture(t)
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: time.Hour})
	id := f.criticalQueued()
	if c, changed, err := f.l.EndDryRun(id); err != nil || !changed || c.State != admission.StateDryRun {
		t.Fatalf("dry run = %+v, %v, %v", c, changed, err)
	}
	if raw, found := f.rawFeatures(); found {
		t.Errorf("dry run stored features %x", raw)
	}
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(admissionLongBucket)) != nil {
			t.Error("dry run created the strike table")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAdmissionLedgerLongStrikeAfterEffectExpiry(t *testing.T) {
	for _, live := range []bool{false, true} {
		f := newLedgerFixture(t)
		if live {
			if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
				t.Fatal(err)
			}
		}
		f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour})
		const addr = "192.0.2.55"
		a := f.reservedAt(addr, f.wall.Add(time.Minute))
		if _, _, granted, err := f.l.Execute(a.Attempt.ID); err != nil || !granted {
			t.Fatalf("execute = %v, %v", granted, err)
		}
		f.tickAt(a.ExpiresAt)
		for range 2 {
			if c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil || c.State != admission.StateVerified {
				t.Fatalf("finish after expiry = %+v, %v", c, err)
			}
		}
		if _, found := f.effectOf(a); found {
			t.Fatal("late finish restored an expired slot")
		}
		r, found := f.longRecord(addr)
		if found != live || live && r.Strikes != 1 {
			t.Fatalf("after expiry and replay, live = %v: record %+v, found %v", live, r, found)
		}
	}
}

// dueBlocks gives each address a verified strike and lets the short holds expire.
func (f *ledgerFixture) dueBlocks(addrs ...string) {
	f.t.Helper()
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 1, Interval: 24 * time.Hour})
	for _, addr := range addrs {
		f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
	}
	f.tickAt(f.wall.Add(2 * time.Hour))
	f.nextGeneration()
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 4})
}

func (f *ledgerFixture) reserveLong(id admission.CandidateID) admission.AttemptRecord {
	f.t.Helper()
	c, a, granted, err := f.l.ReserveLong(id, admission.LaneGeneral, f.wall.Add(admission.LongLifetime))
	if err != nil || !granted || !c.Long {
		f.t.Fatalf("long reservation = %+v, %v, %v", c, granted, err)
	}
	return a
}

func (f *ledgerFixture) wantLongGrants(want []bool, ids ...admission.CandidateID) {
	f.t.Helper()
	var cs []admission.Candidate
	for _, id := range ids {
		cs = append(cs, f.candidateOf(id))
	}
	if got, err := f.l.LongGrants(cs); err != nil || !slices.Equal(got, want) {
		f.t.Fatalf("grants = %v, %v; want %v", got, err, want)
	}
}

func (f *ledgerFixture) refuseLong(id admission.CandidateID) {
	f.t.Helper()
	before := f.snapshot()
	_, _, granted, err := f.l.ReserveLong(id, admission.LaneGeneral, f.wall.Add(admission.LongLifetime))
	if granted || !errors.Is(err, admission.ErrNotReady) || !maps.Equal(before, f.snapshot()) {
		f.t.Fatalf("expected an unchanged ledger and ErrNotReady, got granted=%t, err=%v", granted, err)
	}
}

func TestAdmissionLedgerLongGrantsStopAtTheCap(t *testing.T) {
	f := liveLedgerFixture(t)
	f.dueBlocks("192.0.2.60", "192.0.2.61")
	first, second := f.queuedAt("192.0.2.60"), f.queuedAt("192.0.2.61")
	f.wantLongGrants([]bool{true, false}, first, second)
	f.wantLongGrants([]bool{true}, second)
	a := f.reserveLong(first)
	f.refuseLong(second)
	f.reopen()
	if _, tally, _ := f.effectRecords(); tally.Long != 1 {
		t.Fatalf("reopened tally = %+v; want one long block", tally)
	}
	if c, back, granted, err := f.l.ReserveLong(first, 0, time.Time{}); err != nil || granted || !c.Long || back != a {
		t.Fatalf("readback = %+v, %+v, %v, %v", c, back, granted, err)
	}
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 1, Interval: 24 * time.Hour})
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 4})
	if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionFailed); err != nil {
		t.Fatal(err)
	}
	f.reserveLong(second)
}

// A long reservation charges the 12 bytes its long mark adds to the
// stored candidate, at the reservation, so its history charge equals the
// cost the reopen recount computes from the stored record.
func TestAdmissionLedgerLongReservationChargesItsMark(t *testing.T) {
	f := liveLedgerFixture(t)
	f.dueBlocks("192.0.2.62")
	id := f.queuedAt("192.0.2.62")
	c, _, granted, err := f.l.ReserveLong(id, admission.LaneGeneral, f.wall.Add(admission.LongLifetime))
	if err != nil || !granted || !c.Long {
		t.Fatalf("long reservation = %+v, %v, %v", c, granted, err)
	}
	if bits, _ := f.metaFeatures(); bits&featureLongBlocks == 0 {
		t.Fatalf("features = %#x; want the long bit", bits)
	}
	plain := c
	plain.Long = false
	short, err := plain.MaxBytes()
	if err != nil {
		t.Fatal(err)
	}
	long, err := c.MaxBytes()
	if err != nil || long != short+len(`,"long":true`) {
		t.Fatalf("long record widens by %d bytes, %v; want 12", long-short, err)
	}
	for _, step := range []string{"reserved", "reopened"} {
		h, found := f.historyEntry(id)
		if !found || h.Charged() != f.cost(id) {
			t.Fatalf("%s: charged %d of %d (found %v)", step, h.Charged(), f.cost(id), found)
		}
		f.reopen()
	}
}

func TestAdmissionLedgerRechecksLongEligibility(t *testing.T) {
	const addr = "192.0.2.66"
	for _, reason := range []string{"disabled", "too few strikes", "expired window", "absent", "corrupt", "unknown set", "retry", "challenge"} {
		t.Run(reason, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.dueBlocks(addr)
			root := f.published(evidenceSpec{target: addr, cursor: "second-block"})
			req := f.request(addr, root)
			if reason == "challenge" {
				req.Kind = admission.KindChallenge
			}
			_, id := f.enqueue(req)
			if reason != "challenge" {
				f.wantLongGrants([]bool{true}, id)
			}
			switch reason {
			case "disabled":
				f.l.SetLongPolicy(admission.LongPolicy{})
			case "too few strikes":
				f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour})
			case "expired window":
				f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 1, Interval: 2 * time.Hour})
			case "absent":
				id = f.queuedAt("192.0.2.67")
			case "corrupt":
				if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
					return tx.Bucket([]byte(admissionLongBucket)).Put([]byte(req.Target.Key()), []byte("damaged"))
				}); err != nil {
					t.Fatal(err)
				}
			case "unknown set":
				f.l.SetOccupants(nil)
			case "retry":
				a := f.reserveLong(id)
				c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionFailed)
				if err != nil {
					t.Fatal(err)
				}
				f.tickAt(c.NotBefore)
			}
			f.wantLongGrants([]bool{false}, id)
			f.refuseLong(id)
		})
	}
}

func TestAdmissionLedgerRefusesLongBeforeLiveStart(t *testing.T) {
	f := newLedgerFixture(t)
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 1, Interval: time.Hour})
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 4})
	id := f.queuedAt("192.0.2.65")
	f.wantLongGrants([]bool{false}, id)
	f.refuseLong(id)
	if _, found := f.rawFeatures(); found {
		t.Fatal("a pre-live long reservation set feature bits")
	}
}

// A failed long block whose retry finds the cap full still runs, with
// its long lifetime and original expiry. If the retry waited for room, a
// long block holding the cap for 30 days would keep the repeat offender
// unblocked until its candidate aged out.
func TestAdmissionLedgerLongRetryKeepsItsLifetimeAtCap(t *testing.T) {
	f := liveLedgerFixture(t)
	f.dueBlocks("192.0.2.60", "192.0.2.61")
	id := f.queuedAt("192.0.2.60")
	first := f.reserveLong(id)
	c, _, err := f.l.Finish(first.Attempt.ID, admission.DispositionFailed)
	if err != nil {
		t.Fatal(err)
	}
	f.reserveLong(f.queuedAt("192.0.2.61")) // the cap of one is full again
	f.tickAt(c.NotBefore)
	if _, _, _, retryErr := f.l.Reserve(id, admission.LaneGeneral, first.ExpiresAt.Add(time.Hour)); !errors.Is(retryErr, admission.ErrTransitionConflict) {
		t.Fatalf("changed retry expiry at cap: %v", retryErr)
	}
	c, retry, granted, err := f.l.Reserve(id, admission.LaneGeneral, time.Time{})
	if err != nil || !granted || !c.Long || retry.Attempt.Prev != first.Attempt.ID || retry.ExpiresAt != first.ExpiresAt {
		t.Fatalf("retry at cap = %+v, %+v, %t, %v; want the long block to run", c, retry, granted, err)
	}
}

func TestAdmissionLedgerLongSlotReleased(t *testing.T) {
	for _, end := range []string{"gone", "evicted", "expired"} {
		t.Run(end, func(t *testing.T) {
			f := liveLedgerFixture(t)
			const addr = "192.0.2.60"
			const next = "192.0.2.61"
			f.dueBlocks(addr, next)
			a := f.reserveLong(f.queuedAt(addr))
			if _, _, _, err := f.l.Execute(a.Attempt.ID); err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
				t.Fatal(err)
			}
			switch end {
			case "gone":
				asked := []HeldEffect{f.heldOf(a, addr)}
				if f.observeHeld(asked, false) != 0 || f.observeHeld(asked, false) != 1 {
					t.Fatal("two consecutive misses did not release the block")
				}
			case "evicted":
				f.l.SetOccupants(&fullGeneral)
				evictor := f.evicting("192.0.2.63", a)
				if _, _, _, err := f.l.Execute(evictor.Attempt.ID); err != nil {
					t.Fatal(err)
				}
				if _, _, err := f.l.Finish(evictor.Attempt.ID, admission.DispositionApplied); err != nil {
					t.Fatal(err)
				}
				f.l.SetOccupants(&admission.SetOccupancy{Limit: 4})
			case "expired":
				f.tickAt(a.ExpiresAt)
			}
			if _, tally, _ := f.effectRecords(); tally.Long != 0 {
				t.Fatalf("after %s: tally = %+v", end, tally)
			}
			// At expiry the same address qualifies in its renewal window.
			target := next
			if end == "expired" {
				target = addr
				f.nextGeneration()
			}
			f.tickAt(f.wall.Add(time.Minute))
			_, id := f.enqueue(f.request(target, f.published(evidenceSpec{target: target, cursor: "after-release"})))
			f.wantLongGrants([]bool{true}, id)
			f.reserveLong(id)
			if end != "expired" {
				// Sweep the old row while the new block is still holding.
				f.tickAt(a.ExpiresAt)
				if _, tally, _ := f.effectRecords(); tally.Long != 1 {
					t.Fatalf("sweeping a released record changed the long tally: %+v", tally)
				}
			}
		})
	}
}

func TestAdmissionLedgerRefusesUnmarkedLongRecords(t *testing.T) {
	for _, kind := range []string{"candidate", "effect"} {
		t.Run(kind, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.dueBlocks("192.0.2.60")
			a := f.reserveLong(f.queuedAt("192.0.2.60"))
			if kind == "candidate" {
				if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionFailed); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
				return tx.DeleteBucket([]byte(admissionLongBucket))
			}); err != nil {
				t.Fatal(err)
			}
			bits, _ := f.metaFeatures()
			f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featureLongBlocks))
			if kind == "effect" {
				if err := f.db.bolt.View(proveEffects); !errors.Is(err, admission.ErrCorruptRecord) {
					t.Fatalf("unmarked long effect passed its storage check: %v", err)
				}
			}
			if _, err := OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
				t.Fatalf("opened an unmarked long %s: %v", kind, err)
			}
		})
	}
}

func TestAdmissionLedgerRefusesMismatchedLongMarks(t *testing.T) {
	f := liveLedgerFixture(t)
	f.dueBlocks("192.0.2.60")
	a := f.reserveLong(f.queuedAt("192.0.2.60"))
	rec, found := f.effectOf(a)
	if !found || !rec.Long {
		t.Fatal("expected a long effect")
	}
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		rec.Long = false
		putEffectForTest(t, tx, rec)
		return putEffectTally(tx, admission.EffectTally{General: 1})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
		t.Fatalf("opened a short effect for a long candidate: %v", err)
	}
}

func TestAdmissionLedgerEndedBlockLeavesLongGrantAvailable(t *testing.T) {
	f := liveLedgerFixture(t)
	f.dueBlocks("192.0.2.60", "192.0.2.61")
	ended, next := f.queuedAt("192.0.2.60"), f.queuedAt("192.0.2.61")
	if _, _, err := f.l.EndDryRun(ended); err != nil {
		t.Fatal(err)
	}
	f.wantLongGrants([]bool{false, true}, ended, next)
}

func TestLongRenewalStartsWhenTheKernelLeaseEnds(t *testing.T) {
	const lead = 30 * time.Hour
	f := liveLedgerFixture(t)
	const addr = "192.0.2.60"
	f.dueBlocks(addr)
	id := f.queuedAt(addr)
	end := f.wall.Add(admission.LongLifetime)
	_, a, granted, err := f.l.ReserveLong(id, admission.LaneGeneral, end.Add(lead))
	if err != nil || !granted {
		t.Fatalf("reserve long: granted %t, %v", granted, err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.FinishOnLease(a.Attempt.ID, admission.DispositionApplied, lead); err != nil {
		t.Fatal(err)
	}
	if r, found := f.longRecord(addr); !found || !r.LongEnd.Equal(end) {
		t.Fatalf("renewal starts at %v, want admission time %v", r.LongEnd, end)
	}
}

type longRow struct {
	addr string
	r    admission.LongRecord
}

func oneStrike(at time.Time) admission.LongRecord {
	return admission.LongRecord{WindowStart: at, Strikes: 1}
}

// putLongs stores rows in order, in one transaction.
func (f *ledgerFixture) putLongs(rows ...longRow) {
	f.t.Helper()
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		q, err := f.l.openQueue(tx, f.wall)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err = q.putLong(f.target(row.addr), row.r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
}

// longAddrs lists the addresses the table holds, in key order.
func (f *ledgerFixture) longAddrs() []string {
	f.t.Helper()
	var addrs []string
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionLongBucket)).ForEach(func(k, _ []byte) error {
			addrs = append(addrs, strings.TrimPrefix(string(k), "ip:"))
			return nil
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	return addrs
}

// A table full of live records still takes a new address's strike. One
// pass keeps the limit minus a tenth, evicting the records that expire
// first, and the new address's next block is long.
func TestLongFullTableTakesNewAddress(t *testing.T) {
	f := liveLedgerFixture(t)
	policy := admission.LongPolicy{Enabled: true, Count: 1, Interval: 24 * time.Hour}
	f.l.SetLongPolicy(policy)
	prev := longRecordLimit
	longRecordLimit = 20
	t.Cleanup(func() { longRecordLimit = prev })
	// Later keys expire first, so the key order cannot pass for the expiry.
	var rows []longRow
	for i := range 20 {
		rows = append(rows, longRow{fmt.Sprintf("198.51.100.%d", 100+i), oneStrike(f.wall.Add(-time.Duration(i+1) * time.Minute))})
	}
	f.putLongs(rows...)
	const addr = "192.0.2.80"
	f.dueBlocks(addr)
	var want []string
	want = append(want, addr)
	for _, row := range rows[:18] {
		want = append(want, row.addr)
	}
	if got := f.longAddrs(); !slices.Equal(got, want) {
		t.Fatalf("table holds %v, want %v: the two earliest expiries evicted", got, want)
	}
	if r, found := f.longRecord(addr); !found || r.Strikes != 1 || !r.Due(f.wall, policy) {
		t.Fatalf("new record = %+v, %v; want one strike that is due", r, found)
	}
	f.wantLongGrants([]bool{true}, f.queuedAt(addr))
}

// An attacker who fills the table with one-strike addresses evicts only
// its own records. A record with more strikes in the window and one with
// a pending renewal outlive every one-strike record, although both expire
// first and sort first by key, and the repeat offender's next block is
// still long. A renewal that has passed gives no such standing, and equal
// records go by key.
func TestLongFullTableKeepsRepeatOffenders(t *testing.T) {
	f := liveLedgerFixture(t)
	policy := admission.LongPolicy{Enabled: true, Count: 3, Interval: 24 * time.Hour}
	f.l.SetLongPolicy(policy)
	prev := longRecordLimit
	longRecordLimit = 20
	t.Cleanup(func() { longRecordLimit = prev })
	repeat := longRow{"192.0.2.100", admission.LongRecord{WindowStart: f.wall.Add(-23 * time.Hour), Strikes: 2}}
	longEnd := f.wall.Add(-admission.LongRenewal + time.Minute)
	renewing := longRow{"192.0.2.101", admission.LongRecord{WindowStart: longEnd.Add(-admission.LongLifetime), Strikes: 3, LongEnd: longEnd}}
	const lapsed = "192.0.2.102"
	rows := []longRow{repeat, renewing, {lapsed, admission.LongRecord{WindowStart: f.wall.Add(-time.Minute), Strikes: 1, LongEnd: f.wall.Add(-admission.LongRenewal)}}}
	for i := range 17 {
		rows = append(rows, longRow{fmt.Sprintf("203.0.113.%d", 100+i), oneStrike(f.wall)})
	}
	f.putLongs(rows...)
	for i := 17; i < 60; i++ {
		f.putLongs(longRow{fmt.Sprintf("203.0.113.%d", 100+i), oneStrike(f.wall)})
		for _, row := range []longRow{repeat, renewing} {
			if r, found := f.longRecord(row.addr); !found || r != row.r {
				t.Fatalf("after %d one-strike addresses, %s = %+v, %v; want %+v", i+1, row.addr, r, found, row.r)
			}
		}
		if _, found := f.longRecord(lapsed); found {
			t.Fatal("a record whose renewal passed outranked one-strike records")
		}
	}
	want := []string{repeat.addr, renewing.addr}
	// The last insertion starts a new batch, leaving one free slot.
	for i := 143; i < 160; i++ {
		want = append(want, fmt.Sprintf("203.0.113.%d", i))
	}
	if got := f.longAddrs(); !slices.Equal(got, want) {
		t.Fatalf("table holds %v, want %v: the lowest one-strike keys evicted", got, want)
	}
	f.verifiedWith(repeat.addr, admission.SeverityHigh, 10*time.Minute)
	f.tickAt(f.wall.Add(20 * time.Minute))
	f.nextGeneration()
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 4})
	f.wantLongGrants([]bool{true}, f.queuedAt(repeat.addr))
}

// A full table deletes expired, unreadable and nested records before it
// evicts any live one.
func TestLongFullTableDeletesStaleRecordsFirst(t *testing.T) {
	f := liveLedgerFixture(t)
	policy := admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour}
	f.l.SetLongPolicy(policy)
	prev := longRecordLimit
	longRecordLimit = 10
	t.Cleanup(func() { longRecordLimit = prev })
	renewed := f.wall.Add(-admission.LongRenewal)
	rows := []longRow{
		{"203.0.113.100", oneStrike(f.wall.Add(-policy.Interval))},
		{"203.0.113.101", admission.LongRecord{WindowStart: renewed.Add(-admission.LongLifetime), Strikes: 2, LongEnd: renewed}},
	}
	var live []string
	for i := range 6 {
		addr := fmt.Sprintf("198.51.100.%d", 100+i)
		rows = append(rows, longRow{addr, oneStrike(f.wall.Add(-policy.Interval + time.Minute))})
		live = append(live, addr)
	}
	f.putLongs(rows...)
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(admissionLongBucket))
		if err := b.Put([]byte(f.target("203.0.113.102").Key()), []byte("damaged")); err != nil {
			return err
		}
		_, err := b.CreateBucket([]byte(f.target("203.0.113.103").Key()))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.longAddrs()); n != longRecordLimit {
		t.Fatalf("table holds %d rows, want a full table", n)
	}
	f.putLongs(longRow{"192.0.2.1", oneStrike(f.wall)})
	if got, want := f.longAddrs(), append([]string{"192.0.2.1"}, live...); !slices.Equal(got, want) {
		t.Fatalf("table holds %v, want %v: stale rows gone, every live record kept", got, want)
	}
}

// Even a valid renewal cannot be used under a key that no address block
// can look up. It must not displace a repeat offender.
func TestLongFullTableDiscardsUnusableKeys(t *testing.T) {
	f := liveLedgerFixture(t)
	policy := admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour}
	f.l.SetLongPolicy(policy)
	const repeat = "2001:db8::1"
	r := admission.LongRecord{WindowStart: f.wall, Strikes: 2}
	f.putLongs(longRow{repeat, r})
	bad := []string{"ip:invalid", "ip:2001:db8::01", "net:192.0.2.0/24", "svc:192.0.2.1/tcp/22"}
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(admissionLongBucket))
		data, err := r.Strike(f.wall, policy, f.wall.Add(admission.LongLifetime)).MarshalBinary()
		if err != nil {
			return err
		}
		for _, k := range bad {
			if err := b.Put([]byte(k), data); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	prev := longRecordLimit
	longRecordLimit = len(bad) + 1
	t.Cleanup(func() { longRecordLimit = prev })
	const next = "192.0.2.2"
	f.verifiedWith(next, admission.SeverityHigh, time.Hour)
	if got, want := f.longAddrs(), []string{next, repeat}; !slices.Equal(got, want) {
		t.Fatalf("table holds %v, want %v", got, want)
	}
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 4})
	id := f.queuedAt(repeat)
	f.wantLongGrants([]bool{true}, id)
	f.reserveLong(id)
}

// An offender serving a long block has a pending renewal even after its
// strike window passed and its strikes count as none, so a flood of
// one-strike addresses never evicts it.
func TestLongFullTableKeepsBlocksInForce(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 3, Interval: 24 * time.Hour})
	prev := longRecordLimit
	longRecordLimit = 20
	t.Cleanup(func() { longRecordLimit = prev })
	start := f.wall.Add(-25 * time.Hour)
	inForce := longRow{"192.0.2.100", admission.LongRecord{WindowStart: start, Strikes: 3, LongEnd: start.Add(admission.LongLifetime)}}
	f.putLongs(inForce)
	for i := range 60 {
		f.putLongs(longRow{fmt.Sprintf("203.0.113.%d", 100+i), oneStrike(f.wall)})
		if r, found := f.longRecord(inForce.addr); !found || r != inForce.r {
			t.Fatalf("after %d one-strike addresses, the block in force = %+v, %v; want %+v", i+1, r, found, inForce.r)
		}
	}
}

// Among records with a pending renewal, strikes in a window that passed
// count as none: such a record goes before one with a strike in the
// current window, though it stored more strikes, expires later and sorts
// later by key. A new address takes a slot even when every resident has
// a pending renewal.
func TestLongFullTableCountsPassedWindowsAsNoStrikes(t *testing.T) {
	f := liveLedgerFixture(t)
	policy := admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour}
	f.l.SetLongPolicy(policy)
	prev := longRecordLimit
	longRecordLimit = 2
	t.Cleanup(func() { longRecordLimit = prev })
	current := f.wall.Add(-2 * time.Hour)
	passed := longRow{"192.0.2.2", admission.LongRecord{WindowStart: f.wall.Add(-25 * time.Hour), Strikes: 3, LongEnd: f.wall.Add(-90*time.Minute + admission.LongLifetime)}}
	f.putLongs(
		longRow{"192.0.2.1", admission.LongRecord{WindowStart: current, Strikes: 1, LongEnd: current.Add(admission.LongLifetime)}},
		passed,
	)
	f.putLongs(longRow{"192.0.2.3", oneStrike(f.wall)})
	if got, want := f.longAddrs(), []string{"192.0.2.1", "192.0.2.3"}; !slices.Equal(got, want) {
		t.Fatalf("table holds %v, want %v: the passed window evicted", got, want)
	}
}

// A customer's address never takes the long lifetime. The lookup is asked
// again at the reservation, so standing earned after the grant counts too.
func TestAdmissionLedgerNeverLengthensCustomers(t *testing.T) {
	const addr = "192.0.2.68"
	f := liveLedgerFixture(t)
	f.dueBlocks(addr, "192.0.2.69")
	id, other := f.queuedAt(addr), f.queuedAt("192.0.2.69")
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 100})
	f.wantLongGrants([]bool{true, true}, id, other)
	f.l.SetStanding(standingAt("carol", f.target(addr)))
	f.wantLongGrants([]bool{false, true}, id, other)
	f.refuseLong(id)
	c, attempt, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(24*time.Hour))
	if err != nil || !granted || c.Long {
		t.Fatalf("ordinary block of a customer = %+v, %v, %v", c, granted, err)
	}
	if _, _, _, err = f.l.Execute(attempt.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(attempt.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	if r, found := f.longRecord(addr); !found || r.Strikes != 2 || !r.LongEnd.IsZero() {
		t.Fatalf("strikes = %+v, %v; want both ordinary strikes", r, found)
	}
}

func TestAdmissionLedgerCustomerLongRetry(t *testing.T) {
	const addr = "192.0.2.73"
	f := liveLedgerFixture(t)
	f.dueBlocks(addr)
	id := f.queuedAt(addr)
	first := f.reserveLong(id)
	if _, _, _, err := f.l.Execute(first.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	c, failed, err := f.l.Finish(first.Attempt.ID, admission.DispositionFailed)
	if err != nil {
		t.Fatal(err)
	}
	f.tickAt(c.NotBefore)
	f.l.SetStanding(standingAt("alice", f.target(addr)))
	before := f.snapshot()
	var granted bool
	if _, _, granted, err = f.l.Reserve(id, admission.LaneGeneral, first.ExpiresAt); granted || !errors.Is(err, admission.ErrNotReady) || !maps.Equal(before, f.snapshot()) {
		t.Fatalf("customer retry kept the long grant: granted=%t, err=%v", granted, err)
	}
	// A lease clock ahead of the ledger can make a zero lifetime look
	// like a future expiry. Zero would lose the proof of shortening.
	lead := f.wall.Add(time.Minute)
	_, _, granted, err = f.l.ReserveExtended(id, admission.LaneGeneral, lead, lead, 0)
	if reason, _ := admission.ReasonOf(err); granted || reason != admission.ReasonInvalid || !maps.Equal(before, f.snapshot()) {
		t.Fatalf("zero customer lifetime: granted=%t, err=%v", granted, err)
	}
	end := f.wall.Add(time.Hour)
	if _, _, granted, err = f.l.ReserveExtended(id, admission.LaneGeneral, first.ExpiresAt, f.wall, time.Hour); granted || !errors.Is(err, ErrCustomerExpiry) || !maps.Equal(before, f.snapshot()) {
		t.Fatalf("overlong reservation spent a charge: granted=%t, err=%v", granted, err)
	}
	c, a, granted, err := f.l.ReserveExtended(id, admission.LaneGeneral, end, f.wall, time.Hour)
	if err != nil || !granted || c.Long || c.CustomerLimits[1] != time.Hour || !c.ExpiresAt.Equal(end) || !a.ExpiresAt.Equal(end) || a.Attempt.Prev != first.Attempt.ID {
		t.Fatalf("customer retry = %+v, %+v, %t, %v", c, a, granted, err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	f.reopen()
	if old, err := f.l.Attempt(first.Attempt.ID); err != nil || old != failed {
		t.Fatalf("failed attempt changed: %+v, %v", old, err)
	}
	if h, ok := f.historyEntry(id); !ok || !h.Eligible.Equal(first.ExpiresAt) {
		t.Fatalf("failed action history eligible at %v, want %v", h.Eligible, first.ExpiresAt)
	}
	if c := f.candidateOf(id); c.State != admission.StateVerified || c.Long || !c.ExpiresAt.Equal(end) {
		t.Fatalf("reopened retry = %+v, want verified ordinary expiry", c)
	}
	if _, tally, _ := f.effectRecords(); tally.Long != 0 {
		t.Fatalf("retry held a long slot: %+v", tally)
	}
	if r, ok := f.longRecord(addr); !ok || r.Strikes != 2 || !r.LongEnd.IsZero() {
		t.Fatalf("strikes = %+v, want two ordinary strikes", r)
	}
	bits, _ := f.metaFeatures()
	if bits&featureCustomerExpiry == 0 {
		t.Fatal("shortened retry failed to mark the ledger for older readers")
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featureCustomerExpiry))
	if _, err := OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
		t.Fatalf("reopened a shortened retry without its feature: %v", err)
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits))
	retry := f.candidateOf(id)
	retry.CustomerLimits[1] = 0
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return putCandidate(tx, retry) }); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
		t.Fatalf("reopened a changed expiry without a shortened retry: %v", err)
	}
}

// Recovery may still need the failed action's identity after the shorter
// retry expires, even when the owner retires an unproven retry.
func TestAdmissionLedgerCustomerRetryRetainsFailedAction(t *testing.T) {
	const addr = "192.0.2.75"
	f := liveLedgerFixture(t)
	f.dueBlocks(addr)
	id := f.queuedAt(addr)
	first := f.reserveLong(id)
	if _, _, _, err := f.l.Execute(first.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	c, _, err := f.l.Finish(first.Attempt.ID, admission.DispositionFailed)
	if err != nil {
		t.Fatal(err)
	}
	f.tickAt(c.NotBefore)
	f.l.SetStanding(standingAt("alice", f.target(addr)))
	end := f.wall.Add(time.Hour)
	_, retry, granted, err := f.l.ReserveExtended(id, admission.LaneGeneral, end, f.wall, time.Hour)
	if err != nil || !granted {
		t.Fatalf("customer retry = %t, %v", granted, err)
	}
	if _, _, _, err = f.l.Execute(retry.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(retry.Attempt.ID, admission.DispositionUnknown); err != nil {
		t.Fatal(err)
	}
	f.ackAll()
	f.tickAt(end)
	if _, _, granted, err = f.l.RetireUnproven(retry.Attempt.ID); err != nil || !granted {
		t.Fatalf("retire = %t, %v", granted, err)
	}
	f.reopen()
	h, found := f.historyEntry(id)
	if !found || h.Pinned || !h.Eligible.Equal(first.ExpiresAt) {
		t.Fatalf("retired retry history = %+v, want first expiry %v", h, first.ExpiresAt)
	}
	h.Eligible = h.Ended.Add(admission.HistoryRetention)
	if err = f.db.bolt.Update(func(tx *bolt.Tx) error { return putHistoryEntry(tx, id, h) }); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
		t.Fatalf("accepted early retirement of a shortened retry: %v", err)
	}
}

// A local attack still warrants a block. Losing standing between the
// evidence check and the grant must not lengthen that same reservation.
func TestAdmissionLedgerOneStandingDecisionPerReservation(t *testing.T) {
	const addr = "192.0.2.74"
	f := liveLedgerFixture(t)
	f.dueBlocks(addr)
	id := f.queuedAt(addr)
	calls := 0
	f.l.SetStanding(func(admission.Target) (string, bool) {
		calls++
		return "alice", calls == 1
	})
	f.refuseLong(id)
	if calls != 1 {
		t.Fatalf("lookups in one reservation = %d, want 1", calls)
	}
	// A later reservation must read standing afresh.
	f.reserveLong(id)
	if calls != 2 {
		t.Fatalf("lookups after second reservation = %d, want 2", calls)
	}
}
