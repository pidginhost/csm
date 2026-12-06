package store

import (
	"encoding/binary"
	"errors"
	"maps"
	"slices"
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
// is created under the long feature bit, survives a reopen, and drops a
// new address's strike while full of unexpired records.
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
	if bits, _ := f.metaFeatures(); bits != featureLive|1<<3 || f.schema() != schema {
		t.Fatalf("features = %#x, schema = %d; want live and long bits at schema %d", bits, f.schema(), schema)
	}
	prev := longRecordLimit
	longRecordLimit = 1
	t.Cleanup(func() { longRecordLimit = prev })
	f.verifiedWith("192.0.2.51", admission.SeverityHigh, time.Hour)
	if _, found := f.longRecord("192.0.2.51"); found {
		t.Fatal("a full table took a new record")
	}
	start := f.wall
	f.reopen()
	want := admission.LongRecord{Strikes: 1, WindowStart: start}
	if r, found := f.longRecord("192.0.2.50"); !found || r != want {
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
		root := f.published(evidenceSpec{target: "192.0.2.50", cursor: step.cursor})
		_, id := f.enqueue(f.request("192.0.2.50", root))
		f.finishArrival(id, f.wall.Add(time.Hour), admission.DispositionApplied)
		if r, found := f.longRecord("192.0.2.50"); !found || r != step.want {
			t.Fatalf("%s at capacity = %+v, %v; want %+v", step.cursor, r, found, step.want)
		}
	}
}

// The table counts its transaction's own writes and deletes: a second new
// address in one transaction finds it full, and a later one finds room
// once the expired records are deleted.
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
	if _, found := f.longRecord("192.0.2.61"); found {
		t.Fatal("one transaction overfilled the table")
	}
	put(f.wall.Add(25*time.Hour), "192.0.2.62")
	if _, found := f.longRecord("192.0.2.60"); found {
		t.Fatal("a full table kept an expired record")
	}
	if _, found := f.longRecord("192.0.2.62"); !found {
		t.Fatal("deleting expired records left no room")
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
