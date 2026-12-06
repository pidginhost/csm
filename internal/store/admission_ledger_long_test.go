package store

import (
	"errors"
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

// Review focus 5: grants follow the rule and stop at the cap. With room
// for one long block, two due addresses get one grant, a long
// reservation past the cap is not ready, and the tally counts the one
// long block across a reopen.
func TestAdmissionLedgerLongGrantsStopAtTheCap(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 1, Interval: 24 * time.Hour})
	f.verifiedWith("192.0.2.60", admission.SeverityHigh, time.Hour)
	f.verifiedWith("192.0.2.61", admission.SeverityHigh, time.Hour)
	f.tickAt(f.wall.Add(2 * time.Hour))
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 4}) // a cap of one long block
	f.nextGeneration()
	first, second := f.candidateOf(f.queuedAt("192.0.2.60")), f.candidateOf(f.queuedAt("192.0.2.61"))
	grants, err := f.l.LongGrants([]admission.Candidate{first, second})
	if err != nil || len(grants) != 2 || !grants[0] || grants[1] {
		t.Fatalf("grants = %v, %v; want the first only", grants, err)
	}
	firstID, _ := first.ID()
	if _, _, _, err = f.l.ReserveLong(firstID, admission.LaneGeneral, f.wall.Add(admission.LongLifetime)); err != nil {
		t.Fatal(err)
	}
	secondID, _ := second.ID()
	if _, _, _, err = f.l.ReserveLong(secondID, admission.LaneGeneral, f.wall.Add(admission.LongLifetime)); err != admission.ErrNotReady {
		t.Fatalf("a long reservation past the cap: %v", err)
	}
	if _, tally, _ := f.effectRecords(); tally.Long != 1 {
		t.Fatalf("tally = %+v; want one long block", tally)
	}
	if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopening with a long block: %v", err)
	}
}

// A long reservation charges the 12 bytes its long mark adds to the
// stored candidate, at the reservation, so its history charge equals the
// cost the reopen recount computes from the stored record.
func TestAdmissionLedgerLongReservationChargesItsMark(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 4})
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
