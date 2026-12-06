package store

import (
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
		var err error
		r, found, err = loadLong(tx, f.target(addr))
		return err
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
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour})
	f.verifiedWith("192.0.2.50", admission.SeverityHigh, time.Hour)
	if r, found := f.longRecord("192.0.2.50"); !found || r.Strikes != 1 {
		t.Fatalf("record = %+v, %v; want one strike", r, found)
	}
	if bits, _ := f.metaFeatures(); bits&featureLongBlocks == 0 {
		t.Fatalf("features = %#x, want the long bit", bits)
	}
	prev := longRecordLimit
	longRecordLimit = 1
	t.Cleanup(func() { longRecordLimit = prev })
	f.verifiedWith("192.0.2.51", admission.SeverityHigh, time.Hour)
	if _, found := f.longRecord("192.0.2.51"); found {
		t.Fatal("a full table took a new record")
	}
	var err error
	if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopening a ledger with long records: %v", err)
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
