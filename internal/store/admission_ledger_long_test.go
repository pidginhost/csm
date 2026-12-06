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

// A long record is bookkeeping: one that fails to decode never stops a
// verified outcome. Its own address starts over with one strike, and a
// full table deletes it to make room for a new address.
func TestAdmissionLedgerCorruptLongRecordKeepsVerifiedOutcomes(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour})
	f.verifiedWith("192.0.2.70", admission.SeverityHigh, time.Hour)
	garbage := func(addr string) {
		t.Helper()
		if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
			return tx.Bucket([]byte(admissionLongBucket)).Put([]byte(f.target(addr).Key()), []byte("garbage"))
		}); err != nil {
			t.Fatal(err)
		}
	}
	garbage("192.0.2.71")
	a := f.verifiedWith("192.0.2.71", admission.SeverityHigh, time.Hour)
	if rec, found := f.effectOf(a); !found || !rec.Verified() {
		t.Fatalf("effect = %+v, %v; want a verified block", rec, found)
	}
	if r, found := f.longRecord("192.0.2.71"); !found || r.Strikes != 1 {
		t.Fatalf("record = %+v, %v; want a fresh strike over the corrupt one", r, found)
	}
	prev := longRecordLimit
	longRecordLimit = 2
	t.Cleanup(func() { longRecordLimit = prev })
	garbage("192.0.2.71")
	b := f.verifiedWith("192.0.2.72", admission.SeverityHigh, time.Hour)
	if rec, found := f.effectOf(b); !found || !rec.Verified() {
		t.Fatalf("effect = %+v, %v; want a verified block", rec, found)
	}
	if _, found := f.longRecord("192.0.2.72"); !found {
		t.Fatal("a corrupt record kept a new address's strike out of a full table")
	}
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(admissionLongBucket)).Get([]byte(f.target("192.0.2.71").Key())) != nil {
			t.Error("the corrupt record survived the sweep")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
