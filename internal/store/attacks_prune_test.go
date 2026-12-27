package store

import (
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestAttackPruneRemovesDamagedRowsFromIndex(t *testing.T) {
	old := maxAttackEvents
	maxAttackEvents = 2
	t.Cleanup(func() { maxAttackEvents = old })
	for _, mode := range []string{"cap", "retention"} {
		t.Run(mode, func(t *testing.T) {
			db := openTestDB(t)
			ts := time.Now().UTC()
			const ip = "192.0.2.1"
			for i := range 2 {
				if err := db.RecordAttackEvent(AttackEvent{Timestamp: ts, IP: ip}, i); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.bolt.Update(func(tx *bolt.Tx) error {
				b := tx.Bucket([]byte(attackEventsBucketName))
				index := tx.Bucket([]byte(attackEventsIPBucket))
				// Earlier versions stored a copy of the event in the index.
				if err := index.Put([]byte(ip+"/"+TimeKey(ts, 0)), b.Get([]byte(TimeKey(ts, 0)))); err != nil {
					return err
				}
				for i := range 2 {
					if err := b.Put([]byte(TimeKey(ts, i)), []byte("{")); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "cap" {
				next := AttackEvent{Timestamp: ts.Add(time.Second), IP: "192.0.2.2"}
				if refused, err := db.RecordAttackEvents([]AttackEvent{next, next}, 0); err != nil || len(refused) != 0 {
					t.Fatalf("batch: %v, %v", refused, err)
				}
				want = 2
			} else if n, err := db.SweepAttackEventsOlderThan(ts.Add(time.Second)); err != nil || n != 2 {
				t.Fatalf("sweep: %d, %v", n, err)
			}
			if got := db.QueryAttackEvents(ip, 10); len(got) != 0 {
				t.Errorf("pruned events reappeared: %+v", got)
			}
			assertAttackIndexConsistent(t, db, want)
		})
	}
}

func TestSweepAttackEventsWithoutIndex(t *testing.T) {
	db := openTestDB(t)
	ts := time.Now().UTC()
	if err := db.RecordAttackEvent(AttackEvent{Timestamp: ts, IP: "192.0.2.1"}, 0); err != nil {
		t.Fatal(err)
	}
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.DeleteBucket([]byte(attackEventsIPBucket))
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := db.SweepAttackEventsOlderThan(ts.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("sweep: %d, %v", n, err)
	}
	if got := db.ReadAllAttackEvents(); len(got) != 0 {
		t.Errorf("sweep left %v", got)
	}
}
