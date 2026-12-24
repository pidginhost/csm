package store

import (
	"encoding/json"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func rawNoEscalate(t *testing.T, db *DB) map[int]bool {
	t.Helper()
	got := map[int]bool{}
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		var ids []int
		if err := json.Unmarshal(tx.Bucket([]byte("meta")).Get([]byte(modsecNoEscalateKey)), &ids); err != nil {
			return err
		}
		for _, id := range ids {
			got[id] = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

// Settings saved under the numbers CSM used up to 4.23 keep working, and the
// saved form still works for an older CSM after a rollback.
func TestNoEscalateRulesAcrossRenumbering(t *testing.T) {
	db := openTestDB(t)
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("meta")).Put([]byte(modsecNoEscalateKey), []byte("[900112,900003]"))
	}); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetModSecNoEscalateRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[9900112] || !got[9900003] {
		t.Fatalf("old settings read as %v", got)
	}
	if err := db.AddModSecNoEscalateRule(9900115); err != nil {
		t.Fatal(err)
	}
	if raw := rawNoEscalate(t, db); !raw[900115] || !raw[9900115] {
		t.Fatalf("saved = %v, want both numbers", raw)
	}
	if err := db.RemoveModSecNoEscalateRule(9900112); err != nil {
		t.Fatal(err)
	}
	if raw := rawNoEscalate(t, db); raw[900112] || raw[9900112] {
		t.Fatalf("removed rule still saved: %v", raw)
	}
}

func TestFreshStoreSeedsBothRuleNumbers(t *testing.T) {
	db := openTestDB(t)
	raw := rawNoEscalate(t, db)
	for _, id := range []int{900112, 900134, 900136, 900137} {
		if !raw[id] || !raw[id+9000000] {
			t.Errorf("seed %d missing in %v", id, raw)
		}
	}
}

func TestRuleHitsMergeOldAndNewNumbers(t *testing.T) {
	db := openTestDB(t)
	now := time.Now()
	old := now.Add(-time.Hour)
	val, err := json.Marshal(ruleHitData{Buckets: map[string]int{hourBucket(old): 3}, LastHit: old})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("meta")).Put([]byte("modsec:hits:900115"), val)
	}); err != nil {
		t.Fatal(err)
	}
	db.IncrModSecRuleHit(9900115, now)
	db.IncrModSecRuleHit(900115, now) // an old line read after the upgrade
	hits := db.GetModSecRuleHits()
	if h := hits[9900115]; h.Hits != 5 || !h.LastHit.Equal(now) {
		t.Fatalf("hits = %+v", hits)
	}
	if _, ok := hits[900115]; ok {
		t.Fatalf("old number reported on its own: %+v", hits)
	}
}
