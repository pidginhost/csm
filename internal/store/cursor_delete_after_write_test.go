package store

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	bolt "go.etcd.io/bbolt"
)

// A bbolt cursor that deletes and then steps with Next skips keys once the
// same transaction has written to the bucket. These prunes run right after a
// write, so every stale key must still go.

func TestStatsDailyRetentionPrunesEveryStaleDayAfterWrite(t *testing.T) {
	origRet := dailyRetentionDays
	dailyRetentionDays = 60
	t.Cleanup(func() { dailyRetentionDays = origRet })

	db := openTestDB(t)
	now := time.Now()
	// A host that was down for months has many stale days waiting.
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketStatsDaily))
		val, _ := json.Marshal(SeverityBucket{Warning: 1, Total: 1})
		for day := 100; day < 140; day++ {
			key := now.AddDate(0, 0, -day).Format("2006-01-02")
			if err := b.Put([]byte(key), val); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	writeFindings(t, db, []alert.Finding{{Timestamp: now, Severity: alert.Warning, Check: "recent"}})

	cutoff := now.AddDate(0, 0, -(dailyRetentionDays - 1)).Format("2006-01-02")
	var stale []string
	for _, key := range dailyKeys(t, db) {
		if key < cutoff {
			stale = append(stale, key)
		}
	}
	if len(stale) != 0 {
		t.Fatalf("retention left %d stale day(s) behind: %v", len(stale), stale)
	}
}
