package store

import (
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestClaimRangeFindingsRecognizesOldHistoryAndPrunesAfterDelivery(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()
	old := RangeFinding{CIDR: "198.51.100.0/24", Action: "original", BlockedAt: now, ExpiresAt: now.Add(time.Hour), InHistory: true}
	other := old
	other.Action = "replacement"
	check := func(at time.Time, rows []RangeFinding, want ...bool) {
		t.Helper()
		got, err := db.ClaimRangeFindings(rows, at)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("claims = %v, %v; want %v", got, err, want)
		}
	}
	check(now, []RangeFinding{old, other, other}, false, true, false)
	// Even without subnet history, a batch verified before expiry is a replay.
	old.InHistory, other.InHistory = false, false
	check(old.ExpiresAt.Add(-time.Nanosecond), []RangeFinding{other, old}, false, false)
	later := old
	later.BlockedAt, later.ExpiresAt = old.ExpiresAt, old.ExpiresAt.Add(time.Hour)
	check(later.BlockedAt.Add(time.Second), []RangeFinding{later}, true)
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		if got := tx.Bucket([]byte(rangeFindingsBucket)).Stats().KeyN; got != 1 {
			t.Errorf("retained receipts = %d, want the one live generation", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
