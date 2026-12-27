package store

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func storedModSecHits(t *testing.T, db *DB, rule int) int {
	t.Helper()
	path := db.path
	if err := db.bolt.Close(); err != nil { // not db.Close: that writes what is pending
		t.Fatal(err)
	}
	reopened, err := Open(path[:len(path)-len("/csm.db")])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	return reopened.GetModSecRuleHits()[rule].Hits
}

func TestModSecHitsShareOneTransaction(t *testing.T) {
	db := openTestDB(t)
	now := time.Now()
	before := db.WriteTxID()
	for i := range 5000 {
		db.IncrModSecRuleHit(9900111+i%10, now)
	}
	if got := db.WriteTxID() - before; got != 0 {
		t.Errorf("%d transactions while counting, want none", got)
	}
	if got := db.GetModSecRuleHits()[9900111]; got.Hits != 500 || !got.LastHit.Equal(now) {
		t.Errorf("before the write the page sees %+v", got)
	}
	if err := db.FlushModSecRuleHits(); err != nil {
		t.Fatal(err)
	}
	if got := db.WriteTxID() - before; got != 1 {
		t.Errorf("%d transactions for 5000 hits, want 1", got)
	}
	if err := db.FlushModSecRuleHits(); err != nil {
		t.Fatal(err)
	}
	if got := db.WriteTxID() - before; got != 1 {
		t.Errorf("writing nothing took a transaction")
	}
	db.IncrModSecRuleHit(9900111, now)
	if got := db.GetModSecRuleHits()[9900111].Hits; got != 501 {
		t.Errorf("written and pending hits add up to %d, want 501", got)
	}
	if got := storedModSecHits(t, db, 9900111); got != 500 {
		t.Errorf("%d hits on disk, want 500", got)
	}
}

func TestModSecHitsAreWrittenOnATimer(t *testing.T) {
	old := modSecHitWriteDelay
	modSecHitWriteDelay = time.Millisecond
	t.Cleanup(func() { modSecHitWriteDelay = old })
	db := openTestDB(t)
	for range 2 { // the timer must start again after a write
		before := db.WriteTxID()
		db.IncrModSecRuleHit(9900111, time.Now())
		for deadline := time.Now().Add(10 * time.Second); db.WriteTxID() == before; {
			if time.Now().After(deadline) {
				t.Fatal("hits were never written")
			}
			time.Sleep(time.Millisecond)
		}
	}
	if got := storedModSecHits(t, db, 9900111); got != 2 {
		t.Errorf("%d hits on disk, want 2", got)
	}
}

func TestModSecHitsSurviveClose(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	db.IncrModSecRuleHit(9900111, time.Now())
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	db.IncrModSecRuleHit(9900111, time.Now()) // too late, and must not panic
	if closeErr := db.Close(); closeErr != nil {
		t.Errorf("closing twice: %v", closeErr)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if got := db.GetModSecRuleHits()[9900111].Hits; got != 1 {
		t.Errorf("%d hits after a restart, want 1", got)
	}
}

// batchTaken waits until a write has picked up the pending hits.
func batchTaken(db *DB) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		db.modSecHitsMu.Lock()
		taken := db.modSecHitsTimer == nil
		db.modSecHitsMu.Unlock()
		if taken {
			return true
		}
	}
	return false
}

// While a batch is being written it is neither pending nor on disk. The page
// must wait for it instead of showing a lower count.
func TestModSecHitsReadDuringAWrite(t *testing.T) {
	db := openTestDB(t)
	db.IncrModSecRuleHit(9900111, time.Now())
	tx, err := db.bolt.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() { written <- db.FlushModSecRuleHits() }()
	taken := batchTaken(db)
	read := make(chan int, 1)
	go func() { read <- db.GetModSecRuleHits()[9900111].Hits }()
	time.Sleep(50 * time.Millisecond) // long enough for a read that does not wait
	if err := tx.Rollback(); err != nil {
		t.Error(err)
	}
	if err := <-written; err != nil || !taken {
		t.Fatalf("write: %v, batch taken: %v", err, taken)
	}
	if got := <-read; got != 1 {
		t.Errorf("the page showed %d hits, want 1", got)
	}
}

func TestModSecHitsCloseSealsFinalBatch(t *testing.T) {
	db := openTestDB(t)
	db.IncrModSecRuleHit(9900111, time.Now())
	// Hold the writer so Close has taken its batch but cannot commit it.
	tx, err := db.bolt.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- db.Close() }()
	if !batchTaken(db) {
		_ = tx.Rollback()
		<-done
		t.Fatal("Close never took the final batch")
	}
	db.IncrModSecRuleHit(9900111, time.Now())
	if err := tx.Rollback(); err != nil {
		t.Error(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(db.modSecHits) != 0 || db.modSecHitsTimer != nil {
		t.Fatal("Close left a pending batch with no writer")
	}
	if got := storedModSecHits(t, db, 9900111); got != 1 {
		t.Fatalf("final batch saved %d hits, want 1", got)
	}
}

func TestModSecHitsCloseReportsFailedWrite(t *testing.T) {
	db := openTestDB(t)
	db.IncrModSecRuleHit(9900111, time.Now())
	if err := db.bolt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err == nil {
		t.Fatal("Close reported success after losing the final batch")
	}
	if db.modSecHitsTimer != nil {
		t.Fatal("Close scheduled a retry against a closed store")
	}
}

func TestModSecHitsHoldABoundedNumberOfRules(t *testing.T) {
	db := openTestDB(t)
	before := db.WriteTxID()
	for rule := range maxPendingModSecRules - 1 {
		db.IncrModSecRuleHit(1+rule, time.Now())
	}
	if got := db.WriteTxID() - before; got != 0 {
		t.Errorf("%d transactions below the limit, want 0", got)
	}
	db.IncrModSecRuleHit(maxPendingModSecRules, time.Now())
	if got := db.WriteTxID() - before; got != 1 {
		t.Errorf("%d transactions on reaching the limit, want 1", got)
	}
	db.IncrModSecRuleHit(maxPendingModSecRules+1, time.Now())
	if got := db.WriteTxID() - before; got != 1 {
		t.Errorf("%d transactions at the limit, want 1", got)
	}
	if got := len(db.modSecHits); got != 1 {
		t.Errorf("%d rules held after the write, want 1", got)
	}
	if got := len(db.GetModSecRuleHits()); got != maxPendingModSecRules+1 {
		t.Errorf("%d rules counted, want %d", got, maxPendingModSecRules+1)
	}
}

// A write that fails keeps its counts for the next one, within the limit.
func TestModSecHitsSurviveAFailedWrite(t *testing.T) {
	db := openTestDB(t)
	open := db.bolt
	other, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := other.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	now := time.Now()
	db.IncrModSecRuleHit(1, now.Add(-time.Hour))
	db.bolt = other.bolt
	for rule := range maxPendingModSecRules + 5 {
		db.IncrModSecRuleHit(1+rule, now)
	}
	if got := len(db.modSecHits); got != maxPendingModSecRules {
		t.Errorf("%d rules held while writes fail, want %d", got, maxPendingModSecRules)
	}
	db.bolt = open
	db.IncrModSecRuleHit(5000, now) // still full, but writes work again
	if got := db.GetModSecRuleHits()[5000].Hits; got != 1 {
		t.Errorf("rule counted after recovery has %d hits, want 1", got)
	}
	if flushErr := db.FlushModSecRuleHits(); flushErr != nil {
		t.Fatal(flushErr)
	}
	if got := db.GetModSecRuleHits()[1]; got.Hits != 2 || !got.LastHit.Equal(now) {
		t.Errorf("rule 1 = %+v, want both hits", got)
	}
}

func TestModSecHitsAreCountedOnceUnderLoad(t *testing.T) {
	db := openTestDB(t)
	const workers, each = 8, 200
	var counting, reading sync.WaitGroup
	stop := make(chan struct{})
	reading.Go(func() {
		last := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			got := db.GetModSecRuleHits()[9900111].Hits
			if got < last || got > workers*each {
				t.Errorf("count went from %d to %d", last, got)
				return
			}
			last = got
		}
	})
	reading.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				_ = db.FlushModSecRuleHits()
			}
		}
	})
	for range workers {
		counting.Go(func() {
			for range each {
				db.IncrModSecRuleHit(9900111, time.Now())
			}
		})
	}
	counting.Wait()
	close(stop)
	reading.Wait()
	if got := db.GetModSecRuleHits()[9900111].Hits; got != workers*each {
		t.Errorf("%d hits, want %d", got, workers*each)
	}
}

func TestModSecHitsPendingFromYesterdayDoNotCount(t *testing.T) {
	db := openTestDB(t)
	db.IncrModSecRuleHit(9900111, time.Now().Add(-48*time.Hour))
	if got := db.GetModSecRuleHits(); len(got) != 0 {
		t.Errorf("old hits returned: %+v", got)
	}
}

// The rules page may never be opened, so the write has to drop old hours
// itself, or a row grows by every hour its rule was hit.
func TestModSecHitsDropOldHoursOnWrite(t *testing.T) {
	db := openTestDB(t)
	now := time.Now()
	for h := 100; h >= 0; h-- {
		db.IncrModSecRuleHit(9900111, now.Add(-time.Duration(h)*time.Hour))
	}
	db.IncrModSecRuleHit(9900112, now.Add(-48*time.Hour))
	if err := db.FlushModSecRuleHits(); err != nil {
		t.Fatal(err)
	}
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte("meta"))
		var row ruleHitData
		if err := json.Unmarshal(meta.Get([]byte(modsecHitKey(9900111))), &row); err != nil {
			return err
		}
		// A daylight saving change makes two hours share or skip a bucket.
		if n := len(row.Buckets); n < 24 || n > 26 {
			t.Errorf("row holds %d hours, want the last day", n)
		}
		if raw := meta.Get([]byte(modsecHitKey(9900112))); raw != nil {
			t.Errorf("a rule with only old hits kept the row %s", raw)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := db.GetModSecRuleHits()[9900111].Hits; got < 24 {
		t.Errorf("%d hits in the last day, want each hour counted", got)
	}
}
