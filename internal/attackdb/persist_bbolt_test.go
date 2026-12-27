package attackdb

import (
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/pidginhost/csm/internal/store"
)

func setupBboltStore(t *testing.T) (string, func()) {
	t.Helper()
	dir := t.TempDir()
	sdb, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.SetGlobal(sdb)
	return dir, func() {
		store.SetGlobal(nil)
		_ = sdb.Close()
	}
}

func TestLoadViaBbolt(t *testing.T) {
	dir, cleanup := setupBboltStore(t)
	defer cleanup()

	// Seed a record via the store directly
	sdb := store.Global()
	_ = sdb.SaveIPRecord(store.IPRecord{
		IP: "203.0.113.5", EventCount: 10, ThreatScore: 50,
		FirstSeen: time.Now(), LastSeen: time.Now(),
		AttackCounts: map[string]int{"brute_force": 5},
		Accounts:     map[string]int{"alice": 3},
	})

	db := newTestDB(t)
	db.dbPath = dir
	db.load()

	if db.TotalIPs() != 1 {
		t.Errorf("loaded %d records, want 1", db.TotalIPs())
	}
	rec := db.records["203.0.113.5"]
	if rec == nil {
		t.Fatal("record not found")
	}
	if rec.EventCount != 10 {
		t.Errorf("EventCount = %d", rec.EventCount)
	}
}

func TestSaveRecordsViaBbolt(t *testing.T) {
	dir, cleanup := setupBboltStore(t)
	defer cleanup()

	db := newTestDB(t)
	db.dbPath = dir
	db.records["203.0.113.5"] = &IPRecord{
		IP: "203.0.113.5", EventCount: 5, ThreatScore: 30,
		FirstSeen: time.Now(), LastSeen: time.Now(),
		AttackCounts: map[AttackType]int{AttackBruteForce: 3},
		Accounts:     map[string]int{"bob": 1},
	}
	db.dirtyIPs = map[string]struct{}{"203.0.113.5": {}}
	db.saveRecords()

	// Verify via store
	loaded := store.Global().LoadAllIPRecords()
	if len(loaded) != 1 {
		t.Errorf("stored %d records, want 1", len(loaded))
	}
}

func TestSaveRecordsDeletesViaBbolt(t *testing.T) {
	dir, cleanup := setupBboltStore(t)
	defer cleanup()

	sdb := store.Global()
	_ = sdb.SaveIPRecord(store.IPRecord{
		IP: "203.0.113.5", EventCount: 1,
		FirstSeen: time.Now(), LastSeen: time.Now(),
		AttackCounts: map[string]int{}, Accounts: map[string]int{},
	})

	db := newTestDB(t)
	db.dbPath = dir
	db.load()
	db.RemoveIP("203.0.113.5")
	db.saveRecords()

	loaded := sdb.LoadAllIPRecords()
	if len(loaded) != 0 {
		t.Errorf("deleted IP should not be in store, got %d", len(loaded))
	}
}

func TestAppendEventsViaBbolt(t *testing.T) {
	_, cleanup := setupBboltStore(t)
	defer cleanup()

	db := newTestDB(t)
	events := []Event{
		{IP: "203.0.113.5", AttackType: AttackBruteForce, CheckName: "ssh", Message: "test", Timestamp: time.Now()},
	}
	db.appendEvents(events, nil)

	// Verify via store — events should be stored
	sdb := store.Global()
	stored := sdb.ReadAllAttackEvents()
	if len(stored) != 1 {
		t.Errorf("stored %d events, want 1", len(stored))
	}
}

func TestAppendEventsSharesTransactions(t *testing.T) {
	_, cleanup := setupBboltStore(t)
	defer cleanup()
	const n = 1500
	events := make([]Event, n)
	for i := range events {
		events[i] = Event{IP: "203.0.113.5", AttackType: AttackBruteForce, Timestamp: time.Now()}
	}
	newTestDB(t).appendEvents(events, nil)
	if got := len(store.Global().ReadAllAttackEvents()); got != n {
		t.Fatalf("stored %d events, want %d", got, n)
	}

	if err := store.Global().Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := bolt.Open(store.Global().Path(), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if err := raw.View(func(tx *bolt.Tx) error {
		// Bolt numbers transactions, so this bounds the synced writes.
		if tx.ID() > 100 {
			t.Errorf("%d events took %d transactions", n, tx.ID())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestQueryEventsViaBbolt(t *testing.T) {
	dir, cleanup := setupBboltStore(t)
	defer cleanup()

	db := newTestDB(t)
	db.dbPath = dir
	db.appendEvents([]Event{
		{IP: "203.0.113.5", AttackType: AttackBruteForce, CheckName: "ssh", Message: "test", Timestamp: time.Now()},
		{IP: "198.51.100.1", AttackType: AttackWebshell, CheckName: "wshell", Message: "test2", Timestamp: time.Now()},
	}, nil)

	events := db.QueryEvents("203.0.113.5", 10)
	if len(events) != 1 {
		t.Errorf("got %d events for 203.0.113.5, want 1", len(events))
	}
}
