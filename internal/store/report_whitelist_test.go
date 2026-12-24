package store

import (
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestReadWhitelistReturnsEntriesAndDecodeErrors(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const ip = "192.0.2.1"
	if err = db.AddWhitelistEntry(ip, time.Time{}, true); err != nil {
		t.Fatal(err)
	}
	if err = db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("threats:whitelist")).Put([]byte("192.0.2.2"), []byte("{"))
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ReadWhitelist()
	if err == nil || len(rows) != 1 || rows[0].IP != ip {
		t.Fatalf("read %d entries, error %v, want valid row and an error", len(rows), err)
	}
}
