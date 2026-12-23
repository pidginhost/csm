package store

import (
	"errors"
	"io/fs"
	"testing"
)

func TestBaselineBatchPreservesLiveReferences(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const prefix = "valiases:"
	write := func(key, value string) {
		t.Helper()
		if err := db.SetForwarderHash(key, value); err != nil {
			t.Fatal(err)
		}
	}
	write(prefix+"missing", "old")
	write(prefix+"concurrent", "old")
	write(prefix+"changed", "old")
	write("mailfilter:other", "old")

	batch := NewBaselineBatch(db)
	done := batch.ForwarderInventory()
	const marker = "email:fwd_last_refresh"
	if err := db.SetMetaString(marker, "live"); err != nil {
		t.Fatal(err)
	}
	if err := batch.Refresh(db, marker); err != nil {
		t.Fatal(err)
	}
	write(prefix+"concurrent", "live")
	write(prefix+"added", "live")
	for _, name := range []string{"concurrent", "changed", "new"} {
		if err := batch.SetForwarderHash(db, prefix+name, "scan"); err != nil {
			t.Fatal(err)
		}
	}
	done()
	if err := batch.Commit(func() error { return fs.ErrPermission }); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("commit error = %v", err)
	}
	check := func(key, want string) {
		t.Helper()
		if got, found := db.GetForwarderHash(key); got != want || found != (want != "") {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	check(prefix+"missing", "old")
	check(prefix+"changed", "old")
	check(prefix+"new", "")
	if err := batch.Commit(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	check(prefix+"missing", "")
	check(prefix+"concurrent", "live")
	check(prefix+"added", "live")
	check(prefix+"changed", "scan")
	check(prefix+"new", "scan")
	check("mailfilter:other", "old")
	if got := db.GetMetaString(marker); got != "live" {
		t.Error("overwrote a concurrent refresh")
	}
}
