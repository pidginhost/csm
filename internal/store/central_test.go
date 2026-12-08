package store

import (
	"bytes"
	"testing"
)

func mustCentralState(t *testing.T, db *DB, key string) []byte {
	t.Helper()
	v, err := db.CentralState(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustPutCentralState(t *testing.T, db *DB, key string, val []byte) {
	t.Helper()
	if err := db.UpdateCentralState(map[string][]byte{key: val}); err != nil {
		t.Fatal(err)
	}
}

func TestCentralStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustCentralState(t, db, "list"); got != nil {
		t.Fatalf("absent key = %q", got)
	}
	want := []byte(`{"Version":7}`)
	mustPutCentralState(t, db, "list", want)
	got := mustCentralState(t, db, "list")
	if !bytes.Equal(got, want) {
		t.Fatalf("get = %q", got)
	}
	got[0] = 'X'
	if again := mustCentralState(t, db, "list"); !bytes.Equal(again, want) {
		t.Fatalf("changing the returned slice changed the store: %q", again)
	}
	mustPutCentralState(t, db, "discovery", []byte("doc"))
	mustPutCentralState(t, db, "discovery", nil)
	if got := mustCentralState(t, db, "discovery"); got != nil {
		t.Fatalf("deleted key = %q", got)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if got := mustCentralState(t, db, "list"); !bytes.Equal(got, want) {
		t.Fatalf("after reopen = %q", got)
	}
}

func TestCentralStateAtomicUpdate(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	mustPutCentralState(t, db, "discovery", []byte("first"))
	if err := db.UpdateCentralState(map[string][]byte{"discovery": []byte("second"), "": []byte("invalid")}); err == nil {
		t.Fatal("accepted invalid key")
	}
	if got := mustCentralState(t, db, "discovery"); string(got) != "first" {
		t.Fatal("partial update committed")
	}
	if err := db.UpdateCentralState(map[string][]byte{"discovery": nil, "revoked_roots": []byte("saved")}); err != nil {
		t.Fatal(err)
	}
	if mustCentralState(t, db, "discovery") != nil || string(mustCentralState(t, db, "revoked_roots")) != "saved" {
		t.Fatal("incomplete state update")
	}
}
