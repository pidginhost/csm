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
	if err := db.UpdateCentralState(CentralUpdate{Keys: map[string][]byte{key: val}}); err != nil {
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
	if err := db.UpdateCentralState(CentralUpdate{Keys: map[string][]byte{"discovery": []byte("second"), "": []byte("invalid")}}); err == nil {
		t.Fatal("accepted invalid key")
	}
	if got := mustCentralState(t, db, "discovery"); string(got) != "first" {
		t.Fatal("partial update committed")
	}
	if err := db.UpdateCentralState(CentralUpdate{Keys: map[string][]byte{"discovery": nil, "revoked_roots": []byte("saved")}}); err != nil {
		t.Fatal(err)
	}
	if mustCentralState(t, db, "discovery") != nil || string(mustCentralState(t, db, "revoked_roots")) != "saved" {
		t.Fatal("incomplete state update")
	}
}

func mustCentralEntries(t *testing.T, db *DB) map[string][]byte {
	t.Helper()
	got, err := db.CentralEntries()
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func sameEntries(got map[string][]byte, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if string(got[k]) != v {
			return false
		}
	}
	return true
}

func TestUpdateCentralStateEntries(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustCentralEntries(t, db); len(got) != 0 {
		t.Fatalf("entries before any update = %v", got)
	}
	err = db.UpdateCentralState(CentralUpdate{
		Keys:       map[string][]byte{"list": []byte("v7")},
		PutEntries: map[string][]byte{"192.0.2.1": []byte("a"), "192.0.2.2": []byte("b")},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := mustCentralEntries(t, db)
	if !sameEntries(got, map[string]string{"192.0.2.1": "a", "192.0.2.2": "b"}) {
		t.Fatalf("after put = %q", got)
	}
	got["192.0.2.1"][0] = 'X'
	if again := mustCentralEntries(t, db); string(again["192.0.2.1"]) != "a" {
		t.Fatal("changing a returned entry changed the store")
	}

	err = db.UpdateCentralState(CentralUpdate{
		Keys:       map[string][]byte{"list": []byte("v8")},
		PutEntries: map[string][]byte{"192.0.2.3": []byte("c"), "192.0.2.2": []byte("b2")},
		DelEntries: []string{"192.0.2.1", "192.0.2.9"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := mustCentralEntries(t, db); !sameEntries(got, map[string]string{"192.0.2.2": "b2", "192.0.2.3": "c"}) {
		t.Fatalf("after diff = %q", got)
	}

	// A failed update changes neither the keys nor the entries.
	err = db.UpdateCentralState(CentralUpdate{
		Keys:           map[string][]byte{"list": []byte("v9")},
		ReplaceEntries: true,
		PutEntries:     map[string][]byte{"": []byte("invalid")},
	})
	if err == nil {
		t.Fatal("accepted an empty entry key")
	}
	if string(mustCentralState(t, db, "list")) != "v8" || len(mustCentralEntries(t, db)) != 2 {
		t.Fatal("partial update committed")
	}

	err = db.UpdateCentralState(CentralUpdate{
		Keys:           map[string][]byte{"list": []byte("v9")},
		ReplaceEntries: true,
		PutEntries:     map[string][]byte{"198.51.100.1": []byte("d")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if got := mustCentralEntries(t, db); !sameEntries(got, map[string]string{"198.51.100.1": "d"}) {
		t.Fatalf("after replace and reopen = %q", got)
	}
	if string(mustCentralState(t, db, "list")) != "v9" {
		t.Fatal("list key lost")
	}

	// Dropping the list drops every entry.
	err = db.UpdateCentralState(CentralUpdate{Keys: map[string][]byte{"list": nil}, ReplaceEntries: true})
	if err != nil {
		t.Fatal(err)
	}
	if mustCentralState(t, db, "list") != nil || len(mustCentralEntries(t, db)) != 0 {
		t.Fatal("drop left state behind")
	}
}
