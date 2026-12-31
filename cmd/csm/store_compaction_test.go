package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

func TestCompactPreviewLeavesBothDatabasesUnchanged(t *testing.T) {
	dir := t.TempDir()
	populateStore(t, dir)
	fw, _, err := store.OpenFirewall(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = fw.Close(); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := map[string][]byte{"csm.db": read("csm.db"), store.FirewallJournalPath: read(store.FirewallJournalPath)}
	if res, err := runStoreCompact(dir, StoreCompactOptions{Preview: true}); err != nil || res.Firewall == nil {
		t.Fatalf("preview = %+v, %v", res, err)
	}
	for name, data := range before {
		if !bytes.Equal(data, read(name)) {
			t.Errorf("a preview wrote to %s", name)
		}
	}
}

func TestCompactFirewallAloneDoesNotCreateLedger(t *testing.T) {
	dir := t.TempDir()
	fw, _, err := store.OpenFirewall(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = fw.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := runStoreCompact(dir, StoreCompactOptions{})
	if err != nil || res.Firewall == nil || !res.Firewall.Replaced {
		t.Fatalf("firewall alone = %+v, %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "csm.db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("compaction created a new ledger: %v", err)
	}
}

func TestCompactDoesNotFollowLinkedLedger(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	populateStore(t, other)
	live := filepath.Join(other, "csm.db")
	before, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(live, filepath.Join(dir, "csm.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := runStoreCompact(dir, StoreCompactOptions{}); err == nil {
		t.Fatal("compacted through a linked database")
	}
	if after, err := os.ReadFile(live); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("changed another ledger: %v", err)
	}
}

func TestCompactDisabledSkipsHeldDatabases(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	fw, _, err := store.OpenFirewall(dir, func() (time.Time, error) { return time.Time{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Close() }()
	if res, err := maybeCompactStateAtStartup(&config.Config{StatePath: dir}); err != nil || len(res) != 0 {
		t.Fatalf("disabled compaction opened live databases: %v, %v", res, err)
	}
}
