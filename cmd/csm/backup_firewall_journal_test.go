package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	csmstore "github.com/pidginhost/csm/internal/store"
)

func openBackupJournal(t *testing.T, stateDir string) *csmstore.FirewallJournal {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(stateDir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	j, aside, err := csmstore.OpenFirewallJournal(filepath.Join(stateDir, "firewall"))
	if err != nil || aside != "" {
		t.Fatalf("aside %q, %v", aside, err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func seedBackupJournal(t *testing.T, stateDir, id string) {
	t.Helper()
	j := openBackupJournal(t, stateDir)
	now := time.Now()
	err := j.BeginFirewallAction(firewall.JournalRecord{Request: firewall.ActionRequest{ID: id, Operation: "unblock", Target: "192.0.2.10", Actor: "cli"},
		Phase: firewall.JournalPlanned, CreatedAt: now, UpdatedAt: now, Version: 1})
	if err = errors.Join(err, j.Close()); err != nil {
		t.Fatal(err)
	}
}

// Backup stores a copy of the journal without open work, never the live
// file, and restore puts exactly that history in place.
func TestBackupHasJournalSnapshot(t *testing.T) {
	source, out := t.TempDir(), filepath.Join(t.TempDir(), "backup.tar.gz")
	seedBackupJournal(t, source, "source")
	live, err := os.ReadFile(filepath.Join(source, "firewall", csmstore.FirewallJournalName))
	if err != nil {
		t.Fatal(err)
	}
	if err = WriteBackupArchive(out, BackupSources{StateDir: source}); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(tarEntryBytes(t, out, "state/firewall/"+csmstore.FirewallJournalName), live) {
		t.Fatal("the backup holds the live journal")
	}
	if left, readErr := os.ReadDir(filepath.Dir(out)); readErr != nil || len(left) != 1 {
		t.Fatalf("backup left %v, %v", left, readErr)
	}

	target := t.TempDir()
	seedBackupJournal(t, target, "target")
	if err = RestoreBackupArchive(out, BackupSources{StateDir: target}); err != nil {
		t.Fatal(err)
	}
	j := openBackupJournal(t, target)
	if rec, err := j.FirewallActionRecord("source"); err != nil || rec.Phase != firewall.JournalSuperseded {
		t.Fatalf("%+v, %v", rec, err)
	}
	if _, err := j.FirewallActionRecord("target"); !errors.Is(err, firewall.ErrActionMissing) {
		t.Fatalf("restore kept the replaced history: %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}

	// A backup from before the journal leaves none behind.
	old := t.TempDir()
	createBackupTestDB(t, old)
	if err := WriteBackupArchive(out, BackupSources{StateDir: old}); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBackupArchive(out, BackupSources{StateDir: target}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(target, "firewall", csmstore.FirewallJournalName)); !os.IsNotExist(err) {
		t.Fatalf("restore kept the replaced journal: %v", err)
	}
}
