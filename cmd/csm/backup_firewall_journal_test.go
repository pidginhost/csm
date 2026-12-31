package main

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	csmstore "github.com/pidginhost/csm/internal/store"
	"golang.org/x/sys/unix"
)

func openBackupJournal(t *testing.T, stateDir string) *csmstore.FirewallDB {
	t.Helper()
	j, settled, err := csmstore.OpenFirewall(stateDir, nil)
	if err != nil || len(settled.SetAside) != 0 {
		t.Fatalf("settled %+v, %v", settled, err)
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
	copyData := tarEntryBytes(t, out, "state/"+csmstore.FirewallJournalPath)
	if bytes.Equal(copyData, live) {
		t.Fatal("the backup holds the live journal")
	}
	copyDir := t.TempDir()
	if err = errors.Join(os.Mkdir(filepath.Join(copyDir, "firewall"), 0o700),
		os.WriteFile(filepath.Join(copyDir, csmstore.FirewallJournalPath), copyData, 0o600)); err != nil {
		t.Fatal(err)
	}
	copied, settled, err := csmstore.OpenFirewall(copyDir, nil)
	if err != nil || len(settled.SetAside) != 0 {
		t.Fatalf("opening backup: %+v, %v", settled, err)
	}
	defer func() { _ = copied.Close() }()
	if rec, readErr := copied.FirewallActionRecord("source"); readErr != nil || rec.Phase != firewall.JournalSuperseded || rec.AuditPending {
		t.Fatalf("archive still has pending work: %+v, %v", rec, readErr)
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

func TestJournalOnlyRestoreKeepsSavedOrDamagedFirewall(t *testing.T) {
	source, archive := t.TempDir(), filepath.Join(t.TempDir(), "backup")
	seedBackupJournal(t, source, "source")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: source}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"saved empty lists", "newer list", "damaged database", "damaged list", "damaged clock"} {
		t.Run(name, func(t *testing.T) {
			target := t.TempDir()
			seedBackupJournal(t, target, "target")
			dir := filepath.Join(target, "firewall")
			var err error
			switch name {
			case "saved empty lists":
				db := openBackupJournal(t, target)
				revision, readErr := db.FirewallRevision()
				if readErr != nil {
					t.Fatal(readErr)
				}
				_, err = db.ReplaceFirewallState(revision, firewall.FirewallState{})
				err = errors.Join(err, db.Close())
			case "newer list":
				err = os.WriteFile(filepath.Join(dir, "state.json"), rowsOfOlderVersion("newer"), 0o600)
			case "damaged database":
				err = errors.Join(os.Remove(filepath.Join(dir, "state.json")),
					os.WriteFile(filepath.Join(dir, csmstore.FirewallJournalName), []byte("damaged"), 0o600))
			case "damaged list":
				err = os.WriteFile(filepath.Join(dir, "state.json"), []byte("{"), 0o600)
			case "damaged clock":
				err = os.WriteFile(filepath.Join(dir, "lease.json"), []byte("{"), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := restoreTreeOf(t, dir)
			if err := RestoreBackupArchive(archive, BackupSources{StateDir: target}); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(before, restoreTreeOf(t, dir)) {
				t.Fatal("an archive without saved lists changed the target firewall")
			}
		})
	}
}

func TestRestoreDisarmsArchivedJournal(t *testing.T) {
	source, target := t.TempDir(), t.TempDir()
	j := openBackupJournal(t, source)
	now := time.Now()
	if err := j.BeginFirewallAction(firewall.JournalRecord{Request: firewall.ActionRequest{ID: "unknown"},
		Phase: firewall.JournalPlanned, CreatedAt: now, UpdatedAt: now, Version: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.FinishFirewallAction("unknown", firewall.JournalUnknown, "", now, nil); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(source, csmstore.FirewallJournalPath))
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := writeArchiveEntries(archive, []archiveTestEntry{
		{name: "state/firewall/state.json", size: 2, body: []byte("{}")},
		{name: "state/" + csmstore.FirewallJournalPath, size: int64(len(raw)), body: raw},
	}); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: target}); err != nil {
		t.Fatal(err)
	}
	restored := openBackupJournal(t, target)
	if rec, err := restored.FirewallActionRecord("unknown"); err != nil || rec.Phase != firewall.JournalSuperseded || rec.AuditPending {
		t.Fatalf("restore would resume an archived action: %+v, %v", rec, err)
	}
}

func TestRestoreRefusesDamagedJournalBeforeReplacement(t *testing.T) {
	target := t.TempDir()
	seedBackupJournal(t, target, "target")
	state := filepath.Join(target, "firewall", "state.json")
	const original = `{"blocked": [ ]}`
	if err := os.WriteFile(state, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := writeArchiveEntries(archive, []archiveTestEntry{
		{name: "state/firewall/state.json", size: 2, body: []byte("{}")},
		{name: "state/" + csmstore.FirewallJournalPath},
	}); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: target, Force: true}); !errors.Is(err, csmstore.ErrCorruptArchive) {
		t.Fatalf("forced restore with empty journal: %v", err)
	}
	if data, err := os.ReadFile(state); err != nil || string(data) != original {
		t.Fatalf("restore changed firewall state: %q, %v", data, err)
	}
	if rec, err := openBackupJournal(t, target).FirewallActionRecord("target"); err != nil || rec.Phase != firewall.JournalPlanned {
		t.Fatalf("restore changed firewall history: %+v, %v", rec, err)
	}
}

func TestBackupJournalSpaceAndSizeLimits(t *testing.T) {
	dir := t.TempDir()
	seedBackupJournal(t, dir, "source")
	free := backupFreeBytes
	t.Cleanup(func() { backupFreeBytes = free })
	for _, failure := range []error{unix.ENOSPC, errBackupSizeLimit} {
		t.Run(failure.Error(), func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "backup.tar.gz")
			if err := os.WriteFile(out, []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			src := BackupSources{StateDir: dir}
			backupFreeBytes = func(string) (uint64, error) { return backupSpaceReserve, nil }
			if failure == errBackupSizeLimit {
				src.MaxBytes = 2048
			}
			if err := WriteBackupArchive(out, src); !errors.Is(err, failure) {
				t.Fatalf("backup error = %v, want %v", err, failure)
			}
			if data, err := os.ReadFile(out); err != nil || string(data) != "previous" {
				t.Fatalf("previous archive lost: %v", err)
			}
			if entries, err := os.ReadDir(filepath.Dir(out)); err != nil || len(entries) != 1 {
				t.Fatalf("failed backup left files: %v, %v", entries, err)
			}
		})
	}
}

func TestBackupJournalWithLinkedRoots(t *testing.T) {
	source, dir := t.TempDir(), t.TempDir()
	seedBackupJournal(t, source, "source")
	state := filepath.Join(dir, "state")
	alias := filepath.Join(dir, "output")
	if err := errors.Join(os.Symlink(source, state), os.Symlink(source, alias)); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(alias, "backup.tar.gz")
	src := BackupSources{StateDir: state, ConfDir: alias, LearningDir: filepath.Join(source, "firewall")}
	if err := WriteBackupArchive(out, src); err != nil {
		t.Fatal(err)
	}
	names := tarNames(t, out)
	if !names["state/"+csmstore.FirewallJournalPath] {
		t.Fatalf("missing journal: %v", names)
	}
	for name := range names {
		if strings.Contains(name, ".csm-backup-") || strings.HasSuffix(name, "/"+csmstore.FirewallJournalName) && name != "state/"+csmstore.FirewallJournalPath {
			t.Errorf("backup includes the live journal or its working file at %q", name)
		}
	}
}

func TestBackupRefusesJournalAsAnotherSource(t *testing.T) {
	state := t.TempDir()
	seedBackupJournal(t, state, "source")
	journal := filepath.Join(state, csmstore.FirewallJournalPath)
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{StateDir: state, ConfigPath: journal}); err == nil {
		t.Fatal("backup accepted the live journal as configuration")
	}
	if err := os.Symlink(journal, filepath.Join(state, "csm.db")); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupArchive(out, BackupSources{StateDir: state}); err == nil {
		t.Fatal("backup accepted the live journal as the state database")
	}
	if entries, err := os.ReadDir(filepath.Dir(out)); err != nil || len(entries) != 0 {
		t.Fatalf("refused backup left files: %v, %v", entries, err)
	}
}

func TestBackupCannotOverwriteJournal(t *testing.T) {
	state := t.TempDir()
	link := filepath.Join(t.TempDir(), "output")
	if err := os.Mkdir(filepath.Join(state, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(state, "firewall"), link); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(link, csmstore.FirewallJournalName)
	if err := WriteBackupArchive(out, BackupSources{StateDir: state}); err == nil {
		t.Fatal("allowed backup to create a journal")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("backup created a journal: %v", err)
	}
	seedBackupJournal(t, state, "source")
	before, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupArchive(out, BackupSources{StateDir: state}); err == nil {
		t.Fatal("allowed backup onto the journal")
	}
	if after, err := os.ReadFile(out); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("backup changed the journal: %v", err)
	}
	rows := filepath.Join(link, "state.json")
	if err := os.WriteFile(rows, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupArchive(rows, BackupSources{StateDir: state}); err == nil {
		t.Fatal("allowed backup onto firewall state")
	}
	if after, err := os.ReadFile(rows); err != nil || string(after) != "{}" {
		t.Fatalf("backup changed the firewall state: %v", err)
	}
}

func TestBackupDamagedJournalWarning(t *testing.T) {
	state := t.TempDir()
	seedBackupJournal(t, state, "source")
	if err := os.WriteFile(filepath.Join(state, csmstore.FirewallJournalPath), make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	stderr := captureStderr(t, func() {
		if err := WriteBackupArchive(out, BackupSources{StateDir: state, MaxBytes: 4096}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(stderr, "journal is damaged") || tarNames(t, out)["state/"+csmstore.FirewallJournalPath] {
		t.Fatalf("expected a warning and no journal, got %q", stderr)
	}
}
