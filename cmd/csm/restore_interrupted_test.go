package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
	csmstore "github.com/pidginhost/csm/internal/store"
)

// settledRestoreHost is a stopped host with both databases, named by its rows, its
// clock and a value beside the ledger.
func settledRestoreHost(t *testing.T, stateDir string, wall time.Time, name string) {
	t.Helper()
	writeRestoreLedger(t, stateDir, wall, false, name)
	main, err := csmstore.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(main.SetMetaString("origin", name), main.Close()); err != nil {
		t.Fatal(err)
	}
	db, _, err := csmstore.OpenFirewall(stateDir, func() (time.Time, error) { return time.Time{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: wall, BootID: name}); err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(db.RefreshCopy(), db.Close()); err != nil {
		t.Fatal(err)
	}
}

// wantRestoreHost takes the state lock like the daemon does and checks that
// everything comes from one host.
func wantRestoreHost(t *testing.T, stateDir, name string) {
	t.Helper()
	lock, err := state.AcquireLock(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	main, err := csmstore.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := main.ReadMetaString("origin")
	if err = errors.Join(err, main.Close()); err != nil {
		t.Fatal(err)
	}
	db, settled, err := csmstore.OpenFirewall(stateDir, func() (time.Time, error) { return time.Time{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	rows, _, err := db.ReadFirewallState()
	clock, clockErr := db.ReadLeaseCheckpoint()
	if err = errors.Join(err, clockErr); err != nil {
		t.Fatal(err)
	}
	if len(settled.SetAside) != 0 || origin != name || len(rows.Blocked) != 1 || rows.Blocked[0].Reason != name || clock == nil || clock.BootID != name {
		t.Fatalf("ledger of %q, rows %+v, clock %+v, start %+v; want all of %q", origin, rows.Blocked, clock, settled, name)
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".csm-restore-") || entry.Name() == "replace_list.json" {
			t.Errorf("left %s", entry.Name())
		}
	}
}

// copyOfHost is what a kill at this moment leaves, moved to another place.
func copyOfHost(t *testing.T, stateDir string) string {
	t.Helper()
	at := filepath.Join(t.TempDir(), "state")
	if err := os.CopyFS(at, os.DirFS(stateDir)); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(at, "replace_list.json")
	data, err := os.ReadFile(list)
	if os.IsNotExist(err) {
		return at
	}
	if err == nil {
		err = os.WriteFile(list, bytes.ReplaceAll(data, []byte(stateDir), []byte(at)), 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// Whichever rename a restore is killed at, the next start has the ledger,
// the rows and the clock of the archive.
func TestRestoreFinishesAfterAKill(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "state")
	settledRestoreHost(t, src, restoreLedgerT0, "archive")
	settledRestoreHost(t, dst, restoreLedgerT0.Add(time.Hour), "target")
	if err := os.WriteFile(filepath.Join(dst, "stale.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
		t.Fatal(err)
	}
	var killed []string
	renameRestorePath = func(from, to string) error {
		killed = append(killed, copyOfHost(t, dst))
		err := os.Rename(from, to)
		killed = append(killed, copyOfHost(t, dst))
		return err
	}
	t.Cleanup(func() { renameRestorePath = os.Rename })
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: dst}); err != nil {
		t.Fatal(err)
	}
	if len(killed) < 10 {
		t.Fatalf("only %d moments", len(killed))
	}
	for _, at := range append(killed, dst) {
		wantRestoreHost(t, at, "archive")
		if _, err := os.Stat(filepath.Join(at, "stale.json")); !os.IsNotExist(err) {
			t.Fatalf("a file the archive does not have survived: %v", err)
		}
	}
}

// A restore that fails puts the old files back, and a kill while it does so
// ends with the old files as well.
func TestFailedRestoreIsUndoneAfterAKill(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "state")
	settledRestoreHost(t, src, restoreLedgerT0, "archive")
	settledRestoreHost(t, dst, restoreLedgerT0.Add(time.Hour), "target")
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
		t.Fatal(err)
	}
	var killed []string
	failed := false
	renameRestorePath = func(from, to string) error {
		if failed {
			killed = append(killed, copyOfHost(t, dst))
		} else if to == filepath.Join(dst, "firewall") {
			failed = true
			return errors.New("injected install failure")
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { renameRestorePath = os.Rename })
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: dst}); err == nil || !strings.Contains(err.Error(), "injected install failure") {
		t.Fatalf("restore = %v", err)
	}
	if len(killed) == 0 {
		t.Fatal("nothing was put back")
	}
	for _, at := range append(killed, dst) {
		wantRestoreHost(t, at, "target")
	}
}

// A list of renames in an archive would run at the next start.
func TestRestoreIgnoresAPlantedList(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := writeArchiveEntries(archive, []archiveTestEntry{
		{name: "state/replace_list.json", size: 2, body: []byte("{}")},
		{name: "state/kept.json", size: 2, body: []byte("{}")},
	}); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "state")
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: dst}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dst)
	if err != nil || !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == "kept.json" }) ||
		slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == "replace_list.json" }) {
		t.Fatalf("restored %v, %v", entries, err)
	}
}

// An unfinished restore is not a running daemon.
func TestRestoreNamesAnUnreadableList(t *testing.T) {
	dst := t.TempDir()
	if err := os.WriteFile(filepath.Join(dst, "replace_list.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := acquireStoppedDaemonStateLock(dst)
	if err == nil || errors.Is(err, errRestoreDaemonLive) || !strings.Contains(err.Error(), "restore was not finished") {
		t.Fatalf("lock = %v", err)
	}
	if err = os.Remove(filepath.Join(dst, "replace_list.json")); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireStoppedDaemonStateLock(dst)
	if err != nil {
		t.Fatalf("the refusal kept the lock: %v", err)
	}
	lock.Release()
}

// The learning directory that a restore replaces is kept, also when the next
// start finishes the restore.
func TestInterruptedRestoreKeepsTheOldLearningDirectory(t *testing.T) {
	parent := t.TempDir()
	stateDir, learning := filepath.Join(parent, "state"), filepath.Join(parent, "learning")
	for name, text := range map[string]string{"state/csm.db": "old", "state/.csm-restore-new-1": "new", "learning/keys": "old", ".csm-restore-new-2/keys": "new"} {
		path := filepath.Join(parent, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	steps := restoreSteps([]restoreReplacement{
		{target: learning, prepared: filepath.Join(parent, ".csm-restore-new-2"), backup: learning + ".old-1", keepOld: true},
		{target: filepath.Join(stateDir, "csm.db"), prepared: filepath.Join(stateDir, ".csm-restore-new-1"), backup: filepath.Join(stateDir, ".csm-restore-old-1")},
		{target: "/etc/csm/csm.yaml", prepared: "/etc/csm/.csm-restore-new-3"},
	}, stateDir)
	if err := csmstore.SaveReplaceList(stateDir, steps); err != nil {
		t.Fatal(err)
	}
	lock, err := state.AcquireLock(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	lock.Release()
	for name, want := range map[string]string{"state/csm.db": "new", "learning/keys": "new", "learning.old-1/keys": "old"} {
		if got, err := os.ReadFile(filepath.Join(parent, name)); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
}

// Undo must cancel the forward list. If the old tree is gone, only the
// forward list can still install a complete set of files.
func TestFailedRestoreLeavesNoList(t *testing.T) {
	for _, tc := range []string{"a pipe among the old files", "an old file is lost"} {
		t.Run(tc, func(t *testing.T) {
			src, dst := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "state")
			settledRestoreHost(t, src, restoreLedgerT0, "archive")
			settledRestoreHost(t, dst, restoreLedgerT0.Add(time.Hour), "target")
			// "aaa" is replaced before the failure, "zzz" is only on the target.
			for name, dir := range map[string]string{"aaa/new": src, "aaa/old": dst, "zzz": dst} {
				path := filepath.Join(dir, name)
				if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte("x"), 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "a pipe among the old files" {
				if err := syscall.Mkfifo(filepath.Join(dst, "aaa", "pipe"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			archive := filepath.Join(t.TempDir(), "backup.tar.gz")
			if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
				t.Fatal(err)
			}
			moved := ""
			renameRestorePath = func(from, to string) error {
				if from == filepath.Join(dst, "aaa") {
					moved = to
				}
				if to == filepath.Join(dst, "firewall") {
					if tc == "an old file is lost" {
						if err := os.RemoveAll(moved); err != nil {
							t.Fatal(err)
						}
					}
					renameRestorePath = os.Rename
					return errors.New("injected install failure")
				}
				return os.Rename(from, to)
			}
			t.Cleanup(func() { renameRestorePath = os.Rename })
			err := RestoreBackupArchive(archive, BackupSources{StateDir: dst})
			if err == nil || !strings.Contains(err.Error(), "injected install failure") {
				t.Fatalf("restore = %v", err)
			}
			if tc == "an old file is lost" {
				if !errors.Is(err, errRestoreNotUndone) {
					t.Fatalf("claimed to undo without the old files: %v", err)
				}
				wantRestoreHost(t, dst, "archive")
				if _, err := os.Stat(filepath.Join(dst, "zzz")); !os.IsNotExist(err) {
					t.Fatalf("stale file after recovery: %v", err)
				}
				if data, err := os.ReadFile(filepath.Join(dst, "aaa", "new")); err != nil || string(data) != "x" {
					t.Fatalf("lost both versions of aaa: %q, %v", data, err)
				}
				return
			}
			wantRestoreHost(t, dst, "target")
			if data, err := os.ReadFile(filepath.Join(dst, "aaa", "old")); err != nil || string(data) != "x" {
				t.Fatalf("old tree not restored: %q, %v", data, err)
			}
			if _, err := os.Stat(filepath.Join(dst, "zzz")); err != nil {
				t.Fatalf("the next start removed an old file: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(dst, "aaa", "pipe")); tc == "a pipe among the old files" && err != nil {
				t.Fatal(err)
			}
		})
	}
}

// While a list is left on disk, every file it needs stays where it is.
func TestFailedRestoreKeepsFilesOfAStuckList(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "state")
	settledRestoreHost(t, src, restoreLedgerT0, "archive")
	settledRestoreHost(t, dst, restoreLedgerT0.Add(time.Hour), "target")
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(dst, "replace_list.json")
	var saved []byte
	renameRestorePath = func(from, to string) error {
		if to != filepath.Join(dst, "firewall") {
			return os.Rename(from, to)
		}
		renameRestorePath = os.Rename
		var err error
		if saved, err = os.ReadFile(list); err != nil {
			t.Fatal(err)
		}
		// Neither written over nor removed, like a list on a failing disk.
		if err = errors.Join(os.Remove(list), os.MkdirAll(filepath.Join(list, "stuck"), 0o700)); err != nil {
			t.Fatal(err)
		}
		return errors.New("injected install failure")
	}
	t.Cleanup(func() { renameRestorePath = os.Rename })
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: dst}); !errors.Is(err, errRestoreNotUndone) {
		t.Fatalf("restore = %v", err)
	}
	if err := errors.Join(os.RemoveAll(list), os.WriteFile(list, saved, 0o600)); err != nil {
		t.Fatal(err)
	}
	wantRestoreHost(t, dst, "archive")
}
