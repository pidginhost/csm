package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	csmstore "github.com/pidginhost/csm/internal/store"
)

func TestRestoreUsesConfiguredStateAlias(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "state")
	settledRestoreHost(t, src, restoreLedgerT0, "archive")
	settledRestoreHost(t, dst, restoreLedgerT0.Add(time.Hour), "target")
	alias := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(dst, alias); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: alias}); err != nil {
		t.Fatal(err)
	}
	wantRestoreHost(t, dst, "archive")
	if info, err := os.Lstat(alias); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("state alias replaced: %v, %v", info, err)
	}
}

func TestRestoreRetainsForwardListIfUndoCannotBeSaved(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "state")
	settledRestoreHost(t, src, restoreLedgerT0, "archive")
	settledRestoreHost(t, dst, restoreLedgerT0.Add(time.Hour), "target")
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
		t.Fatal(err)
	}
	var oldLedger string
	renameRestorePath = func(from, to string) error {
		if from == filepath.Join(dst, "csm.db") {
			oldLedger = to
		}
		if to == filepath.Join(dst, "firewall") {
			renameRestorePath = os.Rename
			if err := os.Remove(oldLedger); err != nil {
				t.Fatal(err)
			}
			return errors.New("injected install failure")
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { renameRestorePath = os.Rename })
	err := RestoreBackupArchive(archive, BackupSources{StateDir: dst})
	if !errors.Is(err, errRestoreNotUndone) || !csmstore.ReplaceListSaved(dst) {
		t.Fatalf("lost the only complete set of files: %v", err)
	}
	wantRestoreHost(t, dst, "archive")
}

func TestRestoreFinishesPriorRestoreFirst(t *testing.T) {
	dst := t.TempDir()
	target := filepath.Join(dst, "pending")
	if err := os.WriteFile(filepath.Join(dst, ".csm-restore-new-7"), []byte("prior"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := csmstore.SaveReplaceList(dst, []csmstore.ReplaceStep{{To: target, From: ".csm-restore-new-7"}}); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := writeArchiveEntry(archive, "state/other", 3, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: dst}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) || csmstore.ReplaceListSaved(dst) {
		t.Fatalf("stale target or unfinished list: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(dst, "other")); err != nil || string(data) != "new" {
		t.Fatalf("second restore = %q, %v", data, err)
	}
}

func TestRestorePreservesRowsAndClockMissingFromOlderBackup(t *testing.T) {
	for _, withRows := range []bool{false, true} {
		src, dst := t.TempDir(), t.TempDir()
		if withRows {
			writeRestoreLedger(t, src, restoreLedgerT0, false, "source")
		} else {
			createBackupTestDB(t, src)
		}
		settledRestoreHost(t, dst, restoreLedgerT0, "target")
		archive := filepath.Join(t.TempDir(), "backup")
		if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
			t.Fatal(err)
		}
		if err := RestoreBackupArchive(archive, BackupSources{StateDir: dst}); err != nil {
			t.Fatal(err)
		}
		db, _, err := csmstore.OpenFirewall(dst, nil)
		if err != nil {
			t.Fatal(err)
		}
		rows, _, rowsErr := db.ReadFirewallState()
		ck, clockErr := db.ReadLeaseCheckpoint()
		want := "target"
		if withRows {
			want = "source"
		}
		if err := errors.Join(rowsErr, clockErr, db.Close()); err != nil || len(rows.Blocked) != 1 || rows.Blocked[0].Reason != want || ck == nil || ck.BootID != "target" {
			t.Errorf("archive rows %v: got %v, %v, %v", withRows, rows.Blocked, ck, err)
		}
	}
}

func TestRestoreRefusesOnlyADamagedClock(t *testing.T) {
	dst := t.TempDir()
	settledRestoreHost(t, dst, restoreLedgerT0, "target")
	archive := filepath.Join(t.TempDir(), "backup")
	if err := writeArchiveEntry(archive, "state/firewall/lease.json", 1, []byte("{")); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: dst}); !errors.Is(err, csmstore.ErrCorruptArchive) {
		t.Errorf("restore with a damaged lease: %v", err)
	}
	wantRestoreHost(t, dst, "target")
}

func TestRestorePreservesTheClockBeforeTheFirstList(t *testing.T) {
	source := t.TempDir()
	createBackupTestDB(t, source)
	archive := filepath.Join(t.TempDir(), "without-rows")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: source}); err != nil {
		t.Fatal(err)
	}
	for _, copyMissing := range []bool{false, true} {
		dir := t.TempDir()
		db, _, err := csmstore.OpenFirewall(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := firewall.LeaseCheckpoint{BootID: "target", Lease: restoreLedgerT0, SinceBoot: time.Minute}
		if err = errors.Join(db.SaveLeaseCheckpoint(want), db.Close()); err != nil {
			t.Fatal(err)
		}
		if copyMissing {
			if err = os.Remove(filepath.Join(dir, "firewall", "lease.json")); err != nil {
				t.Fatal(err)
			}
		}
		if err = RestoreBackupArchive(archive, BackupSources{StateDir: dir}); err != nil {
			t.Fatal(err)
		}
		db, _, err = csmstore.OpenFirewall(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := db.ReadLeaseCheckpoint()
		if err = errors.Join(err, db.Close()); err != nil || got == nil || *got != want {
			t.Errorf("missing copy %t: the target clock was lost: %+v, %v", copyMissing, got, err)
		}
	}
}

func TestRestoreResumesAFailedUndo(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	settledRestoreHost(t, src, restoreLedgerT0, "archive")
	settledRestoreHost(t, dst, restoreLedgerT0, "target")
	archive := filepath.Join(t.TempDir(), "archive")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
		t.Fatal(err)
	}
	failedInstall, failedUndo := false, false
	renameRestorePath = func(from, to string) error {
		switch {
		case !failedInstall && to == filepath.Join(dst, "firewall"):
			failedInstall = true
			return errors.New("failed install")
		case failedInstall && to == filepath.Join(dst, "csm.db"):
			failedUndo = true
			return errors.New("failed undo")
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { renameRestorePath = os.Rename })
	if err := RestoreBackupArchive(archive, BackupSources{StateDir: dst}); err == nil || !failedInstall || !failedUndo || !csmstore.ReplaceListSaved(dst) {
		t.Fatalf("failed undo lost its list: %v", err)
	}
	renameRestorePath = os.Rename
	wantRestoreHost(t, dst, "target")
}

func TestRestoreUnwindAfterPublishingList(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	settledRestoreHost(t, src, restoreLedgerT0, "archive")
	settledRestoreHost(t, dst, restoreLedgerT0, "target")
	archive := filepath.Join(t.TempDir(), "backup")
	if err := WriteBackupArchive(archive, BackupSources{StateDir: src}); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop after installing the ledger")
	renameRestorePath = func(from, to string) error {
		if from == filepath.Join(dst, "firewall") {
			panic(stop)
		}
		return os.Rename(from, to)
	}
	func() {
		defer func() {
			renameRestorePath = os.Rename
			if got := recover(); got != stop {
				t.Fatalf("restore stopped with %v", got)
			}
		}()
		_ = RestoreBackupArchive(archive, BackupSources{StateDir: dst})
	}()
	if !csmstore.ReplaceListSaved(dst) {
		t.Fatal("lost the published list")
	}
	wantRestoreHost(t, dst, "archive")
}

func TestRestoreIncludesSiblingsThroughStateParentAlias(t *testing.T) {
	src, dst, parent := t.TempDir(), t.TempDir(), t.TempDir()
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(dst, alias); err != nil {
		t.Fatal(err)
	}
	sources := func(root string) BackupSources {
		return BackupSources{
			StateDir:    filepath.Join(root, "state"),
			ConfDir:     filepath.Join(root, "conf.d"),
			LearningDir: filepath.Join(root, "learning"),
		}
	}
	for root, origin := range map[string]string{src: "archive", dst: "target"} {
		s := sources(root)
		settledRestoreHost(t, s.StateDir, restoreLedgerT0, origin)
		for _, path := range []string{s.ConfDir, s.LearningDir} {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "origin"), []byte(origin), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	archive := filepath.Join(parent, "backup")
	if err := WriteBackupArchive(archive, sources(src)); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop after installing the first sibling")
	renameRestorePath = func(from, to string) error {
		if err := os.Rename(from, to); err != nil {
			return err
		}
		if filepath.Base(to) == "conf.d" {
			panic(stop)
		}
		return nil
	}
	func() {
		defer func() {
			renameRestorePath = os.Rename
			if got := recover(); got != stop {
				t.Fatalf("restore stopped with %v", got)
			}
		}()
		_ = RestoreBackupArchive(archive, sources(alias))
	}()
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	wantRestoreHost(t, sources(dst).StateDir, "archive")
	for _, path := range []string{sources(dst).ConfDir, sources(dst).LearningDir} {
		if got, err := os.ReadFile(filepath.Join(path, "origin")); err != nil || string(got) != "archive" {
			t.Errorf("sibling %s = %q, %v", path, got, err)
		}
	}
}

func TestRestoreConfigInsideStateSurvivesEveryMove(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	sources := func(root string) BackupSources {
		return BackupSources{StateDir: root, ConfigPath: filepath.Join(root, "csm.yaml")}
	}
	for root, origin := range map[string]string{src: "archive", dst: "target"} {
		settledRestoreHost(t, root, restoreLedgerT0, origin)
		if err := os.WriteFile(sources(root).ConfigPath, []byte(origin), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	archive := filepath.Join(t.TempDir(), "backup")
	if err := WriteBackupArchive(archive, sources(src)); err != nil {
		t.Fatal(err)
	}
	var moved []string
	renameRestorePath = func(from, to string) error {
		if err := os.Rename(from, to); err != nil {
			return err
		}
		if from == sources(dst).ConfigPath {
			moved = append(moved, copyOfHost(t, dst))
		}
		return nil
	}
	t.Cleanup(func() { renameRestorePath = os.Rename })
	if err := RestoreBackupArchive(archive, sources(dst)); err != nil {
		t.Fatal(err)
	}
	for _, at := range append(moved, dst) {
		wantRestoreHost(t, at, "archive")
		if b, err := os.ReadFile(sources(at).ConfigPath); err != nil || string(b) != "archive" {
			t.Fatalf("config after recovery = %q, %v", b, err)
		}
	}
	if len(moved) != 1 {
		t.Fatalf("moved the same config %d times", len(moved))
	}
}

func TestRestoreConfigCannotReplacePreservedFirewall(t *testing.T) {
	dst := t.TempDir()
	settledRestoreHost(t, dst, restoreLedgerT0, "target")
	archive := filepath.Join(t.TempDir(), "backup")
	if err := writeArchiveEntries(archive, []archiveTestEntry{
		{name: "conf.d/new", size: 3, body: []byte("new")},
		{name: "state/notes", size: 3, body: []byte("new")},
	}); err != nil {
		t.Fatal(err)
	}
	err := RestoreBackupArchive(archive, BackupSources{StateDir: dst, ConfDir: filepath.Join(dst, "firewall"), Force: true})
	if err == nil || !strings.Contains(err.Error(), "overlaps reserved state") {
		t.Fatalf("configuration over preserved firewall: %v", err)
	}
	wantRestoreHost(t, dst, "target")
}
