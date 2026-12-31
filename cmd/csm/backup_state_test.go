package main

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	csmstore "github.com/pidginhost/csm/internal/store"
)

func TestBackupDoesNotCopyALiveLedger(t *testing.T) {
	dir := t.TempDir()
	db, err := csmstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{StateDir: dir}); err == nil {
		t.Fatal("copied the live database without a transaction")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("published an inconsistent backup: %v", err)
	}
}

func TestBackupWalkContinuesAfterAVanishedFile(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("value"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var data bytes.Buffer
	w := &removeDuringBackup{Buffer: &data, remove: filepath.Join(dir, "b")}
	tw := tar.NewWriter(w)
	if err := addDir(tw, dir, "state", nil); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	r := tar.NewReader(&data)
	for _, want := range []string{"state/", "state/a", "state/c"} {
		header, err := r.Next()
		if err != nil || header.Name != want {
			t.Fatalf("wanted %s, got %v, %v", want, header, err)
		}
	}
}

type removeDuringBackup struct {
	*bytes.Buffer
	remove string
}

func (w *removeDuringBackup) Write(data []byte) (int, error) {
	if w.remove != "" && bytes.HasPrefix(data, []byte("state/a")) {
		if err := os.Remove(w.remove); err != nil {
			return 0, err
		}
		w.remove = ""
	}
	return w.Buffer.Write(data)
}

func TestBackupRefusesLinkedStateDatabase(t *testing.T) {
	for _, exists := range []bool{false, true} {
		dir, other := t.TempDir(), t.TempDir()
		if exists {
			createBackupTestDB(t, other)
		}
		if err := os.Symlink(filepath.Join(other, "csm.db"), filepath.Join(dir, "csm.db")); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "backup")
		if err := WriteBackupArchive(out, BackupSources{StateDir: dir}); err == nil {
			t.Errorf("accepted linked ledger (present %t)", exists)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("published backup after ledger error: %v", err)
		}
	}
}

func TestBackupRefusesAnUnavailableStateRoot(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "active")
	if err := os.Symlink(filepath.Join(root, "absent"), path); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{path, path + "/", filepath.Join(path, "state")} {
		archive := filepath.Join(t.TempDir(), "backup")
		if err := WriteBackupArchive(archive, BackupSources{StateDir: dir}); err == nil {
			t.Errorf("wrote a backup with unavailable state %s", dir)
		}
		if _, err := os.Stat(archive); !os.IsNotExist(err) {
			t.Errorf("archive after failed backup: %v", err)
		}
	}
}
