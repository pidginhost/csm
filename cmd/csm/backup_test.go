package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/state"
	csmstore "github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/webmfa"
	bolt "go.etcd.io/bbolt"
)

func TestBackupArchive_IncludesConfigAndConfDir(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "csm.yaml")
	confd := filepath.Join(dir, "conf.d")
	state := filepath.Join(dir, "state")
	for _, p := range []string{confd, state} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(cfgPath, []byte("hostname: t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confd, "10.yaml"), []byte("hostname: o\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	createBackupTestDB(t, state)

	out := filepath.Join(dir, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{
		ConfigPath: cfgPath, ConfDir: confd, StateDir: state,
	}); err != nil {
		t.Fatal(err)
	}

	got := tarNames(t, out)
	for _, want := range []string{"csm.yaml", "conf.d/10.yaml", "state/csm.db"} {
		if !got[want] {
			t.Fatalf("expected %s in archive, got %v", want, got)
		}
	}
}

func TestBackupArchive_ManifestPresent(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{}); err != nil {
		t.Fatal(err)
	}
	got := tarNames(t, out)
	if !got["manifest.txt"] {
		t.Fatalf("expected manifest.txt in archive, got %v", got)
	}
}

func TestBackupArchive_IsOwnerReadableOnly(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "backup.tar.gz")
	oldUmask := syscall.Umask(0)
	defer syscall.Umask(oldUmask)

	if err := WriteBackupArchive(out, BackupSources{}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Mode().Perm(); got != 0o600 {
		t.Fatalf("backup mode = %04o, want 0600", got)
	}
}

func TestBackupArchiveGuarded_RefusesWhenStateLockHeld(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if mkdirErr := os.MkdirAll(stateDir, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	held, err := state.AcquireLock(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	out := filepath.Join(dir, "backup.tar.gz")

	err = writeBackupArchiveGuarded(out, BackupSources{StateDir: stateDir})
	if err == nil || !errors.Is(err, errBackupDaemonLive) {
		t.Fatalf("backup with state lock held error = %v, want errBackupDaemonLive", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatalf("backup was created despite held state lock: %v", statErr)
	}
}

func TestBackupArchive_DoesNotIncludeOutputInsideStateDir(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	createBackupTestDB(t, state)

	out := filepath.Join(state, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{StateDir: state}); err != nil {
		t.Fatal(err)
	}

	got := tarNames(t, out)
	if got["state/backup.tar.gz"] {
		t.Fatalf("backup archive included itself: %v", got)
	}
	for name := range got {
		if strings.Contains(name, ".csm-backup-db-") {
			t.Fatalf("backup archive included its temporary database snapshot as %q", name)
		}
	}
	if !got["state/csm.db"] {
		t.Fatalf("expected state/csm.db in archive, got %v", got)
	}
}

func TestBackupArchive_SkipsStateLockFile(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	createBackupTestDB(t, state)
	if err := os.WriteFile(filepath.Join(state, daemonStateLockFileName), []byte("12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{StateDir: state}); err != nil {
		t.Fatal(err)
	}

	got := tarNames(t, out)
	if got["state/"+daemonStateLockFileName] {
		t.Fatalf("backup archive included runtime lock file: %v", got)
	}
	if !got["state/csm.db"] {
		t.Fatalf("expected state/csm.db in archive, got %v", got)
	}
}

func TestBackupArchiveSkipsPendingFirewallRollback(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	for _, rel := range daemonStateTransientPaths {
		path := filepath.Join(stateDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("pending"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stagedExport := filepath.Join(stateDir, "exports", "export-orphan", "staged.csmbak")
	if err := os.MkdirAll(filepath.Dir(stagedExport), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedExport, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{StateDir: stateDir}); err != nil {
		t.Fatal(err)
	}
	names := tarNames(t, out)
	if !slices.Contains(daemonStateTransientPaths, "log-positions") {
		t.Fatal("backup would include how far this host's logs were read")
	}
	for _, rel := range daemonStateTransientPaths {
		if names["state/"+rel] || archiveHasPrefix(names, "state/"+rel+"/") {
			t.Fatalf("backup included transient rollback state %q", rel)
		}
	}
	if archiveHasPrefix(names, "state/exports/") {
		t.Fatal("backup included transient export staging")
	}
}

func TestBackupArchiveDisarmsPendingFirewallConfigRollback(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	db, openErr := csmstore.Open(stateDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	if err := db.SaveFirewallRollback(csmstore.FirewallRollback{PrevYAML: []byte("old"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{StateDir: stateDir}); err != nil {
		t.Fatal(err)
	}
	restoredDir := filepath.Join(dir, "snapshot")
	if err := os.Mkdir(restoredDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredDir, "csm.db"), tarEntryBytes(t, out, "state/csm.db"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, openErr := csmstore.Open(restoredDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() { _ = snapshot.Close() })
	if _, ok := snapshot.GetFirewallRollback(); ok {
		t.Fatal("backup retained a pending firewall configuration rollback")
	}
}

func archiveHasPrefix(names map[string]bool, prefix string) bool {
	for name := range names {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func TestBackupArchive_SkipsSpecialFiles(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "csm-backup-special-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	stateDir := filepath.Join(dir, "state")
	if mkdirErr := os.MkdirAll(stateDir, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	fifoPath := filepath.Join(stateDir, "worker.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "backup.tar.gz")
	if backupErr := WriteBackupArchive(out, BackupSources{StateDir: stateDir}); backupErr != nil {
		t.Fatal(backupErr)
	}
	if got := tarNames(t, out); got["state/worker.fifo"] {
		t.Fatalf("backup archive included named pipe: %v", got)
	}
}

func TestBackupArchive_RefusesToOverwriteConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "csm.yaml")
	original := []byte("hostname: keep\n")
	if err := os.WriteFile(cfgPath, original, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := WriteBackupArchive(cfgPath, BackupSources{ConfigPath: cfgPath}); err == nil {
		t.Fatal("expected error when output path is the config file")
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("config was overwritten: got %q", got)
	}
}

func tarNames(t *testing.T, archivePath string) map[string]bool {
	t.Helper()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := gr.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}()
	tr := tar.NewReader(gr)
	names := make(map[string]bool)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names[hdr.Name] = true
	}
	return names
}

func tarEntryBytes(t *testing.T, archivePath, want string) []byte {
	t.Helper()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gr.Close() }()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			t.Fatalf("archive entry %q not found", want)
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name == want {
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
	}
}

func createBackupTestDB(t *testing.T, stateDir string) {
	t.Helper()
	db, err := csmstore.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBackupArchiveStripsLoginStanding(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	db, openErr := csmstore.Open(stateDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	if err := db.SaveLoginStanding(map[string]csmstore.LoginStanding{"203.0.113.5 a@example.com": {First: 1776160800, Days: []int64{1776160800}}}, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{StateDir: stateDir}); err != nil {
		t.Fatal(err)
	}
	restoredDir := filepath.Join(dir, "snapshot")
	if err := os.Mkdir(restoredDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredDir, "csm.db"), tarEntryBytes(t, out, "state/csm.db"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, openErr := csmstore.Open(restoredDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() { _ = snapshot.Close() })
	if got, err := snapshot.LoadLoginStanding(); err != nil || len(got) != 0 {
		t.Fatalf("backup kept login standing: %v, %v", got, err)
	}
}

func TestBackupArchiveSkipsStateDBLeftovers(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	db, openErr := csmstore.Open(stateDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	secret := []byte(rand.Text()[:20])
	if err := db.PutWebUIMFA("operator", webmfa.Enrollment{Secret: secret, EnrolledAt: time.Now(), LastStep: 7}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// The real preview path leaves its full copy beside the database.
	preview, err := runStoreCompact(stateDir, StoreCompactOptions{Preview: true})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(preview.DstPath) != stateDir {
		t.Fatalf("preview copy is not in the state dir: %s", preview.DstPath)
	}
	raw, err := os.ReadFile(preview.DstPath)
	if err != nil {
		t.Fatal(err)
	}
	encoded := []byte(webmfa.EncodeSecret(secret))
	if !bytes.Contains(raw, encoded) {
		t.Fatal("fixture copy does not carry the secret")
	}
	subdir := filepath.Join(stateDir, "archives")
	if err = os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"saved-copy", "csm-export-bbolt-1234.snap", ".csm-backup-db-1234.snap"} {
		if err = os.WriteFile(filepath.Join(subdir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{".csm-restore-old-1234", ".csm-restore-new-1234", ".session-free-1234", ".csm-backup-db-1234.snap"} {
		if err = os.WriteFile(filepath.Join(stateDir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldDir := filepath.Join(stateDir, ".csm-restore-old-5678")
	if err = os.Mkdir(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(oldDir, "csm.db"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(stateDir, "kept.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backup.tar.gz")
	if err = WriteBackupArchive(out, BackupSources{StateDir: stateDir}); err != nil {
		t.Fatal(err)
	}
	names := tarNames(t, out)
	if !names["state/kept.json"] {
		t.Fatalf("backup dropped ordinary state: %v", names)
	}
	for name := range names {
		if strings.Contains(name, ".csm-restore-") || strings.Contains(name, "compact.tmp") || strings.Contains(name, ".session-free-") || strings.Contains(name, ".csm-backup-db-") {
			t.Errorf("backup carries database leftover %s", name)
		}
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain, secret) || bytes.Contains(plain, encoded) || bytes.Contains(plain, []byte(base64.StdEncoding.EncodeToString(secret))) {
		t.Fatal("backup carries the MFA secret")
	}
}

func TestBackupArchiveSkipsUninspectableInput(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	createBackupTestDB(t, stateDir)
	torn := filepath.Join(stateDir, "phpanel-webhook.db")
	db, err := bolt.Open(torn, 0o600, &bolt.Options{PageSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		b, createErr := tx.CreateBucket([]byte("spool"))
		if createErr != nil {
			return createErr
		}
		return b.Put([]byte("k"), []byte("v"))
	})
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	raw, err := os.ReadFile(torn)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the metadata pages and zero the tree, as a mid-write read can look.
	clear(raw[2*4096:])
	if err = os.WriteFile(torn, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(stateDir, "kept.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backup.tar.gz")
	var backupErr error
	stderr := captureStderr(t, func() {
		backupErr = WriteBackupArchive(out, BackupSources{StateDir: stateDir})
	})
	if backupErr != nil {
		t.Fatalf("an uninspectable input failed the backup: %v", backupErr)
	}
	names := tarNames(t, out)
	if names["state/phpanel-webhook.db"] || !names["state/kept.json"] || !names["state/csm.db"] {
		t.Fatalf("backup entries = %v", names)
	}
	if strings.Count(stderr, "\n") != 1 || !strings.Contains(stderr, "state/phpanel-webhook.db") {
		t.Fatalf("want one warning naming the skipped entry, got %q", stderr)
	}
}

func TestBackupArchiveStripsWebUIMFA(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	db, openErr := csmstore.Open(stateDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	secret := []byte(rand.Text()[:20])
	if err := db.PutWebUIMFA("operator", webmfa.Enrollment{Secret: secret, EnrolledAt: time.Now(), LastStep: 7}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{StateDir: stateDir}); err != nil {
		t.Fatal(err)
	}
	archived := tarEntryBytes(t, out, "state/csm.db")
	if bytes.Contains(archived, secret) || bytes.Contains(archived, []byte(webmfa.EncodeSecret(secret))) || bytes.Contains(archived, []byte(base64.StdEncoding.EncodeToString(secret))) {
		t.Fatal("backup carries the MFA secret")
	}
	restoredDir := filepath.Join(dir, "snapshot")
	if err := os.Mkdir(restoredDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredDir, "csm.db"), archived, 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, openErr := csmstore.Open(restoredDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() { _ = snapshot.Close() })
	if got, err := snapshot.LoadWebUIMFA(); err != nil || len(got) != 0 {
		t.Fatalf("backup kept MFA enrollments: %d, %v", len(got), err)
	}
	live, openErr := csmstore.Open(stateDir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	defer func() { _ = live.Close() }()
	if got, err := live.LoadWebUIMFA(); err != nil || len(got) != 1 {
		t.Fatalf("backup changed the live enrollments: %d, %v", len(got), err)
	}
}
