package modsec

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func useLockDir(t *testing.T, dir string) {
	t.Helper()
	old := SetLockDirForTest(dir)
	t.Cleanup(func() { SetLockDirForTest(old) })
}

// Any local user can open and lock a world-readable configuration directory.
// That must not stop CSM from changing its rules.
func TestLockConfigIgnoresLocksOnTheConfigurationDirectory(t *testing.T) {
	useLockDir(t, t.TempDir())
	conf := t.TempDir()
	foreign, err := os.Open(conf)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if err = unix.Flock(int(foreign.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		lock, err := LockConfig(filepath.Join(conf, "rules.conf"))
		if err == nil {
			err = lock.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a lock on the configuration directory blocks CSM")
	}
}

func TestLockConfigIsPrivateExclusiveAndBounded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	useLockDir(t, dir)
	old := lockWait
	lockWait = 50 * time.Millisecond
	t.Cleanup(func() { lockWait = old })
	path := filepath.Join(t.TempDir(), "rules.conf")
	first, err := LockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, statErr := os.Stat(filepath.Join(dir, lockName)); statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("lock file: %v, %v", info, statErr)
	}
	if _, err = LockConfig(path); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock = %v, want ErrLocked", err)
	}
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := LockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Close()
	if _, err := LockConfig(filepath.Join(dir, "missing", "rules.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing configuration directory = %v", err)
	}
}

func TestLockConfigRefusesALinkedLockFile(t *testing.T) {
	dir := t.TempDir()
	useLockDir(t, dir)
	target := filepath.Join(t.TempDir(), "victim")
	if err := os.Symlink(target, filepath.Join(dir, lockName)); err != nil {
		t.Fatal(err)
	}
	if _, err := LockConfig(filepath.Join(t.TempDir(), "rules.conf")); err == nil {
		t.Fatal("followed a link")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatal("created the link's target")
	}
}
