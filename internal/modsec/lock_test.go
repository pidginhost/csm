package modsec

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func useLockDir(t *testing.T, dir string) {
	t.Helper()
	old := lockDir
	lockDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { lockDir = old })
}

func TestLockPHPShieldAllowsNestedApacheChange(t *testing.T) {
	useLockDir(t, filepath.Join(t.TempDir(), "csm"))
	shield, err := LockPHPShield()
	if err != nil {
		t.Fatal(err)
	}
	defer shield.Close()
	config, err := LockConfig(filepath.Join(t.TempDir(), "csm-php-shield.conf"))
	if err != nil {
		t.Fatal(err)
	}
	defer config.Close()
	if lock, err := LockPHPShield(); !errors.Is(err, ErrPHPShieldBusy) {
		if lock != nil {
			_ = lock.Close()
		}
		t.Fatalf("second PHP Shield change was not refused, error %v", err)
	}
}

// Any local user can open and lock a world-readable configuration directory.
// That must not stop CSM from changing its rules.
func TestLockConfigIgnoresLocksOnTheConfigurationDirectory(t *testing.T) {
	useLockDir(t, filepath.Join(t.TempDir(), "csm"))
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
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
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

// systemd removes RuntimeDirectory on stop, even if a CLI still holds
// the lock. The replacement daemon must open the same inode.
func TestLockConfigSurvivesServiceStop(t *testing.T) {
	if dir, err := lockDir(); err != nil || dir != "/var/lib/csm" {
		t.Errorf("lock directory = %q, %v, want the persistent CSM state root", dir, err)
	}
}

func TestLockConfigRejectsUnsafeStorage(t *testing.T) {
	for _, kind := range []string{"linked directory", "writable directory", "public file", "hard link", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "csm")
			useLockDir(t, dir)
			var err error
			if kind == "linked directory" {
				err = os.Symlink(t.TempDir(), dir)
			} else {
				err = os.Mkdir(dir, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, lockName)
			switch kind {
			case "writable directory":
				err = os.Chmod(dir, 0770)
			case "public file":
				if err = os.WriteFile(path, nil, 0600); err == nil {
					err = os.Chmod(path, 0644)
				}
			case "hard link":
				if err = os.WriteFile(path, nil, 0600); err == nil {
					err = os.Link(path, filepath.Join(dir, "other"))
				}
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			lock, err := LockConfig(filepath.Join(t.TempDir(), "rules.conf"))
			if err == nil {
				_ = lock.Close()
				t.Fatal("accepted unsafe lock storage")
			}
			if errors.Is(err, os.ErrNotExist) {
				t.Fatal("lock error reported as missing configuration directory")
			}
		})
	}
}

func TestLockConfigHonorsDeadline(t *testing.T) {
	useLockDir(t, filepath.Join(t.TempDir(), "csm"))
	path := filepath.Join(t.TempDir(), "rules.conf")
	first, err := LockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	old := lockWait
	lockWait = 25 * time.Millisecond
	t.Cleanup(func() { lockWait = old })
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if _, err := LockConfig(path); !errors.Is(err, ErrLocked) {
			t.Fatalf("contended lock = %v, want ErrLocked", err)
		}
		if elapsed := time.Since(start); elapsed != lockWait {
			t.Errorf("waited %v, want %v", elapsed, lockWait)
		}
	})
}

func TestRunTestsWithLockDirIsScoped(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	before := t.TempDir()
	useLockDir(t, before)
	code := RunTestsWithLockDir(func() int {
		// Worker subprocesses exit without returning through TestMain.
		if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
			t.Errorf("unused lock directory created for worker: %v, %v", entries, err)
		}
		t.Setenv("TMPDIR", filepath.Join(tmp, "missing"))
		lock, err := LockConfig(filepath.Join(before, "rules.conf"))
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if filepath.Dir(filepath.Dir(lock.Name())) != tmp {
			t.Error("test lock created outside package temporary directory")
		}
		return 17
	})
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Errorf("test left lock storage behind: %v, %v", entries, err)
	}
	if dir, err := lockDir(); code != 17 || err != nil || dir != before {
		t.Errorf("exit code %d, lock directory %q, %v, want 17 and %q", code, dir, err, before)
	}
}

func TestLockConfigDistinguishesConfigurationAndLockErrors(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	useLockDir(t, filepath.Join(dir, "csm"))
	if lock, err := LockConfig(filepath.Join(file, "rules.conf")); !errors.Is(err, unix.ENOTDIR) {
		if lock != nil {
			_ = lock.Close()
		}
		t.Fatalf("configuration parent is a file: got %v, want ENOTDIR", err)
	}

	useLockDir(t, filepath.Join(dir, "missing", "csm"))
	if lock, err := LockConfig(filepath.Join(dir, "rules.conf")); err == nil || errors.Is(err, os.ErrNotExist) {
		if lock != nil {
			_ = lock.Close()
		}
		t.Fatalf("unavailable lock directory: got %v, want a lock failure", err)
	}
}
