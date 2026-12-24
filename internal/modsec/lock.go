package modsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// ErrLocked means another CSM process kept the ModSecurity configuration
// locked for the whole wait. Nothing was changed; the caller can retry.
var ErrLocked = errors.New("another CSM process is changing the ModSecurity rules")

const lockName = "modsec.lock"

var (
	// Only root can create or open the lock file here. A lock on the
	// configuration directory itself could be held by any local user.
	lockDir = "/var/run/csm"
	// Longer than a usual configuration test and reload.
	lockWait = 30 * time.Second
)

// SetLockDirForTest moves the lock file and returns the previous directory.
// Test-only helper.
func SetLockDirForTest(dir string) (previous string) {
	previous, lockDir = lockDir, dir
	return previous
}

// RunTestsWithLockDir runs a package's tests with the lock in a temporary
// directory: they are not root and must not lock the test host's daemon out.
// Test-only helper.
func RunTestsWithLockDir(run func() int) int {
	dir, err := os.MkdirTemp("", "csm-modsec-lock-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	SetLockDirForTest(dir)
	return run()
}

// LockConfig serializes installation, removal and UI changes across processes
// until the returned file is closed. It fails with os.ErrNotExist when the
// directory of path, the file about to change, does not exist.
func LockConfig(path string) (*os.File, error) {
	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		return nil, err
	}
	// #nosec G301 -- systemd creates this directory with the same mode.
	if err := os.MkdirAll(lockDir, 0755); err != nil {
		return nil, err
	}
	// The file stays after use: unlinking it would let two callers lock
	// different inodes.
	// #nosec G304 -- fixed CSM runtime directory.
	lock, err := os.OpenFile(filepath.Join(lockDir, lockName), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(lockWait); ; time.Sleep(20 * time.Millisecond) {
		// #nosec G115 -- open file descriptor.
		err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return lock, nil
		}
		busy := errors.Is(err, unix.EWOULDBLOCK)
		if busy && time.Now().Before(deadline) || errors.Is(err, unix.EINTR) {
			continue
		}
		_ = lock.Close()
		if busy {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("lock ModSecurity configuration: %w", err)
	}
}
