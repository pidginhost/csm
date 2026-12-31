package state

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pidginhost/csm/internal/store"
)

const lockFileName = "csm.lock"

// LockFile provides file-based locking to prevent concurrent CSM runs.
type LockFile struct {
	path string
	file *os.File
}

// AcquireLock creates an exclusive lock. Returns error if already locked. It
// also finishes a restore that was interrupted, before the caller reads a file.
func AcquireLock(stateDir string) (*LockFile, error) {
	lockPath := filepath.Join(stateDir, lockFileName)
	for {
		// #nosec G304 -- filepath.Join under operator-configured stateDir.
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return nil, fmt.Errorf("opening lock file: %w", err)
		}

		// Try non-blocking exclusive lock
		// #nosec G115 -- os.File.Fd returns uintptr but POSIX file descriptors
		// are small non-negative ints (rlimit ~1024); int conversion is lossless.
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			_ = f.Close()
			return nil, fmt.Errorf("another CSM instance is already running")
		}

		lock := &LockFile{path: lockPath, file: f}
		current, err := lock.isCurrent()
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("checking lock file: %w", err)
		}
		if !current {
			// The previous holder removed this file between the open and the
			// lock. The next process would lock a new one, so take that.
			_ = f.Close()
			continue
		}

		// Write PID for debugging
		_ = f.Truncate(0)
		fmt.Fprintf(f, "%d\n", os.Getpid())
		if err = store.FinishReplaceList(stateDir); err != nil {
			lock.Release()
			return nil, &UnfinishedRestoreError{err}
		}
		return lock, nil
	}
}

// UnfinishedRestoreError means nobody holds the lock, but the files under it
// are part old and part restored.
type UnfinishedRestoreError struct{ err error }

func (e *UnfinishedRestoreError) Error() string { return e.err.Error() }
func (e *UnfinishedRestoreError) Unwrap() error { return e.err }

// isCurrent reports whether the open file is still the one at the lock path.
func (l *LockFile) isCurrent() (bool, error) {
	held, err := l.file.Stat()
	if err != nil {
		return false, err
	}
	atPath, err := os.Stat(l.path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(held, atPath), nil
}

// Release releases the lock.
func (l *LockFile) Release() {
	if l.file != nil {
		// Remove before unlocking: once unlocked, the path can be the lock
		// of the next holder.
		if current, _ := l.isCurrent(); current {
			_ = os.Remove(l.path)
		}
		// #nosec G115 -- see AcquireLock: POSIX fd fits in int.
		_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
		_ = l.file.Close()
	}
}
