package modsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ErrLocked means another CSM process kept the ModSecurity configuration
// locked for the whole wait. Nothing was changed; the caller can retry.
var ErrLocked = errors.New("another CSM process is changing the ModSecurity rules")

const lockName = "modsec.lock"

var (
	// A CLI can hold the lock across a daemon restart. systemd removes
	// RuntimeDirectory on stop, but keeps the state root and its inodes.
	lockDir = func() (string, error) { return "/var/lib/csm", nil }
	// Longer than a usual configuration test and reload.
	lockWait = 30 * time.Second
)

// RunTestsWithLockDir isolates a package's tests from the host daemon.
// Worker subprocesses exit without returning through TestMain, so only
// allocate a directory when a test actually needs the lock.
func RunTestsWithLockDir(run func() int) int {
	previous := lockDir
	tmp := os.TempDir()
	var dir string
	lockDir = sync.OnceValues(func() (string, error) {
		var err error
		dir, err = os.MkdirTemp(tmp, "csm-modsec-lock-")
		return dir, err
	})
	defer func() {
		lockDir = previous
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	}()
	return run()
}

// LockConfig serializes installation, removal and UI changes across processes
// until the returned file is closed. It fails with os.ErrNotExist when the
// directory of path, the file about to change, does not exist.
func LockConfig(path string) (*os.File, error) {
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if !parent.IsDir() {
		return nil, &os.PathError{Op: "stat", Path: filepath.Dir(path), Err: unix.ENOTDIR}
	}
	lock, err := openConfigLock(lockName)
	if err != nil {
		// Callers treat ENOENT as a host with no rules installed.
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("open ModSecurity lock: %v", err)
		}
		return nil, err
	}
	deadline := time.Now().Add(lockWait)
	for {
		// #nosec G115 -- open file descriptor.
		err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			_ = lock.Close()
			return nil, fmt.Errorf("lock ModSecurity configuration: %w", err)
		}
		time.Sleep(min(20*time.Millisecond, time.Until(deadline)))
		if !time.Now().Before(deadline) {
			_ = lock.Close()
			return nil, ErrLocked
		}
	}
}

var ErrPHPShieldBusy = errors.New("another CSM process is changing PHP Shield settings. Retry when it finishes")

// LockPHPShield covers the script and plugin list as well as the Apache
// files. Take it before LockConfig so the latter can still protect each
// Apache change against other web server configuration commands.
func LockPHPShield() (*os.File, error) {
	lock, err := openConfigLock("php-shield.lock")
	if err != nil {
		return nil, fmt.Errorf("opening PHP Shield lock: %w", err)
	}
	// #nosec G115 -- open file descriptor.
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrPHPShieldBusy
		}
		return nil, fmt.Errorf("locking PHP Shield settings: %w", err)
	}
	return lock, nil
}

func openConfigLock(name string) (*os.File, error) {
	dir, err := lockDir()
	if err != nil {
		return nil, err
	}
	// #nosec G301 -- match StateDirectoryMode so Exim can traverse the state root.
	if err = os.Mkdir(dir, 0711); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || int(stat.Uid) != os.Geteuid() || info.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("unsafe configuration lock directory %s", dir)
	}
	// Keep the inode after use. Creation mode alone says nothing about
	// an existing file, and even a read-only descriptor can take flock.
	// #nosec G304 -- fixed CSM state root, checked above.
	lock, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err = lock.Stat()
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	stat, ok = info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 || info.Mode().Perm() != 0600 {
		_ = lock.Close()
		return nil, fmt.Errorf("unsafe configuration lock file %s", lock.Name())
	}
	return lock, nil
}
