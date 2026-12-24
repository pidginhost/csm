package checks

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// An account chooses where its lock file and mail filter links lead.
func TestLinkedFilesAreReadWithinLimits(t *testing.T) {
	withMockOS(t, realOS{})
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, accountFileMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	read := func(target string) error {
		link := filepath.Join(t.TempDir(), "composer.lock")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := lockfile{path: link, parse: parseComposerLock}.packages()
		return err
	}
	// The owner of the target is trusted, as root is in production.
	if err := read(big); !errors.Is(err, errAccountFileTooLarge) {
		t.Errorf("large file: err = %v", err)
	}
	if err := read("/proc/self/status"); !errors.Is(err, errNonRegularFile) {
		t.Errorf("kernel file: err = %v", err)
	}
}

// A lease must not hide a file from the scan.
func TestLinkedFileReadWaitsForALease(t *testing.T) {
	withMockOS(t, realOS{})
	path := filepath.Join(t.TempDir(), "filter")
	if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skipf("leases are not available: %v", err)
	}
	fd, released := f.Fd(), make(chan struct{})
	time.AfterFunc(200*time.Millisecond, func() {
		defer close(released)
		_, _ = unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_UNLCK)
	})
	defer func() { <-released }()
	if data, err := readLinkedTenantFile(path); err != nil || string(data) != "content" {
		t.Errorf("read %q, err = %v", data, err)
	}
}
