//go:build linux

package daemon

import (
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// An operator who is locked out resets the server from the provider panel. A
// file written in place can come back empty or missing after that, so every
// file startup recovery reads has to be on disk under its final name before
// the candidate goes live. The rename shows the write went through the helper
// that syncs the file and its directory.
func TestApplyFirewallDeadmanStoresWindowBeforeApply(t *testing.T) {
	_, confirmFile, rollbackFile, legacyRollbackFile, _ := setupFirewallDeadmanState(t)
	t.Cleanup(func() { setFirewallDeadmanOnRollback(nil) })
	writeTestFile(t, firewallStateFileFor(rollbackFile), `{"blocked":[]}`)
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if _, err := unix.InotifyAddWatch(fd, filepath.Dir(confirmFile), unix.IN_CREATE|unix.IN_MOVED_TO); err != nil {
		t.Fatal(err)
	}

	how := map[string]uint32{}
	apply := func() error {
		buf := make([]byte, 64<<10)
		n, err := unix.Read(fd, buf)
		if err != nil {
			t.Fatalf("no window file was written before the apply: %v", err)
		}
		for off := 0; off < n; {
			event := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off])) // #nosec G103 -- kernel-formatted inotify record.
			name := buf[off+unix.SizeofInotifyEvent : off+unix.SizeofInotifyEvent+int(event.Len)]
			how[unix.ByteSliceToString(name)] |= event.Mask
			off += unix.SizeofInotifyEvent + int(event.Len)
		}
		return nil
	}
	if err := applyFirewallDeadman(confirmFile, rollbackFile, legacyRollbackFile, time.Hour, apply); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{confirmFile, rollbackFile, firewallStateSnapshotPath(rollbackFile)} {
		if how[filepath.Base(path)] != unix.IN_MOVED_TO {
			t.Errorf("%s: events %#x before the apply, want only a rename into place", filepath.Base(path), how[filepath.Base(path)])
		}
	}
}
