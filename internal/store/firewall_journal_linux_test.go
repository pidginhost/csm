//go:build linux

package store

import (
	"bytes"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"golang.org/x/sys/unix"
)

// Simulate running out of space while writing the replacement. The limit
// applies to every file written by the process, so confine it to a child.
func TestFirewallJournalReplacementWriteError(t *testing.T) {
	inChild(t, "TestFirewallJournalReplacementWriteError", func() {
		dir := t.TempDir()
		path := filepath.Join(dir, FirewallJournalName)
		if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
		signal.Ignore(unix.SIGXFSZ)
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Max: limit.Max}); err != nil {
			t.Fatal(err)
		}
		j, aside, err := OpenFirewallJournal(dir)
		if restoreErr := unix.Setrlimit(unix.RLIMIT_FSIZE, &limit); restoreErr != nil {
			t.Fatal(restoreErr)
		}
		if !errors.Is(err, unix.EFBIG) || j != nil || aside != "" {
			t.Fatalf("failed replacement: %v, %q, %v", j, aside, err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
			t.Fatalf("failed replacement left files: %v, %v", files, err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "damaged" {
			t.Fatalf("original journal changed: %q, %v", data, err)
		}
		checkJournalSetAside(t, dir)
	})
}

// A crash between copying and disarming must not leave live intents under
// the backup name. The complete file must arrive by rename.
func TestFirewallJournalSnapshotPublication(t *testing.T) {
	dir := t.TempDir()
	j := openTestJournal(t, t.TempDir())
	if err := j.BeginFirewallAction(journalRecord("a", time.Now())); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if _, err = unix.InotifyAddWatch(fd, dir, unix.IN_MOVED_FROM|unix.IN_MOVED_TO); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FirewallJournalName)
	if err = j.SnapshotTo(path); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := unix.Read(fd, buf)
	if err != nil || !bytes.Contains(buf[:n], []byte(FirewallJournalName+"\x00")) {
		t.Fatalf("snapshot was not renamed into place: %v", err)
	}
	// The first event names the possibly still armed file. A later
	// archive must leave it out if the process dies before the rename.
	from, _, _ := bytes.Cut(buf[unix.SizeofInotifyEvent:n], []byte{0})
	if !IsStateDBLeftover(string(from)) {
		t.Fatalf("archive would include unfinished journal %q", from)
	}
}

// Fail the actual file write after both metadata pages. Only the child
// process gets a file size limit.
func TestCopyFirewallJournalWriteFailure(t *testing.T) {
	inChild(t, "TestCopyFirewallJournalWriteFailure", func() {
		source, out := journalHost(t, "source"), t.TempDir()
		signal.Ignore(unix.SIGXFSZ)
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: uint64(2 * os.Getpagesize()), Max: limit.Max}); err != nil {
			t.Fatal(err)
		}
		ok, err := CopyFirewallJournal(source, filepath.Join(out, FirewallJournalName))
		if restoreErr := unix.Setrlimit(unix.RLIMIT_FSIZE, &limit); restoreErr != nil {
			t.Fatal(restoreErr)
		}
		if ok || !errors.Is(err, unix.EFBIG) {
			t.Fatalf("short write: %t, %v", ok, err)
		}
		if entries, err := os.ReadDir(out); err != nil || len(entries) != 0 {
			t.Fatalf("failed write left %v, %v", entries, err)
		}
		if got := journalPhases(t, source, true); got["source-open"] != firewall.JournalPlanned {
			t.Fatalf("failed write changed source: %v", got)
		}
	})
}
