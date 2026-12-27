//go:build linux && bpf

package daemon

import (
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
)

func TestSensitiveRenameReversionWriter(t *testing.T) {
	for name, tc := range map[string]struct {
		first, last, uid uint32
		want             string
	}{
		"shell after panel":  {panelPID, otherPID, 0, "passwd HIGH other"},
		"user after panel":   {panelPID, otherPID, 1001, "passwd CRITICAL other"},
		"user after restore": {ownPID, otherPID, 1001, "passwd CRITICAL other"},
		"panel after shell":  {otherPID, panelPID, 0, "passwd HIGH other"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd")
			first := h.replace("passwd", "updated", 0, tc.first)
			if tc.first == ownPID {
				checks.RecordSelfWrite(h.path("passwd"), []byte("updated"))
			}
			h.receive(first)
			h.receive(h.replace("passwd", "root:x:0:0\n", tc.uid, tc.last))
			h.flush()
			h.expect("before refresh")
			h.refresh("passwd")
			h.expect("restoring old bytes", tc.want)
			h.refresh("passwd")
			h.expect("already delivered")
		})
	}
}

func TestSensitiveRenameEarlyExchangeWithUnwatchedFile(t *testing.T) {
	for name, displacedWrite := range map[string]bool{"exchange": false, "queued write": true} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd")
			path, other := h.path("passwd"), h.write("other", "updated")
			old, next := h.id(path), h.id(other)
			// In the same directory the first hook also watches the other
			// inode, so the kernel reports the reverse direction as well.
			h.receive(SensitiveFileEvent{PID: panelPID, Root: true, Dev: old.Dev, Ino: next.Ino, Replaced: old.Ino},
				SensitiveFileEvent{PID: panelPID, Root: true, Dev: old.Dev, Ino: old.Ino, Replaced: next.Ino})
			for _, pair := range [][2]string{{path, path + ".tmp"}, {other, path}, {path + ".tmp", other}} {
				if err := os.Rename(pair[0], pair[1]); err != nil {
					t.Fatal(err)
				}
			}
			// A write to the displaced file can still be queued on the old watch.
			if displacedWrite {
				h.write("other", "unrelated")
				h.receive(SensitiveFileEvent{PID: otherPID, Dev: old.Dev, Ino: old.Ino, Mask: 2})
			}
			h.flush()
			h.expect("before refresh")
			if h.s.paths[next] != path || len(h.s.paths) != 1 {
				t.Errorf("watch did not follow the exchange: %v", h.s.paths)
			}
			h.refresh("passwd")
			h.expect("exchange", "passwd WARNING panel")
			h.write("passwd", "written")
			h.receive(SensitiveFileEvent{PID: otherPID, Dev: next.Dev, Ino: next.Ino, Mask: 2})
			h.expect("write on exchanged inode", "passwd HIGH other")
		})
	}
}

func TestSensitiveRenameAfterLiveWriteAndRestore(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	id := h.id(h.write("passwd", "user version"))
	h.receive(SensitiveFileEvent{PID: otherPID, Dev: id.Dev, Ino: id.Ino, Mask: 2})
	h.flush()
	h.expect("live", "passwd HIGH other")
	h.receive(h.replace("passwd", "restored", 0, ownPID))
	checks.RecordSelfWrite(h.path("passwd"), []byte("restored"))
	h.receive(h.replace("passwd", "user version", 1001, otherPID))
	h.refresh("passwd")
	h.expect("change after restore", "passwd CRITICAL other")
}

func TestSensitiveRenameLateReversionWriter(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	first := h.replace("passwd", "updated", 0, panelPID)
	second := h.replace("passwd", "root:x:0:0\n", 1001, otherPID)
	h.receive(first, second)
	h.refresh("passwd")
	h.expect("only the restored version could be read", "passwd CRITICAL other")
}

func TestSensitiveRenameReversionDoesNotClaimBaseline(t *testing.T) {
	const name = "cron.d/job"
	h := newRenameFixture(t, name)
	path := h.path(name)
	h.receive(h.replace(name, "updated", 0, panelPID))
	h.receive(h.replace(name, "root:x:0:0\n", 0, otherPID))
	cur, contents := checks.NextSensitiveDigests(nil, []string{path})
	found := h.s.refreshFindings(h.s.digests, cur, contents, nil, nil)
	if len(found) != 1 {
		t.Fatalf("got %d findings for one reversion", len(found))
	}
	if digest := h.s.renames[path].describes(h.s.digests[path], cur[path]); digest != "" {
		t.Fatalf("a scan of the baseline could hide the intervening change: %q", digest)
	}
}

func TestSensitiveRenameInodeReusedForReversion(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	path, saved := h.path("passwd"), h.path("saved")
	if err := os.Link(path, saved); err != nil {
		t.Fatal(err)
	}
	first := h.replace("passwd", "updated", 0, otherPID)
	if err := os.Rename(saved, path); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Ino, second.Replaced = first.Replaced, first.Ino
	h.receive(first, second)
	h.flush()
	h.expect("before refresh")
	h.refresh("passwd")
	h.expect("two replacements", "passwd HIGH other")
	if len(h.s.paths) != 1 || h.s.paths[h.id(path)] != path {
		t.Fatalf("wrong watch after reversion: %v", h.s.paths)
	}
}

func TestSensitiveRenameIncompleteInventoryTracksReplacement(t *testing.T) {
	h := newRenameFixture(t, "cron.d/job")
	ev := h.replace("cron.d/job", "updated", 0, otherPID)
	// The listing omitted this directory while the event was queued.
	next, present := h.s.watchTargets(nil, false)
	path := h.path("cron.d/job")
	if !h.s.incomplete || len(next) != 1 || next[h.id(path)] != path {
		t.Fatalf("lost watch on replacement: %v", next)
	}
	h.s.publishWatchset(next, h.s.refreshDigests(present, true))
	h.receive(ev)
	h.s.incomplete = false
	h.refresh("cron.d/job")
	h.expect("complete listing", "job HIGH other")
}

func TestSensitiveRenameIncompleteInventoryTracksExchange(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	a, b := h.path("passwd"), h.write("group", "different")
	h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{a, b})
	x, y := h.id(a), h.id(b)
	for _, pair := range [][2]string{{a, a + ".tmp"}, {b, a}, {a + ".tmp", b}} {
		if err := os.Rename(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	next, _ := h.s.watchTargets(nil, false)
	if len(next) != 2 || next[h.id(a)] != a || next[h.id(b)] != b {
		t.Fatalf("lost watch on exchange: %v", next)
	}
	h.s.publishWatchset(next, h.s.refreshDigests(nil, true))
	h.receive(SensitiveFileEvent{UID: 1001, PID: otherPID, Dev: x.Dev, Ino: x.Ino, Replaced: y.Ino},
		SensitiveFileEvent{UID: 1001, PID: otherPID, Dev: y.Dev, Ino: y.Ino, Replaced: x.Ino})
	h.s.incomplete = false
	h.refresh("passwd", "group")
	h.expect("queued exchange", "passwd CRITICAL other", "group CRITICAL other")
}

func TestSensitiveRenameLateReversionAfterUnchangedVersion(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	h.receive(h.replace("passwd", "root:x:0:0\n", 0, panelPID))
	h.receive(h.replace("passwd", "updated", 0, panelPID),
		h.replace("passwd", "root:x:0:0\n", 1001, otherPID))
	h.refresh("passwd")
	h.expect("an earlier unchanged file cannot explain the reversion", "passwd CRITICAL other")
}

// Nobody looked at the restored file before it was undone. The bytes are the
// ones the last refresh saw, but the restore was no longer in place.
func TestSensitiveRenameUndoesAnUnseenRestore(t *testing.T) {
	for name, tc := range map[string]struct {
		uid, last uint32
		want      []string
	}{
		"shell": {0, otherPID, []string{"passwd HIGH other"}},
		"user":  {1001, otherPID, []string{"passwd CRITICAL other"}},
		"CSM":   {0, ownPID, nil},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd")
			restore := h.replace("passwd", "restored", 0, ownPID)
			h.receive(restore, h.replace("passwd", "root:x:0:0\n", tc.uid, tc.last))
			h.refresh("passwd")
			h.expect("after the refresh", tc.want...)
			h.refresh("passwd")
			h.expect("already delivered")
		})
	}
}

// All events come late, and the first inode is back at the path by then.
func TestSensitiveRenameLateReplacementAfterExchange(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	path, other := h.path("passwd"), h.write("other", "updated")
	old, next := h.id(path), h.id(other)
	for _, pair := range [][2]string{{path, path + ".tmp"}, {other, path}, {path + ".tmp", other}} {
		if err := os.Rename(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	third := h.replace("passwd", "intruder", 0, otherPID)
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	h.receive(SensitiveFileEvent{PID: panelPID, Root: true, Dev: old.Dev, Ino: next.Ino, Replaced: old.Ino},
		SensitiveFileEvent{PID: panelPID, Root: true, Dev: old.Dev, Ino: old.Ino, Replaced: next.Ino},
		third, SensitiveFileEvent{PID: otherPID, Root: true, Dev: old.Dev, Ino: old.Ino, Replaced: third.Ino})
	h.refresh("passwd")
	h.expect("after the refresh", "passwd HIGH other")
	if len(h.s.paths) != 1 || h.s.paths[old] != path {
		t.Fatalf("wrong watch: %v", h.s.paths)
	}
}

func TestSensitiveRenameLateExchangeFollowedByReplacement(t *testing.T) {
	for name, pid := range map[string]uint32{"panel": panelPID, "CSM": ownPID} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd")
			path, other := h.path("passwd"), h.write("other", "updated")
			old, next := h.id(path), h.id(other)
			for _, pair := range [][2]string{{path, path + ".tmp"}, {other, path}, {path + ".tmp", other}} {
				if err := os.Rename(pair[0], pair[1]); err != nil {
					t.Fatal(err)
				}
			}
			third := h.replace("passwd", "root:x:0:0\n", 1001, otherPID)
			h.receive(SensitiveFileEvent{PID: pid, Root: true, Dev: old.Dev, Ino: next.Ino, Replaced: old.Ino},
				SensitiveFileEvent{PID: pid, Root: true, Dev: old.Dev, Ino: old.Ino, Replaced: next.Ino}, third)
			h.flush()
			h.expect("before refresh")
			h.refresh("passwd")
			h.expect("last writer", "passwd CRITICAL other")
			if len(h.s.paths) != 1 || h.s.paths[h.id(path)] != path {
				t.Fatalf("wrong watch: %v", h.s.paths)
			}
			h.refresh("passwd")
			h.expect("already delivered")
		})
	}
}

func TestSensitiveRenameRestoreAcrossRefresh(t *testing.T) {
	for name, split := range map[string]bool{"between events": true, "before both events": false} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd")
			path := h.path("passwd")
			restore := h.replace("passwd", "restored", 0, ownPID)
			content := "changed"
			if split {
				content = "root:x:0:0\n"
			}
			last := h.replace("passwd", content, 0, otherPID)
			if split {
				h.receive(restore)
			}
			next, present := h.s.watchTargets([]string{path}, true)
			h.s.publishWatchset(next, h.s.refreshDigests(present, true))
			if split {
				h.expect("quiet refresh")
			} else {
				h.expect("refresh reported final state", "passwd HIGH unknown")
				h.receive(restore)
			}
			h.receive(last)
			h.refresh("passwd")
			if split {
				h.expect("undo after quiet refresh", "passwd HIGH other")
			} else {
				h.expect("already delivered")
			}
		})
	}
}

func TestSensitiveRenameRescheduleAfterRestore(t *testing.T) {
	const name = "cron.d/job"
	for label, late := range map[string]bool{"seen": false, "unseen": true} {
		t.Run(label, func(t *testing.T) {
			h := newRenameFixture(t, name)
			path := h.write(name, "30 4 * * * root /usr/bin/true\n")
			h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{path})
			restore := h.replace(name, "30 4 * * * root /usr/bin/false\n", 0, ownPID)
			if !late {
				h.receive(restore)
			}
			last := h.replace(name, "45 5 * * * root /usr/bin/true\n", 0, otherPID)
			if late {
				h.receive(restore)
			}
			h.receive(last)
			h.refresh(name)
			h.expect("the restore changed the command", "job HIGH other")
		})
	}
}

func TestSensitiveRenameRestoreAfterReschedule(t *testing.T) {
	const name = "cron.d/job"
	const original = "30 4 * * * root /usr/bin/true\n"
	h := newRenameFixture(t, name)
	path := h.write(name, original)
	h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{path})
	h.receive(h.replace(name, "45 5 * * * root /usr/bin/true\n", 0, otherPID))
	h.receive(h.replace(name, "30 4 * * * root /usr/bin/false\n", 0, ownPID))
	h.receive(h.replace(name, original, 0, otherPID))
	h.refresh(name)
	h.expect("undoing the restore changed the command", "job HIGH other")
}

func TestSensitiveRenameLateExchangeFollowedByReplacementOfWatchedPeer(t *testing.T) {
	for name, reverse := range map[string]bool{"forward": false, "reverse": true} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd", "group")
			path, other := h.path("passwd"), h.write("group", "updated")
			h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{path, other})
			old, next := h.id(path), h.id(other)
			for _, pair := range [][2]string{{path, path + ".tmp"}, {other, path}, {path + ".tmp", other}} {
				if err := os.Rename(pair[0], pair[1]); err != nil {
					t.Fatal(err)
				}
			}
			third := h.replace("passwd", "root:x:0:0\n", 1001, otherPID)
			a := SensitiveFileEvent{PID: panelPID, Root: true, Dev: old.Dev, Ino: next.Ino, Replaced: old.Ino}
			b := SensitiveFileEvent{PID: panelPID, Root: true, Dev: old.Dev, Ino: old.Ino, Replaced: next.Ino}
			if reverse {
				a, b = b, a
			}
			h.receive(a, b, third)
			h.flush()
			h.expect("before refresh")
			h.refresh("passwd", "group")
			h.expect("both paths", "passwd CRITICAL other", "group WARNING panel")
			if len(h.s.paths) != 2 || h.s.paths[h.id(path)] != path || h.s.paths[old] != other {
				t.Fatalf("wrong watches: %v", h.s.paths)
			}
		})
	}
}
