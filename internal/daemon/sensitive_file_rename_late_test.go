//go:build linux && bpf

package daemon

import (
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
)

func TestSensitiveRenameObservedRestoreAcrossRefresh(t *testing.T) {
	for name, tc := range map[string]struct {
		earlier       bool
		content       string
		uid           uint32
		first, second []string
	}{
		"undo":                 {false, "root:x:0:0\n", 0, nil, []string{"passwd HIGH other"}},
		"after another report": {true, "root:x:0:0\n", 1001, []string{"passwd WARNING panel"}, []string{"passwd CRITICAL other"}},
		"already reported":     {false, "changed", 0, []string{"passwd HIGH unknown"}, nil},
		"stronger evidence":    {false, "changed", 1001, []string{"passwd HIGH unknown"}, []string{"passwd CRITICAL other"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd")
			path := h.path("passwd")
			if tc.earlier {
				h.receive(h.replace("passwd", "panel", 0, panelPID))
			}
			h.receive(h.replace("passwd", "restored", 0, ownPID))
			last := h.replace("passwd", tc.content, tc.uid, otherPID)
			next, present := h.s.watchTargets([]string{path}, true)
			h.s.publishWatchset(next, h.s.refreshDigests(present, true))
			h.expect("before the last event", tc.first...)
			h.receive(last)
			h.flush()
			h.expect("waiting for refresh")
			h.refresh("passwd")
			h.expect("after the last event", tc.second...)
			h.refresh("passwd")
			h.expect("already delivered")
		})
	}
}

func TestSensitiveRenameLateNonRootWriter(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	last := h.replace("passwd", "changed", 1001, otherPID)
	next, present := h.s.watchTargets([]string{h.path("passwd")}, true)
	h.s.publishWatchset(next, h.s.refreshDigests(present, true))
	h.expect("before the event", "passwd HIGH unknown")
	h.receive(last)
	h.refresh("passwd")
	h.expect("stronger evidence", "passwd CRITICAL other")
	h.refresh("passwd")
	h.expect("already delivered")
}

func TestSensitiveRenameUndoRestoreMetadataOnTie(t *testing.T) {
	const name = "cron.d/job"
	h := newRenameFixture(t, name)
	path := h.path(name)
	h.receive(h.replace(name, "new command", 0, otherPID))
	restore := h.replace(name, "restored", 0, ownPID)
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	h.receive(restore)
	h.receive(h.replace(name, "root:x:0:0\n", 0, otherPID))
	cur, contents := checks.NextSensitiveDigests(nil, []string{path})
	found := h.s.refreshFindings(h.s.digests, cur, contents, nil, nil)
	if len(found) != 1 || h.s.renames[path].describes(h.s.digests[path], cur[path]) != "" {
		t.Fatalf("a scheduled content scan could cover a mode change: %+v", found)
	}
}

func (h *renameFixture) exchangeEvents(a, b string, pid uint32) []SensitiveFileEvent {
	x, y := h.id(a), h.id(b)
	return []SensitiveFileEvent{
		{PID: pid, Root: true, Dev: x.Dev, Ino: y.Ino, Replaced: x.Ino},
		{PID: pid, Root: true, Dev: x.Dev, Ino: x.Ino, Replaced: y.Ino},
	}
}

func (h *renameFixture) exchangeNames(a, b string) {
	h.Helper()
	for _, pair := range [][2]string{{a, a + ".tmp"}, {b, a}, {a + ".tmp", b}} {
		if err := os.Rename(pair[0], pair[1]); err != nil {
			h.Fatal(err)
		}
	}
}

func TestSensitiveRenameReplacedExchangePeers(t *testing.T) {
	for _, timing := range []string{"early", "early with flush", "late"} {
		for _, both := range []bool{false, true} {
			name := timing
			if both {
				name += " both replaced"
			}
			t.Run(name, func(t *testing.T) {
				h := newRenameFixture(t, "passwd", "group")
				a, b := h.path("passwd"), h.write("group", "different")
				h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{a, b})
				swap := h.exchangeEvents(a, b, panelPID)
				if timing != "late" {
					h.receive(swap...)
				}
				h.exchangeNames(a, b)
				events := []SensitiveFileEvent{h.replace("passwd", "root:x:0:0\n", 1001, otherPID)}
				group := "group WARNING panel"
				if both {
					events = append(events, h.replace("group", "final", 0, otherPID))
					group = "group HIGH other"
				}
				switch timing {
				case "late":
					h.receive(swap...)
				case "early with flush":
					h.flush()
				}
				h.receive(events...)
				h.flush()
				h.expect("before refresh")
				h.refresh("passwd", "group")
				h.expect("after exchange", "passwd CRITICAL other", group)
				if len(h.s.paths) != 2 || h.s.paths[h.id(a)] != a || h.s.paths[h.id(b)] != b {
					t.Fatalf("wrong watches: %v", h.s.paths)
				}
				h.refresh("passwd", "group")
				h.expect("already delivered")
			})
		}
	}
}

func TestSensitiveRenameExchangeAcrossFlush(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	a, b := h.path("passwd"), h.write("group", "different")
	h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{a, b})
	swap := h.exchangeEvents(a, b, panelPID)
	h.exchangeNames(a, b)
	h.receive(swap[0])
	h.flush()
	h.receive(swap[1])
	h.flush()
	h.expect("before refresh")
	h.refresh("passwd", "group")
	h.expect("both directions", "passwd WARNING panel", "group WARNING panel")
}

func TestSensitiveRenameExchangeAcrossInventory(t *testing.T) {
	for _, watched := range []bool{false, true} {
		names := []string{"passwd"}
		other := "other"
		if watched {
			other = "group"
			names = append(names, other)
		}
		times := map[string]int{"before hooks": 0, "after first hook": 1, "after hooks": 2}
		if watched {
			times["after reverse hook"] = 1
		}
		for timing, n := range times {
			t.Run(other+"/"+timing, func(t *testing.T) {
				h := newRenameFixture(t, names...)
				a, b := h.path("passwd"), h.write(other, "different")
				paths := []string{a}
				if watched {
					paths = append(paths, b)
				}
				h.s.digests, _ = checks.NextSensitiveDigests(nil, paths)
				swap := h.exchangeEvents(a, b, ownPID)
				h.exchangeNames(a, b)
				if watched {
					checks.RecordSelfWrite(b, []byte("root:x:0:0\n"))
				}
				last := h.replace("passwd", "root:x:0:0\n", 1001, otherPID)

				if timing == "after reverse hook" {
					swap[0], swap[1] = swap[1], swap[0]
				}
				h.receive(swap[:n]...)
				h.flush()
				next, present := h.s.watchTargets(paths, true)
				h.s.publishWatchset(next, h.s.refreshDigests(present, true))
				h.expect("quiet refresh")
				h.receive(swap[n:]...)
				h.receive(last)
				h.flush()
				h.refresh(names...)
				h.expect("after late replacement", "passwd CRITICAL other")
				if len(h.s.paths) != len(names) || h.s.paths[h.id(a)] != a || watched && h.s.paths[h.id(b)] != b {
					t.Fatalf("wrong watches: %v", h.s.paths)
				}
				h.refresh(names...)
				h.expect("already delivered")
			})
		}
	}
}

func TestSensitiveRenameLateOversized(t *testing.T) {
	for name, uid := range map[string]uint32{"panel": 0, "user": 1001} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "crontab")
			path := h.path("crontab")
			ev := h.replace("crontab", "oversized", uid, panelPID)
			if err := os.Truncate(path, 17<<20); err != nil {
				t.Fatal(err)
			}
			next, present := h.s.watchTargets([]string{path}, true)
			h.s.publishWatchset(next, h.s.refreshDigests(present, true))
			h.expect("before event", "crontab HIGH unknown")
			h.receive(ev)
			h.refresh("crontab")
			if uid == 0 {
				h.expect("already reported")
			} else {
				h.expect("stronger evidence", "crontab CRITICAL panel")
			}
		})
	}
}

func TestSensitiveRenameFailedAttemptKeepsPeerHistory(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	a, b := h.path("passwd"), h.path("group")
	x, y := h.id(a), h.id(b)
	// The attempted move from group to passwd fails. Group is then
	// replaced while the directory is missing from the inventory.
	h.receive(SensitiveFileEvent{PID: panelPID, Root: true, Dev: x.Dev, Ino: y.Ino, Replaced: x.Ino})
	last := h.replace("group", "changed", 1001, otherPID)
	next, present := h.s.watchTargets(nil, false)
	h.s.publishWatchset(next, h.s.refreshDigests(present, true))
	h.expect("incomplete refresh")
	h.receive(last)
	h.s.incomplete = false
	h.refresh("passwd", "group")
	h.expect("after late event", "group CRITICAL other")
}

func TestSensitiveRenameLateRescheduleAcrossRestore(t *testing.T) {
	const name = "cron.d/job"
	h := newRenameFixture(t, name)
	path := h.write(name, "30 4 * * * root /usr/bin/true\n")
	h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{path})
	h.receive(h.replace(name, "30 4 * * * root /usr/bin/false\n", 0, ownPID))
	last := h.replace(name, "45 5 * * * root /usr/bin/true\n", 0, otherPID)
	next, present := h.s.watchTargets([]string{path}, true)
	h.s.publishWatchset(next, h.s.refreshDigests(present, true))
	h.expect("before event", "job WARNING unknown")
	h.receive(last)
	h.refresh(name)
	h.expect("changed command", "job HIGH other")
	h.refresh(name)
	h.expect("already delivered")
}

func TestSensitiveRenameRemovedInodeReturns(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	path, saved := h.path("passwd"), h.path("saved")
	ev := h.replace("passwd", "changed", 0, otherPID)
	if err := os.Rename(path, saved); err != nil {
		t.Fatal(err)
	}
	h.receive(ev)
	h.flush()
	h.expect("before refresh")
	// The inode number comes back after the monitor saw the path missing.
	h.write("saved", "root:x:0:0\n")
	if err := os.Rename(saved, path); err != nil {
		t.Fatal(err)
	}
	h.refresh("passwd")
	h.expect("intervening replacement", "passwd HIGH other")
	h.refresh("passwd")
	h.expect("already delivered")
}

func TestSensitiveRenameAfterFailedExchange(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	a, b := h.path("passwd"), h.path("group")
	h.receive(h.exchangeEvents(a, b, panelPID)...)
	h.receive(h.replace("passwd", "changed", 1001, otherPID))
	h.flush()
	h.refresh("passwd", "group")
	h.expect("successful replacement", "passwd CRITICAL other")
}
