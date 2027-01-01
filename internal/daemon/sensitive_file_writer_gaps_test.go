//go:build linux && bpf

package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/queuehealth"
)

func TestSensitiveFileDrainAtShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := queuehealth.NewChannel[SensitiveFileEvent](1, time.Minute)
		if !queue.TrySend(SensitiveFileEvent{PID: panelPID}) {
			t.Fatal("event was not queued")
		}
		queue.Close()
		start := time.Now()
		var count int
		drainSensitiveEvents(queue.Items(), func() bool { return false }, func(ev SensitiveFileEvent) {
			if ev.PID != panelPID {
				t.Fatalf("unexpected event: %+v", ev)
			}
			count++
		})
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("waited %v for a reader that stopped", elapsed)
		}
		if got := queue.Snapshot(time.Now()); count != 1 || got.Depth != 0 || got.InFlight != 0 || got.DroppedTotal != 0 {
			t.Fatalf("processed %d, queue after close: %+v", count, got)
		}
	})
}

// Two replacements can use the same pair of numbers on opposite sides
// of the refresh. The second writer still counts.
func TestSensitiveFileRepeatedRenameAcrossRefresh(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	h.refreshWatches(nil, path, tab)
	repeat := h.replace(cron, "new job", owner+1, otherPID).sentFor(tab)
	first := repeat
	first.UID, first.PID, first.Root = 0, panelPID, true
	h.receive(first, repeat)
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("latest writer", "alice CRITICAL other")
}

func TestSensitiveFileRepeatedRenameAcrossFlush(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	path, temp := h.path("passwd"), h.write("next", "new account")
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	h.refreshWatches(nil, path)
	pair := h.exchangeEvents(path, temp, panelPID)
	h.receive(pair[0].sentFor(path), pair[1].sentFor(path))
	if err := os.Rename(temp, path); err != nil {
		t.Fatal(err)
	}
	h.flush()
	h.refreshWatches(watches.snapshot(), path)
	h.s.settleQueued = nil
	h.expect("refresh", "passwd WARNING panel")
	last := pair[0].sentFor(path)
	last.UID, last.PID, last.Root = 1001, otherPID, false
	h.receive(last)
	h.refreshWatches(watches.snapshot(), path)
	h.expect("third replacement", "passwd CRITICAL other")
}

// The panel's attempt failed. Another process retried the same rename
// successfully. Only the panel's hook was handled before the refresh.
func TestSensitiveFileRepeatedPairWithLateWriter(t *testing.T) {
	const cron = "cron.d/alice"
	for _, mode := range []string{"root", "user", "rescheduled"} {
		t.Run(mode, func(t *testing.T) {
			h := newRenameFixture(t, cron)
			tab := h.write(cron, "30 4 * * * root /usr/bin/true\n")
			watches, owner := h.crontabWatches(tab)
			h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{tab})
			h.refreshWatches(nil, tab)
			content, want := "changed", []string{"alice HIGH other"}
			if mode == "rescheduled" {
				content, want = "45 5 * * * root /usr/bin/true\n", nil
			}
			temp := h.write("next", content)
			first := h.exchangeEvents(tab, temp, panelPID)[0].sentFor(tab)
			last := h.reuseNumber(temp, tab, otherPID)
			if mode == "user" {
				last.UID, last.Root = owner+1, false
				want = []string{"alice CRITICAL other"}
			}
			h.receive(first)
			h.refreshWatches(watches.snapshot(), tab)
			h.expect("first event", "alice WARNING panel")
			h.receive(last)
			h.refreshWatches(watches.snapshot(), tab)
			h.expect("late writer", want...)
			h.refreshWatches(watches.snapshot(), tab)
			h.expect("next refresh")
		})
	}
}

// during delivers events when the refresh asks for those that arrived while it
// read the files. Only then does it call the function that makes them.
func (h *renameFixture) during(events func() []SensitiveFileEvent) {
	h.s.settleQueued = func() map[string]struct{} {
		h.s.settleQueued = nil
		queued := events()
		for i := range queued {
			queued[i].Start = fakeStart
		}
		return h.s.settleWrites(waitingWrites(h.T, queued...), h.writes)
	}
}

// The refresh finds a change whose event is still in the queue. The file can
// even have moved on since the refresh read it.
func TestSensitiveFileReplacedDuringRefresh(t *testing.T) {
	const job = "cron.d/job"
	for name, tc := range map[string]struct {
		pid  uint32
		then func(h *renameFixture) SensitiveFileEvent
		want []string
	}{
		"once": {panelPID, nil, []string{"job WARNING panel"}},
		"again": {panelPID, func(h *renameFixture) SensitiveFileEvent {
			return h.replace(job, "third", 1002, otherPID)
		}, []string{"job CRITICAL other"}},
		"undone": {otherPID, func(h *renameFixture) SensitiveFileEvent {
			return h.replace(job, "root:x:0:0\n", 0, panelPID)
		}, []string{"job HIGH other"}},
		"written": {panelPID, func(h *renameFixture) SensitiveFileEvent {
			id := h.id(h.write(job, "written"))
			return SensitiveFileEvent{PID: otherPID, UID: 1002, Dev: id.Dev, Ino: id.Ino, Mask: 2}
		}, []string{"job CRITICAL other", "job WARNING panel"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, job)
			path := h.path(job)
			watches, _ := h.crontabWatches(h.path("cron.d/alice"))
			h.refreshWatches(nil, path)
			var events []SensitiveFileEvent
			watches.afterPut = func() { events = append(events, h.replace(job, "second", 0, tc.pid).sentFor(path)) }
			h.during(func() []SensitiveFileEvent {
				if tc.then != nil {
					events = append(events, tc.then(h).sentFor(path))
				}
				return events
			})
			h.refreshWatches(watches.snapshot(), path)
			h.expect("refresh", tc.want...)
			h.flush()
			h.refreshWatches(watches.snapshot(), path)
			h.expect("next refresh")
			if id := h.id(path); h.s.paths[id] != path {
				t.Fatalf("the file lost its watch: %v", h.s.paths)
			}
		})
	}
}

// The event can come before its rename lands. The refresh reads the file
// afterwards, and still has to name the process.
func TestSensitiveFileRenameLandsDuringRefresh(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	path, temp := h.path("passwd"), h.write("next", "new account")
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	h.refreshWatches(nil, path)
	h.during(func() []SensitiveFileEvent { return h.exchangeEvents(path, temp, panelPID)[:1] })
	settle := h.s.settleQueued
	h.s.settleQueued = func() map[string]struct{} {
		changed := settle()
		if err := os.Rename(temp, path); err != nil {
			t.Fatal(err)
		}
		return changed
	}
	h.refreshWatches(watches.snapshot(), path)
	h.expect("refresh", "passwd WARNING panel")
	h.refreshWatches(watches.snapshot(), path)
	h.expect("next refresh")
}

// Root can hard link a crontab after the refresh. A write to it keeps its
// name, though neither file the number had still has the watch in the event.
func TestSensitiveFileWriteToReusedCrontabGoneShared(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	h.refreshWatches(nil, path, tab)
	if err := os.Rename(path, tab); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.write("cron.d/target", "root:x:0:0\n"), path); err != nil {
		t.Fatal(err)
	}
	h.refreshWatches(watches.snapshot(), path, tab)
	for len(h.alerts) != 0 {
		<-h.alerts
	}
	id := h.id(tab)
	write := SensitiveFileEvent{PID: otherPID, UID: owner + 1, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(tab)
	h.keepNumber(tab, "shared")
	h.receive(write)
	h.flush()
	h.expect("write", "alice CRITICAL other")
}

// The number the crontab gave up goes to passwd while the refresh runs. What
// happens to it afterwards is about passwd.
func TestSensitiveFileTakesCrontabNumberDuringRefresh(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	h.refreshWatches(nil, path, tab)
	h.during(func() []SensitiveFileEvent {
		h.keepNumber(path, "old") // or the next version takes it
		job := h.keepNumber(tab, "job")
		h.replace(cron, "root:x:0:0\n", owner, otherPID) // no event
		return []SensitiveFileEvent{h.reuseNumber(job, path, panelPID)}
	})
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("refresh")
	h.receive(h.replace("passwd", "changed again", 1002, otherPID).sentFor(path))
	h.flush()
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("next change", "passwd CRITICAL other")
}

// Both events are in when the file is back on its first number, so there is
// nothing left to wait for.
func TestSensitiveFileReplacedAndBackDuringRefresh(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	path := h.path("passwd")
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	h.refreshWatches(nil, path)
	h.during(func() []SensitiveFileEvent {
		saved := h.keepNumber(path, "saved")
		first := h.replace("passwd", "second", 1002, otherPID).sentFor(path)
		h.write("saved", "third")
		last := h.reuseNumber(saved, path, otherPID)
		last.UID, last.Root = first.UID, false
		return []SensitiveFileEvent{first, last}
	})
	h.refreshWatches(watches.snapshot(), path)
	h.expect("refresh", "passwd CRITICAL other")
	h.refreshWatches(watches.snapshot(), path)
	h.expect("next refresh")
}

// The event was handled before the inventory. Verification of the old
// watch sees the replacement, so publication already has the new number.
func TestSensitiveFileRenameLandsDuringWatchInstall(t *testing.T) {
	for _, mode := range []string{"complete", "partial", "queue full", "no reader"} {
		t.Run(mode, func(t *testing.T) {
			h := newRenameFixture(t, "passwd")
			path, temp := h.path("passwd"), h.write("next", "new account")
			watches, _ := h.crontabWatches(h.path("cron.d/alice"))
			h.refreshWatches(nil, path)
			h.receive(h.exchangeEvents(path, temp, panelPID)[0].sentFor(path))
			h.flush()
			h.panel = false
			watches.afterPut = func() {
				if err := os.Rename(temp, path); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "no reader" {
				h.during(func() []SensitiveFileEvent { return nil })
			}
			paths := []string{path}
			if mode == "partial" {
				paths = nil
			}
			if mode == "queue full" {
				h.s.alertCh = make(chan alert.Finding)
			}
			if err := h.s.refreshPaths(watches.snapshot(), paths, mode != "partial", true); err != nil {
				t.Fatal(err)
			}
			if mode == "partial" || mode == "queue full" {
				h.expect("before retry")
				h.s.alertCh = h.alerts
				h.refreshWatches(watches.snapshot(), path)
			}
			h.expect("after installation", "passwd WARNING panel")
			h.refreshWatches(watches.snapshot(), path)
			h.expect("next refresh")
		})
	}
}

func TestSensitiveFileExchangeDuringRefresh(t *testing.T) {
	for _, timing := range []string{"install", "hash", "settle", "after refresh"} {
		for n, split := range []string{"queued", "split", "early"} {
			t.Run(timing+"/"+split, func(t *testing.T) {
				h := newRenameFixture(t, "passwd", "group")
				a, b := h.path("passwd"), h.write("group", "different")
				watches, _ := h.crontabWatches(h.path("cron.d/alice"))
				h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{a, b})
				h.refreshWatches(nil, a, b)
				swap := h.exchangeEvents(a, b, panelPID)
				for i := range swap {
					swap[i] = swap[i].sentFor(a)
				}
				h.receive(swap[:n]...)
				h.flush()
				if timing == "install" {
					watches.afterPut = func() { h.exchangeNames(a, b) }
				}
				h.during(func() []SensitiveFileEvent {
					if timing == "hash" {
						h.exchangeNames(a, b)
					}
					return swap[n:]
				})
				if timing == "settle" {
					settle := h.s.settleQueued
					h.s.settleQueued = func() map[string]struct{} {
						changed := settle()
						h.exchangeNames(a, b)
						return changed
					}
				}
				h.refreshWatches(watches.snapshot(), a, b)
				if timing == "after refresh" {
					h.expect("before the exchange")
					h.exchangeNames(a, b)
					h.flush()
					h.refreshWatches(watches.snapshot(), a, b)
				}
				h.expect("exchange", "passwd WARNING panel", "group WARNING panel")
				if len(h.s.paths) != 2 || h.s.paths[h.id(a)] != a || h.s.paths[h.id(b)] != b {
					t.Fatalf("wrong watches after exchange: %v", h.s.paths)
				}
				h.refreshWatches(watches.snapshot(), a, b)
				h.expect("next refresh")
			})
		}
	}
}

// A failed exchange leaves both original names in every inventory. Its
// hooks must expire before unrelated changes can look like the swap.
func TestSensitiveFileFailedExchangeAcrossRefresh(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	a, b := h.path("passwd"), h.path("group")
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	h.refreshWatches(nil, a, b)
	swap := h.exchangeEvents(a, b, otherPID)
	for i := range swap {
		swap[i] = swap[i].sentFor(a)
		swap[i].UID, swap[i].Root = 1001, false
	}
	h.during(func() []SensitiveFileEvent { return swap })
	h.refreshWatches(watches.snapshot(), a, b)
	h.refreshWatches(watches.snapshot(), a, b)
	h.expect("failed exchange")
	h.replace("passwd", "new account", 0, panelPID)
	h.replace("group", "new group", 0, panelPID)
	h.refreshWatches(watches.snapshot(), a, b)
	h.expect("changes without events", "passwd HIGH unknown", "group HIGH unknown")
}

// The first hook of a cross-directory exchange copies the first watch to
// both numbers. The kernel cannot send the reverse event.
func TestSensitiveFileCrontabExchangeDuringRefresh(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.write(cron, "job")
	watches, owner := h.crontabWatches(tab)
	h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{path, tab})
	h.refreshWatches(nil, path, tab)
	swap := h.exchangeEvents(path, tab, panelPID)[0].sentFor(path)
	h.during(func() []SensitiveFileEvent {
		h.exchangeNames(path, tab)
		return []SensitiveFileEvent{swap}
	})
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("exchange", "passwd WARNING panel", "alice HIGH unknown")
	id := h.id(h.write(cron, "updated"))
	h.receive(SensitiveFileEvent{PID: otherPID, UID: owner + 1, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(tab))
	h.flush()
	h.expect("later write", "alice CRITICAL other")
	if len(h.s.paths) != 2 || h.s.paths[id] != tab || h.s.paths[h.id(path)] != path ||
		watches.snapshot()[id] != watchValue(tab, nil) {
		t.Fatalf("wrong watches after exchange: %v, %v", h.s.paths, watches.snapshot())
	}
}

// A failed attempt is not evidence about the owner's next silent edit.
func TestSensitiveFileFailedRenameAcrossRefresh(t *testing.T) {
	const cron = "cron.d/alice"
	for _, mode := range []string{"before refresh", "during refresh", "two refreshes"} {
		t.Run(mode, func(t *testing.T) {
			h := newRenameFixture(t, cron)
			tab := h.path(cron)
			watches, owner := h.crontabWatches(tab)
			h.refreshWatches(nil, tab)
			attempt := h.exchangeEvents(tab, h.write("next", "never installed"), otherPID)[0].sentFor(tab)
			attempt.UID, attempt.Root = owner+1, false
			if mode == "during refresh" {
				h.during(func() []SensitiveFileEvent { return []SensitiveFileEvent{attempt} })
			} else {
				h.receive(attempt)
				h.during(func() []SensitiveFileEvent { return nil })
			}
			h.refreshWatches(watches.snapshot(), tab)
			if mode == "two refreshes" {
				h.during(func() []SensitiveFileEvent { return nil })
				h.refreshWatches(watches.snapshot(), tab)
			}
			h.expect("failed rename")
			h.replace(cron, "owner edit", owner, otherPID)
			h.refreshWatches(watches.snapshot(), tab)
			h.expect("owner edit", "alice HIGH unknown")
		})
	}
}

// Seeing neither inode at the name is different from seeing an attempt
// fail. The original number can return before the refresh finishes.
func TestSensitiveFileCrontabRestoredDuringRefresh(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	tab := h.path(cron)
	watches, owner := h.crontabWatches(tab)
	h.refreshWatches(nil, tab)
	h.during(func() []SensitiveFileEvent {
		h.keepNumber(tab, "original")
		ev := h.replace(cron, "changed", owner+1, otherPID).sentFor(tab)
		if err := os.Rename(tab, h.path("removed")); err != nil {
			t.Fatal(err)
		}
		return []SensitiveFileEvent{ev}
	})
	settle := h.s.settleQueued
	h.s.settleQueued = func() map[string]struct{} {
		changed := settle()
		if err := os.Rename(h.path("original"), tab); err != nil {
			t.Fatal(err)
		}
		return changed
	}
	h.refreshWatches(watches.snapshot(), tab)
	h.expect("restored crontab", "alice CRITICAL other")
	if id := h.id(tab); h.s.paths[id] != tab || watches.snapshot()[id] != watchValue(tab, nil) {
		t.Fatalf("wrong watch after restore: %v, %v", h.s.paths, watches.snapshot())
	}
	h.refreshWatches(watches.snapshot(), tab)
	h.expect("next refresh")
}

func TestSensitiveFileRetargetedLinkWithPartialInventory(t *testing.T) {
	for name, unit := range map[string]bool{"account file": false, "enabling link": true} {
		for _, mode := range []string{
			"write", "flush before refresh", "write after refresh", "queue full",
			"rename before refresh", "rename during refresh", "shutdown",
		} {
			t.Run(name+"/"+mode, func(t *testing.T) { retargetLinkDuringRefresh(t, unit, mode) })
		}
	}
}

func retargetLinkDuringRefresh(t *testing.T, unit bool, mode string) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	name, next := "passwd", "other"
	if unit {
		name, next = "systemd/system/boot.target.wants/enabled.service", "systemd/system/job.service"
	}
	link, tab := h.path(name), h.path(cron)
	if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
		t.Fatal(err)
	}
	rename := mode == "rename before refresh" || mode == "rename during refresh" || mode == "shutdown"
	content := "root:x:0:0\n"
	if rename {
		content = "original"
	}
	other := h.write(next, content)
	paths := []string{link, tab}
	if unit {
		paths = []string{other, link, tab}
	}
	target := h.write("cron.d/target", content)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	watches, owner := h.crontabWatches(tab)
	if err := h.s.refreshPaths(nil, paths, true, false); err != nil {
		t.Fatal(err)
	}
	h.s.digests = h.s.refreshDigests(h.s.initialPaths, false)
	var events []SensitiveFileEvent
	want := " HIGH unknown"
	if rename {
		// The hook copies the watch before userspace sees this inode.
		uid := owner
		want = " CRITICAL panel"
		if mode == "shutdown" {
			uid = 0
			// A scheduled check judges passwd. Only the unit needs
			// the unseen bytes before the panel can lower its severity.
			want = " WARNING panel"
			if unit {
				want = " HIGH panel"
			}
		}
		events = append(events, h.replace("cron.d/target", "root:x:0:0\n", uid, panelPID).sentFor(target))
	}
	old := h.id(target)
	events = append(events, SensitiveFileEvent{PID: otherPID, UID: owner, Dev: old.Dev, Ino: old.Ino, Mask: 2}.sentFor(target))
	if err := os.Rename(target, tab); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link+".new"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(link+".new", link); err != nil {
		t.Fatal(err)
	}
	// An interrupted kernel map walk can omit the old target.
	before := watches.snapshot()
	delete(before, old)
	if mode == "rename before refresh" {
		h.receive(events[0])
		events = events[1:]
	}
	if mode == "flush before refresh" {
		h.receive(events...)
		h.flush()
		events = nil
	}
	if mode != "write after refresh" && mode != "shutdown" {
		h.during(func() []SensitiveFileEvent { return events })
	}
	if mode == "queue full" {
		h.s.alertCh = make(chan alert.Finding)
	}
	h.refreshWatches(before, paths...)
	if mode == "write after refresh" {
		h.receive(events...)
		h.flush()
	}
	if mode == "shutdown" {
		h.expect("link change", filepath.Base(link)+" HIGH unknown")
		h.receive(events...)
		h.s.finishWrites(h.writes)
		h.expect("shutdown", filepath.Base(link)+" CRITICAL other", filepath.Base(link)+want)
		return
	}
	if mode == "queue full" {
		h.s.alertCh = h.alerts
		h.flush()
		h.refreshWatches(watches.snapshot(), paths...)
	}
	h.expect("old target and link change", filepath.Base(link)+" CRITICAL other", filepath.Base(link)+want)
	if h.s.paths[old] != tab || watches.snapshot()[old] != watchValue(tab, nil) {
		t.Fatalf("the old event changed the crontab watch: %v, %v", h.s.paths, watches.snapshot())
	}
	h.refreshWatches(watches.snapshot(), paths...)
	h.expect("next refresh")
}

// Before the first hook is processed its old watch can report an
// unrelated rename in the same directory. The source was watched too,
// but moving it away did not replace it.
func TestSensitiveFileRenameFromAnotherWatchedName(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	a, b := h.path("passwd"), h.path("group")
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	h.refreshWatches(nil, a, b)
	old := h.keepNumber(a, "old")
	first := h.replace("passwd", "updated", 0, panelPID).sentFor(a)
	move := h.reuseNumber(b, old, otherPID)
	h.receive(first)
	h.flush()
	h.receive(move)
	h.refreshWatches(watches.snapshot(), a, b)
	h.expect("only passwd was replaced", "passwd WARNING panel")
}

func TestSensitiveFileLinkedUnitDuringRefresh(t *testing.T) {
	for _, mode := range []string{"complete", "partial", "new link", "queue full"} {
		t.Run(mode, func(t *testing.T) {
			h := newRenameFixture(t)
			const name = "systemd/system/job.service"
			link := h.path("systemd/system/boot.target.wants/enabled.service")
			if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
				t.Fatal(err)
			}
			unit := h.write(name, "existing")
			if err := os.Symlink(unit, link); err != nil {
				t.Fatal(err)
			}
			watches, _ := h.crontabWatches(h.path("cron.d/alice"))
			paths := []string{unit, link}
			initial := paths
			want := []string{"job.service WARNING panel"}
			if mode == "new link" {
				initial = []string{unit}
				want = append(want, "enabled.service HIGH unknown")
			}
			if err := h.s.refreshPaths(nil, initial, true, false); err != nil {
				t.Fatal(err)
			}
			h.s.digests = h.s.refreshDigests(h.s.initialPaths, false)
			h.during(func() []SensitiveFileEvent {
				return []SensitiveFileEvent{h.replace(name, "updated", 0, panelPID).sentFor(unit)}
			})
			if mode == "queue full" {
				h.s.alertCh = make(chan alert.Finding)
			}
			if mode == "partial" || mode == "new link" {
				if err := h.s.refreshPaths(watches.snapshot(), []string{link}, false, true); err != nil {
					t.Fatal(err)
				}
			} else {
				h.refreshWatches(watches.snapshot(), paths...)
			}
			h.s.alertCh = h.alerts
			h.refreshWatches(watches.snapshot(), paths...)
			h.expect("unit and enabling link", want...)
			h.refreshWatches(watches.snapshot(), paths...)
			h.expect("next refresh")
		})
	}
}

// Reading a changed unit again needs the complete link graph. A different
// unit replaced after the queue drain still has its hook in the next batch.
func TestSensitiveFileUnrelatedUnitDuringRecheck(t *testing.T) {
	h := newRenameFixture(t)
	const first, second = "systemd/system/job.service", "systemd/system/other.service"
	if err := os.MkdirAll(filepath.Dir(h.path(first)), 0700); err != nil {
		t.Fatal(err)
	}
	a, b := h.write(first, "one"), h.write(second, "two")
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{a, b})
	h.refreshWatches(nil, a, b)
	h.during(func() []SensitiveFileEvent {
		return []SensitiveFileEvent{h.replace(first, "updated", 0, panelPID).sentFor(a)}
	})
	settle := h.s.settleQueued
	var later SensitiveFileEvent
	h.s.settleQueued = func() map[string]struct{} {
		changed := settle()
		later = h.replace(second, "updated", 0, panelPID).sentFor(b)
		return changed
	}
	h.refreshWatches(watches.snapshot(), a, b)
	h.expect("first refresh", "job.service WARNING panel")
	h.receive(later)
	h.refreshWatches(watches.snapshot(), a, b)
	h.expect("next refresh", "other.service WARNING panel")
	h.refreshWatches(watches.snapshot(), a, b)
	h.expect("already delivered")
}
