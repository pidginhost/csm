//go:build linux && bpf

package daemon

import (
	"os"
	"testing"
)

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
