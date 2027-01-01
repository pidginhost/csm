//go:build linux && bpf

package daemon

import (
	"errors"
	"os"
	"syscall"
	"testing"

	bpfprog "github.com/pidginhost/csm/internal/daemon/sensitive_file_bpfprog"
)

type changingSensitiveWatches struct {
	testSensitiveWatches
	afterPut func()
}

func (m *changingSensitiveWatches) snapshot() sensitiveWatchset {
	seen := make(sensitiveWatchset)
	for id, w := range m.testSensitiveWatches {
		seen[fileid{Dev: id.Dev, Ino: id.Ino}] = w
	}
	return seen
}

func (m *changingSensitiveWatches) Put(key, value any) error {
	if err := m.testSensitiveWatches.Put(key, value); err != nil {
		return err
	}
	if f := m.afterPut; f != nil {
		m.afterPut = nil
		f()
	}
	return nil
}

func (h *renameFixture) crontabWatches(path string) (*changingSensitiveWatches, uint32) {
	h.Helper()
	uid := uint32(os.Getuid()) + 1
	oldOwn, oldOwner, oldMap := ownCrontab, crontabOwnerUID, sensitiveWatches
	h.Cleanup(func() { ownCrontab, crontabOwnerUID, sensitiveWatches = oldOwn, oldOwner, oldMap })
	watches := &changingSensitiveWatches{testSensitiveWatches: testSensitiveWatches{}}
	sensitiveWatches = func(*bpfprog.SensitiveFileObjects) sensitiveWatchMap { return watches }
	ownCrontab = func(p string, id uint32) bool { return p == path && id == uid }
	crontabOwnerUID = func(p string) uint32 {
		if p == path {
			return uid
		}
		return 0
	}
	h.s.objs = &bpfprog.SensitiveFileObjects{}
	return watches, uid
}

func TestSensitiveFileRefreshRacingCrontabReplacement(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	path := h.path(cron)
	watches, uid := h.crontabWatches(path)
	first := h.id(path)
	watches.afterPut = func() {
		// The owner replaces the crontab between insertion and verification.
		delete(watches.testSensitiveWatches, bpfprog.SensitiveFileFileid{Dev: first.Dev, Ino: first.Ino})
		h.replace(cron, "owner edit", uid, otherPID)
	}
	if err := h.s.refreshPaths(watches.snapshot(), []string{path}, true, true); err != nil {
		t.Fatal(err)
	}
	current := h.id(path)
	key := bpfprog.SensitiveFileFileid{Dev: current.Dev, Ino: current.Ino}
	if current == first || len(watches.testSensitiveWatches) != 1 || watches.testSensitiveWatches[key].Owner != uint64(uid) ||
		len(h.s.paths) != 1 || h.s.paths[current] != path {
		t.Fatalf("refresh did not arm the current crontab: watches %v, paths %v", watches.testSensitiveWatches, h.s.paths)
	}
	h.expect("refresh", "alice HIGH unknown")
	h.receive(h.replace(cron, "another edit", uid+1, otherPID))
	h.refresh(cron)
	h.expect("after rearming", "alice CRITICAL other")
}

func TestSensitiveFileRefreshDuringRepeatedOwnerChanges(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	path := h.path(cron)
	watches, uid := h.crontabWatches(path)
	changes := 0
	var replace func()
	replace = func() {
		changes++
		if changes > 2 {
			t.Fatal("refresh kept retrying a moving file")
		}
		id := h.id(path)
		delete(watches.testSensitiveWatches, bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino})
		h.replace(cron, "busy", uid, otherPID)
		watches.afterPut = replace
	}
	watches.afterPut = replace
	if err := h.s.refreshPaths(nil, []string{path}, true, true); err != nil {
		t.Fatal(err)
	}
	if changes != 2 || len(h.s.paths) != 0 || len(watches.testSensitiveWatches) != 0 {
		t.Fatalf("published an obsolete watch after %d changes: %v, %v", changes, h.s.paths, watches.testSensitiveWatches)
	}
	h.expect("busy refresh", "alice HIGH unknown")
	watches.afterPut = nil
	if err := h.s.refreshPaths(nil, []string{path}, true, true); err != nil {
		t.Fatal(err)
	}
	id := h.id(path)
	if h.s.paths[id] != path || watches.snapshot()[id].Owner != uint64(uid) {
		t.Fatalf("next refresh did not arm the current file: %v, %v", h.s.paths, watches.testSensitiveWatches)
	}
	h.expect("quiet refresh")
}

func TestSensitiveFileRefreshAfterFailedOwnerRename(t *testing.T) {
	h := newRenameFixture(t, "cron.d/alice")
	path := h.path("cron.d/alice")
	watches, uid := h.crontabWatches(path)
	id := h.id(path)
	key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
	// The hook deletes the slot, but the operation fails after the hook.
	watches.afterPut = func() { delete(watches.testSensitiveWatches, key) }
	if err := h.s.refreshPaths(nil, []string{path}, true, true); err != nil {
		t.Fatal(err)
	}
	if watches.testSensitiveWatches[key].Owner != uint64(uid) || h.s.paths[id] != path {
		t.Fatalf("the unchanged crontab lost its watch: %v, %v", watches.testSensitiveWatches, h.s.paths)
	}
	h.expect("failed replacement")
}

func TestSensitiveFileRefreshCrontabBecomesLink(t *testing.T) {
	h := newRenameFixture(t, "cron.d/alice")
	path, target := h.path("cron.d/alice"), h.path("saved")
	watches, _ := h.crontabWatches(path)
	id := h.id(path)
	// A link to the same inode changes which directory the hook should
	// watch, and the linked file has no crontab owner.
	watches.afterPut = func() {
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.s.refreshPaths(nil, []string{path}, true, true); err != nil {
		t.Fatal(err)
	}
	key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
	if w := watches.testSensitiveWatches[key]; w.Owner != 0 || w.Dir != h.id(h.dir).Ino || h.s.paths[id] != path {
		t.Fatalf("the link kept the direct crontab watch: %+v, %v", w, h.s.paths)
	}
}

func TestSensitiveFileStaleCrontabLookupKeepsReusedSlot(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron, "passwd")
	tab := h.path(cron)
	watches, uid := h.crontabWatches(tab)
	first := h.id(tab)
	if err := os.Link(tab, h.path("saved")); err != nil {
		t.Fatal(err)
	}
	// The inventory saw the old crontab. Its owner then replaced it, and
	// the kernel watched the same number for passwd before the next Put.
	h.replace(cron, "owner edit", uid, otherPID)
	if err := os.Rename(h.path("saved"), h.path("passwd")); err != nil {
		t.Fatal(err)
	}
	key := bpfprog.SensitiveFileFileid{Dev: first.Dev, Ino: first.Ino}
	want := bpfprog.SensitiveFileWatchedFile{Dir: h.id(h.dir).Ino}
	watches.testSensitiveWatches[key] = want
	if ok, err := h.s.watch(first, tab); ok || err != nil {
		t.Fatalf("obsolete watch: installed=%v, err=%v", ok, err)
	}
	if got := watches.testSensitiveWatches[key]; got != want {
		t.Fatalf("the old crontab lookup changed the passwd watch: got %+v, want %+v", got, want)
	}
}

func TestSensitiveFileRefreshKeepsNewKernelWatch(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron, "passwd")
	tab := h.path(cron)
	watches, uid := h.crontabWatches(tab)
	first := h.id(tab)
	key := bpfprog.SensitiveFileFileid{Dev: first.Dev, Ino: first.Ino}
	before := sensitiveWatchset{first: {Dir: h.id(h.path("cron.d")).Ino, Owner: uint64(uid)}}
	h.replace(cron, "owner edit", uid, otherPID)
	// The kernel has installed a replacement watch for passwd since the
	// map walk, but the rename has not yet landed in the directory.
	want := bpfprog.SensitiveFileWatchedFile{Dir: h.id(h.dir).Ino}
	watches.testSensitiveWatches[key] = want
	if err := h.s.refreshPaths(before, []string{tab, h.path("passwd")}, true, true); err != nil {
		t.Fatal(err)
	}
	if got := watches.testSensitiveWatches[key]; got != want {
		t.Fatalf("the refresh retired the new passwd watch: got %+v, want %+v", got, want)
	}
}

func TestSensitiveFileCrontabOwnerFollowsName(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	path := h.path(cron)
	watches, alice := h.crontabWatches(path)
	// The replacement file belongs to the writer. It is still Alice's
	// crontab, and the kernel has carried that owner to the new inode.
	writer := uint32(os.Getuid())
	ev := h.replace(cron, "new job", writer, otherPID)
	key := bpfprog.SensitiveFileFileid{Dev: ev.Dev, Ino: ev.Ino}
	watches.testSensitiveWatches[key] = bpfprog.SensitiveFileWatchedFile{Dir: h.id(h.path("cron.d")).Ino, Owner: uint64(alice)}
	h.receive(ev)
	if got := watches.testSensitiveWatches[key].Owner; got != uint64(alice) {
		t.Fatalf("handling the rename changed the owner to %d, want %d", got, alice)
	}
	if err := h.s.refreshPaths(watches.snapshot(), []string{path}, true, true); err != nil {
		t.Fatal(err)
	}
	if got := watches.testSensitiveWatches[key].Owner; got != uint64(alice) {
		t.Fatalf("refresh changed the owner to %d, want %d", got, alice)
	}
}

func TestSensitiveFileRefreshKeepsReusedCrontabWatch(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, uid := h.crontabWatches(tab)
	reused := h.id(path)
	if err := os.Link(path, h.path("saved")); err != nil {
		t.Fatal(err)
	}
	temp := h.write("passwd.new", "new account")
	next := h.id(temp)
	// The first hook arrives before the rename. Its old number returns
	// for a silent crontab change while the hook is pending.
	h.receive(SensitiveFileEvent{PID: otherPID, Root: true, Dev: reused.Dev, Ino: next.Ino, Replaced: reused.Ino})
	if err := os.Rename(temp, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(h.path("saved"), tab); err != nil {
		t.Fatal(err)
	}
	if err := h.s.refreshPaths(watches.snapshot(), []string{path, tab}, true, true); err != nil {
		t.Fatal(err)
	}
	key := bpfprog.SensitiveFileFileid{Dev: reused.Dev, Ino: reused.Ino}
	if len(watches.testSensitiveWatches) != 2 || watches.testSensitiveWatches[key].Owner != uint64(uid) || h.s.paths[reused] != tab {
		t.Fatalf("settling the rename removed the new watch: watches %v, paths %v", watches.testSensitiveWatches, h.s.paths)
	}
}

// A queued rename still names the old passwd. Its inode is back in use as
// the crontab by the time the new inventory is published.
func TestSensitiveFileLateRenameKeepsReusedCrontabWatch(t *testing.T) {
	t.Run("one rename", func(t *testing.T) { lateRenameReusingCrontab(t, false) })
	t.Run("two renames", func(t *testing.T) { lateRenameReusingCrontab(t, true) })
}

func lateRenameReusingCrontab(t *testing.T, twice bool) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, uid := h.crontabWatches(tab)
	reused := h.id(path)
	if err := os.Link(path, h.path("saved")); err != nil {
		t.Fatal(err)
	}
	// The first writer owns the crontab, but has changed passwd.
	events := []SensitiveFileEvent{h.replace("passwd", "new account", uid, otherPID)}
	if twice {
		events = append(events, h.replace("passwd", "another account", 0, panelPID))
	}
	h.write("saved", "new job")
	if err := os.Rename(h.path("saved"), tab); err != nil {
		t.Fatal(err)
	}
	if err := h.s.refreshPaths(watches.snapshot(), []string{path, tab}, true, true); err != nil {
		t.Fatal(err)
	}
	h.expect("refresh", "alice HIGH unknown", "passwd HIGH unknown")
	h.receive(events...)
	h.flush()
	h.refresh("passwd", cron)
	h.expect("queued rename", "passwd CRITICAL other")
	if len(watches.testSensitiveWatches) != 2 || h.s.paths[reused] != tab || h.s.paths[h.id(path)] != path {
		t.Fatalf("queued rename moved a current watch: watches %v, paths %v", watches.testSensitiveWatches, h.s.paths)
	}
}

func TestSensitiveFileRefreshUncertainCrontab(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	path := h.path(cron)
	watches, uid := h.crontabWatches(path)
	first := h.id(path)
	key := bpfprog.SensitiveFileFileid{Dev: first.Dev, Ino: first.Ino}
	if ok, err := h.s.watch(first, path); !ok || err != nil {
		t.Fatalf("initial watch: installed=%v, err=%v", ok, err)
	}
	if err := os.Rename(h.path("cron.d"), h.path("saved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("cron.d", h.path("cron.d")); err != nil {
		t.Fatal(err)
	}
	// A failed directory lookup cannot prove that the file is gone.
	if err := h.s.refreshPaths(watches.snapshot(), []string{path}, true, true); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("missing directory error: %v", err)
	}
	if !h.s.incomplete || h.s.paths[first] != path || watches.testSensitiveWatches[key].Owner != uint64(uid) {
		t.Fatalf("partial inventory lost the watch: watches %v, paths %v", watches.testSensitiveWatches, h.s.paths)
	}
	// If the hook removed that slot, keep the old name for queued events
	// only. The inode number is free for another file.
	delete(watches.testSensitiveWatches, key)
	if err := h.s.refreshPaths(watches.snapshot(), []string{path}, true, true); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("missing directory error: %v", err)
	}
	if h.s.paths[first] != "" || h.s.previousPaths[first] != path {
		t.Fatalf("a deleted watch stayed current: current %v, previous %v", h.s.paths, h.s.previousPaths)
	}
}

func TestSensitiveFileWatchReportsVerificationError(t *testing.T) {
	h := newRenameFixture(t, "cron.d/job")
	path := h.path("cron.d/job")
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	id := h.id(path)
	// The check after insertion fails for a reason other than removal.
	watches.afterPut = func() {
		if err := os.Rename(h.path("cron.d"), h.path("saved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("cron.d", h.path("cron.d")); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := h.s.watch(id, path); ok || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("unverifiable watch: installed=%v, err=%v", ok, err)
	}
	if len(watches.testSensitiveWatches) != 0 {
		t.Fatalf("unverified watch left in the map: %v", watches.testSensitiveWatches)
	}
}

// Hold the inode across the silent replacement so its number can be reused
// deterministically, even on filesystems that rarely recycle inode numbers.
func TestSensitiveFileReusesSilentCrontabInode(t *testing.T) {
	const cron = "cron.d/alice"
	for _, timing := range []string{"before rename", "after rename", "after both renames"} {
		t.Run(timing, func(t *testing.T) {
			h := newRenameFixture(t, cron, "passwd")
			path, temp := h.path("passwd"), h.path("saved")
			old, reused := h.id(path), h.id(h.path(cron))
			if err := os.Link(h.path(cron), temp); err != nil {
				t.Fatal(err)
			}
			h.replace(cron, "owner edit", 1001, otherPID) // no event
			h.write("saved", "panel edit")
			first := SensitiveFileEvent{PID: panelPID, Root: true, Dev: old.Dev, Ino: reused.Ino, Replaced: old.Ino}
			if timing == "before rename" {
				h.receive(first)
			}
			if err := os.Rename(temp, path); err != nil {
				t.Fatal(err)
			}
			if timing == "after rename" {
				h.receive(first)
			}
			if timing == "after both renames" {
				last := h.replace("passwd", "last edit", 1002, otherPID)
				h.receive(first, last)
			} else {
				h.write("passwd", "later write")
				h.receive(SensitiveFileEvent{PID: otherPID, UID: 1002, Dev: reused.Dev, Ino: reused.Ino, Mask: 2})
				h.expect("write after reuse", "passwd CRITICAL other")
			}
			h.flush()
			if h.s.paths[h.id(path)] != path {
				t.Fatalf("the watch did not follow passwd: %v", h.s.paths)
			}
			h.refresh(cron, "passwd")
			if timing == "after both renames" {
				h.expect("refresh", "alice HIGH unknown", "passwd CRITICAL other")
			} else {
				h.expect("refresh", "alice HIGH unknown", "passwd WARNING panel")
			}
		})
	}
}

func TestSensitiveFileWatchRechecksReplacedCrontab(t *testing.T) {
	const cron = "cron.d/alice"
	for _, change := range []string{"removed", "different owner", "link"} {
		t.Run(change, func(t *testing.T) {
			h := newRenameFixture(t, cron)
			path := h.path(cron)
			first := h.id(path)
			oldMap := sensitiveWatches
			t.Cleanup(func() { sensitiveWatches = oldMap })
			watches := testSensitiveWatches{}
			sensitiveWatches = func(*bpfprog.SensitiveFileObjects) sensitiveWatchMap { return watches }
			// The hook already deleted the original watch. The file that
			// watch sees no longer qualifies for the owner's exception.
			switch change {
			case "removed":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "different owner":
				h.replace(cron, "changed", 1002, otherPID)
			case "link":
				if err := os.Symlink(h.write("other", "linked"), path+".new"); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".new", path); err != nil {
					t.Fatal(err)
				}
			}
			if ok, err := h.s.watch(first, path); err != nil || ok {
				t.Fatalf("obsolete watch: installed=%v, err=%v", ok, err)
			}
			if len(watches) != 0 {
				t.Fatalf("reinstalled the obsolete crontab watch: %v", watches)
			}
		})
	}
}

// The refresh can find the temporary file of crontab(1). A watch on it would
// follow the file into place without knowing the owner.
func TestSensitiveFileRefreshSkipsCrontabTemp(t *testing.T) {
	h := newRenameFixture(t, "cron.d/alice", "cron.d/tmp.x")
	old := crontabTemp
	t.Cleanup(func() { crontabTemp = old })
	temp := h.path("cron.d/tmp.x")
	crontabTemp = func(path string) bool { return path == temp }
	hooked, present, complete := regularTargets([]string{h.path("cron.d/alice"), temp})
	if len(hooked) != 1 || hooked[h.id(h.path("cron.d/alice"))] == "" || len(present) != 2 || !complete {
		t.Fatalf("hooked %v, present %v, complete %v", hooked, present, complete)
	}
}
