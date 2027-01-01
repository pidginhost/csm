//go:build linux && bpf

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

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

func (h *renameFixture) refreshWatches(watched sensitiveWatchset, paths ...string) {
	h.Helper()
	if err := h.s.refreshPaths(watched, paths, true, true); err != nil {
		h.Fatal(err)
	}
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
	uid := uint32(os.Getuid()) + 1
	return h.crontabWatchesFor(path, uid), uid
}

func (h *renameFixture) crontabWatchesFor(path string, uid uint32) *changingSensitiveWatches {
	h.Helper()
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
	return watches
}

func (h *renameFixture) setNonRootOwner(path string) uint32 {
	h.Helper()
	if uid := uint32(os.Getuid()); uid != 0 {
		return uid
	}
	const uid = 1001
	if err := os.Chown(path, uid, -1); err != nil {
		h.Fatal(err)
	}
	return uid
}

// sentFor adds what the kernel copies from the watch of path.
func (ev SensitiveFileEvent) sentFor(path string) SensitiveFileEvent {
	watch := watchValue(path, nil)
	ev.Dir, ev.Owner = watch.Dir, watch.Owner
	return ev
}

// Hold an inode across a replacement so the test controls when its
// number returns and which file gets it.
func (h *renameFixture) keepNumber(path, name string) string {
	h.Helper()
	if err := os.Link(path, h.path(name)); err != nil {
		h.Fatal(err)
	}
	return h.path(name)
}

func (h *renameFixture) reuseNumber(saved, path string, pid uint32) SensitiveFileEvent {
	h.Helper()
	ev := h.exchangeEvents(path, saved, pid)[0].sentFor(path)
	if err := os.Rename(saved, path); err != nil {
		h.Fatal(err)
	}
	return ev
}

func (h *renameFixture) markCrontabTemp(path string) {
	old := crontabTemp
	h.Cleanup(func() { crontabTemp = old })
	crontabTemp = func(p string) bool { return p == path }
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

func TestSensitiveFileCrontabLinkTracksTarget(t *testing.T) {
	for _, name := range []string{"alice", "tmp.Xyz123"} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t)
			tab, target := h.path("cron.d/"+name), h.write("target", "original")
			if err := os.Symlink(target, tab); err != nil {
				t.Fatal(err)
			}
			watches, uid := h.crontabWatches(h.path("cron.d/alice"))
			h.markCrontabTemp(h.path("cron.d/tmp.Xyz123"))
			checkWatch := func() {
				t.Helper()
				id := h.id(target)
				if got := watches.snapshot(); len(got) != 1 || got[id].Dir != h.id(h.dir).Ino ||
					got[id].Owner != 0 || len(h.s.paths) != 1 || h.s.paths[id] != tab {
					t.Fatalf("want just the target watched for all writers: %v, %v", got, h.s.paths)
				}
			}
			if err := h.s.refreshPaths(nil, []string{tab}, true, false); err != nil {
				t.Fatal(err)
			}
			checkWatch()
			h.s.digests = h.s.refreshDigests(h.s.initialPaths, false)
			h.receive(h.replace("target", "different", uid, otherPID))
			checkWatch()
			h.refresh("cron.d/" + name)
			h.expect("replacement of link target", name+" CRITICAL other")
		})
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

func TestSensitiveFileCrontabMovesDuringOwnerLookup(t *testing.T) {
	t.Run("removed", func(t *testing.T) { crontabMovesDuringLookup(t, false) })
	t.Run("symlink to same inode", func(t *testing.T) { crontabMovesDuringLookup(t, true) })
}

func crontabMovesDuringLookup(t *testing.T, linked bool) {
	h := newRenameFixture(t, "cron.d/alice", "passwd")
	tab := h.path("cron.d/alice")
	watches, _ := h.crontabWatches(tab)
	id := h.id(tab)
	key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
	want := bpfprog.SensitiveFileWatchedFile{Dir: h.id(h.dir).Ino}
	lookup := crontabOwnerUID
	crontabOwnerUID = func(path string) uint32 {
		crontabOwnerUID = lookup
		if err := os.Rename(tab, h.path("passwd")); err != nil {
			t.Fatal(err)
		}
		if linked {
			if err := os.Symlink(h.path("passwd"), tab); err != nil {
				t.Fatal(err)
			}
		}
		watches.testSensitiveWatches[key] = want
		return lookup(path)
	}
	if ok, err := h.s.watch(id, tab); ok || err != nil {
		t.Fatalf("moved crontab: installed=%v, err=%v", ok, err)
	}
	if got := watches.testSensitiveWatches[key]; got != want {
		t.Fatalf("passwd watch = %+v, want %+v", got, want)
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

func TestSensitiveFileCleanupKeepsReassignedCrontabWatch(t *testing.T) {
	for _, timing := range []string{"during verification", "before queued rename"} {
		t.Run(timing, func(t *testing.T) {
			h := newRenameFixture(t, "passwd", "cron.d/alice")
			path, tab := h.path("passwd"), h.path("cron.d/alice")
			watches, uid := h.crontabWatches(tab)
			id := h.id(path)
			key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
			want := bpfprog.SensitiveFileWatchedFile{Dir: h.id(h.path("cron.d")).Ino, Owner: uint64(uid)}
			// The kernel has followed this inode to the crontab before
			// userspace finishes with its former name.
			move := func(src string) {
				if err := os.Rename(src, tab); err != nil {
					t.Fatal(err)
				}
				watches.testSensitiveWatches[key] = want
			}
			if timing == "during verification" {
				watches.afterPut = func() { move(path) }
				if ok, err := h.s.watch(id, path); ok || err != nil {
					t.Fatalf("moved file: installed=%v, err=%v", ok, err)
				}
			} else {
				saved := h.path("saved")
				if err := os.Link(path, saved); err != nil {
					t.Fatal(err)
				}
				ev := h.replace("passwd", "updated", 0, otherPID)
				move(saved)
				h.receive(ev)
			}
			if got := watches.testSensitiveWatches[key]; got != want {
				t.Fatalf("crontab watch = %+v, want %+v", got, want)
			}
		})
	}
}

func TestSensitiveFileCrontabSpoolMovesDuringStartup(t *testing.T) {
	h := newRenameFixture(t, "cron.d/alice")
	tab := h.path("cron.d/alice")
	watches, _ := h.crontabWatches(tab)
	watches.afterPut = func() {
		if err := os.Rename(h.path("cron.d"), h.path("saved")); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.s.refreshPaths(nil, []string{tab}, true, false); err != nil {
		t.Fatal(err)
	}
	if len(h.s.paths) != 0 || len(watches.testSensitiveWatches) != 0 {
		t.Fatalf("unexpected startup watches: %v, %v", watches.testSensitiveWatches, h.s.paths)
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

// The owner's next crontab can take the number that the rename of another file
// has just freed. That looks like an exchange of the two files.
func TestSensitiveFileCrontabTakesReplacedInode(t *testing.T) {
	const cron = "cron.d/alice"
	for name, twice := range map[string]bool{"old number of the other file": false, "its number after the rename": true} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, cron, "passwd")
			path, tab := h.path("passwd"), h.path(cron)
			uid := h.setNonRootOwner(tab)
			watches := h.crontabWatchesFor(tab, uid)
			keep := func(src, name string) string {
				if err := os.Link(src, h.path(name)); err != nil {
					t.Fatal(err)
				}
				return h.path(name)
			}
			move := func(src, dst string) {
				if err := os.Rename(src, dst); err != nil {
					t.Fatal(err)
				}
			}
			old, reused := h.id(path), h.id(tab)
			passwd, crontab := keep(path, "passwd.old"), keep(tab, "crontab.old")
			h.replace(cron, "owner edit", uid, otherPID) // no event
			h.write("crontab.old", "first edit")
			move(crontab, path)
			events := []SensitiveFileEvent{{PID: otherPID, Root: true, Dev: old.Dev, Ino: reused.Ino, Replaced: old.Ino}}
			free := old
			if twice {
				crontab = keep(path, "crontab.old")
				events = append(events, h.replace("passwd", "second edit", 0, otherPID))
				passwd, free = crontab, reused
			}
			h.setNonRootOwner(passwd)
			move(passwd, tab)
			value := watchValue(path, nil)
			for _, id := range []fileid{old, reused, h.id(path)} {
				watches.testSensitiveWatches[bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}] = value
			}

			h.receive(events...)
			h.write(cron, "new job")
			h.receive(SensitiveFileEvent{PID: otherPID, UID: uid, Dev: free.Dev, Ino: free.Ino, Mask: 2})
			h.flush()
			h.expect("the owner's write")
			if _, ok := watches.snapshot()[free]; ok {
				t.Error("the crontab's file still has the other file's watch")
			}
			if id := h.id(path); h.s.paths[id] != path || watches.snapshot()[id] != value {
				t.Errorf("the other file lost its watch: %v", h.s.paths)
			}
			h.refresh("passwd", cron)
			h.expect("refresh", "passwd HIGH other", "alice HIGH unknown")
		})
	}
}

// An exchange by the crontab owner reports only the system file's direction.
func TestSensitiveFileCrontabExchange(t *testing.T) {
	const cron = "cron.d/alice"
	for name, tc := range map[string]struct{ early, paired, undo bool }{
		"owner before exchange": {early: true},
		"owner after exchange":  {},
		"owner after undo":      {undo: true},
		"both before exchange":  {paired: true, early: true},
		"both after exchange":   {paired: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd", cron)
			path, tab := h.path("passwd"), h.path(cron)
			uid := uint32(os.Getuid()) + 1
			if tc.early || tc.paired {
				// Ownership alone cannot distinguish a swap from reuse.
				uid = h.setNonRootOwner(tab)
				h.setNonRootOwner(path)
				h.s.digests = h.s.refreshDigests([]string{path, tab}, false)
			}
			h.write(cron, "job")
			watches := h.crontabWatchesFor(tab, uid)
			events := h.exchangeEvents(path, tab, otherPID)
			want := "passwd HIGH other"
			if !tc.paired {
				events = events[:1]
				events[0].UID, events[0].Root = uid, false
				want = "passwd CRITICAL other"
			}
			if tc.early {
				h.receive(events...)
			}
			if err := unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, tab, unix.RENAME_EXCHANGE); err != nil {
				t.Fatal(err)
			}
			if tc.undo {
				restore := h.replace("passwd", "root:x:0:0\n", 0, panelPID)
				h.receive(events[0], restore)
			} else {
				if !tc.early {
					h.receive(events...)
				}
				id := h.id(h.write("passwd", "updated"))
				h.receive(SensitiveFileEvent{PID: panelPID, UID: uid, Dev: id.Dev, Ino: id.Ino, Mask: 2})
				h.expect("write after exchange", "passwd CRITICAL panel")
			}
			h.flush()
			if id := h.id(path); h.s.paths[id] != path || watches.snapshot()[id] != watchValue(path, nil) {
				t.Errorf("system watch after exchange: %v, %v", h.s.paths, watches.snapshot())
			}
			h.refresh("passwd", cron)
			h.expect("exchange", want)
		})
	}
}

// A hook can arrive after the file at the opposite name has changed again.
func TestSensitiveFileCrontabExchangeThenReplacement(t *testing.T) {
	const cron = "cron.d/alice"
	for _, moved := range []string{"passwd", cron} {
		t.Run(moved, func(t *testing.T) {
			h := newRenameFixture(t, "passwd", cron)
			path, tab := h.path("passwd"), h.write(cron, "job")
			watches, uid := h.crontabWatches(tab)
			swap := h.exchangeEvents(path, tab, panelPID)
			if err := unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, tab, unix.RENAME_EXCHANGE); err != nil {
				t.Fatal(err)
			}
			first := swap[1]
			want := []string{"passwd CRITICAL other"}
			if moved == cron {
				first = swap[0]
				want = []string{"passwd WARNING panel", "alice CRITICAL other"}
			}
			h.receive(first, h.replace(moved, "replacement", uid+1, otherPID))
			h.flush()
			h.refresh("passwd", cron)
			h.expect("after exchange", want...)
			if id := h.id(path); h.s.paths[id] != path || watches.snapshot()[id] != watchValue(path, nil) {
				t.Errorf("system watch after replacement: %v, %v", h.s.paths, watches.snapshot())
			}
		})
	}
}

func TestSensitiveFileCrontabExchangeNotLanded(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, uid := h.crontabWatches(tab)
	h.refreshWatches(nil, path, tab)
	ev := h.exchangeEvents(path, tab, otherPID)[0].sentFor(path)
	ev.UID, ev.Root = uid, false
	h.receive(ev)
	h.receive(SensitiveFileEvent{PID: otherPID, UID: uid + 1, Dev: ev.Dev, Ino: ev.Ino, Mask: 2})
	h.flush()
	h.expect("before the exchange", "alice CRITICAL other")
	watches.testSensitiveWatches[bpfprog.SensitiveFileFileid{Dev: ev.Dev, Ino: ev.Ino}] = watchValue(path, nil)
	h.receive(SensitiveFileEvent{PID: panelPID, UID: uid + 1, Dev: ev.Dev, Ino: ev.Ino, Mask: 2}.sentFor(path))
	h.flush()
	h.expect("watch copied before the exchange", "alice CRITICAL panel")
	h.receive(h.replace("passwd", "updated", 0, panelPID))
	h.refresh("passwd", cron)
	h.expect("after a failed exchange", "passwd WARNING panel")
	if h.s.paths[h.id(tab)] != tab {
		t.Fatalf("crontab lost its watch: %v", h.s.paths)
	}
}

// With only the crontab's hook, both kernel slots initially describe the
// crontab. The system file needs a watch for all writers after the swap.
func TestSensitiveFileCrontabExchangeWatch(t *testing.T) {
	const cron = "cron.d/alice"
	for _, timing := range []string{"before", "after"} {
		t.Run(timing, func(t *testing.T) {
			h := newRenameFixture(t, "passwd", cron)
			path, tab := h.path("passwd"), h.write(cron, "job")
			watches, uid := h.crontabWatches(tab)
			ev := h.exchangeEvents(path, tab, panelPID)[1].sentFor(tab)
			for _, ino := range []uint64{ev.Ino, ev.Replaced} {
				watches.testSensitiveWatches[bpfprog.SensitiveFileFileid{Dev: ev.Dev, Ino: ino}] = watchValue(tab, nil)
			}
			if timing == "before" {
				h.receive(ev)
			}
			if err := unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, tab, unix.RENAME_EXCHANGE); err != nil {
				t.Fatal(err)
			}
			if timing == "after" {
				h.receive(ev)
			} else {
				h.flush()
			}
			id := h.id(path)
			if watches.snapshot()[id] != watchValue(path, nil) {
				t.Fatalf("system watch: %v", watches.snapshot())
			}
			h.receive(SensitiveFileEvent{PID: otherPID, UID: uid, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(path))
			h.expect("write after exchange", "passwd CRITICAL other")
		})
	}
}

// A write can follow the swap before userspace has updated either watch.
func TestSensitiveFileQueuedWriteAfterCrontabExchange(t *testing.T) {
	const cron = "cron.d/alice"
	for _, name := range []string{"passwd", "cron.d/root"} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, name, cron)
			path, tab := h.path(name), h.path(cron)
			watches, owner := h.crontabWatches(tab)
			h.refreshWatches(nil, path, tab)
			swap := h.exchangeEvents(tab, path, panelPID)
			watches.testSensitiveWatches[bpfprog.SensitiveFileFileid{Dev: swap[0].Dev, Ino: swap[0].Ino}] = watchValue(tab, nil)
			h.exchangeNames(tab, path)
			id := h.id(h.write(name, "updated"))
			h.receive(swap[0].sentFor(tab))
			if filepath.Dir(tab) == filepath.Dir(path) {
				h.receive(swap[1].sentFor(tab))
			}
			h.receive(SensitiveFileEvent{PID: otherPID, UID: owner + 1, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(tab))
			h.flush()
			h.expect("write after exchange", filepath.Base(path)+" CRITICAL other")
		})
	}
}

// Both hooks in the spool can carry the first watch even when the
// refresh has already seen the exchange.
func TestSensitiveFileQueuedCrontabExchangeAcrossRefresh(t *testing.T) {
	for _, moved := range []bool{false, true} {
		suffix := ""
		if moved {
			suffix = " then replacement"
		}
		t.Run("before both hooks"+suffix, func(t *testing.T) { queuedCrontabExchange(t, false, moved) })
		t.Run("between hooks"+suffix, func(t *testing.T) { queuedCrontabExchange(t, true, moved) })
	}
}

func queuedCrontabExchange(t *testing.T, split, moved bool) {
	const cron, system = "cron.d/alice", "cron.d/root"
	h := newRenameFixture(t, cron, system)
	tab, path := h.write(cron, "job"), h.path(system)
	watches, owner := h.crontabWatches(tab)
	h.s.digests = h.s.refreshDigests([]string{tab, path}, false)
	swap := h.exchangeEvents(tab, path, otherPID)
	for i := range swap {
		swap[i] = swap[i].sentFor(tab)
		swap[i].UID, swap[i].Root = owner+1, false
	}
	h.exchangeNames(tab, path)
	alice := "alice HIGH unknown"
	if split {
		h.receive(swap[0])
		swap = swap[1:]
		alice = "alice CRITICAL other"
	}
	h.refreshWatches(watches.snapshot(), tab, path)
	h.expect("refresh", alice, "root HIGH unknown")
	if moved {
		swap = append(swap, h.replace(system, "root:x:0:0\n", 0, panelPID).sentFor(path))
	}
	h.receive(swap...)
	h.flush()
	h.refresh(cron, system)
	if split {
		h.expect("queued exchange", "root CRITICAL other")
	} else {
		h.expect("queued exchange", "alice CRITICAL other", "root CRITICAL other")
	}
}

func TestSensitiveFileEarlyRenameFromCrontabAfterRefresh(t *testing.T) {
	const cron, system = "cron.d/alice", "cron.d/root"
	h := newRenameFixture(t, cron, system)
	tab, path := h.path(cron), h.path(system)
	_, owner := h.crontabWatches(tab)
	h.keepNumber(path, "old")
	h.reuseNumber(tab, path, panelPID)
	h.write(cron, "root:x:0:0\n")
	h.refreshWatches(nil, path, tab)
	h.expect("refresh")
	ev := h.exchangeEvents(path, tab, otherPID)[0].sentFor(path)
	ev.UID, ev.Root = owner+1, false
	h.write(cron, "job")
	h.receive(ev)
	h.reuseNumber(tab, path, otherPID)
	h.refresh(system)
	h.expect("rename", "root CRITICAL other")
}

// Across directories the first hook copies the target directory to both
// slots. The reverse hook then sees a different directory and sends nothing.
func TestSensitiveFileExchangeAcrossDirectories(t *testing.T) {
	const job = "cron.d/job"
	for _, name := range []string{"passwd", job} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd", job)
			a, b := h.path("passwd"), h.path(job)
			watches, _ := h.crontabWatches(h.path("cron.d/alice"))
			h.refreshWatches(nil, a, b)
			swap := h.exchangeEvents(a, b, panelPID)[0].sentFor(a)
			watches.testSensitiveWatches[bpfprog.SensitiveFileFileid{Dev: swap.Dev, Ino: swap.Ino}] = watchValue(a, nil)
			h.receive(swap)
			if err := unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE); err != nil {
				t.Fatal(err)
			}
			if name == job {
				h.flush()
			}
			id := h.id(h.path(name))
			watch := watches.snapshot()[id]
			h.receive(SensitiveFileEvent{PID: otherPID, UID: 1002, Dev: id.Dev, Ino: id.Ino, Mask: 2, Dir: watch.Dir, Owner: watch.Owner})
			h.flush()
			h.expect("write after exchange", filepath.Base(name)+" CRITICAL other")
			if watch != watchValue(h.path(name), nil) {
				t.Fatalf("wrong watch after exchange: %+v", watch)
			}
		})
	}
}

// The system file returns to its original number. A crontab uses either
// that number before the replacements or an intermediate number afterwards.
func TestSensitiveFileQueuedRenamesBackToReusedNumber(t *testing.T) {
	for _, timing := range []string{"original number", "intermediate number", "intermediate write", "owner edit"} {
		t.Run(timing, func(t *testing.T) { queuedRenamesBackToReusedNumber(t, timing) })
	}
}

func queuedRenamesBackToReusedNumber(t *testing.T, timing string) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	if err := os.Rename(tab, path); err != nil {
		t.Fatal(err)
	}
	h.write(cron, "root:x:0:0\n")
	h.refreshWatches(nil, path, tab)
	h.expect("initial refresh")
	var events []SensitiveFileEvent
	if timing == "intermediate write" {
		h.keepNumber(path, "earlier")
		events = append(events, h.replace("passwd", "root:x:0:0\n", 0, panelPID).sentFor(path))
	}
	id := h.id(path)
	saved := h.keepNumber(path, "saved")
	first := h.replace("passwd", "first", owner, otherPID).sentFor(path)
	if timing != "original number" {
		h.keepNumber(path, "held")
	}
	second := h.replace("passwd", "second", 0, panelPID).sentFor(path)
	last := h.reuseNumber(saved, path, panelPID)
	if timing != "original number" {
		h.reuseNumber(h.write("held", "root:x:0:0\n"), tab, panelPID)
		h.refreshWatches(watches.snapshot(), path, tab)
		h.expect("refresh")
	}
	if timing == "owner edit" {
		// The owner hook has removed the watch before the rename lands.
		delete(watches.testSensitiveWatches, bpfprog.SensitiveFileFileid{Dev: first.Dev, Ino: first.Ino})
	}
	h.receive(append(events, first)...)
	if timing == "intermediate write" {
		h.receive(SensitiveFileEvent{PID: panelPID, UID: owner, Dev: id.Dev, Ino: first.Ino, Mask: 2}.sentFor(path))
		h.flush()
		h.expect("intermediate write", "passwd CRITICAL panel")
	}
	h.receive(second, last)
	h.flush()
	h.refresh("passwd", cron)
	h.expect("replacements", "passwd CRITICAL other")
	if len(h.s.paths) != 2 || h.s.paths[id] != path || h.s.paths[h.id(tab)] != tab {
		t.Fatalf("wrong watches after replacements: %v", h.s.paths)
	}
}

// Two renames of passwd wait in the queue across a refresh. By then its first
// number belongs to the crontab, which moves on once more.
func TestSensitiveFileQueuedRenamesOfReusedInode(t *testing.T) {
	for _, timing := range []string{"before snapshot", "during refresh", "both watches retired"} {
		t.Run(timing, func(t *testing.T) { queuedRenamesOfReusedInode(t, timing) })
	}
}

func queuedRenamesOfReusedInode(t *testing.T, timing string) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	uid := h.setNonRootOwner(tab)
	h.s.digests = h.s.refreshDigests([]string{path, tab}, false)
	watches := h.crontabWatchesFor(tab, uid)
	h.refreshWatches(watches.snapshot(), path, tab)
	before := watches.snapshot()
	first := h.id(path)
	freed := h.path("freed")
	if err := os.Link(path, freed); err != nil {
		t.Fatal(err)
	}
	var events []SensitiveFileEvent
	for _, content := range []string{"changed", "root:x:0:0\n"} {
		ev := h.replace("passwd", content, 1002, otherPID)
		watches.testSensitiveWatches[bpfprog.SensitiveFileFileid{Dev: ev.Dev, Ino: ev.Ino}] = watchValue(path, nil)
		events = append(events, ev.sentFor(path))
	}
	h.setNonRootOwner(freed)
	if err := os.Rename(freed, tab); err != nil {
		t.Fatal(err)
	}
	if timing != "during refresh" {
		before = watches.snapshot()
	}
	h.refreshWatches(before, path, tab)
	if h.s.paths[first] != tab {
		t.Fatalf("the crontab does not have the first number: %v", h.s.paths)
	}
	if timing == "both watches retired" {
		delete(watches.testSensitiveWatches, bpfprog.SensitiveFileFileid{Dev: first.Dev, Ino: first.Ino})
	}
	h.replace(cron, "owner edit", uid, otherPID) // no event
	h.receive(events...)
	h.flush()
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("undone change", "passwd CRITICAL other", "alice HIGH unknown")
	if id := h.id(path); h.s.paths[id] != path {
		t.Errorf("passwd lost its watch: %v", h.s.paths)
	}
}

func TestSensitiveFileCrontabRenameAfterReuse(t *testing.T) {
	const cron = "cron.d/alice"
	for _, timing := range []string{"before watch", "before landing", "after landing", "after another rename", "after owner edit", "queued together"} {
		t.Run(timing, func(t *testing.T) {
			h := newRenameFixture(t, "passwd", cron)
			path, tab := h.path("passwd"), h.path(cron)
			watches, owner := h.crontabWatches(tab)
			// Keep both numbers across the refresh. The kernel last saw
			// each of them on a version of passwd.
			old, next := h.id(path), h.id(tab)
			previous := watchValue(path, nil)
			if err := os.Rename(tab, tab+".new"); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, tab); err != nil {
				t.Fatal(err)
			}
			h.write("passwd", "root:x:0:0\n")
			h.refreshWatches(sensitiveWatchset{old: previous, next: previous}, path, tab)
			h.expect("initial refresh")
			h.write(cron+".new", "new job")
			ev := SensitiveFileEvent{PID: otherPID, Root: true, Dev: old.Dev, Ino: next.Ino, Replaced: old.Ino}.sentFor(tab)
			want := []string{"alice HIGH other"}
			if timing == "after landing" || timing == "after another rename" {
				ev.UID, ev.Root = owner+1, false
				want = []string{"alice CRITICAL other"}
			}
			if timing == "before watch" {
				h.receive(ev)
			}
			key := bpfprog.SensitiveFileFileid{Dev: next.Dev, Ino: next.Ino}
			watches.testSensitiveWatches[key] = watchValue(tab, nil)
			if timing == "before landing" {
				h.receive(ev)
			}
			if err := os.Link(tab, h.path("saved")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tab+".new", tab); err != nil {
				t.Fatal(err)
			}
			switch timing {
			case "after landing":
				h.receive(ev)
			case "after another rename":
				h.receive(ev, h.replace(cron, "root:x:0:0\n", 0, panelPID))
			case "after owner edit":
				delete(watches.testSensitiveWatches, key)
				h.replace(cron, "root:x:0:0\n", owner, otherPID)
				h.receive(ev)
				h.refreshWatches(watches.snapshot(), path, tab)
			case "queued together":
				first := ev.sentFor(path)
				first.UID, first.Root, first.PID = owner+1, false, panelPID
				last := first
				last.Replaced, last.Ino = first.Ino, h.id(path).Ino
				h.receive(first)
				h.flush()
				h.receive(last, ev)
				want = append(want, "passwd CRITICAL panel")
			}
			h.flush()
			h.refresh("passwd", cron)
			h.expect("replacement", want...)
			if got := watches.snapshot(); len(got) != 2 || got[h.id(tab)] != watchValue(tab, nil) || got[h.id(path)] != watchValue(path, nil) ||
				len(h.s.paths) != 2 || h.s.paths[h.id(tab)] != tab || h.s.paths[h.id(path)] != path {
				t.Fatalf("wrong watches after rename: %v, %v", got, h.s.paths)
			}
		})
	}
}

// Each file takes a number the other has released. Settling the crontab
// must leave the next system file rename with its original name.
func TestSensitiveFileInterleavedQueuedRenames(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	h.refreshWatches(nil, path, tab)
	old, job := h.keepNumber(path, "old"), h.keepNumber(tab, "job")
	first := h.replace(cron, "temporary", 0, ownPID).sentFor(tab)
	middle := h.reuseNumber(job, path, panelPID)
	h.keepNumber(tab, "temporary")
	restore := h.reuseNumber(old, tab, ownPID)
	last := h.replace("passwd", "root:x:0:0\n", owner, otherPID).sentFor(path)
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("refresh")
	h.receive(first, middle, restore, last)
	h.flush()
	h.refresh("passwd", cron)
	h.expect("queued renames", "passwd CRITICAL other")
}

// Two chains of replacements can leave the files with each other's
// original numbers, without an exchange.
func TestSensitiveFileOverlappingReplacementsInSpool(t *testing.T) {
	const cron, system = "cron.d/alice", "cron.d/root"
	h := newRenameFixture(t, system, cron)
	path, tab := h.path(system), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	old := h.keepNumber(path, "old")
	first := h.replace(system, "root:x:0:0\n", 0, panelPID).sentFor(path)
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("refresh")
	saved, job := h.keepNumber(path, "saved"), h.keepNumber(tab, "job")
	middle := h.replace(system, "changed", 0, panelPID).sentFor(path)
	save := h.reuseNumber(saved, tab, ownPID)
	restore := h.reuseNumber(old, tab, ownPID)
	last := h.reuseNumber(job, path, otherPID)
	last.UID, last.Root = owner, false
	h.receive(first, middle, save, restore)
	h.flush()
	h.receive(last)
	h.refresh(system, cron)
	h.expect("queued renames", "root CRITICAL other")
}

// An owner's next edit can free the replacement before the refresh.
// The system file then takes that number after the refresh.
func TestSensitiveFileQueuedRenameAcrossOwnerEdit(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, "passwd", cron)
	path, tab := h.path("passwd"), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	h.refreshWatches(nil, path, tab)
	h.keepNumber(tab, "old")
	first := h.replace(cron, "temporary", 0, panelPID).sentFor(tab)
	held := h.keepNumber(tab, "held")
	h.replace(cron, "root:x:0:0\n", owner, otherPID) // no event
	job := h.id(tab)
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("refresh")
	next := h.reuseNumber(held, path, panelPID)
	h.receive(first, next)
	h.receive(SensitiveFileEvent{PID: panelPID, UID: owner + 1, Dev: job.Dev, Ino: job.Ino, Mask: 2}.sentFor(tab))
	h.receive(SensitiveFileEvent{PID: otherPID, UID: owner, Dev: next.Dev, Ino: next.Ino, Mask: 2}.sentFor(path))
	h.flush()
	h.expect("writes", "alice CRITICAL panel", "passwd CRITICAL other")
}

// The refresh can find a system file on the number of an intermediate
// crontab. The two queued renames belong to the previous inventory.
func TestSensitiveFileQueuedCrontabRenamesKeepNewSystemWatch(t *testing.T) {
	t.Run("in place", func(t *testing.T) { queuedCrontabRenames(t, false) })
	t.Run("replaced", func(t *testing.T) { queuedCrontabRenames(t, true) })
}

func queuedCrontabRenames(t *testing.T, moved bool) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron, "passwd")
	path, tab := h.path("passwd"), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	h.refreshWatches(nil, path, tab)
	h.keepNumber(tab, "old")
	first := h.replace(cron, "root:x:0:0\n", owner+1, otherPID).sentFor(tab)
	held := h.keepNumber(tab, "held")
	last := h.replace(cron, "root:x:0:0\n", 0, panelPID).sentFor(tab)
	h.reuseNumber(held, path, panelPID)
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("refresh")
	id := h.id(h.write("passwd", "updated"))
	var replacement SensitiveFileEvent
	if moved {
		replacement = h.replace("passwd", "updated again", 0, panelPID).sentFor(path)
	}
	h.receive(first, last)
	if h.s.paths[id] != path || watches.snapshot()[id] != watchValue(path, nil) {
		t.Fatalf("wrong system watch: %v, %v", h.s.paths, watches.snapshot())
	}
	h.receive(SensitiveFileEvent{PID: otherPID, UID: owner, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(path))
	if moved {
		h.receive(replacement)
	}
	h.flush()
	h.expect("write after refresh", "passwd CRITICAL other")
	if moved {
		h.refresh("passwd", cron)
		h.expect("replacements", "alice CRITICAL other", "passwd WARNING panel")
	}
}

func TestSensitiveFileQueuedWriteBeforeCrontabReuse(t *testing.T) {
	for _, name := range []string{"passwd", "cron.d/root"} {
		t.Run(name, func(t *testing.T) { queuedWriteBeforeCrontabReuse(t, name) })
	}
}

func queuedWriteBeforeCrontabReuse(t *testing.T, name string) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, name, cron)
	path, tab := h.path(name), h.path(cron)
	watches, owner := h.crontabWatches(tab)
	h.refreshWatches(nil, path, tab)
	id := h.id(h.write(name, "changed"))
	write := SensitiveFileEvent{PID: otherPID, UID: owner, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(path)
	h.write(name, "root:x:0:0\n")
	if err := os.Rename(path, tab); err != nil {
		t.Fatal(err)
	}
	h.write(name, "root:x:0:0\n")
	h.refreshWatches(watches.snapshot(), path, tab)
	h.expect("refresh")
	h.receive(write)
	h.flush()
	h.expect("queued write", filepath.Base(path)+" CRITICAL other")
	write.UID++
	h.receive(write.sentFor(tab))
	h.flush()
	h.expect("current write", "alice CRITICAL other")
}

func TestSensitiveFileQueuedWriteToSharedCrontab(t *testing.T) {
	for _, change := range []string{"replacement", "other link removed", "refreshed"} {
		t.Run(change, func(t *testing.T) { queuedWriteToSharedCrontab(t, change) })
	}
}

func queuedWriteToSharedCrontab(t *testing.T, change string) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	tab := h.path(cron)
	watches, owner := h.crontabWatches(tab)
	if err := os.Link(tab, h.path("shared")); err != nil {
		t.Fatal(err)
	}
	h.refreshWatches(nil, tab)
	id := h.id(tab)
	if watch, ok := watches.snapshot()[id]; !ok || watch.Owner != 0 {
		t.Fatalf("expected a shared watch, got %v", watches.snapshot())
	}
	if change == "replacement" {
		h.replace(cron, "root:x:0:0\n", owner, otherPID)
	} else if err := os.Remove(h.path("shared")); err != nil {
		t.Fatal(err)
	}
	if change == "refreshed" {
		h.refreshWatches(watches.snapshot(), tab)
	}
	h.receive(SensitiveFileEvent{PID: otherPID, UID: owner, Dev: id.Dev, Ino: id.Ino, Mask: 2, Dir: h.id(filepath.Dir(tab)).Ino})
	h.flush()
	h.expect("write on shared inode", "alice CRITICAL other")
}

// The kernel can still have the watch of another file on the number that the
// owner's next crontab takes. It reports the owner's write then.
func TestSensitiveFileIgnoresQueuedOwnerWrite(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	uid := h.setNonRootOwner(h.path(cron))
	watches := h.crontabWatchesFor(h.path(cron), uid)
	id := h.id(h.path(cron))
	watches.testSensitiveWatches[bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}] = watchValue(h.path("passwd"), nil)
	write := SensitiveFileEvent{PID: otherPID, UID: uid, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(h.path("passwd"))
	h.receive(write)
	h.flush()
	h.expect("the owner's write")
	write.UID++
	h.receive(write)
	h.flush()
	h.expect("another user's write", "alice CRITICAL other")
	write.UID = 0
	h.receive(write)
	h.flush()
	h.expect("root's write", "alice HIGH other")
}

// An event stays with its file when nothing is left to compare it with.
func TestSensitiveFileEventOfRemovedDirectory(t *testing.T) {
	h := newRenameFixture(t, "cron.d/job")
	path := h.path("cron.d/job")
	id := h.id(path)
	write := SensitiveFileEvent{PID: otherPID, UID: 1002, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(path)
	if err := os.RemoveAll(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if got := h.s.eventPath(write); got != path {
		t.Fatalf("event path %q, want %q", got, path)
	}
}

func TestSensitiveFileQueuedEventsOfRetargetedLink(t *testing.T) {
	for _, reused := range []bool{false, true} {
		t.Run(map[bool]string{false: "retired", true: "reused"}[reused], func(t *testing.T) {
			queuedEventsOfRetargetedLink(t, reused)
		})
	}
}

func queuedEventsOfRetargetedLink(t *testing.T, reused bool) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	link, target := h.path("passwd"), h.write("cron.d/target", "root:x:0:0\n")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	tab := h.path(cron)
	watches, owner := h.crontabWatches(tab)
	if err := h.s.refreshPaths(nil, []string{link, tab}, true, false); err != nil {
		t.Fatal(err)
	}
	h.s.digests = h.s.refreshDigests(h.s.initialPaths, false)
	if err := os.Symlink(h.write("other", "root:x:0:0\n"), link+".new"); err != nil {
		t.Fatal(err)
	}
	if reused {
		if err := os.Link(target, h.path("saved")); err != nil {
			t.Fatal(err)
		}
	}
	id := h.id(target)
	write := SensitiveFileEvent{PID: panelPID, UID: owner, Dev: id.Dev, Ino: id.Ino, Mask: 2}.sentFor(target)
	rename := h.replace("cron.d/target", "changed", owner, otherPID).sentFor(target)
	if reused {
		if err := os.Rename(h.path("saved"), tab); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(link+".new", link); err != nil {
		t.Fatal(err)
	}
	h.refreshWatches(watches.snapshot(), link, tab)
	h.expect("link change", "passwd HIGH unknown")
	h.receive(write, rename)
	h.flush()
	h.refreshWatches(watches.snapshot(), link, tab)
	h.expect("queued events", "passwd CRITICAL panel", "passwd CRITICAL other")
	if len(h.s.paths) != 2 || h.s.paths[h.id(link)] != link || h.s.paths[h.id(tab)] != tab {
		t.Fatalf("wrong watches after retargeting: %v", h.s.paths)
	}
}

func TestSensitiveFileRenameOfSharedCrontab(t *testing.T) {
	const cron = "cron.d/alice"
	h := newRenameFixture(t, cron)
	tab := h.path(cron)
	watches, owner := h.crontabWatches(tab)
	if err := os.Link(tab, h.path("shared")); err != nil {
		t.Fatal(err)
	}
	h.refreshWatches(nil, tab)
	watch := watches.snapshot()[h.id(tab)]
	ev := h.replace(cron, "new job", owner, otherPID)
	ev.Dir, ev.Owner = watch.Dir, watch.Owner
	h.receive(ev)
	h.refresh(cron)
	h.expect("shared crontab", "alice CRITICAL other")
}

// A look at the moment of a replacement finds the old file without a name.
// That is no hard link, and the watch must still belong to the owner.
func TestSensitiveFileCrontabOwnerDuringReplacement(t *testing.T) {
	h := newRenameFixture(t, "cron.d/alice")
	path := h.path("cron.d/alice")
	_, uid := h.crontabWatches(path)
	for links, want := range map[uint64]uint64{0: uint64(uid), 1: uint64(uid), 2: 0} {
		st := syscall.Stat_t{Mode: syscall.S_IFREG | 0o600}
		if links != 0 {
			st.Nlink++
		}
		if links > 1 {
			st.Nlink++
		}
		if got := watchValue(path, &st).Owner; got != want {
			t.Errorf("%d links: owner %d, want %d", links, got, want)
		}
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
	h := newRenameFixture(t, "cron.d/alice", "cron.d/tmp.Xyz123")
	temp := h.path("cron.d/tmp.Xyz123")
	h.markCrontabTemp(temp)
	hooked, present, complete := regularTargets([]string{h.path("cron.d/alice"), temp})
	if len(hooked) != 1 || hooked[h.id(h.path("cron.d/alice"))] == "" || len(present) != 2 || !complete {
		t.Fatalf("hooked %v, present %v, complete %v", hooked, present, complete)
	}
}

func TestSensitiveFileCrontabTempStillCompared(t *testing.T) {
	const cron, temp = "cron.d/alice", "cron.d/tmp.Xyz123"
	h := newRenameFixture(t, cron, temp)
	tab, file := h.path(cron), h.path(temp)
	watches, uid := h.crontabWatches(tab)
	h.markCrontabTemp(file)

	// A previous inventory may have known the name as a login. Even a
	// partial refresh must respect the current classification.
	for _, complete := range []bool{false, true} {
		h.write(temp, "updated")
		if err := h.s.refreshPaths(watches.snapshot(), []string{tab, file}, complete, true); err != nil {
			t.Fatal(err)
		}
		if len(h.s.paths) != 1 || h.s.paths[h.id(tab)] != tab ||
			len(watches.testSensitiveWatches) != 1 || watches.snapshot()[h.id(tab)].Owner != uint64(uid) {
			t.Fatalf("complete=%v: watches %v, paths %v", complete, watches.testSensitiveWatches, h.s.paths)
		}
		if h.s.digests[file].ContentDigest == "" {
			t.Fatal("temporary file missing from the refresh")
		}
		if complete {
			h.expect("unchanged")
		} else {
			h.expect("changed", "tmp.Xyz123 HIGH unknown")
		}
	}

	// The owner's rename deletes the watch. A later replacement has no
	// event either, so the refresh must compare and watch the final file.
	old := h.id(tab)
	delete(watches.testSensitiveWatches, bpfprog.SensitiveFileFileid{Dev: old.Dev, Ino: old.Ino})
	if err := os.Rename(file, tab); err != nil {
		t.Fatal(err)
	}
	h.replace(cron, "later edit", uid+1, otherPID)
	if err := h.s.refreshPaths(watches.snapshot(), []string{tab}, true, true); err != nil {
		t.Fatal(err)
	}
	h.expect("after installation", "alice HIGH unknown")
	id := h.id(tab)
	if len(h.s.paths) != 1 || h.s.paths[id] != tab || len(watches.testSensitiveWatches) != 1 || watches.snapshot()[id].Owner != uint64(uid) {
		t.Fatalf("final crontab watch: %v, %v", h.s.paths, watches.snapshot())
	}
	h.refresh(cron)
	h.expect("final edit already reported")
}

func TestSensitiveFileCrontabSharesWatchedInode(t *testing.T) {
	for _, name := range []string{"alice", "tmp.Xyz123"} {
		t.Run(name, func(t *testing.T) { sharedCrontabInode(t, name) })
	}
}

func sharedCrontabInode(t *testing.T, name string) {
	h := newRenameFixture(t, "passwd")
	tab, path := h.path("cron.d/"+name), h.path("passwd")
	if err := os.Link(path, tab); err != nil {
		t.Fatal(err)
	}
	watches, uid := h.crontabWatches(h.path("cron.d/alice"))
	h.markCrontabTemp(h.path("cron.d/tmp.Xyz123"))
	id := h.id(path)
	if ok, err := h.s.watch(id, tab); err != nil || !ok || len(watches.testSensitiveWatches) != 1 || watches.snapshot()[id].Owner != 0 {
		t.Fatalf("shared inode should report all writers: installed=%v, err=%v, watches=%v", ok, err, watches.snapshot())
	}
	for _, paths := range [][]string{{path, tab}, {tab, path}} {
		if err := h.s.refreshPaths(watches.snapshot(), paths, true, false); err != nil {
			t.Fatal(err)
		}
		if w, ok := watches.snapshot()[id]; !ok || w.Owner != 0 || w.Dir != h.id(h.dir).Ino || h.s.paths[id] != path {
			t.Fatalf("shared inode lost its system file watch: %+v, %v", w, h.s.paths)
		}
	}
	if next, _ := h.s.watchTargets([]string{tab}, false); next[id] != path {
		t.Fatalf("partial inventory displaced the system file: %v", next)
	}
	h.write("passwd", "updated")
	h.receive(SensitiveFileEvent{PID: otherPID, UID: uid, Dev: id.Dev, Ino: id.Ino, Mask: 2})
	h.expect("write to shared file", "passwd CRITICAL other")
}

func TestSensitiveFileQueuedRenameDoesNotRearmCrontabTemp(t *testing.T) {
	const temp = "cron.d/tmp.Xyz123"
	h := newRenameFixture(t, temp)
	file := h.path(temp)
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	ev := h.replace(temp, "updated", 0, otherPID)
	h.markCrontabTemp(file)
	if err := h.s.refreshPaths(watches.snapshot(), []string{file}, true, true); err != nil {
		t.Fatal(err)
	}
	h.expect("refresh", "tmp.Xyz123 HIGH unknown")
	h.receive(ev)
	if len(watches.testSensitiveWatches) != 0 || len(h.s.paths) != 0 {
		t.Fatalf("queued event brought back temporary watch: %v, %v", watches.testSensitiveWatches, h.s.paths)
	}
}

func TestSensitiveFileRechecksCrontabTempBeforeInstall(t *testing.T) {
	h := newRenameFixture(t, "cron.d/tmp.Xyz123")
	file := h.path("cron.d/tmp.Xyz123")
	watches, _ := h.crontabWatches(h.path("cron.d/alice"))
	h.markCrontabTemp(file)
	if ok, err := h.s.watch(h.id(file), file); ok || err != nil || len(watches.testSensitiveWatches) != 0 {
		t.Fatalf("temporary watch: installed=%v, err=%v, map=%v", ok, err, watches.testSensitiveWatches)
	}
}
