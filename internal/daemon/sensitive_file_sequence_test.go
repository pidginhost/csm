//go:build linux && bpf

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	bpfprog "github.com/pidginhost/csm/internal/daemon/sensitive_file_bpfprog"
)

func TestSensitiveFileRenameAfterDeliveredWrite(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		want    []string
	}{
		"same as write":     {"written", nil},
		"restores baseline": {"root:x:0:0\n", []string{"passwd CRITICAL other"}},
		"new version":       {"another", []string{"passwd CRITICAL other"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, "passwd")
			id := h.id(h.write("passwd", "written"))
			h.receive(SensitiveFileEvent{PID: panelPID, Dev: id.Dev, Ino: id.Ino, Mask: 2})
			h.expect("live", "passwd WARNING panel")
			h.receive(h.replace("passwd", tc.content, 1001, otherPID))
			h.flush()
			h.expect("before refresh")
			h.refresh("passwd")
			h.expect("refresh", tc.want...)
			h.refresh("passwd")
			h.expect("next refresh")
		})
	}
}

func TestSensitiveFileRenameBeforeShutdown(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	h.receive(h.replace("passwd", "first", 0, panelPID))
	h.receive(h.replace("group", "second", 1001, otherPID))
	if err := os.Remove(h.path("group")); err != nil {
		t.Fatal(err)
	}
	h.s.finishWrites(h.writes)
	h.expect("shutdown", "passwd WARNING panel", "group CRITICAL other")
}

func TestSensitiveFileRenameKeepsStrongestVersion(t *testing.T) {
	const path = "cron.d/job"
	const job = "30 4 * * * root /usr/bin/true\n"
	for name, tc := range map[string]struct {
		first string
		pid   uint32
		late  bool
		want  string
	}{
		"changed command": {"30 4 * * * root /usr/bin/false\n", otherPID, false, "job HIGH other"},
		"unread command":  {"unseen", panelPID, true, "job HIGH panel"},
		"only times":      {"45 5 * * * root /usr/bin/true\n", otherPID, false, "job WARNING other"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRenameFixture(t, path)
			h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{h.write(path, job)})
			first := h.replace(path, tc.first, 0, tc.pid)
			if !tc.late {
				h.receive(first)
			}
			last := h.replace(path, "11 5 * * * root /usr/bin/true\n", 0, panelPID)
			if tc.late {
				h.receive(first)
			}
			h.receive(last)
			h.refresh(path)
			h.expect("refresh", tc.want)
		})
	}
}

func TestSensitiveFileRenameDoesNotBorrowProof(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	h.receive(h.replace("passwd", "first", 0, panelPID))
	h.receive(h.replace("passwd", "first", 0, ownPID))
	h.refresh("passwd")
	h.expect("unverified replacement", "passwd HIGH unknown")
}

func TestSensitiveFileRenameMetadataIsNotScheduledContent(t *testing.T) {
	h := newRenameFixture(t, "cron.d/job")
	path := h.path("cron.d/job")
	ev := h.replace("cron.d/job", "changed", 0, otherPID)
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	h.receive(ev)
	h.receive(h.replace("cron.d/job", "root:x:0:0\n", 0, panelPID))
	r := h.s.renames[path]
	if found := h.s.otherRenames(h.s.digests, nil, nil); len(found) != 1 || r.describes(h.s.digests[path], h.s.digests[path]) != "" {
		t.Fatal("a content scan could cover an intervening mode change")
	}
}

func TestSensitiveFileRenameScanCannotCoverDifferentWriter(t *testing.T) {
	h := newRenameFixture(t, "cron.d/job")
	path := h.path("cron.d/job")
	h.receive(h.replace("cron.d/job", "first", 0, otherPID))
	first := h.s.renames[path].snapshot
	h.receive(h.replace("cron.d/job", "second", 0, panelPID))
	cur, contents := checks.NextSensitiveDigests(nil, []string{path})
	f := h.s.attribute(alert.Finding{FilePath: path, Severity: alert.High}, cur[path], contents)
	if digest := h.s.renames[path].describes(h.s.digests[path], cur[path]); digest != first.ContentDigest || f.Severity != alert.High || !strings.Contains(f.Details, "PID: 1073741825,") {
		t.Fatalf("finding for the first writer describes the wrong version: %q, %s", digest, f.Details)
	}
}

func TestSensitiveFileRenameIncompleteLiveReference(t *testing.T) {
	h := newRenameFixture(t, "crontab")
	id := h.id(h.write("crontab", "live"))
	h.receive(SensitiveFileEvent{PID: otherPID, Dev: id.Dev, Ino: id.Ino, Mask: 2})
	h.flush()
	h.expect("write", "crontab HIGH other")
	h.s.incomplete = true
	h.refresh()
	h.s.incomplete = false
	h.refresh("crontab")
	h.expect("complete inventory")
}

func TestSensitiveFileRenameExchangePreservesBothPaths(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	a, b := h.path("passwd"), h.write("group", "different")
	h.s.digests, _ = checks.NextSensitiveDigests(nil, []string{a, b})
	x, y := h.id(a), h.id(b)
	for _, pair := range [][2]string{{a, a + ".tmp"}, {b, a}, {a + ".tmp", b}} {
		if err := os.Rename(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	h.receive(SensitiveFileEvent{UID: 1001, PID: otherPID, Dev: x.Dev, Ino: x.Ino, Replaced: y.Ino},
		SensitiveFileEvent{UID: 1001, PID: otherPID, Dev: y.Dev, Ino: y.Ino, Replaced: x.Ino})
	if h.s.paths[x] != b || h.s.paths[y] != a {
		t.Fatalf("wrong paths after exchange: %v", h.s.paths)
	}
	h.refresh("passwd", "group")
	h.expect("exchange", "passwd CRITICAL other", "group CRITICAL other")
}

func TestSensitiveFileRenameIgnoresUnchangedVersions(t *testing.T) {
	h := newRenameFixture(t, "group")
	h.receive(h.replace("group", "root:x:0:0\n", 0, otherPID))
	h.receive(h.replace("group", "changed", 0, panelPID))
	h.refresh("group")
	h.expect("only the panel changed the file", "group WARNING panel")
}

func TestSensitiveFileRenameRetiresOldInodes(t *testing.T) {
	h := newRenameFixture(t, "cron.d/alice")
	old := ownCrontab
	t.Cleanup(func() { ownCrontab = old })
	ownCrontab = func(string, uint32) bool { return true }
	first := h.replace("cron.d/alice", "one", 1001, otherPID)
	second := h.replace("cron.d/alice", "two", 1001, otherPID)
	h.receive(first, second)
	if len(h.s.paths) != 1 || h.s.paths[h.id(h.path("cron.d/alice"))] != h.path("cron.d/alice") || len(h.s.replaced) != 0 {
		t.Fatalf("retained obsolete watch entries: %v, %v", h.s.paths, h.s.replaced)
	}
}

func TestSensitiveFileRenameReadFailureDoesNotLowerEarlierVersion(t *testing.T) {
	h := newRenameFixture(t, "crontab")
	ev := h.replace("crontab", "oversized", 0, panelPID)
	if err := os.Truncate(h.path("crontab"), 17<<20); err != nil {
		t.Fatal(err)
	}
	h.receive(ev)
	h.receive(h.replace("crontab", "@daily root /bin/true\n", 0, panelPID))
	r := h.s.renames[h.path("crontab")]
	cur, contents := checks.NextSensitiveDigests(nil, []string{h.path("crontab")})
	f := h.s.attribute(alert.Finding{FilePath: h.path("crontab"), Severity: alert.High}, cur[h.path("crontab")], contents)
	if f.Severity != alert.High || r.describes(h.s.digests[f.FilePath], cur[f.FilePath]) != "" {
		t.Fatal("an unread version was explained by a later digest")
	}
}

func TestSensitiveFileRenameQueuePressureAtShutdown(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	s, alerts := sharedFileMonitor(t, 1)
	h.s.store, h.s.alertCh = s.store, alerts
	alerts <- alert.Finding{}
	h.receive(h.replace("passwd", "user", 0, otherPID))
	h.s.finishWrites(h.writes)
	parked, err := s.store.TakePendingFindings()
	if err != nil || len(parked) != 1 || !strings.Contains(parked[0].Details, "PID: 1073741825,") {
		t.Fatalf("missing parked rename: %v, %v", parked, err)
	}
}

func TestSensitiveFileRenameIncompleteInventory(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	loop := h.path("loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	next, present := h.s.watchTargets([]string{loop + "/missing"}, true)
	if !h.s.incomplete || len(present) != 0 || next[h.id(h.path("passwd"))] != h.path("passwd") {
		t.Fatalf("failed lookup retired the old watch: %v %v", next, present)
	}
}

func TestSensitiveFileRenameOverUnwatchedExchange(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	rename := h.replace("passwd", "changed", 0, panelPID)
	reverse := rename
	reverse.Ino, reverse.Replaced = rename.Replaced, rename.Ino
	h.receive(rename, reverse)
	h.refresh("passwd")
	h.expect("exchange", "passwd WARNING panel")
}

func TestSensitiveFileRenameRestoredBytesDoNotHideEarlierVersion(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	h.receive(h.replace("passwd", "updated", 1001, otherPID))
	h.receive(h.replace("passwd", "updated", 0, ownPID))
	checks.RecordSelfWrite(h.path("passwd"), []byte("updated"))
	h.refresh("passwd")
	h.expect("after CSM put its copy back", "passwd CRITICAL other")
}

func TestSensitiveFileRenameAfterFailedAttempt(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	old, temp := h.id(h.path("passwd")), h.id(h.write("temp", "not installed"))
	h.receive(SensitiveFileEvent{PID: otherPID, Root: true, Dev: old.Dev, Ino: temp.Ino, Replaced: old.Ino})
	h.flush()
	h.refresh("passwd")
	h.expect("a failed attempt left the original file in place")
}

func TestSensitiveFileRenameAfterReplacedPendingWrite(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	free := h.s.alertCh
	h.s.alertCh = make(chan alert.Finding)
	id := h.id(h.write("passwd", "written"))
	h.receive(SensitiveFileEvent{PID: otherPID, Dev: id.Dev, Ino: id.Ino, Mask: 2})
	h.receive(h.replace("passwd", "written", 0, panelPID))
	h.s.alertCh = free
	h.flush()
	h.refresh("passwd")
	h.expect("only the original change", "passwd HIGH other")
}

func TestSensitiveFileRenameChecksCapturedParent(t *testing.T) {
	root := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{
		100: {"tool", 90}, 90: {"panel", 1},
	})
	overrideProcRoot(t, root)
	const exe = "/usr/local/cpanel/bin/tool"
	writeProcExe(t, root, 90, exe)
	overridePanelToolRoots(t, cpanelRoots)
	overrideExeStat(t, map[string]struct {
		mode os.FileMode
		uid  uint32
	}{exe: {0o755, 0}})
	old := processStartedAt
	t.Cleanup(func() { processStartedAt = old })
	processStartedAt = func(int) (time.Time, bool) { return rootProcessClock.StartTimeFromBootNS(fakeStart) }
	ev := SensitiveFileEvent{PID: 100, Root: true, Start: fakeStart}
	for _, start := range []uint64{0, fakeStart * 2, fakeStart} {
		ev.Ancestors[0] = sensitiveAncestor{PID: 90, Start: start, Root: true}
		if got := ev.provenance(); (got == panelToolAncestryReason) != (start == fakeStart) {
			t.Errorf("parent start %d, provenance %q", start, got)
		}
	}
}

func TestSensitiveFileRenameRequiresSelfStart(t *testing.T) {
	old := processStartedAt
	t.Cleanup(func() { processStartedAt = old })
	processStartedAt = func(int) (time.Time, bool) { return rootProcessClock.StartTimeFromBootNS(2 * fakeStart) }
	for _, start := range []uint64{0, fakeStart} {
		ev := SensitiveFileEvent{PID: otherPID, Root: true, Start: fakeStart}
		ev.Ancestors[0] = sensitiveAncestor{PID: ownPID, Start: start, Root: true}
		if ev.fromCSM() {
			t.Errorf("credited a different process to CSM with start %d", start)
		}
	}
}

func TestSensitiveFileRenameAndBlockedWriteAtShutdown(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	s, alerts := sharedFileMonitor(t, 4)
	h.s.store, h.s.alertCh = s.store, alerts
	for range cap(alerts) {
		alerts <- alert.Finding{}
	}
	ev := h.replace("passwd", "panel", 0, panelPID)
	h.receive(ev)
	h.write("passwd", "other")
	h.receive(SensitiveFileEvent{PID: otherPID, Dev: ev.Dev, Ino: ev.Ino, Mask: 2})
	h.s.finishWrites(h.writes)
	parked, err := s.store.TakePendingFindings()
	if err != nil || len(parked) != 2 || !strings.Contains(parked[0].Details, "PID: 1073741825,") || !strings.Contains(parked[1].Details, "PID: 1073741824,") {
		t.Fatalf("want the write followed by the rename, got %v, %v", parked, err)
	}
}

func TestSensitiveFileRenameAfterManagedRemoval(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	ev := h.replace("passwd", "managed", 0, otherPID)
	checks.RecordSelfWrite(h.path("passwd"), []byte("managed"))
	h.receive(ev)
	if err := os.Remove(h.path("passwd")); err != nil {
		t.Fatal(err)
	}
	h.refresh()
	h.expect("only CSM content was seen")
}

func TestSensitiveFileRenameKeepsMetadataEvidence(t *testing.T) {
	h := newRenameFixture(t, "cron.d/job")
	path := h.path("cron.d/job")
	first := h.replace("cron.d/job", "one", 0, otherPID)
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	h.receive(first)
	h.receive(h.replace("cron.d/job", "two", 0, otherPID))
	cur, contents := checks.NextSensitiveDigests(nil, []string{path})
	h.s.attribute(alert.Finding{FilePath: path, Severity: alert.High}, cur[path], contents)
	if digest := h.s.renames[path].describes(h.s.digests[path], cur[path]); digest != "" {
		t.Fatal("a later scan could hide the earlier change in permissions")
	}
}

func TestSensitiveFileRenameSuccessAfterFailedAttempt(t *testing.T) {
	h := newRenameFixture(t, "passwd")
	old, temp := h.id(h.path("passwd")), h.id(h.write("temp", "not installed"))
	h.receive(SensitiveFileEvent{PID: panelPID, Root: true, Dev: old.Dev, Ino: temp.Ino, Replaced: old.Ino})
	h.receive(h.replace("passwd", "changed", 1001, otherPID))
	h.flush()
	h.refresh("passwd")
	h.expect("only the successful rename", "passwd CRITICAL other")
}

type testSensitiveWatches map[bpfprog.SensitiveFileFileid]bpfprog.SensitiveFileWatchedFile

func (m testSensitiveWatches) Lookup(key, value any) error {
	w, ok := m[*key.(*bpfprog.SensitiveFileFileid)]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	*value.(*bpfprog.SensitiveFileWatchedFile) = w
	return nil
}

func (m testSensitiveWatches) Put(key, value any) error {
	m[*key.(*bpfprog.SensitiveFileFileid)] = *value.(*bpfprog.SensitiveFileWatchedFile)
	return nil
}

func (m testSensitiveWatches) Delete(key any) error {
	id := *key.(*bpfprog.SensitiveFileFileid)
	if _, ok := m[id]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(m, id)
	return nil
}

func TestSensitiveFileRenameRestoresReusedWatch(t *testing.T) {
	h := newRenameFixture(t, "passwd", "group")
	// Keep the inode for reuse in the second rename. Both kernel updates
	// are already complete when the daemon handles the first event.
	first := h.id(h.path("passwd"))
	second := h.id(h.path("group"))
	if err := os.Link(h.path("passwd"), h.path("saved")); err != nil {
		t.Fatal(err)
	}
	ev := h.replace("passwd", "updated", 0, otherPID)
	if err := os.Rename(h.path("saved"), h.path("group")); err != nil {
		t.Fatal(err)
	}
	dir := bpfprog.SensitiveFileWatchedFile{Dir: h.id(h.dir).Ino}
	reused := bpfprog.SensitiveFileFileid{Dev: first.Dev, Ino: first.Ino}
	watches := testSensitiveWatches{
		reused:                             dir,
		{Dev: second.Dev, Ino: second.Ino}: dir,
		{Dev: ev.Dev, Ino: ev.Ino}:         dir,
	}
	h.s.objs = &bpfprog.SensitiveFileObjects{}
	old := sensitiveWatches
	t.Cleanup(func() { sensitiveWatches = old })
	sensitiveWatches = func(*bpfprog.SensitiveFileObjects) sensitiveWatchMap { return watches }
	h.receive(ev, SensitiveFileEvent{PID: otherPID, Root: true, Dev: first.Dev, Ino: first.Ino, Replaced: second.Ino})
	if len(watches) != 2 || watches[reused] != dir || watches[bpfprog.SensitiveFileFileid{Dev: ev.Dev, Ino: ev.Ino}] != dir {
		t.Fatalf("lost an active watch: %v", watches)
	}
}

// The kernel stops watching a crontab that its owner replaces, so it has to
// know the owner, and must not get a watch back on the inode that was replaced.
func TestSensitiveFileWatchOfOwnCrontab(t *testing.T) {
	h := newRenameFixture(t, "cron.d/alice", "cron.d/job")
	alice, job := h.path("cron.d/alice"), h.path("cron.d/job")
	uid := os.Getuid()
	if uid == 0 {
		uid = 1001
		if err := os.Chown(alice, uid, -1); err != nil {
			t.Fatal(err)
		}
	}
	link := h.path("cron.d/link")
	if err := os.Symlink(alice, link); err != nil {
		t.Fatal(err)
	}
	oldOwner, oldWatches := crontabOwnerUID, sensitiveWatches
	t.Cleanup(func() { crontabOwnerUID, sensitiveWatches = oldOwner, oldWatches })
	crontabOwnerUID = func(path string) uint32 {
		if path != job {
			return uint32(uid)
		}
		return 0
	}
	watches := testSensitiveWatches{}
	sensitiveWatches = func(*bpfprog.SensitiveFileObjects) sensitiveWatchMap { return watches }
	owner := func(id fileid, path string) uint64 {
		t.Helper()
		if ok, err := h.s.watch(id, path); err != nil || !ok {
			t.Fatalf("watch %s: installed=%v, err=%v", path, ok, err)
		}
		w, ok := watches[bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}]
		if !ok || w.Dir != h.id(filepath.Dir(alice)).Ino {
			t.Fatalf("%s: watch = %+v, %v", path, w, ok)
		}
		return w.Owner
	}
	if got := owner(h.id(job), job); got != 0 {
		t.Errorf("a file that is no crontab has owner %d", got)
	}
	// The directory of the target is not the spool.
	if got := owner(h.id(alice), link); got != 0 {
		t.Errorf("a linked crontab has owner %d", got)
	}
	first := h.id(alice)
	if got := owner(first, alice); got != uint64(uid) {
		t.Errorf("crontab owner = %d, want %d", got, uid)
	}

	// The owner replaces it after the refresh looked up its inode.
	h.replace("cron.d/alice", "changed\n", uint32(uid), otherPID)
	if ok, err := h.s.watch(first, alice); err != nil || ok {
		t.Fatalf("obsolete watch: installed=%v, err=%v", ok, err)
	}
	if _, ok := watches[bpfprog.SensitiveFileFileid{Dev: first.Dev, Ino: first.Ino}]; ok {
		t.Error("the replaced inode is watched again")
	}
	// The kernel can free a slot that the refresh is about to free.
	if err := h.s.unwatch(first); err != nil {
		t.Errorf("a slot that is already free: %v", err)
	}
}
