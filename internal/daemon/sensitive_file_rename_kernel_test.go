//go:build linux && bpf && kernelintegration

package daemon

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/checks"
	bpfprog "github.com/pidginhost/csm/internal/daemon/sensitive_file_bpfprog"
	"github.com/pidginhost/csm/internal/processctx"
)

// isProcess compares a process in an event with one known here. The kernel
// counts from outside a container, so there only the start time can match.
func isProcess(a sensitiveAncestor, pid int) bool {
	recorded, ok := rootProcessClock.StartTimeFromBootNS(a.Start)
	// A busy host can take longer than the daemon is willing to wait.
	started, alive := processctx.NewProcReader(processCtxProcRoot, 10*time.Second).ReadStartedAt(pid)
	ns, _ := os.Readlink("/proc/self/ns/pid")
	return ok && alive && recorded.Equal(started) && (int(a.PID) == pid || ns != "pid:[4026531836]") // the host's
}

// renameParentEnv names the user that the parent of a renaming root process
// runs as.
const renameParentEnv = "CSM_RENAME_PARENT_UID"

// renameParent starts a root process, becomes the wanted user and only then
// lets that process rename.
func renameParent(t *testing.T, uid string) {
	id, err := strconv.Atoi(uid)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command("/bin/sh", "-c", `read -r go && exec mv -f "$FROM" "$TO"`)
	child.Stderr = os.Stderr
	gate, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setresuid(id, id, id); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(gate, "go\n"); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
}

const keepUID = ^uintptr(0)

// asUser runs rename with other user IDs on the calling thread only. Its file
// access stays that of root.
func asUser(real, effective uintptr, rename func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, real, effective, keepUID); errno != 0 {
		return errno
	}
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, 0, 0, 0)
	err := rename()
	if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, 0, 0, keepUID); errno != 0 {
		runtime.LockOSThread() // never reuse a thread that is not root
		return errno
	}
	return err
}

func TestKernelSensitiveFileRename(t *testing.T) {
	if uid := os.Getenv(renameParentEnv); uid != "" {
		renameParent(t, uid)
		return
	}
	own := ownPID
	t.Cleanup(func() { ownPID = own })
	ownPID = 1<<30 + 9 // the test stands for another process
	root, _ := mountScratchTmpfs(t)
	dir := filepath.Join(root, "etc")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	objs := &bpfprog.SensitiveFileObjects{}
	if err := bpfprog.LoadSensitiveFileObjects(objs, nil); err != nil {
		t.Fatal(err)
	}
	links, err := attachSensitiveFile(objs)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := bpf.NewReader(objs.Events, objs.QueueStats, decodeSensitiveFileEvent)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stop := reader.Start(ctx)
	defer func() {
		cancel()
		closeAll(links)
		stop()
		_ = objs.Close()
	}()

	put := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	passwd := put("passwd", "root:x:0:0\n")
	hooked, present := sensitiveTargets([]string{passwd})
	alerts := make(chan alert.Finding, 16)
	s := &sensitiveFileBPF{objs: objs, alertCh: alerts, paths: hooked, liveReported: map[string]checks.SensitiveFileState{}}
	s.digests, _ = checks.NextSensitiveDigests(nil, present)
	var original fileid
	for id, path := range hooked {
		original = id
		if ok, err := s.watch(id, path); err != nil || !ok {
			t.Fatalf("watch %s: installed=%v, err=%v", path, ok, err)
		}
	}
	writes := sensitiveWrites{}
	next := func(what string) SensitiveFileEvent {
		t.Helper()
		var got SensitiveFileEvent
		select {
		case work := <-reader.Events():
			work.Process(func(ev SensitiveFileEvent) { got = ev; s.receive(writes, ev) })
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no event", what)
		}
		return got
	}
	var self uint32 // as the kernel counts
	finding := func(what string) {
		t.Helper()
		s.flushWrites(writes)
		s.digests = s.refreshDigests(present, true)
		if len(alerts) != 1 {
			t.Fatalf("%s: %d findings, want 1", what, len(alerts))
		}
		if f := <-alerts; f.Severity != alert.High || !strings.Contains(f.Details, fmt.Sprintf("PID: %d,", self)) {
			t.Fatalf("%s: finding does not carry the writer: %+v", what, f)
		}
	}

	// Neither file is watched. This runs first, so an event for it would
	// arrive before the ones below.
	if err := os.Rename(put("a", "a"), put("b", "b")); err != nil {
		t.Fatal(err)
	}

	// The same inode under a name elsewhere, as if its number had been reused
	// there. A rename in that directory does not touch the watched path.
	elsewhere := filepath.Join(root, "home")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	reused := filepath.Join(elsewhere, "reused")
	if err := os.Link(passwd, reused); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(put("../home/new", "x"), reused); err != nil {
		t.Fatal(err)
	}

	temp := put("passwd.new", "root:x:0:0\nuser:x:1001:1001\n")
	ino := inodeOf(t, temp)
	if err := os.Rename(temp, passwd); err != nil {
		t.Fatal(err)
	}
	ev := next("rename")
	if ev.Ino != ino || ev.Replaced != original.Ino || ev.Dev != original.Dev || ev.UID != 0 {
		t.Fatalf("rename event = %+v, want inode %d in place of %+v", ev, ino, original)
	}
	if !isProcess(sensitiveAncestor{Start: ev.Start, PID: ev.PID}, os.Getpid()) {
		t.Fatalf("rename event = %+v, want PID %d with its start time", ev, os.Getpid())
	}
	if os.Getppid() > 1 && !isProcess(ev.Ancestors[0], os.Getppid()) {
		t.Fatalf("recorded parent = %+v, want PID %d with its start time", ev.Ancestors[0], os.Getppid())
	}
	self = ev.PID
	ownKernelPID := self
	finding("rename")
	watched := func(ino uint64) bool {
		var w bpfprog.SensitiveFileWatchedFile
		return objs.Watched.Lookup(&bpfprog.SensitiveFileFileid{Dev: original.Dev, Ino: ino}, &w) == nil && w.Dir == inodeOf(t, dir)
	}
	if watched(original.Ino) {
		t.Fatal("the replaced inode still takes a slot in the kernel's map")
	}

	// The new inode is watched without a refresh of the kernel's map.
	put("passwd", "root:x:0:0\n")
	if ev := next("write after rename"); ev.Ino != ino || ev.Replaced != 0 {
		t.Fatalf("write event = %+v, want a write to inode %d", ev, ino)
	}
	finding("write after rename")

	// Events lag behind: the file is replaced again before the first one is
	// handled. The inode in place had the number of an earlier one, whose slot
	// was freed after the kernel had taken it again.
	previous := ino
	var between uint64
	for _, name := range []string{"one", "two"} {
		between, ino = ino, inodeOf(t, put(name, name+"\n"))
		if err := os.Rename(filepath.Join(dir, name), passwd); err != nil {
			t.Fatal(err)
		}
	}
	if err := objs.Watched.Delete(&bpfprog.SensitiveFileFileid{Dev: original.Dev, Ino: ino}); err != nil {
		t.Fatal(err)
	}
	next("first of two")
	next("second of two")
	if watched(previous) || watched(between) {
		t.Fatal("a replaced inode kept its slot because its event came late")
	}
	if !watched(ino) {
		t.Fatal("the inode in place is not watched")
	}
	finding("two renames")

	// The parent of a root process counts as root only while it is root. This
	// process, the grandparent, always is.
	for _, uid := range []string{"0", "1001"} {
		cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestKernelSensitiveFileRename$", "-test.count=1")
		cmd.Env = append(os.Environ(), renameParentEnv+"="+uid, "FROM="+put("by-parent", "parent "+uid+"\n"), "TO="+passwd)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("parent with user %s: %v\n%s", uid, err, out)
		}
		what := "rename below user " + uid
		ev := next(what)
		if ev.UID != 0 || !ev.Root || ev.Ancestors[0].Root != (uid == "0") || !ev.Ancestors[1].Root {
			t.Fatalf("%s: event = %+v", what, ev)
		}
		self = ev.PID
		finding(what)
	}
	self = ownKernelPID

	// The writer is still root by its real user only.
	temp = put("by-user", "effective user\n")
	ino = inodeOf(t, temp)
	if err := asUser(keepUID, 1001, func() error { return os.Rename(temp, passwd) }); err != nil {
		t.Fatal(err)
	}
	if ev := next("other effective user"); ev.UID != 0 || ev.Root {
		t.Fatalf("other effective user: event = %+v", ev)
	}
	finding("other effective user")

	other := put("other", "exchanged\n")
	otherIno := inodeOf(t, other)
	if err := unix.Renameat2(unix.AT_FDCWD, other, unix.AT_FDCWD, passwd, unix.RENAME_EXCHANGE); err != nil {
		t.Fatal(err)
	}
	for ev := next("exchange"); ev.Ino != otherIno || ev.Replaced != ino; ev = next("exchange") {
		if ev.Replaced != 0 {
			t.Fatalf("exchange event = %+v, want inode %d in place of %d", ev, otherIno, ino)
		}
	}
	finding("exchange")

	// A rename that puts a link in place is left to the refresh.
	if err := os.Symlink(other, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "link"), passwd); err != nil {
		t.Fatal(err)
	}
	s.digests = s.refreshDigests(present, true)
	if len(alerts) != 1 {
		t.Fatalf("link in place: %d findings, want 1", len(alerts))
	}
	if f := <-alerts; f.Severity != alert.High {
		t.Fatalf("link in place: %+v", f)
	}
	if n := len(reader.Events()); n != 0 {
		t.Fatalf("%d events left over", n)
	}
}

// A refresh can remove an inode from the kernel's map just after a rename put
// it back in use. The next refresh has to add it again, and to clear out inodes
// nobody knows, or the map fills up.
func TestKernelSensitiveFileRefreshRestoresWatch(t *testing.T) {
	objs := &bpfprog.SensitiveFileObjects{}
	if err := bpfprog.LoadSensitiveFileObjects(objs, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = objs.Close() }()
	paths, _ := checks.SensitiveInventory()
	hooked, present := sensitiveTargets(paths)
	if len(hooked) == 0 {
		t.Fatal("no watched file on this host")
	}
	s := &sensitiveFileBPF{objs: objs, alertCh: make(chan alert.Finding, 16), paths: hooked, liveReported: map[string]checks.SensitiveFileState{}}
	s.digests, _ = checks.NextSensitiveDigests(nil, present)
	// Left behind by a rename whose event was lost.
	unknown := fileid{Dev: 1, Ino: 1}
	if err := objs.Watched.Put(&bpfprog.SensitiveFileFileid{Dev: unknown.Dev, Ino: unknown.Ino}, &bpfprog.SensitiveFileWatchedFile{}); err != nil {
		t.Fatal(err)
	}
	if err := s.refreshWatchset(true); err != nil {
		t.Fatal(err)
	}
	var left bpfprog.SensitiveFileWatchedFile
	if err := objs.Watched.Lookup(&bpfprog.SensitiveFileFileid{Dev: unknown.Dev, Ino: unknown.Ino}, &left); err == nil {
		t.Error("an unknown inode stays in the kernel's map")
	}
	for id, path := range hooked {
		var value bpfprog.SensitiveFileWatchedFile
		if err := objs.Watched.Lookup(&bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}, &value); err != nil {
			t.Errorf("%s is not watched: %v", path, err)
		}
	}
}

// crontab(1) runs with the user's real ID. Users can replace their crontab
// without end, and that must not take a slot, an event or a report from any
// other file.
func TestKernelSensitiveFileOwnCrontabFlood(t *testing.T) {
	const alice, mallory = 1001, 1002
	own, oldOwn, oldOwner := ownPID, ownCrontab, crontabOwnerUID
	t.Cleanup(func() { ownPID, ownCrontab, crontabOwnerUID = own, oldOwn, oldOwner })
	ownPID = 1<<30 + 9 // the test stands for another process
	root, _ := mountScratchTmpfs(t)
	dir := filepath.Join(root, "etc", "cron.d") // rated like the spool
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	crontab, other := filepath.Join(dir, "alice"), filepath.Join(dir, "job")
	ownCrontab = func(path string, uid uint32) bool { return path == crontab && uid == alice }
	crontabOwnerUID = func(path string) uint32 {
		if path == crontab {
			return alice
		}
		return 0
	}
	put := func(path, content string, uid int) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, uid, -1); err != nil {
			t.Fatal(err)
		}
	}
	put(crontab, "original\n", alice)
	put(other, "original\n", 0)

	objs := &bpfprog.SensitiveFileObjects{}
	if err := bpfprog.LoadSensitiveFileObjects(objs, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = objs.Close() }()
	links, attachErr := attachSensitiveFile(objs)
	if attachErr != nil {
		t.Fatal(attachErr)
	}
	defer closeAll(links)
	reader, readerErr := bpf.NewReader(objs.Events, objs.QueueStats, decodeSensitiveFileEvent)
	if readerErr != nil {
		t.Fatal(readerErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stop := reader.Start(ctx)
	defer stop()
	defer cancel()
	hooked, present := sensitiveTargets([]string{crontab, other})
	alerts := make(chan alert.Finding, 16)
	s := &sensitiveFileBPF{objs: objs, alertCh: alerts, paths: hooked, liveReported: map[string]checks.SensitiveFileState{}}
	s.digests, _ = checks.NextSensitiveDigests(nil, present)
	dev := uint64(0)
	for id, path := range hooked {
		dev = id.Dev
		if ok, err := s.watch(id, path); err != nil || !ok {
			t.Fatalf("watch %s: installed=%v, err=%v", path, ok, err)
		}
	}
	watchOf := func(path string) (w bpfprog.SensitiveFileWatchedFile, ok bool) {
		err := objs.Watched.Lookup(&bpfprog.SensitiveFileFileid{Dev: dev, Ino: inodeOf(t, path)}, &w)
		return w, err == nil
	}
	replace := func(path, content string, uid int) {
		t.Helper()
		temp := path + ".new"
		put(temp, content, uid)
		if err := asUser(uintptr(uid), 0, func() error { return os.Rename(temp, path) }); err != nil {
			t.Fatal(err)
		}
	}
	writes := sensitiveWrites{}
	next := func(what string) SensitiveFileEvent {
		t.Helper()
		var got SensitiveFileEvent
		select {
		case work := <-reader.Events():
			work.Process(func(ev SensitiveFileEvent) { got = ev; s.receive(writes, ev) })
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no event", what)
		}
		return got
	}

	// A removed crontab's number can come back for the next temporary file.
	if err := asUser(alice, 0, func() error { return os.WriteFile(crontab, []byte("reused\n"), 0o600) }); err != nil {
		t.Fatal(err)
	}
	// Far more than the queue behind the ring holds, with nobody reading it.
	for i := range 5000 {
		replace(crontab, fmt.Sprintf("%d\n", i), alice)
	}
	put(other, "written\n", 0)
	if ev := next("write to another file"); ev.Ino != inodeOf(t, other) || ev.Replaced != 0 {
		t.Fatalf("the owner's changes reached the queue: %+v", ev)
	}
	replace(other, "replaced\n", mallory)
	ev := next("rename of another file")
	if ev.Ino != inodeOf(t, other) || ev.UID != mallory {
		t.Fatalf("the owner's changes reached the queue: %+v", ev)
	}
	if n := reader.DroppedCount(); n != 0 {
		t.Fatalf("%d events dropped", n)
	}
	ids, err := s.watchedInodes()
	if err != nil || len(ids) != 1 {
		t.Fatalf("%d inodes watched after the owner's changes, want 1: %v", len(ids), err)
	}

	s.flushWrites(writes)
	if err := s.refreshPaths(ids, present, true, true); err != nil {
		t.Fatal(err)
	}
	found := map[string]alert.Finding{}
	for len(alerts) > 0 {
		f := <-alerts
		if f.FilePath == other && f.Severity < found[other].Severity {
			continue // the write before the rename
		}
		found[f.FilePath] = f
	}
	if f, ok := found[crontab]; !ok || f.Severity != alert.High || strings.Contains(f.Details, "PID:") {
		t.Errorf("the refresh missed the owner's change: %+v", f)
	}
	if f, ok := found[other]; !ok || f.Severity != alert.Critical || !strings.Contains(f.Details, fmt.Sprintf("PID: %d,", ev.PID)) {
		t.Errorf("the other file's report lost its process: %+v", f)
	}

	// Once the refresh watches it again, another user's change is seen, and the
	// new file is still known as the owner's.
	id := fileid{Dev: dev, Ino: inodeOf(t, crontab)}
	if w, ok := watchOf(crontab); !ok || w.Owner != alice || s.paths[id] != crontab {
		t.Fatalf("watch after refresh = %+v, %v, paths %v", w, ok, s.paths)
	}
	replace(crontab, "stranger\n", mallory)
	if w, ok := watchOf(crontab); !ok || w.Owner != alice {
		t.Fatalf("watch after another user's change = %+v, %v", w, ok)
	}
	if ev := next("another user's change"); ev.UID != mallory || ev.Replaced != id.Ino {
		t.Fatalf("event = %+v", ev)
	}
	if w, ok := watchOf(crontab); !ok || w.Owner != alice {
		t.Fatalf("watch after processing the event = %+v, %v", w, ok)
	}
	replace(crontab, "owner again\n", alice)
	put(other, "again\n", 0)
	if ev := next("write after rearming"); ev.Ino != inodeOf(t, other) || ev.Replaced != 0 {
		t.Fatalf("the owner's change after rearming reached the queue: %+v", ev)
	}
}
