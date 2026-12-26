//go:build linux && bpf && kernelintegration

package daemon

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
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

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	bpfprog "github.com/pidginhost/csm/internal/daemon/unexplained_root_bpfprog"
	"github.com/pidginhost/csm/internal/kmitigation"
)

// These tests run on the kernel runner, whose private PID namespace hides
// host tasks from the seed pass. Those tasks report as unexplained root, so
// every matcher picks this test's own processes by command name.

// HOOK_* in _unexplained_root.bpf.c.
const (
	rootHookFork   = 1
	rootHookExec   = 2
	rootHookSetuid = 3
	rootHookExit   = 4
	rootHookHelper = 6
	rootHookCommit = 7
)

// A child re-runs this test binary with a role, its command name and an
// optional argument.
const (
	rootRoleEnv = "CSM_UNEXPLAINED_ROOT_ROLE"
	rootTagEnv  = "CSM_UNEXPLAINED_ROOT_TAG"
	rootArgEnv  = "CSM_UNEXPLAINED_ROOT_ARG"
)

const rootTestUID = 1001

type rootReport struct {
	kmitigation.Event
	tail rootTail
}

// rootWatch is one loaded monitor. A goroutine drains its reader as events
// arrive, so the reader's bounded output never drops one a test waits for.
type rootWatch struct {
	h      *kmitigation.Handle
	events chan rootReport
	table  *ebpf.Map
	miss   *ebpf.Map
	ctl    *ebpf.Map
}

// rootTag returns a random 15-byte command name; the kernel keeps 15 bytes
// and a NUL.
func rootTag() string { return rand.Text()[:15] }

// loadUnexplainedRoot loads the shipped object the way the daemon does.
// The marker enables test observations. An empty marker loads the production predicates.
func loadUnexplainedRoot(t *testing.T, forced string) *rootWatch {
	t.Helper()
	return loadRootWatch(t, forced, unexplainedRootMaxEntries(), nil)
}

func loadRootWatch(t *testing.T, forced string, size uint32, setup func(*ebpf.Collection)) *rootWatch {
	t.Helper()
	w := &rootWatch{events: make(chan rootReport, 1<<16)}
	var comm [16]byte
	copy(comm[:], forced)
	origComm, origNS, origOnLoad := unexplainedRootTestComm, unexplainedRootHostPIDNS, unexplainedRootOnLoad
	origSize := unexplainedRootMaxEntries
	unexplainedRootMaxEntries = func() uint32 { return size }
	defer func() {
		unexplainedRootMaxEntries = origSize
		unexplainedRootTestComm, unexplainedRootHostPIDNS, unexplainedRootOnLoad = origComm, origNS, origOnLoad
	}()
	unexplainedRootTestComm, unexplainedRootHostPIDNS = comm, false
	unexplainedRootOnLoad = func(c *ebpf.Collection) {
		w.table, w.miss, w.ctl = c.Maps[bpfprog.UnexplainedRootMapRootOk], c.Maps[bpfprog.UnexplainedRootMapRootMiss], c.Maps[bpfprog.UnexplainedRootMapRootCtl]
		if setup != nil {
			setup(c)
		}
	}
	h, reason, err := startUnexplainedRootBPF()
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			t.Fatalf("load: %v\n%+v", err, verifier)
		}
		t.Fatalf("load: %v", err)
	}
	if reason != "" {
		t.Errorf("load reason = %q, want none", reason)
	}
	w.h = h
	stop := h.Reader.Start(context.Background())
	go func() {
		for work := range h.Reader.Events() {
			work.Process(func(ev kmitigation.Event) {
				tail, _ := parseRootTail(ev.Tail) // the decoder already checked the length
				w.events <- rootReport{ev, tail}
			})
		}
	}()
	t.Cleanup(func() {
		if detachErr := h.Detach(); detachErr != nil {
			t.Error(detachErr)
		}
		stop()
		h.Close()
	})
	return w
}

// next returns the first event match accepts and discards the ones before.
func (w *rootWatch) next(wait time.Duration, match func(rootReport) bool) (rootReport, bool) {
	timeout := time.After(wait)
	for {
		select {
		case ev := <-w.events:
			if match(ev) {
				return ev, true
			}
		case <-timeout:
			return rootReport{}, false
		}
	}
}

// expect waits for tag's report at hook.
func (w *rootWatch) expect(t *testing.T, tag string, hook uint8) rootReport {
	t.Helper()
	ev, ok := w.next(10*time.Second, func(ev rootReport) bool { return ev.Comm == tag && ev.tail.Hook == hook })
	if !ok {
		t.Fatalf("no report for %q at hook %d", tag, hook)
	}
	return ev
}

// quiet runs the control child, named by the load's forced tag, and fails on
// any report about the subject before the control's exit report. The ring
// keeps reservation order, so a subject report precedes it.
func (w *rootWatch) quiet(t *testing.T, control, subject string) {
	t.Helper()
	runRole(t, selfCommand(t, "exit", control))
	ev, ok := w.next(10*time.Second, func(ev rootReport) bool {
		return (ev.Comm == control && ev.tail.Hook == rootHookExit) ||
			ev.Comm == subject || ev.ParentComm == subject || ev.Exe == subject
	})
	if !ok {
		t.Fatal("no report from the control child")
	}
	if ev.Comm != control || ev.tail.Hook != rootHookExit {
		t.Fatalf("legitimate path reported: hook=%d reason=%d pid=%d comm=%q parent=%q exe=%q tail=%+v", ev.tail.Hook, ev.tail.Reason, ev.PID, ev.Comm, ev.ParentComm, ev.Exe, ev.tail)
	}
	// A dropped event could have been the subject's.
	for name, q := range w.h.Reader.QueueStatuses(time.Now()) {
		if q.DroppedTotal != 0 {
			t.Fatalf("%s queue dropped %d events, so the silence proves nothing", name, q.DroppedTotal)
		}
	}
}

const rootWalkTimeout = 10 * time.Second

func rootEntries(t *testing.T, m *ebpf.Map) map[uint64]bpfprog.UnexplainedRootRootSlot {
	t.Helper()
	return rootEntriesUntil(t, m, time.Now().Add(rootWalkTimeout))
}

// The production descriptor is write-only, so the privileged test runner
// opens its own to inspect the frozen map.
func rootEntriesUntil(t *testing.T, m *ebpf.Map, deadline time.Time) map[uint64]bpfprog.UnexplainedRootRootSlot {
	t.Helper()
	info, err := m.Info()
	must(t, err)
	id, ok := info.ID()
	if !ok {
		t.Fatal("tracking map has no kernel id")
	}
	reader, err := ebpf.NewMapFromID(id)
	must(t, err)
	defer func() { _ = reader.Close() }()
	for {
		var key uint64
		var slot bpfprog.UnexplainedRootRootSlot
		entries := map[uint64]bpfprog.UnexplainedRootRootSlot{}
		it := reader.Iterate()
		for it.Next(&key, &slot) {
			entries[key] = slot
		}
		// Concurrent deletes restart the walk and can exhaust it.
		if errors.Is(it.Err(), ebpf.ErrIterationAborted) && time.Now().Before(deadline) {
			continue
		}
		must(t, it.Err())
		return entries
	}
}

// rootSlot returns the thread group id m holds for thread tid.
func rootSlot(t *testing.T, m *ebpf.Map, tid uint32) (uint32, bool) {
	t.Helper()
	for _, slot := range rootEntries(t, m) {
		if uint32(slot.PidTgid) == tid {
			return uint32(slot.PidTgid >> 32), true
		}
	}
	return 0, false
}

// rootTestTableSize is small enough for a test to fill.
const rootTestTableSize = 64

func TestKernelUnexplainedRootKeepOnly(t *testing.T) {
	spec, err := bpfprog.LoadUnexplainedRoot()
	must(t, err)
	trackingMap := func(name string) *ebpf.Map {
		t.Helper()
		ms := spec.Maps[name]
		ms.MaxEntries = rootTestTableSize
		m, err := ebpf.NewMap(ms)
		must(t, err)
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	ok := trackingMap(bpfprog.UnexplainedRootMapRootOk)
	miss := trackingMap(bpfprog.UnexplainedRootMapRootMiss)
	const self = 42
	leader := bpfprog.UnexplainedRootRootSlot{PidTgid: self<<32 | self}
	worker := bpfprog.UnexplainedRootRootSlot{PidTgid: self<<32 | 43}
	must(t, ok.Put(uint64(1), leader))
	must(t, ok.Put(uint64(2), bpfprog.UnexplainedRootRootSlot{PidTgid: 77<<32 | 77}))
	must(t, miss.Put(uint64(3), worker))
	must(t, miss.Put(uint64(4), bpfprog.UnexplainedRootRootSlot{PidTgid: 88<<32 | 88}))

	keepOnly(t, ok, miss, self)
	if got := rootEntries(t, ok); len(got) != 1 || got[1] != leader {
		t.Fatalf("primary slots = %v, want only the leader", got)
	}
	if got := rootEntries(t, miss); len(got) != 1 || got[3] != worker {
		t.Fatalf("misses = %v, want only the worker", got)
	}
}

// loadSmallUnexplainedRoot keeps only this process's startup records.
// The caller must handle unexplainedRootRole.
func loadSmallUnexplainedRoot(t *testing.T, forced string) *rootWatch {
	t.Helper()
	// Slots hold host process ids, which only a report can tell this process.
	probe := rootTag()
	observer := loadUnexplainedRoot(t, probe)
	runRole(t, selfCommand(t, "exit", probe))
	self := observer.expect(t, probe, rootHookExit).PPID
	must(t, observer.h.Detach())
	return loadRootWatch(t, forced, rootTestTableSize, func(c *ebpf.Collection) {
		keepOnly(t, c.Maps[bpfprog.UnexplainedRootMapRootOk], c.Maps[bpfprog.UnexplainedRootMapRootMiss], self)
	})
}

// A missed task can reclaim a primary slot or pass a grant to a child even
// while armed. Prune misses first, before opening space in the primary map.
func keepOnly(t *testing.T, ok, miss *ebpf.Map, tgid uint32) {
	t.Helper()
	deadline := time.Now().Add(rootWalkTimeout)
	// A fork can insert behind the iterator. Recheck both maps after a
	// clean walk, but bound the whole operation under sustained churn.
	for clean := 0; clean < 2; {
		if !time.Now().Before(deadline) {
			t.Fatalf("could not isolate root tracking tables for process %d", tgid)
		}
		clean++
		for _, table := range []*ebpf.Map{miss, ok} {
			for key, slot := range rootEntriesUntil(t, table, deadline) {
				if uint32(slot.PidTgid>>32) == tgid {
					continue
				}
				clean = 0
				if err := table.Delete(key); !errors.Is(err, ebpf.ErrKeyNotExist) {
					must(t, err)
				}
			}
		}
	}
}

// fill starts root processes named tag until the table refuses inserts.
// The overflow stays small: a task whose insert failed and found no room
// to note that either reports without the full-table caveat. The processes
// keep their entries until release, which reaps them.
func (w *rootWatch) fill(t *testing.T, tag string) (release func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), tag)
	must(t, os.Symlink("/bin/cat", path))
	r, hold, err := os.Pipe()
	must(t, err)
	n := rootTestTableSize - len(rootEntries(t, w.table)) + 16
	cmds := make([]*exec.Cmd, 0, n)
	t.Cleanup(func() {
		_ = hold.Close()
		for _, cmd := range cmds {
			_ = cmd.Wait()
		}
	})
	for range n {
		cmd := exec.Command(path)
		cmd.Stdin = r
		must(t, cmd.Start())
		cmds = append(cmds, cmd)
	}
	must(t, r.Close())
	var failed uint64
	must(t, w.ctl.Lookup(uint32(1), &failed))
	if failed == 0 {
		t.Fatalf("no failed insert after %d root processes", n)
	}
	return func() {
		must(t, hold.Close())
		for _, cmd := range cmds {
			must(t, cmd.Wait())
		}
		cmds = nil
	}
}

// drained waits until the table has room again. The kernel frees a reaped
// task, and its slot, after an RCU grace period.
func (w *rootWatch) drained(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(rootEntries(t, w.table)) > rootTestTableSize-16 {
		if time.Now().After(deadline) {
			t.Fatal("the table did not drain after its holders exited")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// requireRootReport checks a missing-slot report about a task whose ids are
// all root.
func requireRootReport(t *testing.T, ev rootReport) {
	t.Helper()
	tl := ev.tail
	if tl.Reason != rootReasonNoRecord || tl.UID != 0 || tl.EUID != 0 || tl.SUID != 0 || tl.FSUID != 0 || tl.SubEUID != 0 || tl.UserUID != 0 || tl.StartBootNS == 0 || tl.TID == 0 || ev.PID == 0 || ev.UID != 0 {
		t.Fatalf("report = %+v tail %+v, want NO_RECORD for an all-root task", ev.Event, tl)
	}
}

// roleCommand runs path, a copy of or link to this test binary, as a child
// that performs role from the current top-level test.
func roleCommand(t *testing.T, path, role, tag string, env ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	test, _, _ := strings.Cut(t.Name(), "/")
	cmd := exec.CommandContext(ctx, path, "-test.run=^"+test+"$", "-test.count=1")
	cmd.Env = append([]string{rootRoleEnv + "=" + role, rootTagEnv + "=" + tag}, env...)
	cmd.Stderr = os.Stderr
	return cmd
}

// selfCommand runs this test binary as root through an inherited
// descriptor, so no path to the root-owned build directory is needed. Its
// threads are named "3" until the role renames one.
func selfCommand(t *testing.T, role, tag string, env ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	cmd := roleCommand(t, "/proc/self/fd/3", role, tag, env...)
	cmd.ExtraFiles = []*os.File{f}
	return cmd
}

// subjectCommand runs a subject from path as uid, or as root for 0.
func subjectCommand(t *testing.T, path, role, tag string, uid uint32, env ...string) *exec.Cmd {
	t.Helper()
	cmd := roleCommand(t, path, role, tag, env...)
	if uid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	}
	return cmd
}

func runRole(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if out, err := cmd.Output(); err != nil {
		t.Fatalf("%v %s: %v\n%s", cmd.Env, cmd.Path, err, out)
	}
}

// startRole starts a child that talks over its stdin and stdout. Closing its
// stdin releases it.
func startRole(t *testing.T, cmd *exec.Cmd) (io.WriteCloser, *bufio.Reader) {
	t.Helper()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	return stdin, bufio.NewReader(stdout)
}

func expectLine(t *testing.T, r *bufio.Reader, want string) {
	t.Helper()
	line, err := r.ReadString('\n')
	if strings.TrimSpace(line) != want {
		t.Fatalf("child said %q (%v), want %q", line, err, want)
	}
}

// subjectLink returns a path named tag that runs this test binary. A process
// started through it carries tag as the command name of every thread.
func subjectLink(t *testing.T, tag string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), tag)
	if err = os.Symlink(exe, path); err != nil {
		t.Fatal(err)
	}
	return path
}

// subjectCopy copies this test binary to a file named tag on a fresh tmpfs
// that honors setuid bits, at a path the test user can walk.
func subjectCopy(t *testing.T, tag string, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(filepath.Dir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=0755"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if uerr := unix.Unmount(dir, unix.MNT_DETACH); uerr != nil {
			t.Error(uerr)
		}
	})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, tag)
	copyFile(t, exe, path)
	if err = os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	src, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err = dst.Close(); err != nil {
		t.Fatal(err)
	}
}

func setFileCapSetuid(t *testing.T, path string) {
	t.Helper()
	// vfs_cap_data revision 2, effective: CAP_SETUID permitted.
	caps := []byte{1, 0, 0, 2, 1 << 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	must(t, unix.Setxattr(path, "security.capability", caps, 0))
}

func renameThread(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile("/proc/thread-self/comm", []byte(name), 0); err != nil {
		t.Fatal(err)
	}
}

// setresuidThread changes the calling thread only. syscall.Setresuid
// changes every thread, as glibc does.
func setresuidThread(r, e, s int) error {
	if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, uintptr(r), uintptr(e), uintptr(s)); errno != 0 {
		return errno
	}
	return nil
}

func requireIDs(t *testing.T, ruid, euid, suid int) {
	t.Helper()
	if r, e, s := unix.Getresuid(); r != ruid || e != euid || s != suid {
		t.Fatalf("ids = %d/%d/%d, want %d/%d/%d", r, e, s, ruid, euid, suid)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// unexplainedRootRole performs a child's role and reports whether this
// process is a child. The monitor tracks threads and the raw calls change
// one thread, so the role keeps its goroutine on one thread. The thread is
// never unlocked; it exits with the goroutine.
func unexplainedRootRole(t *testing.T) bool {
	role := os.Getenv(rootRoleEnv)
	if role == "" {
		return false
	}
	runtime.LockOSThread()
	tag, arg := os.Getenv(rootTagEnv), os.Getenv(rootArgEnv)
	switch role {
	// Tagged roles rename their thread to the load's forced name.
	case "exit":
		renameThread(t, tag)
	case "fork":
		renameThread(t, tag)
		must(t, exec.Command("/bin/true").Run())
	case "inspect-helper":
		renameThread(t, tag)
		t.Fatal(syscall.Exec(arg, []string{arg}, nil))
	case "exec-caller":
		renameThread(t, tag)
		t.Fatal(syscall.Exec("/bin/true", []string{"true"}, nil))
	case "commit":
		renameThread(t, tag)
		must(t, unix.Prctl(unix.PR_SET_KEEPCAPS, 1, 0, 0, 0))
	case "pidns":
		h, _, err := startUnexplainedRootBPF()
		if h != nil {
			_ = h.Detach()
			h.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "host PID namespace") {
			t.Fatalf("load in private PID namespace: got %v", err)
		}
	case "setresuid-root":
		// Recent kernels return before the hook when a call changes no
		// id, so the thread leaves root first.
		renameThread(t, tag)
		must(t, setresuidThread(-1, rootTestUID, -1))
		must(t, setresuidThread(0, 0, 0))
	case "setresuid-drop":
		renameThread(t, tag)
		must(t, setresuidThread(rootTestUID, rootTestUID, rootTestUID))
	case "lineage":
		renameThread(t, tag)
		grandchild := exec.Command("/proc/self/fd/3", os.Args[1:]...)
		grandchild.ExtraFiles = []*os.File{os.NewFile(3, "test binary")}
		grandchild.Env = []string{rootRoleEnv + "=exit", rootTagEnv + "=" + arg}
		grandchild.Stderr = os.Stderr
		must(t, grandchild.Run())
	case "hold", "drop", "drop-keepcaps", "drop-keepcaps-capset":
		// The forced fork report names the kernel thread and process ids.
		renameThread(t, tag)
		must(t, exec.Command("/bin/true").Run())
		if role != "hold" {
			renameThread(t, arg)
		}
		fmt.Println("ready")
		if role != "hold" {
			if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
				t.Fatal(err)
			}
			if role != "drop" {
				must(t, unix.Prctl(unix.PR_SET_KEEPCAPS, 1, 0, 0, 0))
			}
			must(t, setresuidThread(rootTestUID, rootTestUID, rootTestUID))
			if role == "drop-keepcaps-capset" {
				// Empty every set of this thread only, as cap_set_proc does.
				var caps [2]unix.CapUserData
				must(t, unix.Capset(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &caps[0]))
			}
			fmt.Println("dropped")
		}
		_, _ = io.Copy(io.Discard, os.Stdin)

	// Subject roles keep the command name their executable gave them.
	case "setuid-program":
		requireIDs(t, rootTestUID, 0, 0)
		f, err := os.Open("/proc/self/status")
		must(t, err)
		_ = f.Close()
		must(t, exec.Command("/bin/true").Run())
		must(t, setresuidThread(-1, rootTestUID, -1))
		must(t, setresuidThread(-1, 0, -1))
		must(t, syscall.Setresuid(rootTestUID, rootTestUID, rootTestUID))
		requireIDs(t, rootTestUID, rootTestUID, rootTestUID)
	case "file-caps":
		requireIDs(t, rootTestUID, rootTestUID, rootTestUID)
		must(t, syscall.Setresuid(0, 0, 0))
		requireIDs(t, 0, 0, 0)
		must(t, exec.Command("/bin/true").Run())
	case "root-setuid-calls":
		must(t, setresuidThread(-1, rootTestUID, -1))
		must(t, setresuidThread(-1, 0, -1))
		must(t, syscall.Setresuid(rootTestUID, rootTestUID, rootTestUID))
		requireIDs(t, rootTestUID, rootTestUID, rootTestUID)
	case "spawn":
		must(t, exec.Command(arg).Run())
	case "exec-from-thread":
		// This thread is locked; when it is the leader, another goroutine
		// cannot run on it, so the exec happens on a non-leader thread.
		if unix.Gettid() != unix.Getpid() {
			t.Fatal(syscall.Exec(arg, []string{arg}, nil))
		}
		errs := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			if unix.Gettid() == unix.Getpid() {
				errs <- errors.New("second locked thread is the leader")
				return
			}
			errs <- syscall.Exec(arg, []string{arg}, nil)
		}()
		t.Fatal(<-errs)
	case "wait":
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "fork-on-cue":
		renameThread(t, tag)
		fmt.Println("ready")
		in := bufio.NewReader(os.Stdin)
		for _, err := in.ReadString('\n'); err == nil; _, err = in.ReadString('\n') {
			must(t, exec.Command("/bin/true").Run())
			fmt.Println("forked")
		}
	case "worker-fork":
		fork := func() error {
			if unix.Gettid() == unix.Getpid() {
				return errors.New("expected a non-leader thread")
			}
			if err := os.WriteFile("/proc/thread-self/comm", []byte(tag), 0); err != nil {
				return err
			}
			if err := unix.Prctl(unix.PR_SET_KEEPCAPS, 1, 0, 0, 0); err != nil {
				return err
			}
			fmt.Println("ready")
			if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
				return err
			}
			return exec.Command(arg).Run()
		}
		if unix.Gettid() != unix.Getpid() {
			must(t, fork())
		} else {
			done := make(chan error, 1)
			go func() {
				runtime.LockOSThread()
				done <- fork()
			}()
			must(t, <-done)
		}
	case "exec-on-cue":
		renameThread(t, tag)
		fmt.Println("ready")
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		t.Fatal(syscall.Exec(arg, []string{arg}, nil))
	case "threads":
		// Wake every thread, as a set-id broadcast does, so they reach the
		// exit path together, in no fixed order.
		must(t, syscall.Setresuid(0, 0, 0))
		must(t, exec.Command("/bin/true").Run())
	case "setuid-denied":
		requireIDs(t, rootTestUID, rootTestUID, rootTestUID)
		if _, _, errno := unix.RawSyscall(unix.SYS_SETUID, 0, 0, 0); errno != unix.EPERM {
			t.Fatalf("setuid(0) as uid %d = %v, want EPERM", rootTestUID, errno)
		}
	case "userns":
		exe, err := os.Executable()
		must(t, err)
		child := exec.Command(exe, os.Args[1:]...)
		child.Env = []string{rootRoleEnv + "=ns-root", rootTagEnv + "=" + tag}
		child.Stderr = os.Stderr
		child.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: rootTestUID, Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: rootTestUID, Size: 1}},
		}
		must(t, child.Run())
	case "ns-root":
		if _, _, errno := unix.RawSyscall(unix.SYS_SETUID, 0, 0, 0); errno != 0 {
			t.Fatalf("setuid(0) in a user namespace: %v", errno)
		}
		requireIDs(t, 0, 0, 0)
	default:
		t.Fatalf("unknown role %q", role)
	}
	return true
}

// A root task the forced name marks as never vouched is reported at each
// hook that checks it, with its ids.
func TestKernelUnexplainedRootReports(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	for _, tc := range []struct {
		name, role string
		hook       uint8
	}{
		{"fork", "fork", rootHookFork},
		{"drop to a user to hide", "setresuid-drop", rootHookSetuid},
		{"exit", "exit", rootHookExit},
		{"credential commit", "commit", rootHookCommit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tag := rootTag()
			w := loadUnexplainedRoot(t, tag)
			runRole(t, selfCommand(t, tc.role, tag))
			requireRootReport(t, w.expect(t, tag, tc.hook))
		})
	}
	t.Run("setresuid back to root", func(t *testing.T) {
		tag := rootTag()
		w := loadUnexplainedRoot(t, tag)
		runRole(t, selfCommand(t, "setresuid-root", tag))
		ev, ok := w.next(10*time.Second, func(ev rootReport) bool {
			return ev.Comm == tag && ev.tail.Hook == rootHookSetuid && ev.tail.EUID == rootTestUID
		})
		if !ok {
			t.Fatal("no report for the call back to root")
		}
		if tl := ev.tail; tl.Reason != rootReasonNoRecord || tl.UID != 0 || tl.SUID != 0 || tl.FSUID != rootTestUID || tl.SubEUID != rootTestUID || tl.UserUID != 0 || ev.UID != 0 {
			t.Fatalf("report = %+v tail %+v, want NO_RECORD with the old ids", ev.Event, tl)
		}
	})
	t.Run("exec", func(t *testing.T) {
		tag := rootTag()
		w := loadUnexplainedRoot(t, tag)
		runRole(t, selfCommand(t, "exec-caller", tag))
		ev := w.expect(t, tag, rootHookExec)
		exe, err := os.Executable()
		must(t, err)
		if ev.Exe != filepath.Base(exe) {
			t.Fatalf("exe = %q, want caller %q", ev.Exe, filepath.Base(exe))
		}
		requireRootReport(t, ev)
	})
}

// A child of an unvouched task gets no slot, so the lineage keeps reporting
// through the monitor's own logic, not the forced name.
func TestKernelUnexplainedRootLineageReports(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	parent, child := rootTag(), rootTag()
	w := loadUnexplainedRoot(t, parent)
	runRole(t, selfCommand(t, "lineage", parent, rootArgEnv+"="+child))
	ev := w.expect(t, child, rootHookExit)
	if ev.ParentComm != parent {
		t.Fatalf("parent = %q, want %q", ev.ParentComm, parent)
	}
	requireRootReport(t, ev)
}

// Every legitimate route to root, and the calls around it, stays silent.
// Subjects are started from a file or link named by their tag, so every
// thread they run carries it.
func TestKernelUnexplainedRootLegitimatePathsSilent(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	run := func(t *testing.T, subject, path, role string, uid uint32, env ...string) {
		t.Helper()
		control := rootTag()
		w := loadUnexplainedRoot(t, control)
		runRole(t, subjectCommand(t, path, role, subject, uid, env...))
		w.quiet(t, control, subject)
	}
	t.Run("setuid-root program", func(t *testing.T) {
		subject := rootTag()
		run(t, subject, subjectCopy(t, subject, os.ModeSetuid|0o755), "setuid-program", rootTestUID)
	})
	t.Run("file capability", func(t *testing.T) {
		subject := rootTag()
		path := subjectCopy(t, subject, 0o755)
		setFileCapSetuid(t, path)
		run(t, subject, path, "file-caps", rootTestUID)
	})
	t.Run("file capability in a namespace mapping host root", func(t *testing.T) {
		subject, control := rootTag(), rootTag()
		path := subjectCopy(t, subject, 0o755)
		setFileCapSetuid(t, path)
		cmd := subjectCommand(t, path, "file-caps", subject, rootTestUID)
		mapping := []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: 0, Size: 1},
			{ContainerID: rootTestUID, HostID: rootTestUID, Size: 1},
		}
		cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings, cmd.SysProcAttr.GidMappings = mapping, mapping
		cmd.SysProcAttr.Credential.NoSetGroups = true
		w := loadUnexplainedRoot(t, control)
		runRole(t, cmd)
		w.quiet(t, control, subject)
	})
	t.Run("root switches ids and drops", func(t *testing.T) {
		subject := rootTag()
		run(t, subject, subjectLink(t, subject), "root-setuid-calls", 0)
	})
	t.Run("exec from a non-leader thread", func(t *testing.T) {
		subject := rootTag()
		target := filepath.Join(t.TempDir(), subject)
		must(t, os.Symlink("/bin/true", target))
		run(t, subject, subjectLink(t, subject), "exec-from-thread", 0, rootArgEnv+"="+target)
	})
	t.Run("root thread execs after leader drops privilege", func(t *testing.T) {
		subject := rootTag()
		target := filepath.Join(t.TempDir(), subject)
		must(t, os.Symlink("/bin/true", target))
		run(t, subject, subjectLink(t, subject), "exec-after-leader-drop", 0, rootArgEnv+"="+target)
	})
	t.Run("root process started before the monitor", func(t *testing.T) {
		subject := rootTag()
		cmd := subjectCommand(t, subjectLink(t, subject), "wait", subject, 0)
		stdin, stdout := startRole(t, cmd)
		expectLine(t, stdout, "ready")
		control := rootTag()
		w := loadUnexplainedRoot(t, control)
		must(t, stdin.Close())
		// Every thread has exited, and passed the exit hook, once it is reaped.
		must(t, cmd.Wait())
		w.quiet(t, control, subject)
	})
	t.Run("multithreaded root processes exit", func(t *testing.T) {
		// A leader and its threads pass the exit hook in any order; each
		// exit must find the slot it needs.
		subject := rootTag()
		path := subjectLink(t, subject)
		control := rootTag()
		w := loadUnexplainedRoot(t, control)
		for range 32 {
			runRole(t, subjectCommand(t, path, "threads", subject, 0))
		}
		w.quiet(t, control, subject)
	})
	t.Run("denied setuid", func(t *testing.T) {
		subject := rootTag()
		run(t, subject, subjectCopy(t, subject, 0o755), "setuid-denied", rootTestUID)
	})
	t.Run("root in a user namespace", func(t *testing.T) {
		subject := rootTag()
		run(t, subject, subjectCopy(t, subject, 0o755), "userns", rootTestUID)
	})
}

// The zombie-leader role has to start on the thread group leader, and only
// package initialization runs there: runtime.main locks it to that thread.
func init() {
	if os.Getenv(rootRoleEnv) == "exec-after-leader-drop" {
		runtime.LockOSThread()
		ready, dropped := make(chan struct{}), make(chan struct{})
		go func() {
			runtime.LockOSThread()
			close(ready)
			<-dropped
			target := os.Getenv(rootArgEnv)
			err := syscall.Exec(target, []string{target}, nil)
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}()
		<-ready
		if err := setresuidThread(rootTestUID, rootTestUID, rootTestUID); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		close(dropped)
		select {}
	}
	if os.Getenv(rootRoleEnv) == "zombie-leader" {
		zombieLeaderRole(os.Getenv(rootTagEnv), os.Getenv(rootArgEnv))
	}
}

// zombieLeaderRole leaves a root process whose leader thread has exited and
// whose newest threads have no slot of their own, then has every locked
// thread fork. It runs on the leader and never returns.
func zombieLeaderRole(marker, subject string) {
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "zombie-leader:", err)
		os.Exit(1)
	}
	before, err := renameThreads(marker)
	if err != nil {
		fail(err)
	}
	// While every thread carries the forced name, a thread cloned now gets
	// no slot: the monitor treats the cloning thread as unexplained.
	r, w, err := os.Pipe()
	if err != nil {
		fail(err)
	}
	const workers = 16
	tids, results := make(chan int, workers), make(chan error, workers)
	for range workers {
		go func() {
			runtime.LockOSThread()
			tids <- unix.Gettid()
			var b [1]byte
			if _, rerr := r.Read(b[:]); rerr != nil {
				results <- rerr
				return
			}
			results <- exec.Command("/bin/true").Run()
		}()
	}
	created := 0
	for range workers {
		if !before[<-tids] {
			created++
		}
	}
	if created == 0 {
		fail(errors.New("no thread was created while the forced name was set"))
	}
	if _, err = renameThreads(subject); err != nil {
		fail(err)
	}
	leader := unix.Getpid()
	go func() {
		for !threadZombie(leader) {
			time.Sleep(time.Millisecond)
		}
		if _, werr := w.Write(make([]byte, workers)); werr != nil {
			fail(werr)
		}
		for range workers {
			if rerr := <-results; rerr != nil {
				fail(rerr)
			}
		}
		os.Exit(0)
	}()
	// The leader thread alone exits; the process lives on in its threads.
	_, _, errno := unix.Syscall(unix.SYS_EXIT, 0, 0, 0)
	fail(errno)
}

// renameThreads gives every thread of this process name until a pass finds
// none left to rename, and returns the threads of that pass. Any thread
// created after that pass was cloned by a thread that already had the name.
func renameThreads(name string) (map[int]bool, error) {
	for {
		entries, err := os.ReadDir("/proc/self/task")
		if err != nil {
			return nil, err
		}
		seen, renamed := map[int]bool{}, false
		for _, e := range entries {
			tid, aerr := strconv.Atoi(e.Name())
			if aerr != nil {
				return nil, aerr
			}
			seen[tid] = true
			path := filepath.Join("/proc/self/task", e.Name(), "comm")
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, rerr
			}
			if strings.TrimSpace(string(b)) != name {
				if err = os.WriteFile(path, []byte(name), 0); err != nil {
					return nil, err
				}
				renamed = true
			}
		}
		if !renamed {
			return seen, nil
		}
	}
}

// threadZombie reports whether thread tid of this process has exited and
// waits to be reaped.
func threadZombie(tid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/task/%d/stat", tid))
	if err != nil {
		return false
	}
	_, after, ok := strings.Cut(string(b), ") ")
	return ok && strings.HasPrefix(after, "Z")
}

// A root thread with no slot of its own is reported once its leader has
// exited: no live root thread shares its address space any more.
func TestKernelUnexplainedRootZombieLeader(t *testing.T) {
	marker, subject := rootTag(), rootTag()
	w := loadUnexplainedRoot(t, marker)
	runRole(t, subjectCommand(t, subjectLink(t, subject), "zombie-leader", marker, 0, rootArgEnv+"="+subject))
	requireRootReport(t, w.expect(t, subject, rootHookFork))
}

// A root thread that drops every root id loses its slot exactly when the
// kernel empties its permitted set: at once, or with keepcaps not until a
// capset call empties it.
func TestKernelUnexplainedRootDropClearsSlot(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	for _, tc := range []struct {
		role  string
		keeps bool
	}{{"drop", false}, {"drop-keepcaps", true}, {"drop-keepcaps-capset", false}} {
		t.Run(tc.role, func(t *testing.T) {
			tag := rootTag()
			w := loadUnexplainedRoot(t, tag)
			stdin, stdout := startRole(t, selfCommand(t, tc.role, tag, rootArgEnv+"="+rootTag()))
			expectLine(t, stdout, "ready")
			ev := w.expect(t, tag, rootHookFork)
			tid, tgid := ev.tail.TID, ev.PID
			if got, ok := rootSlot(t, w.table, tid); !ok || got != tgid {
				t.Fatalf("before the drop: slot = %d, %v; want %d", got, ok, tgid)
			}
			_, err := io.WriteString(stdin, "\n")
			must(t, err)
			expectLine(t, stdout, "dropped")
			if got, ok := rootSlot(t, w.table, tid); ok != tc.keeps || (ok && got != tgid) {
				t.Fatalf("after the drop: slot = %d, %v; want present=%v", got, ok, tc.keeps)
			}
		})
	}
}

// Exercise file ownership and mode with unprivileged execs, then observe
// a real kernel helper with the host's normal module loader still in place.
func TestKernelUnexplainedRootHelperFile(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	tag := rootTag()
	w := loadUnexplainedRoot(t, tag)
	caller := subjectCopy(t, rootTag(), 0755)
	for _, tc := range []struct {
		name  string
		owner int
		mode  os.FileMode
		want  bool
	}{
		{"owned-by-user", rootTestUID, 0755, true},
		{"group-writable", 0, 0775, true},
		{"root-owned", 0, 0755, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(filepath.Dir(caller), tc.name)
			must(t, os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0700))
			must(t, os.Chown(path, tc.owner, 0))
			must(t, os.Chmod(path, tc.mode))
			// An ordinary user may run the same file without a helper alert.
			runRole(t, subjectCommand(t, caller, "inspect-helper", rootTag(), rootTestUID, rootArgEnv+"="+path))
			w.quiet(t, tag, tc.name)
			runRole(t, subjectCommand(t, caller, "inspect-helper", tag, rootTestUID, rootArgEnv+"="+path))
			if !tc.want {
				w.quiet(t, tag, tc.name)
				return
			}
			ev, ok := w.next(10*time.Second, func(ev rootReport) bool {
				return ev.tail.Hook == rootHookHelper && ev.Exe == tc.name
			})
			if !ok || ev.tail.Reason != rootReasonHelperFile || ev.tail.FileUID != uint32(tc.owner) ||
				ev.tail.FileMode&07777 != uint16(tc.mode) || ev.UID != uint32(tc.owner) {
				t.Fatalf("helper report = %+v, received=%v", ev, ok)
			}
		})
	}

	// An unavailable protocol asks the kernel's own module loader for a
	// module. A test load records the helper file even when it is safe.
	fd, err := unix.Socket(unix.AF_NETBEUI, unix.SOCK_DGRAM, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	if !errors.Is(err, unix.EAFNOSUPPORT) {
		t.Fatalf("module request returned %v", err)
	}
	ev, ok := w.next(10*time.Second, func(ev rootReport) bool {
		return ev.tail.Hook == rootHookHelper && ev.tail.Reason == 0 && ev.Exe != ""
	})
	if !ok || ev.tail.FileUID != 0 || ev.tail.FileMode&0022 != 0 {
		t.Fatalf("no root-owned kernel helper observed: %+v", ev)
	}
}

// With the table full, a legitimate root process whose insert failed is
// reported, and the report says the table was full.
func TestKernelUnexplainedRootTableFullStaysLoud(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	w := loadSmallUnexplainedRoot(t, "")
	tag := rootTag()
	w.fill(t, tag)()
	ev := w.expect(t, tag, rootHookExit)
	if ev.tail.Reason != rootReasonNoRecord|rootReasonTableFull {
		t.Fatalf("reason = %d, want NO_RECORD|TABLE_FULL", ev.tail.Reason)
	}
}

// A table that was full once excuses no other task: after the processes
// that filled it are gone, an unexplained root task is reported without the
// full-table caveat.
func TestKernelUnexplainedRootTableFullExcusesNoOtherTask(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	tag := rootTag()
	w := loadSmallUnexplainedRoot(t, tag)
	w.fill(t, rootTag())()
	w.drained(t)
	runRole(t, selfCommand(t, "exit", tag))
	requireRootReport(t, w.expect(t, tag, rootHookExit))
}

// A worker with no record of its own must not borrow a leader's missed
// insert, either for its report or to authorize its child.
func TestKernelUnexplainedRootMissBelongsToThread(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	for _, full := range []bool{false, true} {
		t.Run(fmt.Sprintf("full=%t", full), func(t *testing.T) {
			subject, child := rootTag(), rootTag()
			observer := loadUnexplainedRoot(t, subject)
			target := filepath.Join(t.TempDir(), child)
			must(t, os.Symlink("/bin/true", target))
			cmd := selfCommand(t, "worker-fork", subject, rootArgEnv+"="+target)
			stdin, stdout := startRole(t, cmd)
			expectLine(t, stdout, "ready")
			worker := observer.expect(t, subject, rootHookCommit)
			w := loadRootWatch(t, "", 256, func(c *ebpf.Collection) {
				ok, miss := c.Maps[bpfprog.UnexplainedRootMapRootOk], c.Maps[bpfprog.UnexplainedRootMapRootMiss]
				leaderID := uint64(worker.PID)<<32 | uint64(worker.PID)
				workerID := uint64(worker.PID)<<32 | uint64(worker.tail.TID)
				var leaderFound, workerFound bool
				for key, slot := range rootEntries(t, ok) {
					switch slot.PidTgid {
					case leaderID:
						leaderFound = true
						must(t, miss.Update(key, bpfprog.UnexplainedRootRootSlot{PidTgid: leaderID}, ebpf.UpdateNoExist))
					case workerID:
						workerFound = true
					default:
						continue
					}
					must(t, ok.Delete(key))
				}
				if !leaderFound || !workerFound {
					t.Fatal("expected separate records for the waiting worker and its leader")
				}
				if full {
					fillRootMap(t, ok)
					fillRootMap(t, miss)
				}
			})
			_, err := io.WriteString(stdin, "\n")
			must(t, err)
			must(t, cmd.Wait())
			requireRootReport(t, w.expect(t, subject, rootHookFork))
			requireRootReport(t, w.expect(t, child, rootHookExit))
		})
	}
}

// Kernel task addresses never occupy these low keys.
func fillRootMap(t *testing.T, table *ebpf.Map) func() {
	t.Helper()
	var k uint64 = 1
	for ; k <= uint64(table.MaxEntries())+1; k++ {
		err := table.Update(k, bpfprog.UnexplainedRootRootSlot{}, ebpf.UpdateNoExist)
		if errors.Is(err, unix.E2BIG) {
			return func() {
				for i := uint64(1); i < k; i++ {
					must(t, table.Delete(i))
				}
			}
		}
		must(t, err)
	}
	t.Fatal("tracking map exceeded its configured capacity")
	return nil
}

// A drop racing the startup scan must veto the old credential snapshot
// in either destination, including when the primary table later has room.
func TestKernelUnexplainedRootStartupDrop(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	for _, tc := range []struct {
		name string
		full bool
	}{{"room for tombstones", false}, {"both tables exhausted", true}} {
		t.Run(tc.name, func(t *testing.T) {
			tag := rootTag()
			observer := loadUnexplainedRoot(t, tag)
			cmd := selfCommand(t, "drop", tag, rootArgEnv+"="+rootTag())
			stdin, stdout := startRole(t, cmd)
			expectLine(t, stdout, "ready")
			subject := observer.expect(t, tag, rootHookFork)
			loadRootWatch(t, "", 256, func(c *ebpf.Collection) {
				ok, miss := c.Maps[bpfprog.UnexplainedRootMapRootOk], c.Maps[bpfprog.UnexplainedRootMapRootMiss]
				ctl := c.Maps[bpfprog.UnexplainedRootMapRootCtl]
				before := rootEntries(t, ok)
				var key uint64
				for k, slot := range before {
					if uint32(slot.PidTgid) == subject.tail.TID {
						key = k
						break
					}
				}
				if key == 0 {
					t.Fatal("startup scan missed the subject")
				}
				var releaseOK, releaseMiss func()
				if tc.full {
					keepOnly(t, ok, miss, subject.PID)
					must(t, ok.Delete(key))
					releaseOK, releaseMiss = fillRootMap(t, ok), fillRootMap(t, miss)
				}
				// Disarmed, every new root process takes a slot if it finds one.
				must(t, ctl.Update(rootCtlArmed, uint64(0), ebpf.UpdateAny))
				_, err := io.WriteString(stdin, "\n")
				must(t, err)
				expectLine(t, stdout, "dropped")
				for _, table := range []*ebpf.Map{ok, miss} {
					entries := rootEntries(t, table)
					slot, found := entries[key]
					if slot.PidTgid != 0 || slot.PendingSetid != 0 || (!tc.full && !found) {
						t.Fatal("startup drop did not revoke the subject")
					}
				}
				if tc.full {
					releaseOK()
					releaseMiss()
					// Leave room for a stale snapshot in either table. A live
					// sibling supplies root credentials for the replay.
					var sibling uint64
					for k, slot := range before {
						if k != key && slot.PidTgid>>32 == before[key].PidTgid>>32 {
							sibling = k
							break
						}
					}
					if sibling == 0 {
						t.Fatal("no privileged sibling for the startup replay")
					}
					must(t, ok.Delete(sibling))
					must(t, seedUnexplainedRoot(c.Programs[bpfprog.UnexplainedRootProgCsmRootSeed]))
					if rootEntries(t, ok)[sibling].PidTgid != 0 || rootEntries(t, miss)[sibling].PidTgid != 0 {
						t.Fatal("startup accepted a snapshot after losing a revocation")
					}
				}
				must(t, ctl.Update(rootCtlArmed, uint64(1), ebpf.UpdateAny))
			})
		})
	}
}

// While the table stays full, the child of a process whose own insert
// failed is as legitimate as its parent, so its report carries the
// full-table caveat instead of a bare missing record.
func TestKernelUnexplainedRootMissedParentPassesItOn(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	w := loadSmallUnexplainedRoot(t, "")
	w.fill(t, rootTag())
	parent, child := rootTag(), rootTag()
	target := filepath.Join(t.TempDir(), child)
	must(t, os.Symlink("/bin/true", target))
	runRole(t, subjectCommand(t, subjectLink(t, parent), "spawn", parent, 0, rootArgEnv+"="+target))
	if ev := w.expect(t, parent, rootHookFork); ev.tail.Reason != rootReasonNoRecord|rootReasonTableFull {
		t.Fatalf("parent reason = %d, want NO_RECORD|TABLE_FULL from its own failed insert", ev.tail.Reason)
	}
	if ev := w.expect(t, child, rootHookExit); ev.tail.Reason != rootReasonNoRecord|rootReasonTableFull {
		t.Fatalf("child reason = %d, want NO_RECORD|TABLE_FULL", ev.tail.Reason)
	}
}

// missedSubject starts a root process while the table is full, so its
// threads are noted as missed, then drains the table and returns the
// process waiting for its cue.
func missedSubject(t *testing.T, w *rootWatch, role, tag string, env ...string) (*exec.Cmd, io.WriteCloser, *bufio.Reader) {
	t.Helper()
	release := w.fill(t, rootTag())
	cmd := selfCommand(t, role, tag, env...)
	stdin, stdout := startRole(t, cmd)
	expectLine(t, stdout, "ready")
	release()
	w.drained(t)
	return cmd, stdin, stdout
}

// A missed root thread is reported once the table has room again, and that
// report records it: it is vouched from then on.
func TestKernelUnexplainedRootMissedTaskHeals(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	t.Run("fork twice", func(t *testing.T) {
		control, subject := rootTag(), rootTag()
		w := loadSmallUnexplainedRoot(t, control)
		cmd, stdin, stdout := missedSubject(t, w, "fork-on-cue", subject)
		for range 2 {
			_, err := io.WriteString(stdin, "\n")
			must(t, err)
			expectLine(t, stdout, "forked")
		}
		ev := w.expect(t, subject, rootHookFork)
		if ev.tail.Reason != rootReasonNoRecord|rootReasonTableFull {
			t.Fatalf("first report reason = %d, want NO_RECORD|TABLE_FULL", ev.tail.Reason)
		}
		tid, tgid := ev.tail.TID, ev.PID
		if got, ok := rootSlot(t, w.table, tid); !ok || got != tgid {
			t.Fatalf("after the report: slot = %d, %v; want %d", got, ok, tgid)
		}
		if _, ok := rootSlot(t, w.miss, tid); ok {
			t.Fatal("after the report: the healed thread is still noted as missed")
		}
		// The second fork and the exit must stay silent.
		must(t, stdin.Close())
		must(t, cmd.Wait())
		w.quiet(t, control, subject)
	})
	t.Run("exec", func(t *testing.T) {
		control, subject, program := rootTag(), rootTag(), rootTag()
		path := filepath.Join(t.TempDir(), program)
		must(t, os.Symlink("/bin/true", path))
		w := loadSmallUnexplainedRoot(t, control)
		cmd, stdin, _ := missedSubject(t, w, "exec-on-cue", subject, rootArgEnv+"="+path)
		_, err := io.WriteString(stdin, "\n")
		must(t, err)
		must(t, cmd.Wait())
		if ev := w.expect(t, subject, rootHookExec); ev.tail.Reason != rootReasonNoRecord|rootReasonTableFull {
			t.Fatalf("exec report reason = %d, want NO_RECORD|TABLE_FULL", ev.tail.Reason)
		}
		// The program the healed thread runs must stay silent.
		w.quiet(t, control, program)
	})
}

// A missed root thread that drops every root id loses its note with its
// slot. Regaining root afterwards takes an exec or setuid call, which
// writes a fresh entry, or an exploit, which this harness cannot run.
func TestKernelUnexplainedRootDropClearsMiss(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	tag := rootTag()
	w := loadSmallUnexplainedRoot(t, tag)
	w.fill(t, rootTag())
	stdin, stdout := startRole(t, selfCommand(t, "drop", tag, rootArgEnv+"="+rootTag()))
	expectLine(t, stdout, "ready")
	ev := w.expect(t, tag, rootHookFork)
	if ev.tail.Reason != rootReasonNoRecord|rootReasonTableFull {
		t.Fatalf("reason = %d, want NO_RECORD|TABLE_FULL from the thread's own failed insert", ev.tail.Reason)
	}
	tid, tgid := ev.tail.TID, ev.PID
	if got, ok := rootSlot(t, w.miss, tid); !ok || got != tgid {
		t.Fatalf("before the drop: miss = %d, %v; want %d", got, ok, tgid)
	}
	if _, ok := rootSlot(t, w.table, tid); ok {
		t.Fatal("before the drop: the missed thread has a slot")
	}
	_, err := io.WriteString(stdin, "\n")
	must(t, err)
	expectLine(t, stdout, "dropped")
	if got, ok := rootSlot(t, w.miss, tid); ok {
		t.Fatalf("after the drop: miss = %d, want none", got)
	}
}

func TestKernelUnexplainedRootRefusesPrivatePIDNamespace(t *testing.T) {
	if unexplainedRootRole(t) {
		return
	}
	cmd := selfCommand(t, "pidns", "")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
	runRole(t, cmd)
}
