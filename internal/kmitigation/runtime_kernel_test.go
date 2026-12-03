//go:build linux && bpf && kernelintegration

package kmitigation_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgzerocopy"
	"github.com/pidginhost/csm/internal/queuehealth"
)

func TestAFAlgEventMatchesProbe(t *testing.T) {
	q := queuehealth.NewChannel[kmitigation.Event](2, time.Minute)
	q.TrySend(kmitigation.Event{Comm: "other", UID: 1001})
	q.TrySend(kmitigation.Event{Comm: "probe", UID: 1001})
	ev, ok := nextEvent(t, q.Items(), "probe", time.Second)
	if !ok || ev.Comm != "probe" {
		t.Fatalf("got %+v, want the probe's event", ev)
	}
}

func TestMain(m *testing.M) {
	if len(os.Args) != 3 || !probeActions[os.Args[1]] {
		os.Exit(m.Run())
	}
	// The LSM hook sees all host processes and reports their kernel PIDs,
	// which may differ from the PIDs visible inside the test container.
	runtime.LockOSThread()
	if err := os.WriteFile("/proc/thread-self/comm", []byte(os.Args[2]), 0); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	err := runProbeAction(os.Args[1])
	switch {
	case err == nil:
		fmt.Println("allowed")
	case os.Args[1] == "afalg-socket" && errors.Is(err, unix.EAFNOSUPPORT):
		// The hook allowed the call through to a kernel without AF_ALG.
		fmt.Println("allowed")
	case errors.Is(err, unix.EPERM):
		fmt.Println("EPERM")
	default:
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

var probeActions = map[string]bool{
	"afalg-socket": true, "afalg-splice": true, "afalg-write": true,
	"afalg-send": true, "afalg-read": true, "unix-write": true, "file-write": true,
}

// runProbeAction performs one probe syscall sequence in the child. Only the
// final operation's error is reported; setup failures exit the child.
func runProbeAction(action string) error {
	switch action {
	case "afalg-socket":
		fd, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		return err
	case "file-write":
		f, err := os.CreateTemp("", "csm-kmit-write-*")
		mustProbe(err)
		defer func() {
			mustProbe(f.Close())
			mustProbe(os.Remove(f.Name()))
		}()
		_, err = f.Write([]byte("probe"))
		return err
	case "unix-write":
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		mustProbe(err)
		_, err = unix.Write(pair[0], []byte("probe"))
		return err
	}
	op := afAlgHashOpSocket()
	data := make([]byte, 4096)
	switch action {
	case "afalg-splice":
		var pipe [2]int
		mustProbe(unix.Pipe(pipe[:]))
		_, err := unix.Write(pipe[1], data)
		mustProbe(err)
		_, err = unix.Splice(pipe[0], nil, op, nil, len(data), 0)
		return err
	case "afalg-write":
		_, err := unix.Write(op, data)
		return err
	case "afalg-send":
		return unix.Sendto(op, data, 0, nil)
	case "afalg-read":
		mustProbe(unix.Sendto(op, data, 0, nil))
		_, err := unix.Read(op, make([]byte, 32))
		return err
	}
	return fmt.Errorf("unknown probe action %q", action)
}

// afAlgHashOpSocket opens a sha256 AF_ALG operation socket. accept4 goes
// through the raw syscall because the unix package cannot decode an AF_ALG
// peer address.
func afAlgHashOpSocket() int {
	fd, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
	mustProbe(err)
	mustProbe(unix.Bind(fd, &unix.SockaddrALG{Type: "hash", Name: "sha256"}))
	op, _, errno := unix.Syscall6(unix.SYS_ACCEPT4, uintptr(fd), 0, 0, unix.SOCK_CLOEXEC, 0, 0)
	if errno != 0 {
		mustProbe(errno)
	}
	return int(op)
}

func mustProbe(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe setup:", err)
		os.Exit(1)
	}
}

// runAFAlgChild runs the AF_ALG socket probe; see runProbe.
func runAFAlgChild(t *testing.T, uid uint32, longPath bool, want string) string {
	t.Helper()
	return runProbe(t, "afalg-socket", uid, longPath, want)
}

// runProbe runs one probe action as uid and returns its unique task name. An
// inherited descriptor permits executing the test binary without granting
// the child traversal of the root-owned Go build directories.
func runProbe(t *testing.T, action string, uid uint32, longPath bool, want string) string {
	t.Helper()
	attr := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	return runProbeAs(t, action, attr, longPath, want)
}

func runProbeAs(t *testing.T, action string, attr *syscall.SysProcAttr, longPath bool, want string) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if longPath {
		dir := filepath.Join(t.TempDir(), strings.Repeat("x", 160), strings.Repeat("y", 160))
		if mkdirErr := os.MkdirAll(dir, 0700); mkdirErr != nil {
			t.Fatal(mkdirErr)
		}
		binary, readErr := os.ReadFile(executable)
		if readErr != nil {
			t.Fatal(readErr)
		}
		executable = filepath.Join(dir, "test")
		if writeErr := os.WriteFile(executable, binary, 0755); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	file, err := os.Open(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	comm := rand.Text()[:15] // TASK_COMM_LEN includes a trailing NUL.
	child := exec.CommandContext(ctx, "/proc/self/fd/3", action, comm)
	child.ExtraFiles = []*os.File{file}
	child.Env = []string{}
	child.Stderr = os.Stderr
	child.SysProcAttr = attr
	out, err := child.Output()
	if err != nil {
		t.Fatalf("AF_ALG child: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("%s as uid %d = %q, want %q", action, attr.Credential.Uid, got, want)
	}
	return comm
}

// requireAFAlgOpenable fails when the kernel refuses AF_ALG to root before
// any CSM program is attached. Such a kernel (Docker Desktop's linuxkit does)
// cannot show the difference between detect and block, so the case is
// reported as unevaluable rather than passed.
func requireAFAlgOpenable(t *testing.T) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
	if err == nil {
		_ = unix.Close(fd)
		return
	}
	if errors.Is(err, unix.EAFNOSUPPORT) {
		return
	}
	t.Fatalf("this kernel refuses AF_ALG sockets with no CSM program attached (%v); detect and root cases need a kernel that allows them", err)
}

func startAFAlgBlock(t *testing.T, mode kmitigation.Mode) (*kmitigation.Handle, func()) {
	t.Helper()
	h, err := kmitigation.Start(mode, afalgblock.Entry.Spec)
	if err != nil {
		t.Fatalf("Start(%s): %v", mode, err)
	}
	stop := h.Reader.Start(context.Background())
	return h, func() {
		if err := h.Detach(); err != nil {
			t.Error(err)
		}
		stop()
		h.Close()
	}
}

func nextEvent(t *testing.T, events <-chan queuehealth.Work[kmitigation.Event], comm string, wait time.Duration) (kmitigation.Event, bool) {
	t.Helper()
	timeout := time.After(wait)
	for {
		select {
		case work, ok := <-events:
			if !ok {
				t.Fatal("event channel closed")
			}
			var ev kmitigation.Event
			work.Process(func(e kmitigation.Event) { ev = e })
			if ev.Comm == comm {
				return ev, true
			}
		case <-timeout:
			return kmitigation.Event{}, false
		}
	}
}

func TestKernelAFAlgBlockRefusesNonRoot(t *testing.T) {
	h, stop := startAFAlgBlock(t, kmitigation.ModeBlock)
	defer stop()
	parent, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		longPath bool
		wantExe  string
	}{{false, executable}, {true, ""}} {
		comm := runAFAlgChild(t, 1001, tc.longPath, "EPERM")
		ev, ok := nextEvent(t, h.Reader.Events(), comm, 5*time.Second)
		if !ok {
			t.Fatal("no event for the refused socket")
		}
		if ev.ParentComm != strings.TrimSpace(string(parent)) || ev.Exe != tc.wantExe {
			t.Fatalf("parent comm = %q, exe = %q; want %q, %q", ev.ParentComm, ev.Exe, strings.TrimSpace(string(parent)), tc.wantExe)
		}
		if !ev.Verdict.Refused() || ev.UID != 1001 || ev.PID == 0 {
			t.Fatalf("event = %+v, want refused by uid 1001 with comm and pid", ev)
		}
	}
}

func TestKernelAFAlgDetectObservesNonRoot(t *testing.T) {
	requireAFAlgOpenable(t)
	h, stop := startAFAlgBlock(t, kmitigation.ModeDetect)
	defer stop()
	comm := runAFAlgChild(t, 1001, false, "allowed")
	ev, ok := nextEvent(t, h.Reader.Events(), comm, 5*time.Second)
	if !ok {
		t.Fatal("no event for the observed socket")
	}
	if ev.Verdict != kmitigation.VerdictObserved || ev.UID != 1001 {
		t.Fatalf("event = %+v, want observed by uid 1001", ev)
	}
}

func TestKernelAFAlgBlockAllowsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatalf("kernel tests run as root, euid = %d", os.Geteuid())
	}
	requireAFAlgOpenable(t)
	h, stop := startAFAlgBlock(t, kmitigation.ModeBlock)
	defer stop()
	comm := runAFAlgChild(t, 0, false, "allowed")
	if ev, ok := nextEvent(t, h.Reader.Events(), comm, 200*time.Millisecond); ok {
		t.Fatalf("root socket produced an event: %+v", ev)
	}
}

// The loader always sets the mode. A program loaded without it must still
// never refuse: zero is the header's fail-safe default.
func TestKernelAFAlgUnsetModeNeverRefuses(t *testing.T) {
	requireAFAlgOpenable(t)
	spec, err := afalgblock.Entry.Spec()
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	reader, err := bpf.NewReader(coll.Maps[afalgblock.AFAlgBlockMapEvents], coll.Maps[afalgblock.AFAlgBlockMapQueueStats], kmitigation.DecodeEvent)
	if err != nil {
		t.Fatal(err)
	}
	stop := reader.Start(context.Background())
	defer stop()
	attached, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs[afalgblock.AFAlgBlockProgCsmBlockAfAlg]})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := attached.Close(); err != nil {
			t.Error(err)
		}
	}()

	comm := runAFAlgChild(t, 1001, false, "allowed")
	ev, ok := nextEvent(t, reader.Events(), comm, 5*time.Second)
	if !ok {
		t.Fatal("no event for the observed socket")
	}
	if ev.Verdict != kmitigation.VerdictObserved || ev.UID != 1001 {
		t.Fatalf("event = %+v, want observed by uid 1001", ev)
	}
}

func startAFAlgZerocopy(t *testing.T, mode kmitigation.Mode) (*kmitigation.Handle, func()) {
	t.Helper()
	h, err := kmitigation.Start(mode, afalgzerocopy.Entry.Spec)
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			t.Fatalf("Start(%s): %+v", mode, verr) // %+v prints the full verifier log
		}
		t.Fatalf("Start(%s): %v", mode, err)
	}
	stop := h.Reader.Start(context.Background())
	return h, func() {
		if err := h.Detach(); err != nil {
			t.Error(err)
		}
		stop()
		h.Close()
	}
}

func TestKernelAFAlgZerocopyBlockRefusesSplice(t *testing.T) {
	requireAFAlgOpenable(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h, stop := startAFAlgZerocopy(t, kmitigation.ModeBlock)
	defer stop()
	for _, action := range []string{"afalg-splice", "afalg-write"} {
		comm := runProbe(t, action, 1001, false, "EPERM")
		ev, ok := nextEvent(t, h.Reader.Events(), comm, 5*time.Second)
		if !ok {
			t.Fatalf("%s: no event", action)
		}
		if !ev.Verdict.Refused() || ev.UID != 1001 {
			t.Fatalf("%s: event %+v, want refused for uid 1001", action, ev)
		}
		// The hook cannot resolve a path; the event names the executable file.
		if ev.Exe != filepath.Base(executable) {
			t.Fatalf("%s: exe = %q, want %q", action, ev.Exe, filepath.Base(executable))
		}
	}
	for _, uid := range []uint32{0, 1001} {
		comm := runProbe(t, "afalg-send", uid, false, "allowed")
		if ev, ok := nextEvent(t, h.Reader.Events(), comm, 200*time.Millisecond); ok {
			t.Fatalf("send as uid %d produced an event: %+v", uid, ev)
		}
	}
}

func TestKernelAFAlgZerocopyDetectObservesSplice(t *testing.T) {
	requireAFAlgOpenable(t)
	h, stop := startAFAlgZerocopy(t, kmitigation.ModeDetect)
	defer stop()
	comm := runProbe(t, "afalg-splice", 1001, false, "allowed")
	ev, ok := nextEvent(t, h.Reader.Events(), comm, 5*time.Second)
	if !ok {
		t.Fatal("no event for the observed splice")
	}
	if ev.Verdict != kmitigation.VerdictObserved || ev.UID != 1001 {
		t.Fatalf("event = %+v, want observed by uid 1001", ev)
	}
}

// Both probes see uid 0. Only the first has uid 0 on the host. Their host
// groups are reversed so using the gid instead of the uid fails this test.
func TestKernelAFAlgZerocopyExemptsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatalf("kernel tests run as root, euid = %d", os.Geteuid())
	}
	requireAFAlgOpenable(t)
	const mappedUID = 1001
	hostRoot := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: 1001}}
	mappedRoot := &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: mappedUID, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: 1}},
		Credential:  &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true},
	}
	for _, tc := range []struct {
		mode    kmitigation.Mode
		result  string
		verdict kmitigation.Verdict
	}{
		{kmitigation.ModeDetect, "allowed", kmitigation.VerdictObserved},
		{kmitigation.ModeBlock, "EPERM", kmitigation.VerdictRefused},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			h, stop := startAFAlgZerocopy(t, tc.mode)
			defer stop()
			for _, action := range []string{"afalg-splice", "afalg-write"} {
				root := runProbeAs(t, action, hostRoot, false, "allowed")
				marker := runProbeAs(t, action, mappedRoot, false, tc.result)
				ev := requireNoEventBefore(t, h.Reader.Events(), root, marker)
				if ev.UID != mappedUID || ev.Verdict != tc.verdict {
					t.Fatalf("%s: event %+v, want host uid %d and verdict %v", action, ev, mappedUID, tc.verdict)
				}
			}
			for stage, status := range h.Reader.QueueStatuses(time.Now()) {
				if status.DroppedTotal != 0 {
					t.Fatalf("%s lost %d events while checking for silent root writes", stage, status.DroppedTotal)
				}
			}
		})
	}
}

// requireNoEventBefore fails if comm's event arrives before marker's. The
// ring buffer keeps order and comm's probe exited before marker's started, so
// the marker's event bounds the wait.
func requireNoEventBefore(t *testing.T, events <-chan queuehealth.Work[kmitigation.Event], comm, marker string) kmitigation.Event {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case work, ok := <-events:
			if !ok {
				t.Fatal("event channel closed")
			}
			var ev kmitigation.Event
			work.Process(func(e kmitigation.Event) { ev = e })
			switch ev.Comm {
			case comm:
				t.Fatalf("unexpected event: %+v", ev)
			case marker:
				return ev
			}
		case <-timeout:
			t.Fatalf("no event for the marker probe %q", marker)
		}
	}
}

// The hook runs on every read and write on the host; anything that is not
// a write into an AF_ALG socket must pass silently, even in block mode.
func TestKernelAFAlgZerocopyIgnoresOtherFiles(t *testing.T) {
	for _, action := range []string{"file-write", "unix-write", "afalg-read"} {
		t.Run(action, func(t *testing.T) {
			if action == "afalg-read" {
				requireAFAlgOpenable(t)
			}
			h, stop := startAFAlgZerocopy(t, kmitigation.ModeBlock)
			defer stop()
			comm := runProbe(t, action, 1001, false, "allowed")
			if ev, ok := nextEvent(t, h.Reader.Events(), comm, 200*time.Millisecond); ok {
				t.Fatalf("%s produced an event: %+v", action, ev)
			}
		})
	}
}

// The verifier must accept the program in both modes, including on kernels
// that refuse AF_ALG for other reasons.
func TestKernelAFAlgZerocopyLoads(t *testing.T) {
	for _, mode := range []kmitigation.Mode{kmitigation.ModeDetect, kmitigation.ModeBlock} {
		_, stop := startAFAlgZerocopy(t, mode)
		stop()
	}
}
