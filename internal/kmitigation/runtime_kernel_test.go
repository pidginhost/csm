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
	if len(os.Args) != 3 || os.Args[1] != "afalg-socket" {
		os.Exit(m.Run())
	}
	// The LSM hook sees all host processes and reports their kernel PIDs,
	// which may differ from the PIDs visible inside the test container.
	runtime.LockOSThread()
	if err := os.WriteFile("/proc/thread-self/comm", []byte(os.Args[2]), 0); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fd, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
	switch {
	case err == nil:
		_ = unix.Close(fd)
		fmt.Println("allowed")
	case errors.Is(err, unix.EAFNOSUPPORT):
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

// runAFAlgChild returns the probe's unique task name. An inherited
// descriptor permits executing it without granting the child traversal of
// the root-owned Go build directories.
func runAFAlgChild(t *testing.T, uid uint32, longPath bool, want string) string {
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
	child := exec.CommandContext(ctx, "/proc/self/fd/3", "afalg-socket", comm)
	child.ExtraFiles = []*os.File{file}
	child.Env = []string{}
	child.Stderr = os.Stderr
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	out, err := child.Output()
	if err != nil {
		t.Fatalf("AF_ALG child: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("AF_ALG socket as uid %d = %q, want %q", uid, got, want)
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
