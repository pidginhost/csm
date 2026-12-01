//go:build linux && bpf && kernelintegration

package kmitigation_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
)

const afAlgChildEnv = "CSM_KMIT_AFALG_CHILD"

// openAFAlgChild runs in the re-executed child and prints the socket result.
// EAFNOSUPPORT means the LSM hook let the call through to a kernel without
// AF_ALG, which counts as not refused.
func openAFAlgChild() bool {
	if os.Getenv(afAlgChildEnv) != "1" {
		return false
	}
	fd, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
	switch {
	case err == nil:
		_ = unix.Close(fd)
		fmt.Println("afalg-result=allowed")
	case errors.Is(err, unix.EAFNOSUPPORT):
		fmt.Println("afalg-result=allowed")
	case errors.Is(err, unix.EPERM):
		fmt.Println("afalg-result=EPERM")
	default:
		fmt.Printf("afalg-result=%v\n", err)
	}
	return true
}

// runAFAlgChild re-executes this test binary as uid 1001. An inherited
// descriptor permits executing it without granting the child traversal of
// the root-owned Go build directories.
func runAFAlgChild(t *testing.T, testName string, longPath bool) string {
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
	child := exec.CommandContext(ctx, "/proc/self/fd/3", "-test.run=^"+testName+"$", "-test.count=1")
	child.ExtraFiles = []*os.File{file}
	child.Env = []string{afAlgChildEnv + "=1"}
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1001, Gid: 1001}}
	out, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("AF_ALG child: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "afalg-result="); ok {
			return v
		}
	}
	t.Fatalf("AF_ALG child printed no result:\n%s", out)
	return ""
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

func nextEvent(t *testing.T, h *kmitigation.Handle, wait time.Duration) (kmitigation.Event, bool) {
	t.Helper()
	select {
	case work, ok := <-h.Reader.Events():
		if !ok {
			t.Fatal("event channel closed")
		}
		var got kmitigation.Event
		work.Process(func(ev kmitigation.Event) { got = ev })
		return got, true
	case <-time.After(wait):
		return kmitigation.Event{}, false
	}
}

func TestKernelAFAlgBlockRefusesNonRoot(t *testing.T) {
	if openAFAlgChild() {
		return
	}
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
		if got := runAFAlgChild(t, t.Name(), tc.longPath); got != "EPERM" {
			t.Fatalf("non-root AF_ALG socket in block mode = %s, want EPERM", got)
		}
		ev, ok := nextEvent(t, h, 5*time.Second)
		if !ok {
			t.Fatal("no event for the refused socket")
		}
		if ev.ParentComm != strings.TrimSpace(string(parent)) || ev.Exe != tc.wantExe {
			t.Fatalf("parent comm = %q, exe = %q; want %q, %q", ev.ParentComm, ev.Exe, strings.TrimSpace(string(parent)), tc.wantExe)
		}
		if !ev.Verdict.Refused() || ev.UID != 1001 || ev.Comm == "" || ev.PID == 0 {
			t.Fatalf("event = %+v, want refused by uid 1001 with comm and pid", ev)
		}
	}

}

func TestKernelAFAlgDetectObservesNonRoot(t *testing.T) {
	if openAFAlgChild() {
		return
	}
	requireAFAlgOpenable(t)
	h, stop := startAFAlgBlock(t, kmitigation.ModeDetect)
	defer stop()
	if got := runAFAlgChild(t, "TestKernelAFAlgDetectObservesNonRoot", false); got != "allowed" {
		t.Fatalf("non-root AF_ALG socket in detect mode = %s, want allowed", got)
	}
	ev, ok := nextEvent(t, h, 5*time.Second)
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
	fd, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
	if err == nil {
		_ = unix.Close(fd)
	} else if !errors.Is(err, unix.EAFNOSUPPORT) {
		t.Fatalf("root AF_ALG socket in block mode: %v, want allowed", err)
	}
	if ev, ok := nextEvent(t, h, 200*time.Millisecond); ok {
		t.Fatalf("root socket produced an event: %+v", ev)
	}
}

// The loader always sets the mode. A program loaded without it must still
// never refuse: zero is the header's fail-safe default.
func TestKernelAFAlgUnsetModeNeverRefuses(t *testing.T) {
	if openAFAlgChild() {
		return
	}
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
	attached, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["csm_block_af_alg"]})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := bpf.NewReader(coll.Maps["events"], coll.Maps["queue_stats"], kmitigation.DecodeEvent)
	if err != nil {
		_ = attached.Close()
		t.Fatal(err)
	}
	stop := reader.Start(context.Background())
	defer func() {
		_ = attached.Close()
		stop()
	}()

	if got := runAFAlgChild(t, "TestKernelAFAlgUnsetModeNeverRefuses", false); got != "allowed" {
		t.Fatalf("non-root AF_ALG socket with the mode unset = %s, want allowed", got)
	}
	select {
	case work := <-reader.Events():
		var ev kmitigation.Event
		work.Process(func(e kmitigation.Event) { ev = e })
		if ev.Verdict != kmitigation.VerdictObserved || ev.UID != 1001 {
			t.Fatalf("event = %+v, want observed by uid 1001", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event for the observed socket")
	}
}
