//go:build linux && kernelintegration

package workerproc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	unitHelperOps["probe"] = probeOp
	unitHelperOps["alloc"] = allocOp
	unitHelperOps["fsize"] = fsizeOp
	unitHelperOps["read"] = readOp
	unitHelperOps["stall"] = stallOp
	unitHelperOps["churn"] = churnOp
}

// readOp reads the file named by the payload and reports the error, if any.
func readOp(payload json.RawMessage) Frame {
	var path string
	if err := json.Unmarshal(payload, &path); err != nil {
		return Frame{Error: err.Error()}
	}
	_, err := os.ReadFile(path) // #nosec G304 -- test helper reading a test-made file.
	out, _ := json.Marshal(map[string]string{"error": errText(err)})
	return Frame{Payload: out}
}

type probeResult struct {
	UID                                           int
	INET, INET6, Home, Shadow, Spool, Personality string
	OOMScoreAdj, Cgroup                           string
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func probeOp(json.RawMessage) Frame {
	r := probeResult{UID: os.Getuid()}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	r.INET = errText(err)
	fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_STREAM, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	r.INET6 = errText(err)
	_, err = os.ReadDir("/home")
	r.Home = errText(err)
	f, err := os.Open("/etc/shadow")
	if err == nil {
		_ = f.Close()
	}
	r.Shadow = errText(err)
	_, err = os.ReadDir("/var/spool/exim/input")
	r.Spool = errText(err)
	// ADDR_NO_RANDOMIZE: a persona change the unit must refuse.
	_, _, errno := unix.Syscall(unix.SYS_PERSONALITY, 0x0040000, 0, 0)
	if errno != 0 {
		r.Personality = errno.Error()
	}
	if b, readErr := os.ReadFile("/proc/self/oom_score_adj"); readErr == nil {
		r.OOMScoreAdj = strings.TrimSpace(string(b))
	}
	if b, readErr := os.ReadFile("/proc/self/cgroup"); readErr == nil {
		r.Cgroup = string(b)
	}
	out, _ := json.Marshal(r)
	return Frame{Payload: out}
}

// allocOp allocates the payload's MiB and has the kernel fill every page by
// reading /dev/zero with raw syscalls. Go-level writes would be instrumented
// under -race, and the race runtime releasing its shadow memory under pressure
// keeps the cgroup reclaiming at its cap instead of reaching an OOM kill:
// a test artifact, since production workers are never race builds.
func allocOp(payload json.RawMessage) Frame {
	var mib int
	if err := json.Unmarshal(payload, &mib); err != nil {
		return Frame{Error: err.Error()}
	}
	if err := fillAnon(mib); err != nil {
		return Frame{Error: err.Error()}
	}
	return Frame{Payload: json.RawMessage(`{}`)}
}

func fillAnon(mib int) error {
	b, err := unix.Mmap(-1, 0, mib<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return err
	}
	zero, err := unix.Open("/dev/zero", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(zero) }()
	const chunk = 1 << 20
	for off := 0; off < len(b); off += chunk {
		// #nosec G103 -- the kernel writes into our own anonymous mapping.
		if _, _, errno := unix.Syscall(unix.SYS_READ, uintptr(zero), uintptr(unsafe.Pointer(&b[off])), chunk); errno != 0 {
			return errno
		}
	}
	runtime.KeepAlive(b)
	return nil
}

type stallRequest struct {
	AnonMiB int
	File    string
}

// pageSink keeps the compiler from dropping the page reads.
var pageSink byte

// stallOp holds AnonMiB and then touches a mapped file without end. With less
// room than the file needs, the kernel frees its pages as fast as they fault
// back in, and never runs out of pages to free.
func stallOp(payload json.RawMessage) Frame {
	var req stallRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return Frame{Error: err.Error()}
	}
	if err := fillAnon(req.AnonMiB); err != nil {
		return Frame{Error: err.Error()}
	}
	f, err := os.Open(req.File) // #nosec G304 -- test helper reading a test-made file.
	if err != nil {
		return Frame{Error: err.Error()}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Frame{Error: err.Error()}
	}
	pages, err := unix.Mmap(int(f.Fd()), 0, int(st.Size()), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return Frame{Error: err.Error()}
	}
	for {
		for off := 0; off < len(pages); off += os.Getpagesize() {
			pageSink += pages[off]
		}
	}
}

type churnRequest struct {
	File string
	For  time.Duration
}

// churnOp reads a file over and over: file cache fills the cgroup, but
// nothing keeps the kernel from freeing it.
func churnOp(payload json.RawMessage) Frame {
	var req churnRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return Frame{Error: err.Error()}
	}
	f, err := os.Open(req.File) // #nosec G304 -- test helper reading a test-made file.
	if err != nil {
		return Frame{Error: err.Error()}
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	for end := time.Now().Add(req.For); time.Now().Before(end); {
		if _, err := f.Read(buf); errors.Is(err, io.EOF) {
			_, err = f.Seek(0, io.SeekStart)
			if err != nil {
				return Frame{Error: err.Error()}
			}
		} else if err != nil {
			return Frame{Error: err.Error()}
		}
	}
	return Frame{Payload: json.RawMessage(`{}`)}
}

// fsizeOp writes 2 MiB into a memfd and reports the write error.
func fsizeOp(json.RawMessage) Frame {
	fd, err := unix.MemfdCreate("fsize", unix.MFD_CLOEXEC)
	if err != nil {
		return Frame{Error: err.Error()}
	}
	f := os.NewFile(uintptr(fd), "fsize")
	defer f.Close()
	_, err = f.Write(make([]byte, 2<<20))
	out, _ := json.Marshal(map[string]string{"error": errText(err)})
	return Frame{Payload: out}
}

// kernelUnitConfig runs a copy of this test binary as a real transient unit.
// The copy lives under /var/lib: PrivateTmp hides /tmp from the unit, and the
// dynamic user must be able to traverse to it.
func kernelUnitConfig(t *testing.T, memory, fsize uint64) UnitConfig {
	t.Helper()
	if os.Getuid() != 0 {
		t.Fatal("kernel unit tests need root under systemd")
	}
	dir, err := os.MkdirTemp("/var/lib", "csm-workerproc-ktest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if chmodErr := os.Chmod(dir, 0o755); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	bin := filepath.Join(dir, "workerproc.test")
	src, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = StopUnits(ctx, "csm-parse-worker-ktest-")
	})
	return UnitConfig{
		Prefix:        "csm-parse-worker-ktest",
		Command:       bin,
		Args:          []string{unitHelperArg, "1"},
		MemoryLimit:   memory,
		FileSizeLimit: fsize,
		RuntimeMax:    10 * time.Minute,
		StartTimeout:  10 * time.Second,
		Protocol:      1,
		Limits:        Limits{MaxFrameBytes: 1 << 20, MaxFDs: 1},
		Log:           func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) },
	}
}

func kernelSupervisor(t *testing.T, cfg UnitConfig) *Supervisor {
	t.Helper()
	s, err := New(Config{Name: "unit worker", Launch: UnitLauncher(cfg), Timeout: 30 * time.Second, Limits: cfg.Limits})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

func callInto(t *testing.T, s *Supervisor, op string, payload string, out any) error {
	t.Helper()
	_, _, err := s.Call(context.Background(), Frame{Op: op, Payload: json.RawMessage(payload)}, nil, func(reply Frame, _ []*os.File) (bool, error) {
		if out == nil {
			return false, nil
		}
		return false, json.Unmarshal(reply.Payload, out)
	})
	return err
}

// uncachedFile writes a file beside the worker's binary and drops it from the
// page cache: cached pages stay charged to the test, not to the worker.
func uncachedFile(t *testing.T, cfg UnitConfig, size int) string {
	t.Helper()
	path := filepath.Join(filepath.Dir(cfg.Command), "data")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Real bytes: reading a hole need not touch the disk.
	block := bytes.Repeat([]byte("csm!"), 1<<18)
	for written := 0; written < size; written += len(block) {
		if _, err := f.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED); err != nil {
		t.Fatal(err)
	}
	return path
}

// startedUnit serves one light request, so the supervisor has a worker, and
// returns that worker.
func startedUnit(t *testing.T, s *Supervisor) *unitProcess {
	t.Helper()
	if err := callInto(t, s, "sleep", `0`, nil); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.child == nil {
		t.Fatal("worker retired after the setup request")
	}
	return s.child.proc.(*unitProcess)
}

func TestKernelUnitLauncherLockdown(t *testing.T) {
	cfg := kernelUnitConfig(t, 128<<20, 1<<20)
	if _, err := os.Stat("/var/spool/exim/input"); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll("/var/spool/exim/input", 0o750); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove("/var/spool/exim/input") })
	}
	s := kernelSupervisor(t, cfg)
	var r probeResult
	if err := callInto(t, s, "probe", `{}`, &r); err != nil {
		t.Fatal(err)
	}
	if r.UID == 0 {
		t.Fatal("worker runs as root")
	}
	if !strings.Contains(r.INET, "address family not supported") || r.INET6 == "" {
		t.Fatalf("network sockets: inet %q inet6 %q", r.INET, r.INET6)
	}
	if r.Home == "" || r.Shadow == "" || r.Spool == "" || r.Personality == "" {
		t.Fatalf("file access: %+v", r)
	}
	// A host-wide OOM prefers the parser, and the unit's own slice
	// under system.slice carries its OOM count past the unit's removal.
	if r.OOMScoreAdj != "1000" || !strings.Contains(r.Cgroup, "/system.slice/"+unitSlice(cfg.Prefix)+"/") {
		t.Fatalf("oom_score_adj %q, cgroup %q", r.OOMScoreAdj, r.Cgroup)
	}
	s.mu.Lock()
	p := s.child.proc.(*unitProcess)
	s.mu.Unlock()
	if p.cg.v2 {
		if got := readTrim(t, filepath.Join(filepath.Dir(p.cg.dir), "cpu.weight")); got != "50" {
			t.Fatalf("slice CPU weight = %s, want the daemon's weight", got)
		}
	}
	var w struct{ Error string }
	if err := callInto(t, s, "fsize", `{}`, &w); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.Error, "file too large") {
		t.Fatalf("memfd write past LimitFSIZE: %q", w.Error)
	}
	if err := callInto(t, s, "probe", `{}`, &r); err != nil {
		t.Fatalf("worker did not survive EFBIG: %v", err)
	}
}

// Account homes outside /home are hidden by name: ProtectHome covers only
// /home, /root and /run/user.
func TestKernelUnitInaccessiblePaths(t *testing.T) {
	dir, err := os.MkdirTemp("/run", "csm-ktest-volume-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "public_html")
	if err := os.WriteFile(file, []byte("tenant data"), 0o644); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(file)
	read := func(cfg UnitConfig) string {
		var r struct{ Error string }
		if err := callInto(t, kernelSupervisor(t, cfg), "read", string(payload), &r); err != nil {
			t.Fatal(err)
		}
		return r.Error
	}
	open := kernelUnitConfig(t, 128<<20, 1<<20)
	if e := read(open); e != "" {
		t.Fatalf("control unit could not read %s: %s", file, e)
	}
	hidden := kernelUnitConfig(t, 128<<20, 1<<20)
	hidden.Prefix += "-hidden"
	hidden.InaccessiblePaths = []string{dir}
	if e := read(hidden); e == "" {
		t.Fatalf("unit with InaccessiblePaths=%s read %s", dir, file)
	}
}

func TestKernelStopUnitsKillsLeftovers(t *testing.T) {
	cfg := kernelUnitConfig(t, 128<<20, 1<<20)
	p, err := UnitLauncher(cfg)(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Conn().Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := StopUnits(ctx, "csm-parse-worker-ktest-"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("unit still running after StopUnits")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, err := exec.Command("systemctl", "list-units", "--all", "--plain", "--no-legend", "csm-parse-worker-ktest*").Output()
		if err == nil && strings.TrimSpace(string(out)) == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("units left: %s %v", out, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestKernelUnitLauncherMemoryCap(t *testing.T) {
	cfg := kernelUnitConfig(t, 64<<20, 1<<20)
	var units []string
	launch := UnitLauncher(cfg)
	s, err := New(Config{Name: "unit worker", Timeout: 60 * time.Second, Limits: cfg.Limits, Launch: func(ctx context.Context) (Process, error) {
		p, err := launch(ctx)
		if err == nil {
			up := p.(*unitProcess)
			units = append(units, up.unit)
			// Shown when the reason is wrong: an unkillable worker or a
			// missing slice counter explains a timeout or a crash.
			adj, _ := os.ReadFile(fmt.Sprintf("/proc/%d/oom_score_adj", up.PID()))
			t.Logf("unit %s pid %d oom_score_adj %s cgroup %s slice counter %v (start %d)",
				up.unit, up.PID(), strings.TrimSpace(string(adj)), up.cg.dir, up.slice != nil, up.sliceOOMKills)
			if up.slice != nil {
				t.Cleanup(func() {
					if b, readErr := os.ReadFile(filepath.Join(up.slice.dir, "memory.events")); readErr == nil {
						t.Logf("slice memory.events after the test: %q", b)
					}
				})
			}
			// A race-built worker can thrash at its cap instead of being
			// OOM-killed; its counters show what the cgroup keeps freeing.
			tick := time.NewTicker(time.Second)
			sampler := startMemorySampler(up.cg.dir, fmt.Sprintf("/proc/%d", up.PID()), tick.C)
			t.Cleanup(func() {
				lines := sampler.Stop()
				tick.Stop()
				if t.Failed() {
					for _, line := range lines {
						t.Logf("worker memory %s", line)
					}
				}
			})
		}
		return p, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	err = callInto(t, s, "alloc", `256`, nil)
	if !errors.Is(err, ErrWorkerFailed) {
		t.Fatalf("256 MiB under a 64 MiB cap: %v", err)
	}
	if got := FailureReason(err); got != ReasonOOM {
		t.Fatalf("memory kill reported as %q, want %q", got, ReasonOOM)
	}
	if len(units) != 1 {
		t.Fatalf("units = %v", units)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, _ := exec.Command("systemctl", "is-active", units[0]+".service").Output()
		if strings.TrimSpace(string(out)) != "active" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("unit %s still active over its memory cap", units[0])
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestKernelUnitLauncherStallAtMemoryCap(t *testing.T) {
	const limit = 128 << 20
	cfg := kernelUnitConfig(t, limit, 1<<20)
	file := uncachedFile(t, cfg, limit/2)
	s := kernelSupervisor(t, cfg)
	p := startedUnit(t, s)
	idle, err := p.pressure()
	if err != nil {
		t.Fatal(err)
	}
	const target = limit / 16 * 15
	if idle.unreclaimable > target-(1<<20) {
		t.Fatalf("idle worker already holds %d bytes, no room for stall allocation", idle.unreclaimable)
	}
	payload, _ := json.Marshal(stallRequest{AnonMiB: int((target - idle.unreclaimable) >> 20), File: file})
	start := time.Now()
	err = callInto(t, s, "stall", string(payload), nil)
	took := time.Since(start)
	if got := FailureReason(err); got != ReasonOOM {
		t.Fatalf("worker stuck at its cap reported as %q after %s, want %q: %v", got, took, ReasonOOM, err)
	}
	p.stallMu.Lock()
	run := p.stall.run
	p.stallMu.Unlock()
	if !p.memoryKill.Load() || run != 6 {
		t.Fatalf("watchdog kill = %v after %d stall samples, want a stall kill after six", p.memoryKill.Load(), run)
	}
	if took > 15*time.Second {
		t.Fatalf("worker stuck at its cap ran for %s, close to its call timeout", took)
	}
}

func TestKernelUnitLauncherCacheChurnSurvives(t *testing.T) {
	const limit = 128 << 20
	const churn = 6 * time.Second
	cfg := kernelUnitConfig(t, limit, 1<<20)
	file := uncachedFile(t, cfg, 2*limit)
	s := kernelSupervisor(t, cfg)
	p := startedUnit(t, s)
	idle, err := p.pressure()
	if err != nil {
		t.Fatal(err)
	}
	// The reply check runs before retirement removes the cgroup.
	var now memoryPressure
	payload, _ := json.Marshal(churnRequest{File: file, For: churn})
	_, _, err = s.Call(context.Background(), Frame{Op: "churn", Payload: payload}, nil, func(Frame, []*os.File) (bool, error) {
		var readErr error
		now, readErr = p.pressure()
		return false, readErr
	})
	if err != nil {
		t.Fatalf("healthy worker lost while reading files: %v", err)
	}
	if now.capHits <= idle.capHits {
		t.Fatalf("worker never reached its cap during churn: before %+v, after %+v", idle, now)
	}
}
