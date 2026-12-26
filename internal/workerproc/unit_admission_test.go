package workerproc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/systemdrun"
)

// The fake has already completed hello. Mutations here model what the
// kernel reports before the launcher can hand the worker to its caller.
func TestUnitLauncherRejectsUnsafeMemory(t *testing.T) {
	for _, tc := range []struct {
		name, layout string
		mutate       func(*testing.T, *unitFake, *unitProcess)
	}{
		{"no controller", "v2", func(t *testing.T, f *unitFake, p *unitProcess) {
			proc := filepath.Join(f.procRoot, strconv.Itoa(p.cmd.Process.Pid))
			writeValue(t, filepath.Join(proc, "cgroup"), "1:name=systemd:/system.slice/"+p.unit+".service\n")
			writeValue(t, filepath.Join(proc, "status"), "VmRSS: 1024 kB\nVmSwap: 0 kB\n")
		}},
		{"foreign unit", "v1-memsw", func(t *testing.T, f *unitFake, p *unitProcess) {
			writeValue(t, filepath.Join(f.procRoot, strconv.Itoa(p.cmd.Process.Pid), "cgroup"), "7:memory:/system.slice/other.service\n")
			if err := os.Rename(f.cgroupDir(p.unit), f.cgroupDir("other")); err != nil {
				t.Fatal(err)
			}
		}},
		{"foreign unit in expected slice", "v2", func(t *testing.T, f *unitFake, p *unitProcess) {
			writeValue(t, filepath.Join(f.procRoot, strconv.Itoa(p.cmd.Process.Pid), "cgroup"),
				"0::/system.slice/"+unitSlice(f.prefix)+"/other.service\n")
			if err := os.Rename(f.cgroupDir(p.unit), f.cgroupDir("other")); err != nil {
				t.Fatal(err)
			}
		}},
		{"unlimited v2 RAM", "v2", func(t *testing.T, f *unitFake, p *unitProcess) {
			writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.max"), "max")
		}},
		{"unlimited v1 RAM", "v1-noswap", func(t *testing.T, f *unitFake, p *unitProcess) {
			writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.limit_in_bytes"), "9223372036854771712")
		}},
		{"missing RAM cap", "v2", func(t *testing.T, f *unitFake, p *unitProcess) {
			if err := os.Remove(filepath.Join(f.cgroupDir(p.unit), "memory.max")); err != nil {
				t.Fatal(err)
			}
		}},
		{"over budget at hello", "v1-memsw", func(t *testing.T, f *unitFake, p *unitProcess) {
			writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.memsw.usage_in_bytes"), strconv.Itoa(600<<20))
		}},
		{"unreadable usage", "v2", func(t *testing.T, f *unitFake, p *unitProcess) {
			writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.current"), "unreadable")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, f := fakeUnitConfig(t, "1")
			f.layout = tc.layout
			cfg.hooks.pollInterval = time.Hour
			mainPID := cfg.hooks.mainPID
			cfg.hooks.mainPID = func(ctx context.Context, p *unitProcess) (int, error) {
				pid, err := mainPID(ctx, p)
				if err == nil {
					tc.mutate(t, f, p)
				}
				return pid, err
			}
			p, err := UnitLauncher(cfg)(context.Background())
			if p != nil {
				_ = p.Kill()
				_ = p.Conn().Close()
				<-p.Done()
				t.Fatalf("unsafe worker admitted: %v", err)
			}
			if err == nil || !strings.Contains(err.Error(), "isolation unavailable") {
				t.Fatalf("launch = %v, want isolation failure", err)
			}
			killed := f.waitKills(t, 1)
			if len(killed) != 1 {
				t.Fatalf("kill calls = %d, want 1", len(killed))
			}
			select {
			case <-killed[0].Done():
			default:
				t.Fatal("failed worker was not reaped")
			}
			if tc.name == "foreign unit" {
				if got := readTrim(t, filepath.Join(f.cgroupDir("other"), "memory.memsw.limit_in_bytes")); got != "9223372036854771712" {
					t.Fatalf("modified a foreign unit's limit: %s", got)
				}
			}
			if tc.name == "foreign unit in expected slice" {
				if got := readTrim(t, filepath.Join(f.cgroupDir("other"), "memory.swap.max")); got != "max" {
					t.Fatalf("modified a foreign unit's swap limit: %s", got)
				}
			}
		})
	}
}

func TestUnitLauncherRejectsCanceledAdmission(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mainPID := cfg.hooks.mainPID
	cfg.hooks.mainPID = func(ctx context.Context, p *unitProcess) (int, error) {
		pid, err := mainPID(ctx, p)
		cancel()
		return pid, err
	}
	p, err := UnitLauncher(cfg)(ctx)
	if p != nil {
		_ = p.Kill()
		_ = p.Conn().Close()
		<-p.Done()
		t.Fatal("admitted a worker after startup was canceled")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("launch = %v, want cancellation", err)
	}
	f.waitKills(t, 1)
}

// endedContext ends with err once done is closed, so a test can time out a
// launch at an exact step instead of racing a clock.
type endedContext struct {
	context.Context
	done chan struct{}
	err  error
}

func (c *endedContext) Done() <-chan struct{} { return c.done }

func (c *endedContext) Err() error {
	select {
	case <-c.done:
		return c.err
	default:
		return nil
	}
}

// Ending a launch closes the worker's socket, so the worker and its cgroup can
// be gone at whichever step comes next. Each step here fails on its own first,
// then because the launch ended: only the second may read as the launch ending.
func TestUnitLauncherReportsWhatEndedTheLaunch(t *testing.T) {
	remove := func(name string) func(*testing.T, *unitFake, *unitProcess) (int, error) {
		return func(t *testing.T, f *unitFake, p *unitProcess) (int, error) {
			if err := os.RemoveAll(filepath.Join(f.cgroupDir(p.unit), name)); err != nil {
				t.Error(err)
			}
			return p.cmd.Process.Pid, nil
		}
	}
	for _, step := range []struct {
		name, want string
		underlying error
		// fail runs once the unit is up; nil fails the slice setup instead.
		fail func(*testing.T, *unitFake, *unitProcess) (int, error)
	}{
		{"slice setup", "configure worker slice", syscall.EMFILE, nil},
		{"main PID", "main PID", syscall.ENFILE, func(*testing.T, *unitFake, *unitProcess) (int, error) { return 0, syscall.ENFILE }},
		{"no main process", "unit has no main process", nil, func(*testing.T, *unitFake, *unitProcess) (int, error) { return 0, nil }},
		{"cgroup", "cannot cap worker memory: no memory cgroup", nil, remove("")},
		{"RAM cap", "cannot cap worker memory", os.ErrNotExist, remove("memory.max")},
		{"swap cap", "cannot cap worker memory", os.ErrNotExist, remove("memory.swap.max")},
		{"usage", "cannot measure worker memory", os.ErrNotExist, remove("memory.usage_in_bytes")},
	} {
		for _, cause := range []error{nil, context.Canceled, context.DeadlineExceeded} {
			t.Run(fmt.Sprintf("%s/%v", step.name, cause), func(t *testing.T) {
				t.Parallel()
				cfg, f := fakeUnitConfig(t, "1")
				// On v2 the slice wait sees cancellation before the usage read.
				if step.name == "usage" {
					f.layout = "v1-noswap"
				}
				// Only the step under test may remove cgroup files. The fake
				// worker can exit as soon as cancellation closes the socket.
				cfg.hooks.killUnit = func(_ context.Context, p *unitProcess) error {
					return p.cmd.Process.Kill()
				}
				caller := &endedContext{Context: context.Background(), done: make(chan struct{}), err: cause}
				end := func(ctx context.Context) {
					if cause != nil {
						close(caller.done)
						<-ctx.Done()
					}
				}
				if step.fail == nil {
					cfg.hooks.configureSlice = func(ctx context.Context, _ string) error {
						end(ctx)
						return syscall.EMFILE
					}
				} else {
					mainPID := cfg.hooks.mainPID
					cfg.hooks.mainPID = func(ctx context.Context, p *unitProcess) (int, error) {
						if _, err := mainPID(ctx, p); err != nil {
							return 0, err
						}
						end(ctx)
						return step.fail(t, f, p)
					}
				}
				p, err := UnitLauncher(cfg)(caller)
				if p != nil {
					_ = p.Kill()
					_ = p.Conn().Close()
					<-p.Done()
					t.Fatal("admitted a worker after a failed step")
				}
				want := step.want
				if cause != nil {
					want = cause.Error() + ": " + want
				}
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("launch = %v, want %q", err, want)
				}
				if errors.Is(err, context.Canceled) != (cause == context.Canceled) ||
					errors.Is(err, context.DeadlineExceeded) != (cause == context.DeadlineExceeded) {
					t.Fatalf("launch = %v, want %v", err, cause)
				}
				if step.underlying != nil && !errors.Is(err, step.underlying) {
					t.Fatalf("launch = %v, lost %v", err, step.underlying)
				}
			})
		}
	}
}

// Let only the launcher's deadline expire. A withdrawn caller would exempt
// every failure from the breaker, masking a lost descriptor error.
func TestUnitLauncherOwnTimeoutAccounting(t *testing.T) {
	for _, tc := range []struct {
		err      error
		failures int
	}{
		{syscall.EIO, 1},
		{syscall.EMFILE, 0},
		{syscall.ENFILE, 0},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			cfg, _ := fakeUnitConfig(t, "1")
			synctest.Test(t, func(t *testing.T) {
				cfg.hooks.configureSlice = func(ctx context.Context, _ string) error {
					<-ctx.Done()
					return tc.err
				}
				launch := UnitLauncher(cfg)
				s := newTestSupervisor(t, func(ctx context.Context) (Process, error) {
					p, err := launch(ctx)
					if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, tc.err) {
						t.Errorf("launch = %v, want deadline and %v", err, tc.err)
					}
					return p, err
				}, time.Second)
				_, _, err := s.Call(context.Background(), Frame{Op: "work"}, nil, okCheck)
				if !errors.Is(err, ErrSpawn) {
					t.Fatalf("call = %v, want spawn error", err)
				}
				if got := s.Stats().ConsecutiveFailures; got != tc.failures {
					t.Fatalf("consecutive failures = %d, want %d", got, tc.failures)
				}
			})
		})
	}
}

func TestUnitLauncherClientExitKillsUnit(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	p := launchUnit(t, cfg)
	if err := p.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("client did not exit")
	}
	// The real service is a child of PID 1, so losing its systemd-run
	// client does not mean the service was stopped.
	f.waitKills(t, 1)
}

func TestUnitProcessKillClosesTransport(t *testing.T) {
	cfg, _ := fakeUnitConfig(t, "1")
	release := make(chan struct{})
	killUnit := cfg.hooks.killUnit
	cfg.hooks.killUnit = func(ctx context.Context, p *unitProcess) error {
		<-release
		return killUnit(ctx, p)
	}
	p := launchUnit(t, cfg)
	t.Cleanup(func() { close(release) })
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := SendFrame(p.Conn(), Frame{Op: "sleep", Payload: []byte(`0`)}, nil, cfg.Limits.MaxFrameBytes); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("request during pending kill = %v, want closed connection", err)
	}
}

func TestUnitLauncherSuccessfulStartReleasesContext(t *testing.T) {
	cfg, _ := fakeUnitConfig(t, "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := UnitLauncher(cfg)(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = p.Kill()
		<-p.Done()
	})
	cancel()
	if err := p.Conn().SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := Handshake(context.Background(), p.Conn(), cfg.Limits, cfg.Protocol); err != nil {
		t.Fatalf("canceling a finished launch broke its worker: %v", err)
	}
}

func TestUnitWatchdogRejectsUnreadableUsage(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	p := launchUnit(t, cfg)
	writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.current"), "unreadable")
	killed := f.waitKills(t, 1)
	if len(killed) != 1 || killed[0] != p {
		t.Fatal("watchdog did not kill the worker with unreadable usage")
	}
}

func TestUnitStartCancellationInterruptsHello(t *testing.T) {
	conn, childFile, err := systemdrun.Socket()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	defer childFile.Close()
	child, err := net.FileConn(childFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cfg, _ := fakeUnitConfig(t, "1")
	p := &unitProcess{conn: conn}
	result := make(chan error, 1)
	go func() { result <- p.start(ctx, cfg, cfg.hooks) }()
	if err := child.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReceiveFrame(child.(*net.UnixConn), cfg.Limits); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("start = %v, want cancellation", err)
		}
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("start = %v, lost the interrupted hello read", err)
		}
	case <-time.After(time.Second):
		_ = conn.Close()
		<-result
		t.Fatal("canceled startup kept waiting for hello")
	}
}
