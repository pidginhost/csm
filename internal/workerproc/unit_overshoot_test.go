package workerproc

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The kernel can let a cgroup pass its limit for a moment, by about a page.
func TestUnitWatchdogMemoryOvershoot(t *testing.T) {
	const (
		limit = 64 << 20
		page  = 4096
	)
	quiet := func(uint64) (memoryPressure, error) { return memoryPressure{unreclaimable: limit / 2}, nil }
	stalled := func(read uint64) (memoryPressure, error) {
		return memoryPressure{unreclaimable: limit / 8 * 7, capHits: read, majorFaults: read}, nil
	}
	for name, tc := range map[string]struct {
		usage    func(read uint64) (uint64, error)
		pressure func(read uint64) (memoryPressure, error)
		killedAt uint64 // reading that ends the worker, 0 for never
		log      string
	}{
		"one page once": {func(read uint64) (uint64, error) {
			if read == 1 {
				return limit + page, nil
			}
			return limit - page, nil
		}, quiet, 0, ""},
		"one page now and then": {func(read uint64) (uint64, error) {
			return limit + read%3*page - page, nil
		}, quiet, 0, ""},
		"one page for good": {func(uint64) (uint64, error) { return limit + page, nil }, quiet, 8, "over cap"},
		"one page for good, pressure unreadable": {func(uint64) (uint64, error) { return limit + page, nil },
			func(uint64) (memoryPressure, error) { return memoryPressure{}, os.ErrNotExist }, 8, "over cap"},
		// Daemon trouble in between proves nothing about the worker.
		"one page for good, daemon out of descriptors once": {func(read uint64) (uint64, error) {
			if read == 4 {
				return 0, syscall.EMFILE
			}
			return limit + page, nil
		}, quiet, 9, "over cap"},
		"far over, as without a kernel limit": {func(uint64) (uint64, error) { return limit + limit/8, nil }, quiet, 1, "over cap"},
		"unreadable after an overshoot": {func(read uint64) (uint64, error) {
			if read == 1 {
				return limit + page, nil
			}
			return 0, os.ErrNotExist
		}, quiet, 2, "cannot read memory"},
		"stall through an overshoot": {func(read uint64) (uint64, error) {
			if read == 4 {
				return limit + page, nil
			}
			return limit, nil
		}, stalled, 7, "stuck at its memory cap"},
		"stall in a lasting overshoot": {func(uint64) (uint64, error) { return limit + page, nil }, stalled, 7, "stuck at its memory cap"},
	} {
		t.Run(name, func(t *testing.T) {
			conn, _ := socketPair(t)
			var c logCapture
			var read uint64
			p := &unitProcess{
				unit: "u", conn: conn, done: make(chan struct{}), limit: limit, log: c.logf,
				cg:       memoryCgroup{dir: t.TempDir(), v2: true},
				killUnit: func(context.Context, *unitProcess) error { return nil },
			}
			p.usage = func() (uint64, error) {
				read++
				if tc.killedAt == 0 && read == 40 {
					close(p.done)
				}
				return tc.usage(read)
			}
			p.pressure = func() (memoryPressure, error) { return tc.pressure(read) }
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				p.watch(time.Millisecond)
			}()
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Fatal("watchdog neither killed the worker nor stopped")
			}
			lines := c.all()
			if tc.killedAt == 0 {
				if p.killing.Load() {
					t.Fatalf("worker killed after %d readings: %q", read, lines)
				}
				return
			}
			if !p.killing.Load() || read != tc.killedAt {
				t.Errorf("killed %v after %d readings, want after %d", p.killing.Load(), read, tc.killedAt)
			}
			if len(lines) != 1 || !strings.Contains(lines[0], tc.log) {
				t.Errorf("log = %q, want one line with %q", lines, tc.log)
			}
			if want := tc.log != "cannot read memory"; p.OOMKilled() != want {
				t.Errorf("OOMKilled = %v, want %v", !want, want)
			}
		})
	}
}

// A launch reads memory once, so a page over the cap must not fail it. Far
// over it the kernel limit is not in force.
func TestUnitLauncherMemoryOvershootAtStart(t *testing.T) {
	for _, tc := range []struct {
		over uint64
		ok   bool
	}{{4096, true}, {1 << 30, false}} {
		cfg, f := fakeUnitConfig(t, "1")
		cfg.hooks.pollInterval = time.Hour
		mainPID := cfg.hooks.mainPID
		cfg.hooks.mainPID = func(ctx context.Context, p *unitProcess) (int, error) {
			pid, err := mainPID(ctx, p)
			writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.current"), strconv.FormatUint(cfg.MemoryLimit+tc.over, 10))
			return pid, err
		}
		p, err := UnitLauncher(cfg)(t.Context())
		if (err == nil) != tc.ok {
			t.Errorf("start %d bytes over the cap: %v, want success %v", tc.over, err, tc.ok)
		}
		if err == nil {
			_ = p.Kill()
			<-p.Done()
		}
	}
}
