package workerproc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUnitMemorySampleDoesNotReuseEarlierJob(t *testing.T) {
	for _, reason := range []string{"read failed", "lifetime reached"} {
		t.Run(reason, func(t *testing.T) {
			p := &unitProcess{limit: 1024, usage: func() (uint64, error) { return 100, nil }}
			if p.Retire() || p.MemoryUsed() != 100 {
				t.Fatal("healthy memory sample missing")
			}
			if reason == "read failed" {
				p.usage = func() (uint64, error) { return 0, errors.New("gone") }
			} else {
				p.retireAt = time.Now().Add(-time.Second)
				p.usage = func() (uint64, error) { return 200, nil }
			}
			if !p.Retire() {
				t.Fatal("worker was not retired")
			}
			if got := p.MemoryUsed(); got != 0 {
				t.Fatalf("memory use = %d, want unknown after retirement without a reading", got)
			}
		})
	}
}

// cgroupDir is where the fake puts unit's memory cgroup for its layout.
func (f *unitFake) cgroupDir(unit string) string {
	if strings.HasPrefix(f.layout, "v1") {
		return filepath.Join(f.cgroupRoot, "memory", "system.slice", unitSlice(f.prefix), unit+".service")
	}
	return filepath.Join(f.cgroupRoot, "system.slice", unitSlice(f.prefix), unit+".service")
}

// writeCgroup builds the fake /proc/<pid>/cgroup and cgroup files the way a
// unit started by systemd would see them.
func (f *unitFake) writeCgroup(pid int, unit string) error {
	path := "/system.slice/" + unitSlice(f.prefix) + "/" + unit + ".service"
	procFile := "0::" + path + "\n"
	if strings.HasPrefix(f.layout, "v1") {
		procFile = "7:memory:" + path + "\n" + procFile
	}
	procDir := filepath.Join(f.procRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(procDir, "cgroup"), []byte(procFile), 0o644); err != nil {
		return err
	}
	if f.layout == "none" {
		return nil // The process names a cgroup that is not there.
	}
	dir := f.cgroupDir(unit)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if !strings.HasPrefix(f.layout, "v1") {
		// A slice survives worker replacements and keeps their kill count.
		events, err := os.OpenFile(filepath.Join(filepath.Dir(dir), "memory.events"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			_, err = events.WriteString("oom_kill 0\n")
			_ = events.Close()
		}
		if err != nil && !os.IsExist(err) {
			return err
		}
	}
	files := map[string]string{}
	switch f.layout {
	case "v2":
		files = map[string]string{"memory.current": "1048576", "memory.swap.current": "0", "memory.swap.max": "max"}
	case "v2-noswapacct":
		files = map[string]string{"memory.current": "1048576"}
	case "v1-memsw":
		files = map[string]string{"memory.usage_in_bytes": "1048576", "memory.memsw.usage_in_bytes": "1048576", "memory.memsw.limit_in_bytes": "9223372036854771712", "memory.swappiness": "60"}
	case "v1-noswap":
		files = map[string]string{"memory.usage_in_bytes": "1048576", "memory.swappiness": "60"}
	case "v1-uncappable":
		files = map[string]string{"memory.usage_in_bytes": "1048576", "memory.memsw.usage_in_bytes": "1048576"}
		if err := os.Mkdir(filepath.Join(dir, "memory.memsw.limit_in_bytes"), 0o755); err != nil {
			return err
		}
	}
	for name, value := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0o644); err != nil {
			return err
		}
	}
	ram := "memory.max"
	if strings.HasPrefix(f.layout, "v1") {
		ram = "memory.limit_in_bytes"
	}
	if err := os.WriteFile(filepath.Join(dir, ram), []byte("536870912\n"), 0o644); err != nil {
		return err
	}
	return nil
}

func readTrim(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func writeValue(t *testing.T, path, value string) {
	t.Helper()
	// Unlike regular files, cgroup counters cannot be read mid-truncate.
	if err := os.WriteFile(path+".tmp", []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

func TestFindMemoryCgroupPrefersV1MemoryLine(t *testing.T) {
	proc, root := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "42"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeValue(t, filepath.Join(proc, "42", "cgroup"), "11:cpu,cpuacct:/system.slice/u.service\n7:memory:/system.slice/u.service\n0::/system.slice/u.service\n")
	for _, dir := range []string{"memory/system.slice/u.service", "system.slice/u.service"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cg, found, err := findMemoryCgroup(proc, root, 42, "u")
	if err != nil || !found || cg.v2 || cg.dir != filepath.Join(root, "memory/system.slice/u.service") {
		t.Fatalf("cgroup = %+v found=%v err=%v", cg, found, err)
	}
}

func TestUnitLauncherCapsV1MemSwap(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	f.layout = "v1-memsw"
	p := launchUnit(t, cfg)
	if got := readTrim(t, filepath.Join(f.cgroupDir(p.unit), "memory.memsw.limit_in_bytes")); got != "536870912" {
		t.Fatalf("memsw limit = %s", got)
	}
}

func TestUnitLauncherSwappinessWithoutSwapAccounting(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	f.layout = "v1-noswap"
	p := launchUnit(t, cfg)
	if got := readTrim(t, filepath.Join(f.cgroupDir(p.unit), "memory.swappiness")); got != "0" {
		t.Fatalf("swappiness = %s", got)
	}
}

func TestUnitLauncherV2SwapMax(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	p := launchUnit(t, cfg)
	if got := readTrim(t, filepath.Join(f.cgroupDir(p.unit), "memory.swap.max")); got != "0" {
		t.Fatalf("swap.max = %s", got)
	}
}

func TestUnitLauncherRefusesUncappableWorker(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	f.layout = "v1-uncappable"
	_, err := UnitLauncher(cfg)(context.Background())
	if err == nil || !strings.Contains(err.Error(), "isolation unavailable") {
		t.Fatalf("launch = %v", err)
	}
	p := f.waitKills(t, 1)[0]
	select {
	case <-p.Done():
	case <-time.After(reapTimeout):
		t.Fatal("uncappable unit not reaped")
	}
}

func TestUnitLauncherRefusesWorkerWithoutMemoryCgroup(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	f.layout = "none"
	if _, err := UnitLauncher(cfg)(context.Background()); err == nil || !strings.Contains(err.Error(), "cannot cap worker memory") {
		t.Fatalf("launch = %v", err)
	}
	f.waitKills(t, 1)
}

// Without swap accounting, cgroup v2 cannot charge swap to the unit, so a
// worker over memory.max swaps instead of dying. That is only safe on a host
// with no swap.
func TestUnitLauncherV2WithoutSwapAccounting(t *testing.T) {
	for _, tc := range []struct {
		swaps string
		ok    bool
	}{
		{swaps: "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n", ok: true},
		{swaps: "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n/swapfile file 16777212 0 -2\n", ok: false},
	} {
		cfg, f := fakeUnitConfig(t, "1")
		f.layout = "v2-noswapacct"
		writeValue(t, filepath.Join(f.procRoot, "swaps"), tc.swaps)
		p, err := UnitLauncher(cfg)(context.Background())
		if tc.ok {
			if err != nil {
				t.Fatalf("no swap on host: launch = %v", err)
			}
			_ = p.Kill()
			<-p.Done()
			_ = p.Conn().Close()
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "cannot cap worker memory") {
			t.Fatalf("swap on host without accounting: launch = %v", err)
		}
	}
}

func TestUnitWatchdogKillsOverCap(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	f.layout = "v1-memsw"
	p := launchUnit(t, cfg)
	writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.memsw.usage_in_bytes"), strconv.Itoa(600<<20))
	deadline := time.Now().Add(time.Second)
	for len(f.kills()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("watchdog did not kill a worker over its cap")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUnitWatchdogRechecksSwapWithoutAccounting(t *testing.T) {
	for _, mode := range []string{"swap enabled", "swap status unreadable"} {
		t.Run(mode, func(t *testing.T) {
			cfg, f := fakeUnitConfig(t, "1")
			f.layout = "v2-noswapacct"
			swaps := filepath.Join(f.procRoot, "swaps")
			writeValue(t, swaps, "Filename\tType\tSize\tUsed\tPriority\n")
			p := launchUnit(t, cfg)
			if mode == "swap enabled" {
				writeValue(t, swaps, "Filename\tType\tSize\tUsed\tPriority\n/swapfile file 16777212 0 -2\n")
			} else if err := os.Rename(swaps, swaps+".unavailable"); err != nil {
				t.Fatal(err)
			}
			f.waitKills(t, 1)
			select {
			case <-p.Done():
			case <-time.After(reapTimeout):
				t.Fatal("worker survived without verifiable swap isolation")
			}
		})
	}
}

func TestUnitRetireAboveThreeQuarters(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	f.layout = "v1-memsw"
	cfg.hooks.pollInterval = time.Hour
	p := launchUnit(t, cfg)
	usage := filepath.Join(f.cgroupDir(p.unit), "memory.memsw.usage_in_bytes")
	writeValue(t, usage, strconv.Itoa(400<<20))
	if !p.Retire() {
		t.Fatal("worker at 400 MiB of 512 MiB not retired")
	}
	writeValue(t, usage, strconv.Itoa(300<<20))
	if p.Retire() {
		t.Fatal("worker at 300 MiB of 512 MiB retired")
	}
	writeValue(t, usage, "unreadable")
	if !p.Retire() {
		t.Fatal("worker with unreadable usage not retired")
	}
}

func TestCgroupMemoryReadsRAMAndSwap(t *testing.T) {
	cg := memoryCgroup{dir: t.TempDir(), v2: true}
	writeValue(t, filepath.Join(cg.dir, "memory.current"), "1024000")
	writeValue(t, filepath.Join(cg.dir, "memory.swap.current"), "24576")
	got, err := cg.usage(t.TempDir())
	if err != nil || got != 1048576 {
		t.Fatalf("cgroup memory = %d, %v", got, err)
	}
}

// A unit is retired at three quarters of RuntimeMaxSec, so systemd's own cap
// never lands in the middle of a request.
func TestUnitRetireBeforeRuntimeMax(t *testing.T) {
	cfg, _ := fakeUnitConfig(t, "1")
	cfg.RuntimeMax = 200 * time.Millisecond
	cfg.hooks.pollInterval = time.Hour
	p := launchUnit(t, cfg)
	if p.Retire() {
		t.Fatal("fresh unit retired")
	}
	time.Sleep(160 * time.Millisecond)
	if !p.Retire() {
		t.Fatal("unit past three quarters of its lifetime cap not retired")
	}
}

func TestCapStallNeedsBaseline(t *testing.T) {
	var stall capStall
	for i := uint64(0); i <= 6; i++ {
		now := memoryPressure{unreclaimable: 96, capHits: 80 + i, majorFaults: 50 + i}
		if got := stall.sample(128, 112, now); got != (i == 6) {
			t.Fatalf("stall after %d observed increases = %v", i, got)
		}
	}
}

func TestCapStallFractionalThresholds(t *testing.T) {
	for _, tc := range []struct {
		used, held uint64
		want       bool
	}{
		{112, 97, false},
		{113, 96, false},
		{113, 97, true},
	} {
		var stall capStall
		var got bool
		for i := uint64(0); i <= 6; i++ {
			got = stall.sample(129, tc.used, memoryPressure{unreclaimable: tc.held, capHits: i, majorFaults: i})
		}
		if got != tc.want {
			t.Errorf("used %d, held %d: stall = %v, want %v", tc.used, tc.held, got, tc.want)
		}
	}
}

func TestCapStallNeedsEveryCondition(t *testing.T) {
	const limit = 512 << 20
	const nearCap, held = uint64(448 << 20), uint64(384 << 20)
	type step struct {
		used, held   uint64
		hits, faults int
	}
	stuck := step{used: nearCap, held: held, hits: 1, faults: 1}
	repeat := func(s step, n int) []step {
		out := make([]step, n)
		for i := range out {
			out[i] = s
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		steps []step
		// want is the sample that reports the stall, 0 for none.
		want int
	}{
		{"sustained stall", repeat(stuck, 8), 6},
		{"below the cap", repeat(step{nearCap - 1, held, 1, 1}, 20), 0},
		{"impossible held memory", repeat(step{limit, limit + 1, 1, 1}, 20), 0},
		{"mostly file cache", repeat(step{limit, held - 1, 1, 1}, 20), 0},
		{"cap not hit", repeat(step{limit, held, 0, 1}, 20), 0},
		{"no major faults", repeat(step{limit, held, 1, 0}, 20), 0},
		{"quiet sample starts over", append(append(repeat(stuck, 5), step{limit, held, 0, 0}), repeat(stuck, 6)...), 12},
		{"counters going back start over", append(append(repeat(stuck, 5), step{limit, held, -2, -2}), repeat(stuck, 6)...), 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stall capStall
			hits, faults, got := 100, 100, 0
			stall.sample(limit, 0, memoryPressure{capHits: 100, majorFaults: 100})
			for i, s := range tc.steps {
				hits += s.hits
				faults += s.faults
				if stall.sample(limit, s.used, memoryPressure{unreclaimable: s.held, capHits: uint64(hits), majorFaults: uint64(faults)}) {
					got = i + 1
					break
				}
			}
			if got != tc.want {
				t.Fatalf("stall reported at sample %d, want %d", got, tc.want)
			}
		})
	}
}

func TestCgroupPressure(t *testing.T) {
	const (
		v2Stat = "anon 100\nfile 7\nshmem 20\nfile_mapped 3\npgfault 90\npgmajfault 5\n"
		v1Stat = "cache 7\nrss 10\nrss_huge 0\nshmem 2\npgfault 90\npgmajfault 1\ntotal_rss 100\ntotal_shmem 20\ntotal_pgmajfault 5\n"
		events = "low 0\nhigh 0\nmax 42\noom 0\noom_kill 0\n"
	)
	for _, tc := range []struct {
		name  string
		v2    bool
		files map[string]string
		hits  uint64 // 0 means the reading must fail
	}{
		{"v2", true, map[string]string{"memory.stat": v2Stat, "memory.events": events}, 42},
		{"v2 without events", true, map[string]string{"memory.stat": v2Stat}, 0},
		{"v2 without stat", true, map[string]string{"memory.events": events}, 0},
		{"v2 without major faults", true, map[string]string{"memory.stat": "anon 100\nshmem 20\n", "memory.events": events}, 0},
		{"v2 garbled", true, map[string]string{"memory.stat": v2Stat, "memory.events": "max many\n"}, 0},
		{"duplicate max", true, map[string]string{"memory.stat": v2Stat, "memory.events": "max bad\nmax 42\n"}, 0},
		{"missing value", true, map[string]string{"memory.stat": v2Stat, "memory.events": "max\nmax 42\n"}, 0},
		{"duplicate anon", true, map[string]string{"memory.stat": "anon 0\n" + v2Stat, "memory.events": events}, 0},
		{"overflow held", true, map[string]string{"memory.stat": "anon 18446744073709551615\nshmem 20\npgmajfault 1\n", "memory.events": events}, 0},
		{"overflow hits", false, map[string]string{"memory.stat": v1Stat, "memory.failcnt": "18446744073709551615\n", "memory.memsw.failcnt": "40\n"}, 0},
		{"v1 missing total", false, map[string]string{"memory.stat": strings.Replace(v1Stat, "total_shmem 20\n", "", 1), "memory.failcnt": "42\n"}, 0},
		{"v1 garbled total", false, map[string]string{"memory.stat": strings.Replace(v1Stat, "total_pgmajfault 5", "total_pgmajfault ?", 1), "memory.failcnt": "42\n"}, 0},
		{"v1 with swap accounting", false, map[string]string{"memory.stat": v1Stat, "memory.failcnt": "2\n", "memory.memsw.failcnt": "40\n"}, 42},
		{"v1 without swap accounting", false, map[string]string{"memory.stat": v1Stat, "memory.failcnt": "42\n"}, 42},
		{"v1 without failcnt", false, map[string]string{"memory.stat": v1Stat, "memory.memsw.failcnt": "40\n"}, 0},
		{"v1 garbled swap failcnt", false, map[string]string{"memory.stat": v1Stat, "memory.failcnt": "2\n", "memory.memsw.failcnt": "many\n"}, 0},
		{"v1 without stat", false, map[string]string{"memory.failcnt": "42\n"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := memoryCgroup{dir: t.TempDir(), v2: tc.v2}
			for name, body := range tc.files {
				writeValue(t, filepath.Join(cg.dir, name), body)
			}
			got, err := cg.pressure()
			if tc.hits == 0 {
				if err == nil {
					t.Fatalf("pressure = %+v, want an error", got)
				}
				return
			}
			if want := (memoryPressure{unreclaimable: 120, capHits: tc.hits, majorFaults: 5}); err != nil || got != want {
				t.Fatalf("pressure = %+v, %v; want %+v", got, err, want)
			}
		})
	}
}

func TestUnitPressureRequiresConfiguredMemsw(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	f.layout = "v1-memsw"
	p := launchUnit(t, cfg)
	dir := f.cgroupDir(p.unit)
	writeValue(t, filepath.Join(dir, "memory.stat"), "rss 100\nshmem 20\npgmajfault 5\ntotal_rss 100\ntotal_shmem 20\ntotal_pgmajfault 5\n")
	writeValue(t, filepath.Join(dir, "memory.failcnt"), "42\n")
	if got, err := p.pressure(); err == nil {
		t.Fatalf("pressure without the configured memsw counter = %+v, want error", got)
	}
}

func TestUnitLauncherReadsPressureOfItsOwnCgroup(t *testing.T) {
	cfg, f := fakeUnitConfig(t, "1")
	p := launchUnit(t, cfg)
	writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.stat"), "anon 1\nshmem 2\npgmajfault 3\n")
	writeValue(t, filepath.Join(f.cgroupDir(p.unit), "memory.events"), "max 4\n")
	if got, err := p.pressure(); err != nil || got != (memoryPressure{unreclaimable: 3, capHits: 4, majorFaults: 3}) {
		t.Fatalf("pressure = %+v, %v", got, err)
	}
}

// A worker stuck at its cap is never over it, and the kernel need not declare
// an OOM while file pages can still be reclaimed.
func TestUnitWatchdogKillsStallAtCap(t *testing.T) {
	const limit = 1 << 20
	conn, _ := socketPair(t)
	killed, finished := make(chan struct{}, 2), make(chan struct{})
	var c logCapture
	reads := uint64(0)
	p := &unitProcess{
		unit: "u", conn: conn, done: make(chan struct{}), limit: limit, log: c.logf,
		cg:    memoryCgroup{dir: t.TempDir(), v2: true},
		usage: func() (uint64, error) { return limit, nil },
		pressure: func() (memoryPressure, error) {
			reads++
			return memoryPressure{unreclaimable: limit, capHits: reads, majorFaults: reads}, nil
		},
		killUnit: func(context.Context, *unitProcess) error {
			killed <- struct{}{}
			return nil
		},
	}
	defer close(p.done)
	go func() {
		defer close(finished)
		p.watch(time.Millisecond)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not kill a worker stuck at its cap")
	}
	if reads != 7 {
		t.Fatalf("killed after %d readings, want a baseline and 6 increases", reads)
	}
	select {
	case <-killed:
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not ask systemd to kill the unit")
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	if !p.OOMKilled() {
		t.Fatal("stall kill not reported as a memory kill")
	}
	if lines := c.all(); len(lines) != 1 || !strings.Contains(lines[0], "stuck at its memory cap") {
		t.Fatalf("log = %q, want one line about the cap", lines)
	}
}

// Readings fail while the counters keep rising, so no six samples
// in a row prove a stall.
func TestUnitWatchdogUnreadablePressureNeverKills(t *testing.T) {
	const limit = 1 << 20
	never := func(uint64) bool { return false }
	afterGap := func(read uint64) bool { return read%7 == 2 }
	everySixth := func(read uint64) bool { return read%6 == 0 }
	for _, tc := range []struct {
		name                 string
		unreadable, daemonFD func(read uint64) bool
	}{
		{"always", func(uint64) bool { return true }, never},
		{"every sixth", everySixth, never},
		{"six readings between gaps", afterGap, never},
		{"six readings between descriptor failures", never, afterGap},
		{"daemon out of descriptors every sixth", never, everySixth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, _ := socketPair(t)
			finished, enough := make(chan struct{}), make(chan struct{})
			reads := uint64(0)
			p := &unitProcess{
				unit: "u", conn: conn, done: make(chan struct{}), limit: limit,
				cg: memoryCgroup{dir: t.TempDir(), v2: true},
				usage: func() (uint64, error) {
					reads++
					if reads == 40 {
						close(enough)
					}
					if tc.daemonFD(reads) {
						return 0, syscall.EMFILE
					}
					return limit, nil
				},
				pressure: func() (memoryPressure, error) {
					if tc.unreadable(reads) {
						return memoryPressure{}, os.ErrNotExist
					}
					return memoryPressure{unreclaimable: limit, capHits: reads, majorFaults: reads}, nil
				},
				killUnit: func(context.Context, *unitProcess) error { return nil },
			}
			go func() {
				defer close(finished)
				p.watch(time.Millisecond)
			}()
			select {
			case <-enough:
			case <-finished:
				t.Fatalf("watchdog stopped after %d readings", reads)
			case <-time.After(5 * time.Second):
				t.Fatal("watchdog stopped reading")
			}
			close(p.done)
			<-finished
			if p.killing.Load() || p.OOMKilled() {
				t.Fatal("worker killed without a readable stall")
			}
		})
	}
}

// A reply can arrive while the watchdog is reading the last counter.
// Retirement must win even before the supervisor calls Kill.
func TestUnitWatchdogRetireDuringPressureRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		retire bool
		stopAt uint64
	}{
		{"retired", true, 7},
		// The read in flight at the reply cannot be the baseline for
		// the next job, which has only five proven increases.
		{"reused", false, 13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, _ := socketPair(t)
			used := uint64(128)
			p := &unitProcess{
				unit: "u", conn: conn, done: make(chan struct{}), limit: 128,
				usage:    func() (uint64, error) { return used, nil },
				killUnit: func(context.Context, *unitProcess) error { return nil },
			}
			var reads uint64
			p.pressure = func() (memoryPressure, error) {
				n := reads
				if n > tc.stopAt {
					// A tick can beat the closed done channel. It must
					// not add a sample to the ones under test.
					return memoryPressure{}, errors.New("stopped")
				}
				reads++
				if n == 6 {
					if !tc.retire {
						used = 32
					}
					if p.Retire() != tc.retire {
						t.Fatalf("want retirement = %v", tc.retire)
					}
					used = 128
				}
				if n == tc.stopAt {
					close(p.done)
				}
				return memoryPressure{unreclaimable: 96, capHits: n, majorFaults: n}, nil
			}
			p.watch(time.Millisecond)
			if p.killing.Load() || reads != tc.stopAt+1 {
				t.Fatalf("watchdog carried a sample across retirement after %d readings", reads)
			}
		})
	}
}

// The socket can fail before the watchdog closes it. Let the watchdog win
// just after the supervisor checks for kernel OOM evidence.
type racingOOMProcess struct{ *unitProcess }

func (p racingOOMProcess) OOMKilled() bool {
	seen := p.unitProcess.OOMKilled()
	p.requestKill(true)
	return seen
}

func TestUnitWatchdogWinsCallFailure(t *testing.T) {
	for _, mode := range []string{"timeout", "crash"} {
		t.Run(mode, func(t *testing.T) {
			var log failureLog
			s := reasonSupervisor(t, helperLauncher(t, "echo"), 200*time.Millisecond, &log)
			conn, _ := socketPair(t)
			p := &unitProcess{
				unit: "u", conn: conn, done: make(chan struct{}),
				cg:       memoryCgroup{dir: t.TempDir(), v2: true},
				killUnit: func(_ context.Context, p *unitProcess) error { close(p.done); return nil },
			}
			if mode == "timeout" {
				_, release := installHeldReply(t, s)
				defer release()
				s.child.proc = p
				s.child.conn.(*fakeTransport).onSend = func([]byte, []*os.File) error {
					p.requestKill(true)
					return nil
				}
			} else {
				s.child = &child{proc: racingOOMProcess{p}, conn: &fakeTransport{
					onSend: func([]byte, []*os.File) error { return syscall.EPIPE },
				}}
			}
			_, _, err := s.Call(context.Background(), Frame{Op: "work"}, nil, okCheck)
			if !p.memoryKill.Load() || FailureReason(err) != ReasonOOM || errors.Is(err, ErrTimeout) || !errors.Is(err, ErrWorkerFailed) {
				t.Fatalf("watchdog won = %v, reason = %q, err = %v", p.memoryKill.Load(), FailureReason(err), err)
			}
			if got := log.got(); len(got) != 1 || got[0] != ReasonOOM {
				t.Fatalf("failure hook got %q", got)
			}
			if got := s.Stats().Kills; len(got) != 1 || got[ReasonOOM] != 1 {
				t.Fatalf("kill stats = %v", got)
			}
		})
	}
}
