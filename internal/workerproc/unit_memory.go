package workerproc

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// memoryCgroup is a worker unit's own memory cgroup directory.
type memoryCgroup struct {
	dir   string
	v2    bool
	memsw bool // v1 combined accounting was verified at launch
}

// findMemoryCgroup reads the cgroup of pid from procRoot. A cgroup v1 memory
// controller line wins; otherwise the unified (v2) line is used. found is
// false when neither names a directory under cgroupRoot.
func findMemoryCgroup(procRoot, cgroupRoot string, pid int, unit string) (memoryCgroup, bool, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup")) // #nosec G304 -- procfs path built from a PID systemd reported.
	if err != nil {
		return memoryCgroup{}, false, err
	}
	var unified string
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] == "0" && parts[1] == "" {
			unified = parts[2]
			continue
		}
		for _, controller := range strings.Split(parts[1], ",") {
			if controller != "memory" {
				continue
			}
			if err := checkUnitCgroup(parts[2], unit); err != nil {
				return memoryCgroup{}, false, err
			}
			if dir := filepath.Join(cgroupRoot, "memory", parts[2]); isDir(dir) {
				return memoryCgroup{dir: dir}, true, nil
			}
			return memoryCgroup{}, false, errors.New("memory cgroup directory unavailable")
		}
	}
	if unified != "" {
		if err := checkUnitCgroup(unified, unit); err != nil {
			return memoryCgroup{}, false, err
		}
		if dir := filepath.Join(cgroupRoot, unified); isDir(dir) {
			return memoryCgroup{dir: dir, v2: true}, true, nil
		}
	}
	return memoryCgroup{}, false, nil
}

func checkUnitCgroup(path, unit string) error {
	// A PID can exit and be reused between systemctl and the procfs read.
	// Never change the limits of a different unit or a shared parent group.
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) != unit+".service" {
		return fmt.Errorf("memory cgroup %q does not belong to unit %s", path, unit)
	}
	return nil
}

func (c memoryCgroup) checkRAMLimit(limit uint64) error {
	name := "memory.limit_in_bytes"
	if c.v2 {
		name = "memory.max"
	}
	got, err := readCgroupUint(filepath.Join(c.dir, name))
	if err != nil {
		return err
	}
	if got == 0 || got > limit {
		return fmt.Errorf("RAM limit %d exceeds worker cap %d or is zero", got, limit)
	}
	return nil
}

func isDir(path string) bool {
	st, err := os.Stat(path) // #nosec G703 -- a cgroup path the kernel reported for a PID systemd reported.
	return err == nil && st.IsDir()
}

// capSwap makes the cgroup's memory cap cover swap too. On cgroup v1
// MemoryLimit caps RAM only: a worker over it swaps instead of dying, and a
// host with plenty of swap never stops it. Each write is read back, because a
// cap that silently did not take effect is no cap.
func (c *memoryCgroup) capSwap(limit uint64, procRoot string) error {
	if c.v2 {
		swapMax := filepath.Join(c.dir, "memory.swap.max")
		current, err := readCgroupValue(swapMax)
		if errors.Is(err, os.ErrNotExist) {
			// No swap accounting: swap cannot be charged to the unit, which
			// is safe only while the host has no swap at all.
			return noSwap(procRoot)
		}
		if err != nil || current == "0" {
			return err
		}
		return writeCgroupValue(swapMax, "0", func(got string) bool { return got == "0" })
	}
	memsw := filepath.Join(c.dir, "memory.memsw.limit_in_bytes")
	if _, err := os.Stat(memsw); err == nil {
		err = writeCgroupValue(memsw, strconv.FormatUint(limit, 10), func(got string) bool {
			// The kernel may round down to a page; anything above the cap,
			// such as the unlimited default, means the write did not land.
			n, parseErr := strconv.ParseUint(got, 10, 64)
			return parseErr == nil && n > 0 && n <= limit
		})
		c.memsw = err == nil
		return err
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// No swap accounting: keep the cgroup out of swap instead.
	return writeCgroupValue(filepath.Join(c.dir, "memory.swappiness"), "0", func(got string) bool { return got == "0" })
}

// usage is the cgroup's memory and swap in use. It counts memfd pages
// charged to the unit, which VmRSS misses.
func (c memoryCgroup) usage(procRoot string) (uint64, error) {
	if c.v2 {
		used, err := readCgroupUint(filepath.Join(c.dir, "memory.current"))
		if err != nil {
			return 0, err
		}
		swap, err := readCgroupUint(filepath.Join(c.dir, "memory.swap.current"))
		if errors.Is(err, os.ErrNotExist) {
			// Swap can be enabled after launch. Without accounting, the
			// no-swap condition must hold for the worker's whole lifetime.
			return used, noSwap(procRoot)
		}
		return used + swap, err
	}
	used, err := readCgroupUint(filepath.Join(c.dir, "memory.memsw.usage_in_bytes"))
	if errors.Is(err, os.ErrNotExist) {
		return readCgroupUint(filepath.Join(c.dir, "memory.usage_in_bytes"))
	}
	return used, err
}

// farOverCap reports usage no enforced limit explains. The kernel lets a
// cgroup pass its limit for a moment, by pages it could not refuse.
func farOverCap(used, limit uint64) bool { return used > limit && used-limit > limit/16 }

// oomKills is how many processes the kernel OOM-killed in the cgroup.
func (c memoryCgroup) oomKills() (uint64, error) {
	name := "memory.oom_control"
	if c.v2 {
		name = "memory.events"
	}
	data, err := os.ReadFile(filepath.Join(c.dir, name)) // #nosec G304 -- a file in the worker unit's own cgroup.
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "oom_kill "); ok {
			return strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		}
	}
	return 0, nil
}

// memoryPressure is one reading of the counters that tell a stall at the cap
// from a cgroup that is only full of file cache.
type memoryPressure struct {
	// unreclaimable is anonymous and shared memory: without swap, the kernel
	// can free it only by killing.
	unreclaimable uint64
	capHits       uint64
	majorFaults   uint64
}

func (c memoryCgroup) pressure() (memoryPressure, error) {
	// Match the unit-wide usage and cap hits. On v1 the unprefixed
	// fields exclude charges and faults in descendant cgroups.
	anon, shared, faults := "total_rss", "total_shmem", "total_pgmajfault"
	if c.v2 {
		anon, shared, faults = "anon", "shmem", "pgmajfault"
	}
	stat, err := readCgroupFields(filepath.Join(c.dir, "memory.stat"), anon, shared, faults)
	if err != nil {
		return memoryPressure{}, err
	}
	if stat[0] > math.MaxUint64-stat[1] {
		return memoryPressure{}, errors.New("anonymous and shared memory overflow")
	}
	now := memoryPressure{unreclaimable: stat[0] + stat[1], majorFaults: stat[2]}
	if c.v2 {
		events, eventsErr := readCgroupFields(filepath.Join(c.dir, "memory.events"), "max")
		if eventsErr != nil {
			return memoryPressure{}, eventsErr
		}
		now.capHits = events[0]
		return now, nil
	}
	if now.capHits, err = readCgroupUint(filepath.Join(c.dir, "memory.failcnt")); err != nil {
		return memoryPressure{}, err
	}
	// With equal limits the kernel counts a hit on the RAM and swap limit only.
	swapHits, err := readCgroupUint(filepath.Join(c.dir, "memory.memsw.failcnt"))
	if err != nil && (c.memsw || !errors.Is(err, os.ErrNotExist)) {
		return memoryPressure{}, err
	}
	if now.capHits > math.MaxUint64-swapHits {
		return memoryPressure{}, errors.New("memory failure count overflow")
	}
	now.capHits += swapHits
	return now, nil
}

// Six consecutive intervals at the watchdog's polling rate take about 3 s.
const capStallSamples = 6

// capStall finds a worker stuck at its cap. The kernel declares no OOM while
// reclaim still frees file pages, even if the worker faults the same pages
// back in and gets nowhere.
type capStall struct {
	last     memoryPressure
	haveLast bool
	run      int
}

// sample adds a reading and reports whether the worker is stalled. Reading
// many files also hits the cap, but with little unreclaimable memory and
// without major faults.
func (s *capStall) sample(limit, used uint64, now memoryPressure) bool {
	if now.unreclaimable > limit {
		*s = capStall{}
		return false
	}
	// Subtract the allowed headroom so fractional thresholds round up.
	if s.haveLast && used >= limit-limit/8 && now.unreclaimable >= limit-limit/4 &&
		now.capHits > s.last.capHits && now.majorFaults > s.last.majorFaults {
		s.run++
	} else {
		s.run = 0
	}
	s.last = now
	s.haveLast = true
	return s.run >= capStallSamples
}

// noSwap fails when any swap area is active.
func noSwap(procRoot string) error {
	data, err := os.ReadFile(filepath.Join(procRoot, "swaps")) // #nosec G304 -- procfs.
	if err != nil {
		return err
	}
	// The first line is a header; each further line is one swap area.
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) > 1 {
		return errors.New("swap is on and the kernel does not account it per cgroup")
	}
	return nil
}

func readCgroupValue(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- a file in the worker unit's own cgroup.
	return strings.TrimSpace(string(b)), err
}

func readCgroupUint(path string) (uint64, error) {
	v, err := readCgroupValue(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(v, 10, 64)
}

// readCgroupFields reads the named counters of a "name value" file. A missing
// one is an error.
func readCgroupFields(path string, names ...string) ([]uint64, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- a file in the worker unit's own cgroup.
	if err != nil {
		return nil, err
	}
	fields := make(map[string]string)
	for line := range strings.Lines(string(data)) {
		name, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		if !ok {
			return nil, fmt.Errorf("%s: malformed counter", path)
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, fmt.Errorf("%s: duplicate counter %s", path, name)
		}
		fields[name] = value
	}
	values := make([]uint64, len(names))
	for i, name := range names {
		if values[i], err = strconv.ParseUint(fields[name], 10, 64); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, name, err)
		}
	}
	return values, nil
}

// writeCgroupValue writes value without creating the file, then checks the
// value read back.
func writeCgroupValue(path, value string, ok func(string) bool) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0) // #nosec G304 -- a file in the worker unit's own cgroup.
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	got, err := readCgroupValue(path)
	if err != nil {
		return err
	}
	if !ok(got) {
		return fmt.Errorf("%s reads %q after writing %s", path, got, value)
	}
	return nil
}

// oomWatch follows the kernel's OOM notifications for one worker cgroup. The
// daemon sees a worker die only once systemd-run exits, after systemd has
// removed the unit's cgroup and its oom_kill counter with it, so the kill
// has to be read at the kernel's notification, while the cgroup exists.
type oomWatch struct {
	seen atomic.Bool
	done chan struct{}
	stop func()
}

// wait returns whether an OOM kill was seen, after the watch ends or d.
func (w *oomWatch) wait(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-w.done:
	case <-timer.C:
	}
	return w.seen.Load()
}
