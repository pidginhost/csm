package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

// fullBoundsRun sizes the synthetic full-bounds measurement of one run and
// the read budget of its follower exercise. Durations are nanoseconds.
type fullBoundsRun struct {
	Inventory        int                    `json:"inventory"`
	Minutes          int                    `json:"minutes"`
	Retired          int                    `json:"retired"`
	RetentionMinutes int                    `json:"retention_minutes"`
	PerKey           int                    `json:"per_key"`
	Seed             uint64                 `json:"seed"`
	ReadBudget       crawlreplay.ReadBudget `json:"read_budget"`
}

// readFileBytes is the length of every synthetic log the read exercise
// drains.
const readFileBytes = 10_000

// checkMeasurement holds the measurement flags to the experiment: a
// measurement needs runs, each with a sketch, detail and a complete read
// budget; a measured configuration or a profile directory needs the
// measurement.
func checkMeasurement(x experiment) error {
	if x.fullBoundsDir == "" {
		for _, g := range x.Runs {
			if g.FullBounds != nil {
				return errGrid
			}
		}
		if x.profileDir != "" {
			return errGrid
		}
		return nil
	}
	if len(x.Runs) == 0 {
		return errGrid
	}
	for _, g := range x.Runs {
		f := g.FullBounds
		if g.Sketch == nil || g.Detail == nil || f == nil ||
			f.ReadBudget.PerFileBytes < 1 || f.ReadBudget.PerTickBytes < 1 || f.ReadBudget.PerFile < 1 || f.ReadBudget.PerTick < 1 {
			return errGrid
		}
	}
	return nil
}

// ownDir accepts a directory reached without a symlink that this user owns
// and nobody else can write to. Everything a measurement creates in it is
// private: run directories 0700, files 0600, each created exclusively.
func ownDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return errOutput
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int64(st.Uid) != int64(os.Getuid()) {
		return errOutput
	}
	return nil
}

// absent accepts a path where nothing exists yet.
func absent(path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errOutput
	}
	return nil
}

func runDir(x experiment, i int) string {
	return filepath.Join(x.fullBoundsDir, "run-"+strconv.Itoa(i))
}

func profilePath(x experiment, kind string, i int) string {
	return filepath.Join(x.profileDir, kind+"-"+strconv.Itoa(i)+".pprof")
}

// preflightMeasurement checks every destination before any work: owned
// directories nobody else writes to, nothing a run would create already
// there, and synthetic logs within the input caps.
func preflightMeasurement(x experiment, l crawlreplay.ExperimentLimits) error {
	if x.fullBoundsDir == "" {
		return nil
	}
	if err := ownDir(x.fullBoundsDir); err != nil {
		return err
	}
	if x.profileDir != "" {
		if err := ownDir(x.profileDir); err != nil {
			return err
		}
	}
	for i, g := range x.Runs {
		if err := absent(runDir(x, i)); err != nil {
			return err
		}
		if x.profileDir != "" {
			for _, kind := range []string{"cpu", "heap", "allocs"} {
				if err := absent(profilePath(x, kind, i)); err != nil {
					return err
				}
			}
		}
		total, ok := sumProducts([2]int64{int64(g.FullBounds.Inventory), readFileBytes})
		if readFileBytes > l.MaxInputBytes || !ok || total > l.MaxTotalInputBytes {
			return errLimits
		}
	}
	return nil
}

// measurementError maps a measurement failure to its refusal.
func measurementError(err error) error {
	switch {
	case errors.Is(err, crawlreplay.ErrLimits):
		return errLimits
	case errors.Is(err, crawlreplay.ErrMeasurement):
		return errMeasurement
	case errors.Is(err, crawlreplay.ErrParams):
		return errGrid
	}
	return errOutput
}

// measure runs run i's full-bounds measurement, writes its profiles and
// drains its synthetic logs through the read budget. The measurement's
// work was charged before the first bundle; its entries are held while it
// runs.
func (r *runState) measure(x experiment, i int) error {
	g := r.result.Run
	f := g.FullBounds
	_, entries, err := crawlreplay.MeasurementCost(g.workload())
	if err != nil {
		return measurementError(err)
	}
	if err = r.ledger.hold(entries); err != nil {
		return err
	}
	defer r.ledger.release(entries)
	dir := runDir(x, i)
	if err = os.Mkdir(dir, 0o700); err != nil {
		return errOutput
	}
	cfg := crawlreplay.FullBoundsConfig{Params: g.Params, Sketch: *g.Sketch, Detail: *g.Detail, Limits: r.ledger.l,
		Inventory: f.Inventory, Minutes: f.Minutes, Retired: f.Retired, RetentionMinutes: f.RetentionMinutes,
		PerKey: f.PerKey, Seed: f.Seed, Dir: dir}
	var sample crawlreplay.ResourceSample
	var series crawlreplay.ResourceSeries
	err = r.profiled(x, i, func() error {
		var merr error
		sample, series, merr = crawlreplay.MeasureFullBounds(cfg)
		return merr
	})
	if err != nil {
		return err
	}
	ticks, err := r.drain(dir, f)
	if err != nil {
		return err
	}
	r.result.FullBounds, r.result.Resources, r.result.ReadTicks = &sample, &series, ticks
	return nil
}

// profiled runs fn under the CPU profiler, then writes the heap and
// allocation profiles, when the run has a profile directory. Profiling
// stops on every return.
func (r *runState) profiled(x experiment, i int, fn func() error) error {
	if x.profileDir == "" {
		if err := fn(); err != nil {
			return measurementError(err)
		}
		return nil
	}
	limit := r.ledger.l.MaxInputBytes
	err := writeProfile(profilePath(x, "cpu", i), limit, func(w io.Writer) error {
		if err := pprof.StartCPUProfile(w); err != nil {
			return errMeasurement
		}
		defer pprof.StopCPUProfile()
		if err := fn(); err != nil {
			return measurementError(err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	runtime.GC()
	for _, kind := range []string{"heap", "allocs"} {
		err = writeProfile(profilePath(x, kind, i), limit, func(w io.Writer) error {
			if werr := pprof.Lookup(kind).WriteTo(w, 0); werr != nil {
				return errOutput
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// writeProfile creates a private profile, never over an existing path,
// lets fill write at most limit bytes to it, then syncs and closes it.
func writeProfile(path string, limit int64, fill func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-chosen private directory, checked before work
	if err != nil {
		return errOutput
	}
	w := &cappedWriter{w: f, left: limit}
	err = fill(w)
	switch {
	case w.over && (err == nil || errors.Is(err, errOutput)):
		err = errLimits
	case err == nil && w.err != nil:
		err = errOutput
	}
	if err == nil && f.Sync() != nil {
		err = errOutput
	}
	if cerr := f.Close(); err == nil && cerr != nil {
		err = errOutput
	}
	return err
}

// cappedWriter refuses writes past its cap and remembers the first
// failure, so a profiler that ignores write errors cannot hide one.
type cappedWriter struct {
	w    io.Writer
	left int64
	over bool
	err  error
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	if int64(len(p)) > c.left {
		c.over, c.err = true, errLimits
		return 0, c.err
	}
	n, err := c.w.Write(p)
	c.left -= int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	c.err = err
	return n, err
}

// drain writes one synthetic log per inventory site, each site in its own
// account, and reads them all through the budget runner until drained. It
// charges every tick's bytes and turns as work and holds its accounting,
// fails on a tick without progress while data is pending, on a rotation,
// and unless every log was read once, in order, to its end.
func (r *runState) drain(dir string, f *fullBoundsRun) ([]crawlreplay.BudgetTick, error) {
	content := bytes.Repeat([]byte("synthetic log line\n"), readFileBytes/19+1)[:readFileBytes]
	files := make([]crawlreplay.BudgetFile, 0, f.Inventory)
	for i := range f.Inventory {
		site := fmt.Sprintf("dom-%06x.example", i)
		path := filepath.Join(dir, site+".log")
		if err := writeLog(path, content); err != nil {
			return nil, err
		}
		files = append(files, crawlreplay.BudgetFile{Account: fmt.Sprintf("acct-%06x", i), Site: site, Path: path})
	}
	// The inventory and the recorded reads live until the logs are checked.
	transient, err := r.ledger.holdAll([2]int64{int64(len(files)), 2})
	if err != nil {
		return nil, err
	}
	defer func() { r.ledger.release(transient) }()
	src := &fileSource{reads: map[string][][2]int64{}}
	runner, err := crawlreplay.NewBudgetRunner(f.ReadBudget, time.Now, src)
	if err != nil {
		return nil, errGrid
	}
	total, ok := sumProducts([2]int64{int64(f.Inventory), readFileBytes})
	if !ok {
		return nil, errLimits
	}
	var ticks []crawlreplay.BudgetTick
	for read := int64(0); read < total; {
		tk, err := runner.Tick(files)
		if err != nil {
			return nil, measurementError(err)
		}
		if tk.Total == 0 || len(tk.Rotated) > 0 {
			return nil, errMeasurement
		}
		if err = r.ledger.chargeAll([2]int64{tk.Total, 1}, [2]int64{int64(len(files)), 1}); err != nil {
			return nil, err
		}
		// The tick stays in the report; its reads stay recorded.
		if _, err = r.ledger.holdAll([2]int64{int64(len(tk.Read) + len(tk.Spent) + len(tk.Rotated)), 1}, [2]int64{1, 1}); err != nil {
			return nil, err
		}
		n, err := r.ledger.holdAll([2]int64{int64(len(tk.Read)), 1})
		if err != nil {
			return nil, err
		}
		transient += n
		read += tk.Total
		ticks = append(ticks, tk)
	}
	for _, file := range files {
		if !src.contiguous(file.Path, readFileBytes) {
			return nil, errMeasurement
		}
	}
	return ticks, nil
}

// writeLog creates one private synthetic log.
func writeLog(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- inside the run's new private directory
	if err != nil {
		return errOutput
	}
	_, werr := f.Write(content)
	if err = errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return errOutput
	}
	return nil
}

// fileSource reads regular files for the budget runner, opening each file
// per call as a follower reopening a rotated log would. A file's identity
// is its device and inode. It records every read that moved data.
type fileSource struct {
	reads map[string][][2]int64
}

func (s *fileSource) ReadAt(path string, offset int64, p []byte, deadline time.Time) (string, int64, int, error) {
	f, err := openInput(path)
	if err != nil {
		return "", 0, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", 0, 0, crawlreplay.ErrMeasurement
	}
	identity := fmt.Sprintf("%d:%d", st.Dev, st.Ino)
	if len(p) == 0 {
		return identity, fi.Size(), 0, nil
	}
	if !time.Now().Before(deadline) {
		return identity, fi.Size(), 0, context.DeadlineExceeded
	}
	n, err := f.ReadAt(p, offset)
	if n > 0 {
		s.reads[path] = append(s.reads[path], [2]int64{offset, int64(n)})
	}
	return identity, fi.Size(), n, err
}

// contiguous reports that the reads of path covered its first n bytes in
// order, without gap or overlap.
func (s *fileSource) contiguous(path string, n int64) bool {
	var next int64
	for _, r := range s.reads[path] {
		if r[0] != next {
			return false
		}
		next += r[1]
	}
	return next == n
}
