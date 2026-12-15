//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

func TestCalibrateFullBounds(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	x := fullExperiment(b)
	x.Runs = append(x.Runs, x.Runs[0])
	dir, profiles := t.TempDir(), t.TempDir()
	args := append(b.with(t, x), "--full-bounds", dir, "--profile", profiles)
	if err := run(args, testEnv()); err != nil {
		t.Fatal(err)
	}
	rep := readReport(t, b.out)
	if len(rep.Runs) != 2 {
		t.Fatal("missing run")
	}
	for i, r := range rep.Runs {
		if r.FullBounds == nil || r.FullBounds.Validate() != nil || r.Resources == nil || len(r.ReadTicks) == 0 {
			t.Fatalf("run %d missing evidence", i)
		}
		var read int64
		for _, tk := range r.ReadTicks {
			if tk.Total <= 0 || tk.Total > 6144 {
				t.Fatalf("read accounting: %+v", tk)
			}
			read += tk.Total
		}
		if read != 20000 {
			t.Fatalf("read=%d", read)
		}
		for _, pattern := range []string{"cpu-%d.pprof", "heap-%d.pprof", "allocs-%d.pprof", "run-%d/full-bounds.snapshot"} {
			base := profiles
			if strings.HasPrefix(pattern, "run-") {
				base = dir
			}
			fi, err := os.Stat(filepath.Join(base, fmt.Sprintf(pattern, i)))
			if err != nil || fi.Size() == 0 || fi.Mode().Perm()&0077 != 0 {
				t.Fatalf("%s: %v %v", pattern, fi, err)
			}
		}
	}
	for _, bad := range []string{"detail", "sketch", "config", "profile", "reuse", "overflow"} {
		b.out = filepath.Join(t.TempDir(), "out.json")
		x = fullExperiment(b)
		flags := []string{"--full-bounds", t.TempDir()}
		want := errGrid
		switch bad {
		case "detail":
			x.Runs[0].Detail = nil
		case "sketch":
			x.Runs[0].Sketch = nil
		case "config":
			x.Runs[0].FullBounds = nil
		case "profile":
			flags = []string{"--profile", t.TempDir()}
		case "reuse":
			flags = append(flags, "--profile", profiles)
			want = errOutput
		case "overflow":
			x.Runs[0].FullBounds.Inventory = math.MaxInt
			want = errLimits
		}
		if err := run(append(b.with(t, x), flags...), testEnv()); !errors.Is(err, want) {
			t.Fatalf("%s: %v", bad, err)
		}
		if _, err := os.Lstat(b.out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s wrote a report", bad)
		}
	}
}

// Measurement destinations are refused before any bundle is read: they must
// be directories reached without a symlink that nobody else can write to,
// and nothing a run would create may exist yet. A measured configuration
// needs runs, each with a complete read budget.
func TestCalibrateFullBoundsPreflight(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	private := func() string { return t.TempDir() }
	shared := func() string {
		d := t.TempDir()
		if err := os.Chmod(d, 0o770); err != nil {
			t.Fatal(err)
		}
		return d
	}
	linked := func() string {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(t.TempDir(), link); err != nil {
			t.Fatal(err)
		}
		return link
	}
	regular := func() string {
		f := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	taken := func(name string) func() string {
		return func() string {
			d := t.TempDir()
			if err := os.Mkdir(filepath.Join(d, name), 0o700); err != nil {
				t.Fatal(err)
			}
			return d
		}
	}
	cases := []struct {
		name             string
		measure, profile func() string
		edit             func(*experiment)
		want             error
	}{
		{"shared measurement", shared, nil, nil, errOutput},
		{"linked measurement", linked, nil, nil, errOutput},
		{"file measurement", regular, nil, nil, errOutput},
		{"existing run", taken("run-0"), nil, nil, errOutput},
		{"shared profiles", private, shared, nil, errOutput},
		{"linked profiles", private, linked, nil, errOutput},
		{"existing heap profile", private, taken("heap-0.pprof"), nil, errOutput},
		{"no runs", private, nil, func(x *experiment) { x.Runs = []gridRun{} }, errGrid},
		{"no read budget", private, nil, func(x *experiment) { x.Runs[0].FullBounds.ReadBudget = crawlreplay.ReadBudget{} }, errGrid},
		{"zero tick time", private, nil, func(x *experiment) { x.Runs[0].FullBounds.ReadBudget.PerTick = 0 }, errGrid},
	}
	for _, c := range cases {
		b.out = filepath.Join(t.TempDir(), "out.json")
		x := fullExperiment(b)
		if c.edit != nil {
			c.edit(&x)
		}
		measure := c.measure()
		flags := []string{"--full-bounds", measure}
		if c.profile != nil {
			flags = append(flags, "--profile", c.profile())
		}
		if err := run(append(b.with(t, x), flags...), testEnv()); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", c.name, err, c.want)
		}
		if _, err := os.Lstat(b.out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s wrote a report", c.name)
		}
		// Refused before any measurement started.
		if _, err := os.Lstat(filepath.Join(measure, "run-0")); c.name != "existing run" && err == nil {
			t.Fatalf("%s started measuring", c.name)
		}
	}
}

func TestMeasurementPreflightPaths(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	x := fullExperiment(b)
	parent := t.TempDir()
	dir := filepath.Join(parent, "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(parent, link); err != nil {
		t.Fatal(err)
	}
	if err := ownDir(filepath.Join(link, "private")); !errors.Is(err, errOutput) {
		t.Errorf("linked ancestor: %v", err)
	}
	// A missing bundle distinguishes preflight refusal from a late error.
	x.Bundles[0].Manifest = filepath.Join(parent, "absent")
	for _, name := range []string{"run-0", "run-0/full-bounds.snapshot", "heap-0.pprof"} {
		b.out = filepath.Join(dir, name)
		if err := run(append(b.with(t, x), "--full-bounds", dir, "--profile", dir), testEnv()); !errors.Is(err, errOutput) {
			t.Errorf("output collision %s: %v", name, err)
		}
	}
}

func TestMeasurementInputReservation(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	x := fullExperiment(b)
	x.Runs = append(x.Runs, x.Runs[0])
	l := testLimits(t)
	total := int64(4*readFileBytes) + bundleBytes(t, b)
	for _, limit := range []int64{total, total - 1, 4*readFileBytes - 1} {
		l.MaxTotalInputBytes = limit
		c, err := newCalibration(x, l)
		if err == nil {
			err = c.bundle(x.Bundles[0])
		}
		if limit == total && err != nil || limit < total && !errors.Is(err, errLimits) {
			t.Errorf("total input cap %d: %v", limit, err)
		}
	}
}

func TestMeasurementReservesReadWork(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	x := fullExperiment(b)
	x.Fixtures = nil
	x.Runs[0].FullBounds.ReadBudget.PerTickBytes = 1
	l := testLimits(t)
	stateOnly := x.Runs[0].workload()
	stateOnly.Measurement.ReadBudget = crawlreplay.ReadBudget{}
	work, _, err := crawlreplay.MeasurementCost(stateOnly)
	if err != nil {
		t.Fatal(err)
	}
	// One control, then each byte is written, read and needs its own
	// tick over both files.
	x.Truth = nil
	l.MaxWorkUnits = 1 + work + 2*readFileBytes*4
	if _, err = newCalibration(x, l); err != nil {
		t.Fatalf("at work cap: %v", err)
	}
	l.MaxWorkUnits--
	if _, err = newCalibration(x, l); !errors.Is(err, errLimits) {
		t.Fatalf("unreserved read work: %v", err)
	}
}

// Only a system without a resource source says so. Every other measurement
// failure, here a load too small to pin a key, says the measurement failed.
func TestCalibrateMeasurementFailed(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	x := fullExperiment(b)
	x.Runs[0].Params.R = 1000 // far above what per_key fresh clients add
	err := run(append(b.with(t, x), "--full-bounds", t.TempDir()), testEnv())
	if !errors.Is(err, errMeasurementFailed) {
		t.Fatalf("unpinned load: %v", err)
	}
	if _, err = os.Lstat(b.out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed measurement wrote a report")
	}
	if measurementError(crawlreplay.ErrNoResourceSource) != errMeasurement {
		t.Fatal("missing resource source not named")
	}
	if measurementError(fmt.Errorf("%w: restore", crawlreplay.ErrMeasurement)) != errMeasurementFailed {
		t.Fatal("failed restore named as a missing resource source")
	}
}

func TestProfileRejectsEmptyOutput(t *testing.T) {
	g := ledger{l: testLimits(t)}
	if err := g.writeProfile(filepath.Join(t.TempDir(), "test.pprof"), func(io.Writer) error { return nil }); !errors.Is(err, errMeasurementFailed) {
		t.Fatalf("empty profile: %v", err)
	}
}

func TestMeasurementReservesTickEntries(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	x := fullExperiment(b)
	x.Fixtures = nil
	x.Truth = nil
	x.Runs[0].FullBounds.ReadBudget.PerTickBytes = 1
	l := testLimits(t)
	_, entries, err := crawlreplay.MeasurementCost(x.Runs[0].workload())
	if err != nil {
		t.Fatal(err)
	}
	// Simultaneous measurement and report entries from an earlier run.
	x.Runs = append(x.Runs, x.Runs[0])
	// Two controls and two runs each holding a sample, a series and
	// one tick with two map entries per byte.
	l.MaxEntries = entries + 2 + 2*(2+2*readFileBytes*3)
	if _, err = newCalibration(x, l); err != nil {
		t.Fatalf("at entry cap: %v", err)
	}
	l.MaxEntries--
	if _, err = newCalibration(x, l); !errors.Is(err, errLimits) {
		t.Fatalf("unreserved tick entries: %v", err)
	}
}

func TestProfileWorkLimit(t *testing.T) {
	l := testLimits(t)
	l.MaxWorkUnits = 1
	r := runState{ledger: &ledger{l: l}}
	if err := r.profiled(experiment{profileDir: t.TempDir()}, 0, func() error { return nil }); !errors.Is(err, errLimits) {
		t.Fatalf("profile work: %v", err)
	}
}

func TestMeasurementRejectsEmptyFlags(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	for _, flag := range []string{"--profile=", "--full-bounds="} {
		b.out = filepath.Join(t.TempDir(), "out.json")
		if err := run(append(b.args(t), flag), testEnv()); !errors.Is(err, errGrid) {
			t.Errorf("accepted %s: %v", flag, err)
		}
	}
}

func TestSyntheticLogSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.log")
	if err := writeLog(path, make([]byte, readFileBytes+1)); err != nil {
		t.Fatal(err)
	}
	src := fileSource{}
	if _, _, _, err := src.ReadAt(path, 0, nil, time.Time{}); !errors.Is(err, crawlreplay.ErrMeasurement) {
		t.Fatalf("changed file size: %v", err)
	}
}
