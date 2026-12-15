//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
