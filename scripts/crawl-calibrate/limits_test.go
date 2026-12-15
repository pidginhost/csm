package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

// testLimitsFile holds synthetic limits with slack for every test bundle.
const testLimitsFile = "testdata/limits.json"

// testLimitsJSON loads the synthetic limits as a map of their fields.
func testLimitsJSON(t *testing.T) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(mustRead(t, testLimitsFile)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// testLimits parses the synthetic limits for direct calibrations.
func testLimits(t *testing.T) crawlreplay.ExperimentLimits {
	t.Helper()
	l, err := crawlreplay.ParseLimits(mustRead(t, testLimitsFile))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// withLimits lets edit change the synthetic limits and x, checks that the
// unedited limits accept the edited experiment, then writes both controls
// and returns arguments that replay them.
func (b bundle) withLimits(t *testing.T, x *experiment, edit func(map[string]any, *experiment)) []string {
	t.Helper()
	m := testLimitsJSON(t)
	edit(m, x)
	control := b.with(t, *x)
	control[3] = filepath.Join(t.TempDir(), "control.json")
	if err := run(control, testEnv()); err != nil {
		t.Fatalf("unedited limits refused the experiment: %v", err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(b.dir, "limits-*.json")
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := f.Write(raw)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		t.Fatal(err)
	}
	args := b.with(t, *x)
	args[5] = f.Name()
	return args
}

// withoutFlag removes the named flag and its value.
func withoutFlag(args []string, flag string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] == flag {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}

func (b bundle) files() []string { return []string{b.manifest, b.coverage, b.records, b.volume} }

// inflatedSize is a bundle file's length after decompression, recognized
// by gzip magic as the calibrator does.
func inflatedSize(t *testing.T, path string) int64 {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- test fixture path
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	br := bufio.NewReader(f)
	var content io.Reader = br
	if head, _ := br.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		zr, gzErr := gzip.NewReader(br)
		if gzErr != nil {
			t.Fatal(gzErr)
		}
		content = zr
	}
	n, err := io.Copy(io.Discard, content)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// largestOnDisk is the largest bundle file as stored. Only the records may
// inflate past it, so a cap just above it trips on decompression alone.
func largestOnDisk(t *testing.T, b bundle) int64 {
	t.Helper()
	var largest int64
	for _, path := range b.files() {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		largest = max(largest, info.Size())
	}
	for _, path := range []string{b.manifest, b.coverage, b.volume} {
		if inflatedSize(t, path) > largest {
			t.Fatalf("%s inflates past the largest stored file", filepath.Base(path))
		}
	}
	return largest
}

func largestInflated(t *testing.T, b bundle) int64 {
	t.Helper()
	var largest int64
	for _, path := range b.files() {
		largest = max(largest, inflatedSize(t, path))
	}
	return largest
}

// bundleBytes totals a bundle's four decoded lengths.
func bundleBytes(t *testing.T, b bundle) int64 {
	t.Helper()
	var total int64
	for _, path := range b.files() {
		total += inflatedSize(t, path)
	}
	return total
}

func TestCalibrateRefusesInflatedInput(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	// The cap sits above every bundle file's size on disk and below the
	// records' inflated size, so only streaming decompression can trip it.
	limit := largestOnDisk(t, b) + 1
	if inflatedSize(t, b.records) <= limit {
		t.Fatal("fixture records do not inflate past the cap")
	}
	x := b.experiment()
	args := b.withLimits(t, &x, func(m map[string]any, _ *experiment) { m["max_input_bytes"] = limit })
	if err := run(args, testEnv()); !errors.Is(err, errLimits) {
		t.Fatalf("err = %v, want errLimits", err)
	}
	if _, err := os.Lstat(b.out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("report written after a limit refusal")
	}
}

func TestCalibrateRefusesWorkBeforeReading(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	x := b.experiment()
	x.Fixtures[0].PerMinute = math.MaxInt / 2
	x.Bundles[0].Manifest = filepath.Join(b.dir, "absent.json") // opening it first would return errManifest
	if err := run(b.with(t, x), testEnv()); !errors.Is(err, errLimits) {
		t.Fatalf("err = %v, want errLimits", err)
	}
}

// TestCalibrateRefusesEachCount sets one cap just under what the synthetic
// bundle (two sites, an 80-minute period, one episode with multiple transitions per run)
// needs and expects a refusal with no report.
func TestCalibrateRefusesEachCount(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	largest := largestInflated(t, b)
	twoRuns := func(x *experiment) { x.Runs = append(x.Runs, x.Runs[0]) }
	for name, edit := range map[string]func(map[string]any, *experiment){
		"sites":    func(m map[string]any, _ *experiment) { m["max_sites"] = 1 },
		"coverage": func(m map[string]any, _ *experiment) { m["max_coverage_minutes"] = 79 },
		"rows":     func(m map[string]any, _ *experiment) { m["max_rows"] = 4399 },                                    // 4160+80 records, 160 volume rows
		"keys":     func(m map[string]any, x *experiment) { x.Fixtures = []crawlreplay.Fixture{}; m["max_keys"] = 4 }, // 4 attack-site keys plus quiet L3
		"entries":  func(m map[string]any, x *experiment) { x.Fixtures = []crawlreplay.Fixture{}; m["max_entries"] = 1 },
		"records":  func(m map[string]any, _ *experiment) { m["max_site_records"] = 4159 },
		"total":    func(m map[string]any, _ *experiment) { m["max_total_input_bytes"] = largest },
		"runs":     func(m map[string]any, x *experiment) { twoRuns(x); m["max_runs"] = 1 },
		"events":   func(m map[string]any, x *experiment) { twoRuns(x); m["max_report_events"] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			b.out = filepath.Join(t.TempDir(), "report.json")
			x := b.experiment()
			args := b.withLimits(t, &x, edit)
			if err := run(args, testEnv()); !errors.Is(err, errLimits) {
				t.Fatalf("err = %v, want errLimits", err)
			}
			if _, err := os.Lstat(b.out); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("report written after a limit refusal")
			}
		})
	}
}

func TestCalibrateRequiresLimits(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	if err := run(withoutFlag(b.args(t), "--limits"), testEnv()); !errors.Is(err, errUsage) {
		t.Fatalf("err = %v, want errUsage", err)
	}
}

func TestCumulativeLimits(t *testing.T) {
	s := newSessionSeries(t)
	x := s.x
	args := s.score.withLimits(t, &x, func(m map[string]any, _ *experiment) {
		m["max_total_input_bytes"] = max(bundleBytes(t, s.train), bundleBytes(t, s.score))
	})
	if err := run(args, testEnv()); !errors.Is(err, errLimits) {
		t.Fatalf("two bundles: %v", err)
	}
	b := writeBundle(t, bundleOptions{})
	if err := run(b.args(t), testEnv()); err != nil {
		t.Fatal(err)
	}
	r := readReport(t, b.out).Runs[0]
	if r.Exact == nil || len(r.Exact.Events) == 0 || len(r.Scoring.Events) == 0 {
		t.Fatal("missing paired transitions")
	}
	b.out = filepath.Join(t.TempDir(), "refused.json")
	x = b.experiment()
	args = b.withLimits(t, &x, func(m map[string]any, _ *experiment) {
		m["max_report_events"] = len(r.Exact.Events) + len(r.Scoring.Events) - 1
	})
	if err := run(args, testEnv()); !errors.Is(err, errLimits) {
		t.Fatalf("paired events: %v", err)
	}
	x = b.experiment()
	x.Runs[0].Params.F = math.MaxFloat64
	if err := run(b.with(t, x), testEnv()); !errors.Is(err, errLimits) {
		t.Fatalf("incomplete: %v", err)
	}
	if _, err := os.Lstat(b.out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected report")
	}
}
