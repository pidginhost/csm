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

func TestLimitsBeforeFileOpen(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	missing := filepath.Join(b.dir, "absent")
	for name, edit := range map[string]func(*experiment, *crawlreplay.ExperimentLimits){
		"period": func(x *experiment, l *crawlreplay.ExperimentLimits) {
			l.MaxCoverageMinutes = 79
			x.Bundles[0].Coverage = missing
		},
		"rows": func(x *experiment, l *crawlreplay.ExperimentLimits) { l.MaxRows = 4399; x.Bundles[0].Volume = missing },
		"records": func(x *experiment, l *crawlreplay.ExperimentLimits) {
			l.MaxSiteRecords = 4159
			x.Bundles[0].Records = missing
		},
		"score": func(x *experiment, _ *crawlreplay.ExperimentLimits) {
			x.Bundles[0].Score[0].To = math.MaxInt64
			x.Bundles[0].Manifest = missing
		},
		"state": func(x *experiment, _ *crawlreplay.ExperimentLimits) {
			x.Bundles[0].States[0].To = math.MaxInt64
			x.Bundles[0].Manifest = missing
		},
		"controls": func(x *experiment, l *crawlreplay.ExperimentLimits) {
			x.Fixtures = []crawlreplay.Fixture{}
			l.MaxEntries = 3
			x.Bundles[0].Manifest = missing
		},
		"fixture": func(x *experiment, l *crawlreplay.ExperimentLimits) {
			l.MaxEntries = 5000
			x.Bundles[0].Manifest = missing
		},
		"truth copies": func(x *experiment, l *crawlreplay.ExperimentLimits) {
			x.Fixtures = []crawlreplay.Fixture{}
			x.Runs = append(x.Runs, x.Runs[0], x.Runs[0], x.Runs[0])
			l.MaxEntries = 20
			x.Bundles[0].Manifest = missing
		},
	} {
		t.Run(name, func(t *testing.T) {
			x, l := b.experiment(), testLimits(t)
			edit(&x, &l)
			args := b.with(t, x)
			args[5] = filepath.Join(t.TempDir(), "limits.json")
			raw, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(args[5], raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err = run(args, testEnv()); !errors.Is(err, errLimits) {
				t.Fatalf("got %v, want limits before file open", err)
			}
			if _, err = os.Stat(b.out); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected report")
			}
		})
	}
}

func TestLimitsRetainWindowEntries(t *testing.T) {
	l := testLimits(t)
	c, err := newCalibration(experiment{Window: 2}, l)
	if err != nil {
		t.Fatal(err)
	}
	for minute := int64(1); minute <= 3; minute++ {
		c.begin(experimentBundle{Coverage: "proof"})
		c.minutes[attackSite] = []crawlreplay.Span{{From: minute, To: minute}}
		var rows []crawlreplay.Record
		if minute == 1 {
			rows = crawlreplay.NewSynth(attackSite, 1).Rotating(crawlreplay.Traffic{From: minute, To: minute, PerMinute: 100}, 1)
		}
		if err = c.replaySite(attackSite, rows); err != nil {
			t.Fatal(err)
		}
		if minute < 3 && c.ledger.entries < 100 {
			t.Errorf("minute %d retained bindings charged as %d", minute, c.ledger.entries)
		}
		if minute == 3 && c.ledger.entries >= 100 {
			t.Errorf("expired window still held %d", c.ledger.entries)
		}
	}
}

func TestLimitsHostVolumeOverflow(t *testing.T) {
	c, err := newCalibration(experiment{Window: 1}, testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	c.volumes = []crawlreplay.Volume{{Site: attackSite, Minute: 1, Lines: 1, Bytes: math.MaxInt64}, {Site: quietSite, Minute: 1, Lines: 1, Bytes: 1}}
	c.bundles = []bundleProvenance{{Period: crawlreplay.Span{From: 1, To: 1}}}
	if _, err = c.report(calibratorTool()); !errors.Is(err, errLimits) {
		t.Fatalf("host byte total overflow: %v", err)
	}
}

func TestLimitsScoreAndReportSamples(t *testing.T) {
	x := (bundle{}).experiment()
	x.Fixtures = nil
	c, err := newCalibration(x, testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	g := c.ledger
	g.l.MaxEntries = g.entries + 1
	tick := crawlreplay.Tick{Scored: true, Events: []crawlreplay.FindingEvent{{Scope: crawlreplay.Scope{Keys: attackKeys}}}}
	if err = c.runs[0].admit(tick); !errors.Is(err, errLimits) {
		t.Errorf("event details not reserved: %v", err)
	}
	g.l.MaxEntries = testLimits(t).MaxEntries
	c.begin(experimentBundle{Coverage: "proof"})
	c.minutes[attackSite] = []crawlreplay.Span{{From: 1, To: 20}}
	if err = c.replaySite(attackSite, nil); err != nil {
		t.Fatal(err)
	}
	g.l.MaxWorkUnits = g.work
	if _, err = c.report(calibratorTool()); !errors.Is(err, errLimits) {
		t.Errorf("unbudgeted shape report: %v", err)
	}
}

func TestLimitsStreamBeyondDeclarations(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	rewrite(t, b, func(m *crawlreplay.Manifest) {
		for i := range m.Outputs {
			m.Outputs[i].Rows = 0
		}
	})
	x := b.experiment()
	x.Fixtures = []crawlreplay.Fixture{}
	x.Runs = []gridRun{}
	x.Bundles[0].Coverage = ""
	l := testLimits(t)
	l.MaxWorkUnits = 50
	c, err := newCalibration(x, l)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.bundle(x.Bundles[0]); !errors.Is(err, errLimits) {
		t.Fatalf("work refusal %v", err)
	}
	if len(c.volumes) > 50 {
		t.Fatalf("processed %d undeclared volume rows before refusal", len(c.volumes))
	}
}

func TestLimitsCheckProofBeforeOutputs(t *testing.T) {
	b := writeBundle(t, bundleOptions{spans: func(p crawlreplay.Span) ([]crawlreplay.Span, []crawlreplay.Exclusion) {
		return []crawlreplay.Span{{From: p.From, To: math.MaxInt64}}, nil
	}})
	x := b.experiment()
	x.Bundles[0].Volume = filepath.Join(b.dir, "absent")
	if err := run(b.with(t, x), testEnv()); !errors.Is(err, errLimits) {
		t.Fatalf("proof precedence: %v", err)
	}
}

func TestLimitsScoreStateDuration(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	for _, field := range []string{"score", "state"} {
		x := b.experiment()
		x.Bundles[0].Manifest = filepath.Join(b.dir, "absent")
		if field == "score" {
			x.Bundles[0].Score[0].To += testLimits(t).MaxCoverageMinutes
		} else {
			x.Bundles[0].States[0].To += testLimits(t).MaxCoverageMinutes
		}
		if err := run(b.with(t, x), testEnv()); !errors.Is(err, errLimits) {
			t.Errorf("%s: %v", field, err)
		}
	}
}

func TestLimitsBoundScorerExpansion(t *testing.T) {
	x := (bundle{}).experiment()
	x.Fixtures = nil
	x.Runs[0].Sketch = nil
	x.Runs[0].Params.W = 1
	for i := uint64(1); i <= 50; i++ {
		x.Truth = append(x.Truth, siteTruth("e"+crawlreplay.SynthKey(i), attackSite)...)
	}
	l := testLimits(t)
	c, err := newCalibration(x, l)
	if err != nil {
		t.Fatal(err)
	}
	c.begin(experimentBundle{Coverage: "proof", Score: []crawlreplay.Span{{From: 1, To: 100}}})
	c.minutes[attackSite] = c.spec.Score
	var rows []crawlreplay.Record
	s := crawlreplay.NewSynth(attackSite, 1)
	for i := uint64(1); i <= 50; i++ {
		rows = append(rows, s.Rotating(crawlreplay.Traffic{From: 1, To: 100, PerMinute: 1, L1: crawlreplay.SynthKey(i), L2: crawlreplay.SynthKey(100), Label: crawlreplay.LabelAttack, Episode: "e" + crawlreplay.SynthKey(i)}, 1)...)
	}
	// The scorer can visit each episode for each active key on every tick.
	c.ledger.l.MaxWorkUnits = 160000
	if err = c.replaySite(attackSite, rows); !errors.Is(err, errLimits) {
		t.Errorf("scorer expansion: %v", err)
	}
}

func TestLimitsArrayPass(t *testing.T) {
	raw := []byte(`{"sites":[{"spans":[1,2]},{}],"other":[1,2,3]}`)
	if n, err := countElements(raw, 7, "sites", 2); err != nil || n != 7 {
		t.Fatalf("inclusive total = %d, %v", n, err)
	}
	for _, tc := range [][2]int{{6, 2}, {7, 1}} {
		if _, err := countElements(raw, int64(tc[0]), "sites", tc[1]); !errors.Is(err, errLimits) {
			t.Errorf("caps %v: %v", tc, err)
		}
	}
}

func TestLimitsReportReleasesScratch(t *testing.T) {
	c, err := newCalibration(experiment{Window: 1}, testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	c.begin(experimentBundle{Coverage: "proof"})
	c.minutes[attackSite] = []crawlreplay.Span{{From: 1, To: 20}}
	if err = c.replaySite(attackSite, nil); err != nil {
		t.Fatal(err)
	}
	before := c.ledger.entries
	if _, err = c.report(calibratorTool()); err != nil {
		t.Fatal(err)
	}
	if after := c.ledger.entries; after != before {
		t.Errorf("entries before report %d, after %d", before, after)
	}
}
