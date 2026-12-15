package crawlreplay

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// validSample is a complete measurement: every field set and positive.
func validSample() ResourceSample {
	return ResourceSample{WallSeconds: 12.5, CPUSeconds: 11.25, MaxMinuteSeconds: 0.5, MaxLagSeconds: 0.75,
		CheckpointWriteSeconds: 0.125, RestoreSeconds: 0.25, PeakRSSBytes: 1 << 28, CheckpointBytes: 1 << 22,
		ReadBytes: 1 << 22, WriteBytes: 1 << 22, Ticks: 120, PeakKeys: 24, PeakRecords: 4500, PeakWork: 60_000,
		PinnedKeys: 24, RetiredKeys: 3, RestoredKeys: 24, ReintroducedKeys: 1, FullKeyMinutes: 240,
		PopulatedSlots: 4032, PeakHeapBytes: 1 << 27, TotalAllocBytes: 1 << 30}
}

func TestFullBoundsPreflight(t *testing.T) {
	l := testLimits()
	b := MeasurementBounds{Inventory: 6, Minutes: 20, Retired: 3, RetentionMinutes: 10080, PerKey: 300,
		ReadBudget: ReadBudget{PerFileBytes: 4000, PerTickBytes: 6000, PerFile: time.Second, PerTick: time.Minute}}
	w := Workload{Runs: []WorkloadRun{{Params: fixtureParams(), Sketch: &SketchParams{M: 64, H: 128, Seed: 5},
		Detail: &DetailBounds{S: 3, K1: 4, K2: 2}, Measurement: &b}}}
	l.MaxKeys = 27
	if err := l.Validate(w); err != nil {
		t.Fatalf("24 live and 3 retired: %v", err)
	}
	l.MaxKeys--
	var le *LimitError
	if err := l.Validate(w); !errors.As(err, &le) || le.Limit != "max_keys" {
		t.Fatalf("retired keys: %v", err)
	}
	l.MaxKeys++
	b.PerKey = math.MaxInt
	if err := l.Validate(w); !errors.Is(err, ErrLimits) {
		t.Fatalf("measurement overflow: %v", err)
	}
}

// A system without a resource source is a measurement failure of its own
// kind, so a caller can name it apart from a failed measurement.
func TestNoResourceSourceIsMeasurement(t *testing.T) {
	if !errors.Is(ErrNoResourceSource, ErrMeasurement) {
		t.Fatal("no resource source is not a measurement error")
	}
	if errors.Is(measurementError("pinned keys"), ErrNoResourceSource) {
		t.Fatal("a failed measurement reads as a missing resource source")
	}
}

func TestMeasurementRejectsZeroSamples(t *testing.T) {
	full := validSample() // every field non-zero
	if err := full.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []float64{-1, math.NaN(), math.Inf(1)} {
		s := full
		s.WallSeconds = bad
		if !errors.Is(s.Validate(), ErrMeasurement) {
			t.Fatalf("invalid time %v accepted", bad)
		}
	}
	typ := reflect.TypeOf(full)
	for i := range typ.NumField() {
		s := full
		reflect.ValueOf(&s).Elem().Field(i).SetZero()
		if !errors.Is(s.Validate(), ErrMeasurement) {
			t.Fatalf("zero %s accepted", typ.Field(i).Name)
		}
	}
}

// fullBoundsConfig is the synthetic measured run of TestFullBoundsMeasurement.
func fullBoundsConfig(dir string) FullBoundsConfig {
	return FullBoundsConfig{Params: fixtureParams(), Sketch: SketchParams{M: 64, H: 128, Seed: 5},
		Detail: DetailBounds{S: 3, K1: 4, K2: 2}, Inventory: 6, Minutes: 20, Seed: 9, Dir: dir,
		Limits: testLimits(), Retired: 3, RetentionMinutes: 10080, PerKey: 300}
}

// A measurement refuses its configuration and its destination before it
// replays anything, on every system.
func TestFullBoundsRefusesBeforeWork(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "full-bounds.snapshot"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		edit func(*FullBoundsConfig)
		want error
	}{
		"existing snapshot": {func(*FullBoundsConfig) {}, os.ErrExist},
		"no directory":      {func(c *FullBoundsConfig) { c.Dir = "" }, ErrParams},
		"hash override":     {func(c *FullBoundsConfig) { c.Sketch.Hash = func(string) uint64 { return 1 } }, ErrParams},
		"limits":            {func(c *FullBoundsConfig) { c.Limits.MaxKeys = 26 }, ErrLimits},
		"min age":           {func(c *FullBoundsConfig) { c.RetentionMinutes = 10079 }, ErrParams},
		// The first W-1 minutes train nothing: the last hour of a week
		// starting on the hour then holds no learned minute.
		"slots": {func(c *FullBoundsConfig) { c.Params.Baseline.MinAge, c.RetentionMinutes = 0, 10020 }, ErrParams},
		// The first hour's slot learns 60-(W-1) minutes of one week.
		"min obs":      {func(c *FullBoundsConfig) { c.Params.Baseline.MinObs = 52 }, ErrParams},
		"retired":      {func(c *FullBoundsConfig) { c.Retired = 0 }, ErrParams},
		"minutes":      {func(c *FullBoundsConfig) { c.Minutes = c.Params.W - 1 }, ErrParams},
		"per key":      {func(c *FullBoundsConfig) { c.PerKey = 128 }, ErrParams},
		"detail sites": {func(c *FullBoundsConfig) { c.Detail.S = c.Inventory + 1 }, ErrParams},
		"levels":       {func(c *FullBoundsConfig) { c.Detail.K2 = c.Detail.K1 + 1 }, ErrParams},
	}
	for name, c := range cases {
		cfg := fullBoundsConfig(dir)
		c.edit(&cfg)
		if _, _, err := MeasureFullBounds(cfg); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
	// The boundaries of the history rules hold.
	for name, edit := range map[string]func(*FullBoundsConfig){
		"slots":   func(c *FullBoundsConfig) { c.Params.Baseline.MinAge, c.RetentionMinutes = 0, 10021 },
		"min obs": func(c *FullBoundsConfig) { c.Params.Baseline.MinObs = 51 },
	} {
		cfg := fullBoundsConfig(dir)
		edit(&cfg)
		sketch, detail := cfg.Sketch, cfg.Detail
		w := Workload{Runs: []WorkloadRun{{Params: cfg.Params, Sketch: &sketch, Detail: &detail,
			Measurement: &MeasurementBounds{Inventory: cfg.Inventory, Minutes: cfg.Minutes, Retired: cfg.Retired,
				RetentionMinutes: cfg.RetentionMinutes, PerKey: cfg.PerKey}}}}
		if err := cfg.Limits.Validate(w); err != nil {
			t.Fatalf("%s boundary refused: %v", name, err)
		}
	}
}

// A second high minute can raise a finding even when the first one trained
// the baseline. Such a run never measured the requested pinned workload.
func TestMeasurementRequiresImmediatePin(t *testing.T) {
	cfg := fullBoundsConfig(t.TempDir())
	cfg.Inventory, cfg.Detail = 1, DetailBounds{S: 1, K1: 1, K2: 1}
	cfg.Params.W, cfg.Params.F = 2, 130
	cfg.RetentionMinutes, cfg.Minutes = 2, 2
	s, err := NewReplaySession(SessionConfig{Params: cfg.Params, Sketch: &cfg.Sketch})
	if err != nil {
		t.Fatal(err)
	}
	m := measurement{cfg: cfg, plan: measurementPlan{first: fixtureFirstMinute, live: 3, rows: 300}, session: s, sites: []string{testSite}, gens: []*Synth{NewSynth(testSite, cfg.Seed)}}
	if err = m.history(); err != nil {
		t.Fatal(err)
	}
	if _, err = m.measured(); !errors.Is(err, ErrMeasurement) || s.sites[testSite].processedTo != fixtureFirstMinute+2 {
		t.Fatalf("expected refusal on the first high minute: %v", err)
	}
}

func TestMeasurementReservesSummaryScratch(t *testing.T) {
	r := measuredWorkload().Runs[0]
	r.Measurement.Minutes = 2_000_000
	_, entries, err := MeasurementCost(r)
	if err != nil {
		t.Fatal(err)
	}
	// Summarize sorts a copy while all four raw series are still live.
	if entries < 5*int64(r.Measurement.Minutes) {
		t.Fatalf("only %d entries for samples and scratch", entries)
	}
}

func TestMeasurementRejectsLinkedDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, snapshotName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := MeasureFullBounds(fullBoundsConfig(link)); !errors.Is(err, ErrParams) {
		t.Fatalf("followed directory link: %v", err)
	}
}

func TestWorkloadIncludesReadExercise(t *testing.T) {
	w := measuredWorkload()
	l := testLimits()
	plain := cloneWorkload(w)
	plain.Runs[0].Measurement.ReadBudget = ReadBudget{}
	work, _, err := MeasurementCost(plain.Runs[0])
	if err != nil {
		t.Fatal(err)
	}
	l.MaxWorkUnits = work
	if err = l.Validate(plain); err != nil {
		t.Fatal(err)
	}
	if err = l.Validate(w); !errors.Is(err, ErrLimits) {
		t.Errorf("accepted read exercise without work: %v", err)
	}
	l = testLimits()
	w.Runs = append(w.Runs, w.Runs[0])
	l.MaxInputBytes = 10000
	l.MaxTotalInputBytes = 2 * 6 * 10000
	if err = l.Validate(w); err != nil {
		t.Fatalf("at cap: %v", err)
	}
	l.MaxTotalInputBytes--
	if err = l.Validate(w); !errors.Is(err, ErrLimits) {
		t.Errorf("accepted excess log bytes across runs: %v", err)
	}
	l.MaxTotalInputBytes++
	l.MaxInputBytes--
	if err = l.Validate(w); !errors.Is(err, ErrLimits) {
		t.Errorf("accepted oversized log: %v", err)
	}
}
