package crawlreplay

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
)

func testLimits() ExperimentLimits {
	return ExperimentLimits{MaxInputBytes: 1 << 20, MaxTotalInputBytes: 1 << 22, MaxRows: 10_000, MaxSiteRecords: 10_000,
		MaxSites: 16, MaxKeys: 256, MaxCoverageMinutes: 20_160, MaxFixtureRows: 50_000, MaxRuns: 4,
		MaxReportEvents: 1_000, MaxStateBytes: 1 << 26, MaxEntries: 1 << 24, MaxWorkUnits: 1 << 36}
}

// cloneWorkload deep-copies both slices and every run's pointers.
func cloneWorkload(w Workload) Workload {
	out := Workload{Runs: slices.Clone(w.Runs), Fixtures: slices.Clone(w.Fixtures)}
	for i := range out.Runs {
		if s := out.Runs[i].Sketch; s != nil {
			sketch := *s
			out.Runs[i].Sketch = &sketch
		}
		if d := out.Runs[i].Detail; d != nil {
			detail := *d
			out.Runs[i].Detail = &detail
		}
	}
	return out
}

// limitsJSON maps every limit to its value under the type's own JSON names.
func limitsJSON(l ExperimentLimits) map[string]any {
	raw, err := json.Marshal(l)
	if err != nil {
		panic(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		panic(err)
	}
	return m
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// composeSketches is the composition the sketch tests compare, for
// summaries whose sums cannot overflow.
func composeSketches(minutes []*keySketch, k, h int) sketchWindow {
	w, err := composeSketchesChecked(minutes, k, h)
	if err != nil {
		panic(err)
	}
	return w
}

func TestExperimentLimitsRejectOverflow(t *testing.T) {
	ok := Workload{Runs: []WorkloadRun{{Params: fixtureParams(), Sketch: &SketchParams{M: 64, H: 128, Seed: 1},
		Detail: &DetailBounds{S: 4, K1: 16, K2: 8}}},
		Fixtures: []Fixture{{Name: "q1", Train: 60, Background: 2, Pool: 5, Minutes: 20, PerMinute: 300, Q: 1}}}
	if err := testLimits().Validate(ok); err != nil {
		t.Fatalf("valid workload refused: %v", err)
	}
	const huge = math.MaxInt
	cases := []struct {
		name, limit string
		edit        func(*ExperimentLimits, *Workload)
	}{
		{"zero-field", "max_rows", func(l *ExperimentLimits, _ *Workload) { l.MaxRows = 0 }},
		{"negative-field", "max_state_bytes", func(l *ExperimentLimits, _ *Workload) { l.MaxStateBytes = -1 }},
		{"runs", "max_runs", func(l *ExperimentLimits, w *Workload) { w.Runs = append(w.Runs, w.Runs[0]); l.MaxRuns = 1 }},
		{"d-plus-k", "overflow", func(_ *ExperimentLimits, w *Workload) { w.Runs[0].Params.K, w.Runs[0].Params.D = huge/2+1, huge/2+2 }},
		{"w-times-m", "overflow", func(_ *ExperimentLimits, w *Workload) { w.Runs[0].Params.W, w.Runs[0].Sketch.M = huge, huge }},
		{"w-times-h", "overflow", func(_ *ExperimentLimits, w *Workload) { w.Runs[0].Params.W, w.Runs[0].Sketch.H = 2, huge }},
		{"detail-product", "overflow", func(_ *ExperimentLimits, w *Workload) { w.Runs[0].Detail = &DetailBounds{S: 4, K1: huge / 2, K2: 1} }},
		{"state-overflow", "overflow", func(l *ExperimentLimits, _ *Workload) { l.MaxKeys = huge }},
		{"work", "max_work_units", func(l *ExperimentLimits, _ *Workload) { l.MaxWorkUnits = 1 }},
		{"pool", "max_entries", func(_ *ExperimentLimits, w *Workload) { w.Fixtures[0].Pool = huge }},
		{"background", "max_fixture_rows", func(l *ExperimentLimits, _ *Workload) { l.MaxFixtureRows = 6_159 }},
		{"time-seconds", "overflow", func(_ *ExperimentLimits, w *Workload) { w.Fixtures[0].Train = huge / 60 }},
		{"detail-overflow", "overflow", func(_ *ExperimentLimits, w *Workload) { w.Runs[0].Detail = &DetailBounds{S: 1, K1: huge, K2: 1} }},
		{"detail-over-keys", "max_keys", func(_ *ExperimentLimits, w *Workload) { w.Runs[0].Detail = &DetailBounds{S: 16, K1: 16, K2: 8} }},
		{"state", "max_state_bytes", func(l *ExperimentLimits, _ *Workload) { l.MaxStateBytes = 1 }},
		{"fixture-over-rows", "max_fixture_rows", func(_ *ExperimentLimits, w *Workload) { w.Fixtures[0].PerMinute = 10_000 }},
		{"fixture-overflow", "overflow", func(_ *ExperimentLimits, w *Workload) {
			w.Fixtures[0].PaddingSources, w.Fixtures[0].PaddingPerSource = huge, huge
		}},
		{"fixture-end", "overflow", func(_ *ExperimentLimits, w *Workload) { w.Fixtures[0].Train, w.Fixtures[0].Minutes = huge, huge }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, w := testLimits(), cloneWorkload(ok) // deep copy: Sketch and Detail are pointers
			c.edit(&l, &w)
			err := l.Validate(w)
			var le *LimitError
			if !errors.Is(err, ErrLimits) || !errors.As(err, &le) || le.Limit != c.limit {
				t.Fatalf("err = %v, want limit %s", err, c.limit)
			}
			if c.limit == "overflow" && le.Expr == "" {
				t.Fatal("overflow names no expression")
			}
		})
	}
	l := testLimits()
	l.MaxFixtureRows = 6160
	if err := l.Validate(ok); err != nil {
		t.Fatalf("inclusive boundary: %v", err)
	}
	for name, expr := range map[string]string{
		"d-plus-k": "d+k", "w-times-m": "w*m", "w-times-h": "w*h",
		"detail-product": "s*(k1+k2)", "fixture-end": "fixture end",
		"fixture-overflow": "fixture rows", "state-overflow": "state bytes",
	} {
		for _, c := range cases {
			if name != c.name {
				continue
			}
			l, w := testLimits(), cloneWorkload(ok)
			c.edit(&l, &w)
			var le *LimitError
			if !errors.As(l.Validate(w), &le) || le.Expr != expr {
				t.Fatalf("%s: want %s, got %v", name, expr, le)
			}
		}
	}
	large := SketchParams{M: math.MaxInt, H: 128}
	if _, ok := FootprintChecked(fixtureParams(), large); ok || Footprint(fixtureParams(), large) != math.MaxInt64 {
		t.Fatal("packed size overflow accepted")
	}
	if _, err := SummarizeCountsChecked(map[int64]int64{1: math.MaxInt64, 2: 1}); !errors.Is(err, ErrLimits) {
		t.Fatalf("histogram overflow: %v", err)
	}
	a := newKeySketch(*ok.Runs[0].Sketch)
	a.bound = math.MaxInt64
	if _, err := composeSketchesChecked([]*keySketch{a, a}, 20, 128); !errors.Is(err, ErrLimits) {
		t.Fatalf("summary overflow: %v", err)
	}
}

func TestInputBudgetProbe(t *testing.T) {
	l := testLimits()
	l.MaxInputBytes, l.MaxTotalInputBytes = math.MaxInt64, 5
	b, err := NewInputBudget(l)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"abc", "de"} {
		got, err := io.ReadAll(b.Reader(strings.NewReader(data)))
		if err != nil || string(got) != data {
			t.Fatalf("inclusive boundary: %q %v", got, err)
		}
	}
	src := strings.NewReader("xy")
	if _, err := io.ReadAll(b.Reader(src)); !errors.Is(err, ErrLimits) || src.Len() != 1 || !errors.Is(b.Err(), ErrLimits) {
		t.Fatalf("extra probe: remaining=%d err=%v", src.Len(), err)
	}
}

func TestParseLimitsRejectsZeroAndMissing(t *testing.T) {
	valid := limitsJSON(testLimits()) // map[string]any of every field
	raw := mustJSON(t, valid)
	atCap := slices.Concat(raw, bytes.Repeat([]byte(" "), MaxLimitsFileBytes-len(raw)))
	if _, err := ParseLimits(atCap); err != nil {
		t.Fatalf("inclusive limit: %v", err)
	}
	for _, bad := range [][]byte{append(atCap, ' '), append([]byte(`{"max_rows":1,`), raw[1:]...)} {
		if _, err := ParseLimits(bad); !errors.Is(err, ErrLimits) {
			t.Fatalf("size or duplicate: %v", err)
		}
	}
	if _, err := ParseLimits(mustJSON(t, valid)); err != nil {
		t.Fatalf("valid limits refused: %v", err)
	}
	for name, edit := range map[string]func(map[string]any){
		"zero":     func(m map[string]any) { m["max_rows"] = 0 },
		"negative": func(m map[string]any) { m["max_rows"] = -1 },
		"missing":  func(m map[string]any) { delete(m, "max_rows") },
		"unknown":  func(m map[string]any) { m["max_everything"] = 1 },
		"fraction": func(m map[string]any) { m["max_rows"] = 1.5 },
	} {
		m := maps.Clone(valid)
		edit(m)
		if _, err := ParseLimits(mustJSON(t, m)); !errors.Is(err, ErrLimits) {
			t.Fatalf("%s: err = %v, want ErrLimits", name, err)
		}
	}
	if _, err := ParseLimits(append(mustJSON(t, valid), []byte(" {}")...)); !errors.Is(err, ErrLimits) {
		t.Fatal("trailing JSON accepted")
	}
}

func TestMarginsNonFiniteIsIncomplete(t *testing.T) {
	for _, edit := range []func(*Params){
		func(p *Params) { p.R = math.MaxFloat64 },
		func(p *Params) { p.F = math.MaxFloat64 },
		func(p *Params) { p.Baseline.FloorPerMin = math.MaxFloat64 },
	} {
		p := fixtureParams()
		edit(&p)
		var seen bool
		if err := ReplaySite(fixtureSite(1, nil), p, Options{}, func(tk Tick) {
			for _, e := range tk.Evaluations {
				if tk.Complete {
					if math.IsInf(e.Expected, 0) || math.IsNaN(e.Expected) {
						t.Fatal("unserializable expectation")
					}
					seen = true
					if !e.Incomplete || e.Anomalous || e.ExactAnomalous {
						t.Fatalf("minute %d %v: incomplete=%v anomalous=%v", tk.Minute, e.Key, e.Incomplete, e.Anomalous)
					}
				}
			}
			if len(tk.Events) != 0 {
				t.Fatalf("non-finite expectation started a finding at %d", tk.Minute)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if !seen {
			t.Fatal("fixture never produced an overflowing expectation")
		}
		a1, a2 := p.Margins(100, 100, math.MaxFloat64)
		if !math.IsNaN(a1) || !math.IsNaN(a2) {
			t.Fatalf("invalid margins %v/%v", a1, a2)
		}
	}
}

func TestIncompletePreservesFinding(t *testing.T) {
	cfg := SessionConfig{Params: fixtureParams()}
	site := fixtureSite(1, nil)
	s := mustSession(t, cfg)
	first := Span{From: fixtureStart, To: fixtureStart + 100}
	last := Span{From: first.To + 1, To: first.To + 1}
	ticks := feedTicks(t, s, segment(testSite, site.Records, []Span{first}, first))
	if activeFor(ticks[len(ticks)-1], l1(3)) == nil {
		t.Fatal("expected an active finding")
	}
	raw, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Params.F = math.MaxFloat64
	s = mustRestore(t, raw, cfg)
	tk := feedTicks(t, s, segment(testSite, site.Records, []Span{last}, last))[0]
	a := activeFor(tk, l1(3))
	if a == nil || !a.Uncertain || a.Since != first.To || len(tk.Events) != 0 || tk.Scope.Refused != RefusedUnknown {
		t.Fatalf("incomplete evidence changed finding: %+v", tk)
	}
}

// TestBundleBudgetStreamRefusals checks the streaming refusal points: the
// row cap holds against the stream even when the manifest understates it,
// and a byte cap that cuts a row short wins over the decode error it causes.
func TestBundleBudgetStreamRefusals(t *testing.T) {
	f := buildBundle(t, bundleStages{manifest: func(m *Manifest) {
		for i := range m.Outputs {
			if m.Outputs[i].Kind == "records" {
				m.Outputs[i].Rows = 0
			}
		}
	}})
	m, err := DecodeManifest(f.raw)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(l ExperimentLimits) error {
		b, err := NewInputBudget(l)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ValidateBundle(BundleInput{Manifest: m, Proof: wholeProof(t, f), Volume: bytes.NewReader(f.volume),
			Records: bytes.NewReader(f.records), Budget: b}, 1, BundleVisitor{})
		return err
	}
	if _, err := ValidateBundle(BundleInput{Manifest: m, Proof: wholeProof(t, f), Volume: bytes.NewReader(f.volume),
		Records: bytes.NewReader(f.records)}, 1, BundleVisitor{}); !errors.Is(err, ErrBundle) {
		t.Fatalf("understated rows without a budget: %v, want ErrBundle", err)
	}
	var volumeRows int64
	for _, o := range m.Outputs {
		volumeRows += o.Rows
	}
	l := testLimits()
	l.MaxRows = volumeRows + 1
	var le *LimitError
	if err := validate(l); !errors.As(err, &le) || le.Limit != "max_rows" {
		t.Fatalf("streamed rows: %v, want max_rows", err)
	}
	l = testLimits()
	l.MaxInputBytes = int64(len(f.volume)) - 1
	if err := validate(l); !errors.As(err, &le) || le.Limit != "max_input_bytes" {
		t.Fatalf("cut row: %v, want max_input_bytes", err)
	}
}

func TestLimitsBeforeReplay(t *testing.T) {
	p := fixtureParams()
	sketch := &SketchParams{M: 64, H: 128}
	r := WorkloadRun{Params: p, Sketch: sketch}
	f := Fixture{Name: "small", Background: 1, Pool: 100000, Minutes: 1, PerMinute: 1, Q: 1}
	for name, tc := range map[string]struct {
		edit func(*ExperimentLimits, *Fixture)
		want string
	}{
		"top":            {func(l *ExperimentLimits, _ *Fixture) { l.MaxSiteRecords = math.MaxInt64 / int64(p.W) }, "overflow"},
		"pool work":      {func(l *ExperimentLimits, _ *Fixture) { l.MaxWorkUnits = 90000 }, "max_work_units"},
		"window entries": {func(l *ExperimentLimits, f *Fixture) { f.PerMinute, f.Pool, l.MaxEntries = 100, 1, 200 }, "max_entries"},
		"paired minutes": {func(l *ExperimentLimits, f *Fixture) { f.Pool, f.Train, l.MaxEntries = 1, 100, 250 }, "max_entries"},
	} {
		t.Run(name, func(t *testing.T) {
			l, fixture := testLimits(), f
			tc.edit(&l, &fixture)
			err := l.Validate(Workload{Runs: []WorkloadRun{r}, Fixtures: []Fixture{fixture}})
			var le *LimitError
			if !errors.As(err, &le) || le.Limit != tc.want {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
	// Inserting a hash may shift every bottom-H entry.
	work, err := SegmentWork(r, 1000, 1, 1)
	if err != nil || work < 3*1000*int64(sketch.M+sketch.H) {
		t.Fatalf("insert work %d, %v", work, err)
	}
}

func TestBudgetZeroReadAndStickyDecode(t *testing.T) {
	l := testLimits()
	l.MaxInputBytes = 1
	b, err := NewInputBudget(l)
	if err != nil {
		t.Fatal(err)
	}
	src := strings.NewReader("abc")
	r := b.Reader(src)
	if _, err = r.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if n, readErr := r.Read(nil); n != 0 || readErr != nil || src.Len() != 2 {
		t.Errorf("empty read %d %v remaining %d", n, readErr, src.Len())
	}
	err = ReadVolume(r, func(Volume) error { t.Fatal("unexpected row"); return nil })
	if !errors.Is(err, ErrLimits) || !errors.Is(b.Err(), ErrLimits) || src.Len() != 1 {
		t.Fatalf("decode = %v, remaining %d", err, src.Len())
	}
}

func TestIncompleteCannotScore(t *testing.T) {
	p := fixtureParams()
	p.W, p.F, p.Baseline.FloorPerMin = 1, math.SmallestNonzeroFloat64, math.SmallestNonzeroFloat64
	site := Fixture{Name: "unknown", Minutes: 1, PerMinute: 100, Q: 1}.Site()
	rep, err := EvaluateSite(site, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Incomplete != 3 || len(rep.Events) != 0 || len(rep.Episodes) != 1 || rep.Episodes[0].Status != OutcomeUnscored ||
		len(rep.SiteDays) != 1 || rep.SiteDays[0].Judged != 0 {
		t.Errorf("unknown evidence scored as %+v", rep)
	}
	if _, err := json.Marshal(rep); err != nil {
		t.Fatal(err)
	}
	id := KeyID{Level: 3}
	unknown := Tick{Minute: 1, Evaluations: []Evaluation{{Key: id, Incomplete: true}}}
	positive := Tick{Minute: 1, Evaluations: []Evaluation{{Key: id, Anomalous: true}}, Events: []FindingEvent{{Key: id}}}
	for _, pair := range [][2]Tick{{unknown, positive}, {positive, unknown}} {
		pr := NewPairing()
		pr.Exact(pair[0])
		pr.Sketch(pair[1])
		if got := pr.Accuracy(); got != (SketchAccuracy{}) {
			t.Errorf("unknown comparison %+v", got)
		}
	}
}

func TestReplayArithmeticRefusal(t *testing.T) {
	cfg := SessionConfig{Params: fixtureParams()}
	s := mustSession(t, cfg)
	span := Span{From: math.MaxInt64 / 60, To: math.MaxInt64 / 60}
	err := s.Feed(ReplaySegment{Site: testSite, Coverage: []Span{span}}, func(Tick) error { return ErrSite })
	if !errors.Is(err, ErrLimits) {
		t.Errorf("scoring end overflow: %v", err)
	}
	cfg.Sketch = &SketchParams{M: math.MaxInt, H: 128}
	if _, err = NewReplaySession(cfg); !errors.Is(err, ErrLimits) {
		t.Errorf("sketch capacity overflow: %v", err)
	}

	s = mustSession(t, SessionConfig{Params: fixtureParams()})
	rows := NewSynth(testSite, 1).Pool(Traffic{From: 1, To: 2, PerMinute: 1}, 1)
	feedTicks(t, s, segment(testSite, rows, nil, Span{From: 1, To: 1}))
	// A restored aggregate can fill the count even with one retained binding.
	key := s.sites[testSite].keys[KeyID{Level: 3}]
	key.window.total = math.MaxInt64
	err = s.Feed(segment(testSite, rows, nil, Span{From: 2, To: 2}), func(Tick) error { return ErrSite })
	if !errors.Is(err, ErrLimits) {
		t.Errorf("window sum overflow: %v", err)
	}
}

func TestLimitsProofAndDeclaredCounts(t *testing.T) {
	f := buildBundle(t, bundleStages{})
	m, err := DecodeManifest(f.raw)
	if err != nil {
		t.Fatal(err)
	}
	proof := wholeProof(t, f)
	proof.Sites[0].Spans[0].To = math.MaxInt64
	b, err := NewInputBudget(testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ValidateBundle(BundleInput{Manifest: m, Proof: proof, Budget: b}, 1, BundleVisitor{}); !errors.Is(err, ErrLimits) {
		t.Errorf("proof end: %v", err)
	}
	if _, err = SummarizeCountsChecked(map[int64]int64{1: -1}); !errors.Is(err, ErrLimits) {
		t.Errorf("negative count: %v", err)
	}
}

func TestLimitsStreamStopsAtInclusiveRowCap(t *testing.T) {
	// Understate only the volume output. The site totals still agree
	// with the declared record count, so this must reach the stream.
	f := buildBundle(t, bundleStages{manifest: func(m *Manifest) { m.Outputs[1].Rows-- }})
	m, err := DecodeManifest(f.raw)
	if err != nil {
		t.Fatal(err)
	}
	l := testLimits()
	l.MaxRows = m.Outputs[0].Rows + m.Outputs[1].Rows
	b, err := NewInputBudget(l)
	if err != nil {
		t.Fatal(err)
	}
	var before, accepted int64
	_, err = ValidateBundle(BundleInput{Manifest: m, Volume: bytes.NewReader(f.volume), Records: bytes.NewReader(f.records), Budget: b}, 1, BundleVisitor{
		BeforeRow: func() error { before++; return nil }, Volume: func(Volume) error { accepted++; return nil }, Record: func(Record) error { accepted++; return nil },
	})
	if !errors.Is(err, ErrLimits) || before != l.MaxRows || accepted != l.MaxRows {
		t.Fatalf("before %d accepted %d cap %d: %v", before, accepted, l.MaxRows, err)
	}
}

func TestLimitsColdWindowEntries(t *testing.T) {
	s := mustSession(t, SessionConfig{Params: fixtureParams()})
	if n := s.WindowEntries(testSite); n != 0 {
		t.Errorf("cold window entries: %d", n)
	}
}
