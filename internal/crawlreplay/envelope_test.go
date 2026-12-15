package crawlreplay

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// The padding envelope replays every requests-per-client count, padding
// mode and arrival order. Padding sources stay fixed over the attack, are
// new every minute (churn), or are folded into the attack's own clients
// (existing).
var (
	envelopeQ      = []int{1, 3, 20}
	envelopeModes  = []string{"fixed", "churn", "existing"}
	envelopeOrders = []string{"logged", "reverse", "interleave", "shuffle1", "shuffle2"}
)

type envelopeRun struct {
	episode EpisodeResult
	windows []Evaluation
	acc     SketchAccuracy
	loads   []map[string]int64 // attack-key requests per binding, one map per attack minute
}

func TestPaddingEnvelope(t *testing.T) {
	p := fixtureParams()
	sk := &SketchParams{M: 64, H: 128, Seed: 11}
	const n, deadline, minMargin = 600, 20 * 60, 1.2
	// Measured under -race: four chains at once peak near 750 MB and finish the grid as fast as twelve.
	running := make(chan struct{}, 4)
	for qi, q := range envelopeQ {
		floorN, floorD := int64(n*p.W-p.K*q), int64(n*p.W/q-p.K)
		for mi, mode := range envelopeModes {
			for oi, order := range envelopeOrders {
				// -short replays five chains: every order once, every q and
				// mode at least once, and no q and mode pair twice.
				if testing.Short() && (oi%len(envelopeQ) != qi || (oi+oi/len(envelopeQ))%len(envelopeModes) != mi) {
					continue
				}
				// Load chains are independent. Replayed one after another
				// under the race detector they pass the default test timeout.
				t.Run(fmt.Sprintf("q=%d/%s/%s", q, mode, order), func(t *testing.T) {
					t.Parallel()
					running <- struct{}{}
					defer func() { <-running }()
					var prev []Evaluation
					var prevLoads []map[string]int64
					for _, pad := range []int{0, 2, 5, 50} {
						f := Fixture{Name: "env", Train: 120, Background: 2, Pool: 5, Minutes: 30, PerMinute: n, Q: q, Seed: 7}
						if pad > 0 {
							f.PaddingSources, f.PaddingPerSource, f.Churn = p.K, pad, mode != "fixed"
						}
						if err := f.Validate(); err != nil {
							t.Fatal(err)
						}
						ex, sr := runEnvelope(t, p, nil, f, mode, order), runEnvelope(t, p, sk, f, mode, order)
						for _, r := range []envelopeRun{ex, sr} {
							ep := r.episode
							if ep.Status != OutcomeDetected || !ep.Detected || ep.Key == nil || *ep.Key != l1(3) ||
								ep.DelaySeconds <= 0 || ep.DelaySeconds > deadline || !(ep.AtDetection.least() >= minMargin) {
								t.Fatalf("q=%d %s %s pad=%d: %+v", q, mode, order, pad, ep)
							}
							if len(r.windows) != f.Minutes-p.W+1 {
								t.Fatalf("windows=%d", len(r.windows))
							}
							for i, e := range r.windows {
								a1, a2 := p.Margins(e.Residual, e.Distinct, e.Expected)
								if e.Incomplete || !e.Anomalous || !e.ExactAnomalous || !(a1 >= minMargin && a2 >= minMargin) ||
									e.Residual > e.ExactResidual || e.Distinct > e.ExactDistinct || e.Total != int64((n+p.K*pad)*p.W) {
									t.Fatalf("window %d q=%d %s %s pad=%d: %+v", i, q, mode, order, pad, e)
								}
							}
						}
						for i, e := range ex.windows {
							b := sr.windows[i]
							if e.ExactResidual != b.ExactResidual || e.ExactDistinct != b.ExactDistinct ||
								e.ExactResidual < floorN || e.ExactDistinct < floorD ||
								(pad == 0 && (e.ExactResidual != floorN || e.ExactDistinct != floorD)) ||
								(prev != nil && (e.ExactResidual < prev[i].ExactResidual || e.ExactDistinct < prev[i].ExactDistinct)) {
								t.Fatalf("window %d q=%d %s %s pad=%d: %+v", i, q, mode, order, pad, e)
							}
						}
						if prevLoads != nil && !supersetLoads(prevLoads, ex.loads) {
							t.Fatalf("q=%d %s %s pad=%d: load drops requests of the previous load", q, mode, order, pad)
						}
						prev, prevLoads = ex.windows, ex.loads
						if sr.acc.Exceeded != 0 || sr.acc.LostDecisions != 0 || sr.acc.LostFindings != 0 {
							t.Fatalf("q=%d %s %s pad=%d: %+v", q, mode, order, pad, sr.acc)
						}
					}
				})
			}
		}
	}
	for _, tc := range []struct {
		name               string
		rate, q            int
		floor              float64
		residual, distinct int64
	}{
		{"below-a1", 8, 1, 9, 60, 60},
		{"below-kd", 600, 120, 5, 3600, 30},
	} {
		cp := p
		cp.F = tc.floor
		f := Fixture{Name: tc.name, Train: 120, Background: 2, Pool: 5, Minutes: 30, PerMinute: tc.rate, Q: tc.q}
		for _, s := range []*SketchParams{nil, sk} {
			r := runEnvelope(t, cp, s, f, "fixed", "logged")
			if r.episode.Detected || r.episode.Status != OutcomeMissed || len(r.windows) != 21 {
				t.Fatalf("%s: %+v", tc.name, r.episode)
			}
			for _, e := range r.windows {
				a1, a2 := cp.Margins(e.Residual, e.Distinct, e.Expected)
				if e.Incomplete || e.Anomalous || e.ExactAnomalous || e.ExactResidual != tc.residual || e.ExactDistinct != tc.distinct ||
					(a1 >= 1) != (tc.name == "below-kd") || (a2 >= 1) != (tc.name == "below-a1") {
					t.Fatalf("%s: %+v", tc.name, e)
				}
			}
		}
	}
}

func TestEnvelopeSingleMinute(t *testing.T) {
	p := fixtureParams()
	p.W = 1
	f := Fixture{Name: "short", Train: 1, Background: 2, Pool: 5, Minutes: 1, PerMinute: 600, Q: 1,
		PaddingSources: p.K, PaddingPerSource: 2}
	for _, mode := range envelopeModes {
		f.Churn = mode != "fixed"
		r := runEnvelope(t, p, nil, f, mode, "logged")
		if !r.episode.Detected || len(r.windows) != 1 || r.windows[0].Total != 640 {
			t.Fatalf("%s: detection=%v windows=%+v", mode, r.episode.Detected, r.windows)
		}
	}
}

func TestEnvelopeRejectsIncompleteTraining(t *testing.T) {
	p := fixtureParams()
	p.W, p.R, p.Baseline = 1, 1e308, BaselineParams{Alpha: 1, MinObs: 1, FloorPerMin: 1e-308}
	f := Fixture{Name: "overflow", Train: 2, Background: 2, Pool: 5, Minutes: 1, PerMinute: 600, Q: 1}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	// The cold attack key can still detect, but the trained background
	// makes R times the expectation overflow on the second tick.
	for _, sk := range []*SketchParams{nil, {M: 64, H: 128}} {
		var seen int
		err := feedEnvelope(t, normalSegment(f.Site()), SessionConfig{Params: p, Sketch: sk}, func(Tick) error {
			seen++
			return nil
		})
		if err == nil || seen != 1 {
			t.Fatalf("got %d usable ticks and error %v, want refusal on the second tick", seen, err)
		}
	}
}

// supersetLoads reports whether every attack minute of next holds at least
// the requests prev's bindings sent in that minute.
func supersetLoads(prev, next []map[string]int64) bool {
	if len(prev) != len(next) {
		return false
	}
	for i, load := range prev {
		for b, n := range load {
			if next[i][b] < n {
				return false
			}
		}
	}
	return true
}

// runEnvelope replays fixture f with its padding shaped by mode and its
// arrivals by order through a session deciding with sketch, nil for exact
// residuals. It scores the attack episode against its L1 key alone and,
// with a sketch, pairs the session with an exact one. It returns the attack
// key's evaluation at every minute whose window holds only attack minutes.
func runEnvelope(t *testing.T, p Params, sketch *SketchParams, f Fixture, mode, order string) envelopeRun {
	t.Helper()
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	attack := l1(3)
	site := f.Site()
	onset := site.Coverage[0].From + int64(f.Train)
	end := onset + int64(f.Minutes) - 1
	// Padding is generated last, so the unpadded fixture is the base
	// traffic, light-source churn and binding identities of every load.
	unpadded := f
	unpadded.PaddingSources, unpadded.PaddingPerSource = 0, 0
	base := unpadded.Site().Records
	heavy := site.Records[len(base):]
	if !slices.Equal(site.Records[:len(base)], base) || len(heavy) != f.Minutes*f.PaddingSources*f.PaddingPerSource {
		t.Fatalf("%s %s: padding changed the base traffic", f.Name, mode)
	}
	// Check the generated sources before folding any into light clients.
	// A one-minute attack has no second set to compare against.
	if mode != "fixed" && mode != "churn" && mode != "existing" {
		t.Fatalf("unknown padding mode %q", mode)
	}
	if len(heavy) > 0 {
		sets := make([]map[string]int, f.Minutes)
		for i := range sets {
			sets[i] = map[string]int{}
		}
		for _, r := range heavy {
			sets[r.T/60-onset][r.Binding]++
		}
		seen := map[string]bool{}
		for i, sources := range sets {
			if len(sources) != f.PaddingSources || (mode == "fixed" && !maps.Equal(sources, sets[0])) {
				t.Fatalf("%s %s: wrong heavy set at minute %d", f.Name, mode, i)
			}
			for b, count := range sources {
				if count != f.PaddingPerSource || (mode != "fixed" && seen[b]) {
					t.Fatalf("%s %s: wrong heavy load or churn at minute %d", f.Name, mode, i)
				}
				seen[b] = true
			}
		}
	}
	if mode == "existing" && len(heavy) > 0 {
		// Each heavy identity of a minute becomes one of that minute's
		// first light clients and keeps all its requests.
		hosts := map[int64][]string{}
		for _, r := range base {
			m := r.T / 60
			if r.L1 == attack.Key && len(hosts[m]) < f.PaddingSources && !slices.Contains(hosts[m], r.Binding) {
				hosts[m] = append(hosts[m], r.Binding)
			}
		}
		moved := map[int64]map[string]string{}
		for i := range heavy {
			r := &heavy[i]
			m := r.T / 60
			if moved[m] == nil {
				moved[m] = map[string]string{}
			}
			to, ok := moved[m][r.Binding]
			if !ok {
				if len(moved[m]) == len(hosts[m]) {
					t.Fatalf("%s: minute %d has %d light clients for %d heavy sources", f.Name, m, len(hosts[m]), f.PaddingSources)
				}
				to = hosts[m][len(moved[m])]
				moved[m][r.Binding] = to
			}
			r.Binding = to
		}
	}
	loads := make([]map[string]int64, f.Minutes)
	for i := range loads {
		loads[i] = map[string]int64{}
	}
	for _, r := range site.Records {
		if r.L1 == attack.Key {
			loads[r.T/60-onset][r.Binding]++
		}
	}
	// Orders change only Seq, which bucketSite sorts each minute by, or
	// the session's seeded shuffle; never times, labels or episodes.
	logged := slices.Clone(site.Records)
	var shuffle uint64
	switch order {
	case "logged":
	case "shuffle1":
		shuffle = 1
	case "shuffle2":
		shuffle = 2
	case "reverse", "interleave":
		byMinute := map[int64][]int{}
		for i, r := range site.Records {
			byMinute[r.T/60] = append(byMinute[r.T/60], i)
		}
		var seq int64
		for _, m := range slices.Sorted(maps.Keys(byMinute)) {
			idx := byMinute[m]
			if order == "reverse" {
				slices.Reverse(idx)
			} else {
				// Alternate heavy and light arrivals, or without padding
				// the first and second halves of the light ones.
				var rest, a, b []int
				for _, i := range idx {
					switch {
					case site.Records[i].L1 != attack.Key:
						rest = append(rest, i)
					case i >= len(base):
						a = append(a, i)
					default:
						b = append(b, i)
					}
				}
				if len(a) == 0 {
					a, b = b[:len(b)/2], b[len(b)/2:]
				}
				idx = rest
				for j := range max(len(a), len(b)) {
					if j < len(a) {
						idx = append(idx, a[j])
					}
					if j < len(b) {
						idx = append(idx, b[j])
					}
				}
			}
			for _, i := range idx {
				seq++
				site.Records[i].Seq = seq
			}
		}
	default:
		t.Fatalf("unknown order %q", order)
	}
	want, err := bucketSite(fixtureSiteName, logged, site.Coverage, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := bucketSite(fixtureSiteName, site.Records, site.Coverage, shuffle)
	if err != nil {
		t.Fatal(err)
	}
	arrivals := func(rs []*Record) []string {
		var out []string
		for _, r := range rs {
			if r.L1 == attack.Key {
				out = append(out, r.Binding)
			}
		}
		return out
	}
	for i, load := range loads {
		a, b := arrivals(got[onset+int64(i)]), arrivals(want[onset+int64(i)])
		counts := map[string]int64{}
		for _, x := range a {
			counts[x]++
		}
		if !maps.Equal(counts, load) || slices.Equal(a, b) != (order == "logged") {
			t.Fatalf("%s %s %s minute %d: arrivals are not a new order of the same attack", f.Name, mode, order, i)
		}
	}

	seg := normalSegment(site)
	scorer, err := NewScorer(p, []EpisodeTruth{{Site: fixtureSiteName, Episode: f.Name, Label: LabelAttack, Keys: []KeyID{attack}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = scorer.Observe(seg.Site, seg.Records, seg.Score); err != nil {
		t.Fatal(err)
	}
	var pair *Pairing
	if sketch != nil {
		pair = NewPairing()
		if err = feedEnvelope(t, seg, SessionConfig{Params: p, Shuffle: shuffle}, func(tk Tick) error {
			pair.Exact(tk)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	run := envelopeRun{loads: loads}
	from := onset + int64(p.W) - 1
	err = feedEnvelope(t, seg, SessionConfig{Params: p, Sketch: sketch, Shuffle: shuffle}, func(tk Tick) error {
		scorer.Tick(tk)
		if pair != nil {
			pair.Sketch(tk)
		}
		if tk.Minute < onset {
			return nil
		}
		var found []Evaluation
		for _, e := range tk.Evaluations {
			if e.Key == attack {
				found = append(found, e)
			}
		}
		if len(found) != 1 {
			return fmt.Errorf("minute %d: %d attack evaluations", tk.Minute, len(found))
		}
		if tk.Minute < from {
			return nil
		}
		if tk.Minute != from+int64(len(run.windows)) {
			return fmt.Errorf("minute %d: %d attack evaluations after %d windows", tk.Minute, len(found), len(run.windows))
		}
		run.windows = append(run.windows, found[0])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if from+int64(len(run.windows)) != end+1 {
		t.Fatalf("%s: missing attack windows through minute %d", f.Name, end)
	}
	rep := scorer.Report()
	if len(rep.Episodes) != 1 || rep.Episodes[0].Episode != f.Name || rep.Episodes[0].Site != fixtureSiteName {
		t.Fatalf("%s: episodes %+v", f.Name, rep.Episodes)
	}
	run.episode = rep.Episodes[0]
	if pair != nil {
		run.acc = pair.Accuracy()
	}
	return run
}

// Pairing omits unknown decisions. Reject them before either session
// contributes evidence, including training and partial attack windows.
func feedEnvelope(t *testing.T, seg ReplaySegment, cfg SessionConfig, visit func(Tick) error) error {
	t.Helper()
	span := seg.Coverage[0]
	next := span.From
	err := mustSession(t, cfg).Feed(seg, func(tk Tick) error {
		complete := next-span.From+1 >= int64(cfg.Params.W)
		if tk.Site != seg.Site || tk.Minute != next || !tk.Scored || tk.Complete != complete || incompleteIn(tk) != 0 {
			return fmt.Errorf("coverage: missing or incomplete evidence at minute %d", next)
		}
		next++
		return visit(tk)
	})
	if err != nil {
		return err
	}
	if next != span.To+1 {
		return fmt.Errorf("coverage: expected ticks through minute %d, got through %d", span.To, next-1)
	}
	return nil
}

// envelopeGrid is the operator's private padding envelope: frozen limits,
// parameters and sketch seeds, the attack rate, the padding per heavy
// source of each load up to the qualified maximum, the minimum margin and
// the attack key's detection deadline. It never enters the repository.
type envelopeGrid struct {
	Limits          ExperimentLimits `json:"limits"`
	Params          Params           `json:"params"`
	Sketches        []SketchParams   `json:"sketches"`
	Rate            int              `json:"rate"`
	Train           int              `json:"train"`
	Minutes         int              `json:"minutes"`
	Maximum         int              `json:"maximum"`
	Pads            []int            `json:"pads"`
	Margin          float64          `json:"margin"`
	DeadlineSeconds int64            `json:"deadline_seconds"`
}

// Match the calibration experiment file cap. Limits inside the grid
// cannot bound the read needed to decode them.
const maxEnvelopeBytes = 1 << 20

func readEnvelopeGrid(path string) (envelopeGrid, error) {
	var g envelopeGrid
	// #nosec G304 G703 -- operator-selected local input, no symlinks or blocking pipes.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return g, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return g, errors.New("expected a regular grid file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxEnvelopeBytes+1))
	if closeErr := f.Close(); err != nil || closeErr != nil || len(raw) > maxEnvelopeBytes {
		return g, errors.New("unreadable or oversized grid")
	}
	if err := DecodeStrictJSON(raw, &g); err != nil {
		return g, err
	}
	// Zero is valid for these settings. Domain checks alone would
	// silently supply it when the operator omitted a member.
	var explicit struct {
		Params struct {
			Baseline struct {
				MinAge *int64 `json:"min_age"`
			} `json:"baseline"`
		} `json:"params"`
		Sketches []struct {
			Seed *uint64 `json:"seed"`
		} `json:"sketches"`
	}
	if err := jsonv2.Unmarshal(raw, &explicit); err != nil || explicit.Params.Baseline.MinAge == nil {
		return g, ErrStrictJSON
	}
	for i, sk := range explicit.Sketches {
		if sk.Seed == nil {
			return g, fmt.Errorf("sketch %d: missing seed", i)
		}
	}
	return g, g.check()
}

// check refuses a grid that cannot cover every q, padding mode and load:
// the rate must split into whole clients of each q and leave K light
// clients per minute at q=20 to carry existing-client padding.
func (g envelopeGrid) check() error {
	p := g.Params
	ok := len(g.Pads) > 1 && g.Pads[0] == 0
	for i := 1; ok && i < len(g.Pads); i++ {
		ok = g.Pads[i] > g.Pads[i-1]
	}
	var top int64
	if ok {
		top, ok = mulInt64(int64(p.K), int64(g.Pads[len(g.Pads)-1]))
	}
	if ok {
		top, ok = checkedSum(int64(g.Rate), top)
	}
	switch {
	case len(g.Sketches) == 0:
		return errors.New("no sketch seeds")
	case g.Rate <= 0 || g.Rate%60 != 0:
		return errors.New("rate is not a positive multiple of 60")
	case g.Rate/20 < p.K:
		return errors.New("rate/20 is below k")
	case g.Train < p.W || g.Minutes < p.W:
		return errors.New("train or minutes shorter than w")
	case math.IsNaN(g.Margin) || math.IsInf(g.Margin, 0) || g.Margin < 1:
		return errors.New("margin is not a finite number of at least 1")
	case g.DeadlineSeconds <= 0:
		return errors.New("deadline is not positive")
	case !ok || top != int64(g.Maximum):
		return errors.New("pads do not rise strictly from zero to the maximum")
	}
	// FixtureWork depends on row counts and run settings. All chains
	// cost the same, so divide the cumulative cap before validating
	// each chain. This also avoids multiplying a near-limit work sum.
	limits := g.Limits
	limits.MaxWorkUnits /= int64(len(envelopeQ) * len(envelopeModes) * len(envelopeOrders))
	w := Workload{Runs: []WorkloadRun{{Params: p}}}
	for i := range g.Sketches {
		w.Runs = append(w.Runs, WorkloadRun{Params: p, Sketch: &g.Sketches[i]})
	}
	for _, q := range envelopeQ {
		for _, mode := range envelopeModes {
			w.Fixtures = w.Fixtures[:0]
			for _, pad := range g.Pads {
				f := g.fixture(q, mode, pad)
				// Validate requires unique names within a workload.
				f.Name = fmt.Sprintf("env-%d", pad)
				w.Fixtures = append(w.Fixtures, f)
			}
			if err := limits.Validate(w); err != nil {
				return fmt.Errorf("limits: q=%d %s: %w", q, mode, err)
			}
		}
	}
	return nil
}

func (g envelopeGrid) fixture(q int, mode string, pad int) Fixture {
	f := Fixture{Name: "env", Train: g.Train, Background: 2, Pool: 5, Minutes: g.Minutes, PerMinute: g.Rate, Q: q, Seed: 7}
	if pad > 0 {
		f.PaddingSources, f.PaddingPerSource, f.Churn = g.Params.K, pad, mode != "fixed"
	}
	return f
}

func syntheticEnvelopeGrid() envelopeGrid {
	return envelopeGrid{Limits: testLimits(), Params: fixtureParams(), Sketches: []SketchParams{{M: 64, H: 128}},
		Rate: 600, Train: 120, Minutes: 30, Maximum: 1600, Pads: []int{0, 2, 5, 50}, Margin: 1.2, DeadlineSeconds: 1200}
}

func TestEnvelopeGridInput(t *testing.T) {
	g := syntheticEnvelopeGrid()
	g.Params.Baseline.MinAge = 0
	g.Sketches = append(g.Sketches, SketchParams{M: 64, H: 128, Seed: 11})
	raw := mustJSON(t, g)
	path := filepath.Join(t.TempDir(), "synthetic.json")
	for _, tc := range []struct {
		name  string
		input []byte
		valid bool
	}{
		{"explicit-zero", raw, true},
		{"missing-age", bytes.Replace(raw, []byte(`"min_age":0,`), nil, 1), false},
		{"missing-seed", bytes.Replace(raw, []byte(`,"seed":11`), nil, 1), false},
		{"at-cap", append(bytes.Clone(raw), bytes.Repeat([]byte(" "), (1<<20)-len(raw))...), true},
		{"over-cap", append(bytes.Clone(raw), bytes.Repeat([]byte(" "), (1<<20)+1-len(raw))...), false},
	} {
		if err := os.WriteFile(path, tc.input, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := readEnvelopeGrid(path)
		if (err == nil) != tc.valid {
			t.Errorf("%s: valid=%t, got error %v", tc.name, tc.valid, err)
		}
		if tc.valid && err == nil && (len(got.Sketches) != 2 || got.Sketches[0].Seed != 0 || got.Sketches[1].Seed != 11 || got.Params.Baseline.MinAge != 0) {
			t.Errorf("%s: changed explicit settings", tc.name)
		}
	}
}

func TestEnvelopeGridLimits(t *testing.T) {
	g := syntheticEnvelopeGrid()
	var work int64
	for _, pad := range g.Pads {
		for _, sk := range []*SketchParams{nil, &g.Sketches[0]} {
			n, err := FixtureWork(g.fixture(1, "fixed", pad), WorkloadRun{Params: g.Params, Sketch: sk})
			if err != nil {
				t.Fatal(err)
			}
			work += n
		}
	}
	g.Limits.MaxWorkUnits = 45 * work
	if err := g.check(); err != nil {
		t.Fatal(err)
	}
	g.Limits.MaxWorkUnits--
	if err := g.check(); !errors.Is(err, ErrLimits) {
		t.Errorf("whole grid over budget: got %v, want limits refusal", err)
	}
	g.Limits = testLimits()
	g.Pads, g.Maximum = []int{0}, g.Rate
	if err := g.check(); err == nil {
		t.Error("qualified without any padded load")
	}
}
