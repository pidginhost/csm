package crawlreplay

import (
	"fmt"
	"maps"
	"slices"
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
