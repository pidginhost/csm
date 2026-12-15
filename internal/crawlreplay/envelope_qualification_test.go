//go:build qualification

package crawlreplay

import (
	"errors"
	"fmt"
	"math"
	"os"
	"testing"
)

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

// check refuses a grid that cannot cover every q, padding mode and load:
// the rate must split into whole clients of each q and leave K light
// clients per minute at q=20 to carry existing-client padding.
func (g envelopeGrid) check() error {
	p := g.Params
	ok := len(g.Pads) > 0 && g.Pads[0] == 0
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
	return nil
}

func (g envelopeGrid) fixture(q int, mode string, pad int) Fixture {
	f := Fixture{Name: "env", Train: g.Train, Background: 2, Pool: 5, Minutes: g.Minutes, PerMinute: g.Rate, Q: q, Seed: 7}
	if pad > 0 {
		f.PaddingSources, f.PaddingPerSource, f.Churn = g.Params.K, pad, mode != "fixed"
	}
	return f
}

// TestQualifiedPaddingEnvelope replays the private grid named by
// CRAWL_ENVELOPE_FILE through every q, padding mode, arrival order and
// load, exact and with each sketch. A missing file fails: qualification
// never passes by skipping.
func TestQualifiedPaddingEnvelope(t *testing.T) {
	path := os.Getenv("CRAWL_ENVELOPE_FILE")
	if path == "" {
		t.Fatal("CRAWL_ENVELOPE_FILE is not set")
	}
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the private grid.
	if err != nil {
		t.Fatal(err)
	}
	var g envelopeGrid
	if err = DecodeStrictJSON(raw, &g); err != nil {
		t.Fatalf("grid: %v", err)
	}
	if err = g.check(); err != nil {
		t.Fatalf("grid: %v", err)
	}
	p := g.Params
	runs := []WorkloadRun{{Params: p}}
	for i := range g.Sketches {
		runs = append(runs, WorkloadRun{Params: p, Sketch: &g.Sketches[i]})
	}
	// Every load passes the limits before any is generated.
	for _, q := range envelopeQ {
		for _, mode := range envelopeModes {
			for _, pad := range g.Pads {
				if err = g.Limits.Validate(Workload{Runs: runs, Fixtures: []Fixture{g.fixture(q, mode, pad)}}); err != nil {
					t.Fatalf("limits: q=%d %s pad=%d: %v", q, mode, pad, err)
				}
			}
		}
	}
	for _, q := range envelopeQ {
		floorN, floorD := int64(g.Rate*p.W-p.K*q), int64(g.Rate*p.W/q-p.K)
		for _, mode := range envelopeModes {
			for _, order := range envelopeOrders {
				var prev envelopeRun
				for _, pad := range g.Pads {
					name := fmt.Sprintf("q=%d %s %s pad=%d", q, mode, order, pad)
					f := g.fixture(q, mode, pad)
					ex := runEnvelope(t, p, nil, f, mode, order)
					all := []envelopeRun{ex}
					for i := range g.Sketches {
						all = append(all, runEnvelope(t, p, &g.Sketches[i], f, mode, order))
					}
					for _, r := range all {
						ep := r.episode
						switch {
						case ep.Status != OutcomeDetected || !ep.Detected || ep.Key == nil || *ep.Key != l1(3) || ep.DelaySeconds <= 0:
							t.Fatalf("detection: %s: %+v", name, ep)
						case ep.DelaySeconds > g.DeadlineSeconds:
							t.Fatalf("delay: %s: %ds past the %ds deadline", name, ep.DelaySeconds, g.DeadlineSeconds)
						case !(ep.AtDetection.least() >= g.Margin):
							t.Fatalf("margin: %s: %+v at detection, below %v", name, ep.AtDetection, g.Margin)
						case len(r.windows) != g.Minutes-p.W+1:
							t.Fatalf("coverage: %s: %d windows, want %d", name, len(r.windows), g.Minutes-p.W+1)
						case r.acc.Exceeded != 0 || r.acc.LostDecisions != 0 || r.acc.LostFindings != 0:
							t.Fatalf("lost decisions: %s: %+v", name, r.acc)
						}
						for i, e := range r.windows {
							a1, a2 := p.Margins(e.Residual, e.Distinct, e.Expected)
							switch {
							case e.Incomplete:
								t.Fatalf("coverage: %s window %d incomplete: %+v", name, i, e)
							case !e.Anomalous || !e.ExactAnomalous:
								t.Fatalf("lost decisions: %s window %d: %+v", name, i, e)
							case !(a1 >= g.Margin && a2 >= g.Margin):
								t.Fatalf("margin: %s window %d: a1=%v a2=%v, below %v", name, i, a1, a2, g.Margin)
							case e.Residual > e.ExactResidual || e.Distinct > e.ExactDistinct:
								t.Fatalf("bound: %s window %d: %+v", name, i, e)
							case e.Total != int64(g.Rate+p.K*pad)*int64(p.W):
								t.Fatalf("load: %s window %d: total %d", name, i, e.Total)
							case e.ExactResidual != ex.windows[i].ExactResidual || e.ExactDistinct != ex.windows[i].ExactDistinct:
								t.Fatalf("exact: %s window %d differs between sessions: %+v", name, i, e)
							}
						}
					}
					for i, e := range ex.windows {
						if e.ExactResidual < floorN || e.ExactDistinct < floorD ||
							(pad == 0 && (e.ExactResidual != floorN || e.ExactDistinct != floorD)) ||
							(prev.windows != nil && (e.ExactResidual < prev.windows[i].ExactResidual || e.ExactDistinct < prev.windows[i].ExactDistinct)) {
							t.Fatalf("exact: %s window %d: %+v", name, i, e)
						}
					}
					if prev.loads != nil && !supersetLoads(prev.loads, ex.loads) {
						t.Fatalf("load: %s drops requests of the previous load", name)
					}
					prev = ex
				}
			}
		}
	}
}
