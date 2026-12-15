//go:build qualification

package crawlreplay

import (
	"fmt"
	"os"
	"testing"
)

// TestQualifiedPaddingEnvelope replays the private grid named by
// CRAWL_ENVELOPE_FILE through every q, padding mode, arrival order and
// load, exact and with each sketch. A missing file fails: qualification
// never passes by skipping.
func TestQualifiedPaddingEnvelope(t *testing.T) {
	path := os.Getenv("CRAWL_ENVELOPE_FILE")
	if path == "" {
		t.Fatal("CRAWL_ENVELOPE_FILE is not set")
	}
	g, err := readEnvelopeGrid(path)
	if err != nil {
		t.Fatalf("grid: %v", err)
	}
	p := g.Params
	for _, q := range envelopeQ {
		floorN, floorD := int64(g.Rate*p.W-p.K*q), int64(g.Rate*p.W/q-p.K)
		for _, mode := range envelopeModes {
			for _, order := range envelopeOrders {
				var prev envelopeRun
				for _, pad := range g.Pads {
					name := fmt.Sprintf("q=%d %s %s pad=%d", q, mode, order, pad)
					f := g.fixture(q, mode, pad)
					ex := runEnvelope(t, p, nil, f, mode, order)
					check := func(name string, r envelopeRun) {
						t.Helper()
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
					check(name+" exact", ex)
					for i := range g.Sketches {
						check(fmt.Sprintf("%s sketch=%d", name, i), runEnvelope(t, p, &g.Sketches[i], f, mode, order))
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
