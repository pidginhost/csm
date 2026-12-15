package crawlreplay

import (
	"errors"
	"math"
	"testing"
)

// findKeyReport returns the only report for id.
func findKeyReport(t *testing.T, reps []KeyReport, id KeyID) KeyReport {
	t.Helper()
	var found []KeyReport
	for _, r := range reps {
		if r.Key == id {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d reports for %+v, want one", len(found), id)
	}
	return found[0]
}

func TestSeasonalAndConcentrationReports(t *testing.T) {
	p := fixtureParams()
	p.Baseline.MinAge = 0
	s := mustSession(t, SessionConfig{Params: p, Frequencies: true})
	site := fixtureSite(3, nil) // background on SynthKey(2), q=3 attack on SynthKey(3) from minute 100 to 129
	cov := site.Coverage[0]
	r := NewKeyReporter(p.W)
	for _, tk := range feedTicks(t, s, segment(testSite, site.Records, site.Coverage, cov)) {
		r.Tick(tk)
	}
	reps := r.Report(s.KeyStats())
	attack := findKeyReport(t, reps, KeyID{Level: 1, Key: SynthKey(3), Parent: SynthKey(1)})
	if attack.PeakWindow != fixtureStart+109 || attack.PeakFrequencies != (Quantiles{N: 1000, P50: 3, P99: 3, Max: 3}) {
		t.Fatalf("first peak and q=3 distribution: %d %+v", attack.PeakWindow, attack.PeakFrequencies)
	}
	if attack.TopKShare.N != 39 || math.Abs(attack.TopKShare.Max-0.2) > 1e-12 || attack.Ramp.Max != 30 || attack.Rate.Max != 300 {
		t.Fatalf("share=%+v ramp=%+v rate=%+v", attack.TopKShare, attack.Ramp, attack.Rate)
	}
	bg := findKeyReport(t, reps, KeyID{Level: 1, Key: SynthKey(2), Parent: SynthKey(1)})
	if !bg.Trained || bg.Cold || bg.Evicted || bg.Restored {
		t.Fatalf("background cohort = %+v, want trained only", bg)
	}
	if len(bg.Slots) != 168 {
		t.Fatalf("slots = %d, want 168", len(bg.Slots))
	}
	// UTC slots 8,9,10. Only offsets 9..139 can teach this busy key.
	for i, sl := range bg.Slots {
		want := map[int]int{8: 11, 9: 60, 10: 60}[i]
		if sl.Slot != i || sl.Observations != want || sl.Trusted != (want > 0) {
			t.Fatalf("slot %d: %+v", i, sl)
		}
		if want == 0 {
			if sl.AgeMinutes != nil || sl.LastLearned != 0 {
				t.Fatal("invented observation")
			}
			continue
		}
		last := fixtureStart + int64(map[int]int{8: 19, 9: 79, 10: 139}[i])
		if sl.LastLearned != last || sl.AgeMinutes == nil || *sl.AgeMinutes != fixtureStart+139-last || math.Abs(sl.Mean-2) > 1e-12 {
			t.Fatalf("slot %d: %+v", i, sl)
		}
	}
	if bg.Judged != 131 || bg.Rate != (Quantiles{N: 131, P50: 2, P99: 2, Max: 2}) || bg.Ramp != (Quantiles{N: 130}) {
		t.Fatalf("background samples: %d %+v %+v", bg.Judged, bg.Rate, bg.Ramp)
	}
}

func TestKeyStatsCohorts(t *testing.T) {
	cfg := SessionConfig{Params: fixtureParams(), Frequencies: true}
	site := fixtureSite(1, func(s *Synth) []Record {
		return s.Pool(Traffic{From: fixtureStart + 110, To: fixtureStart + 139, PerMinute: 1, L2: SynthKey(1), L1: SynthKey(4), Label: LabelHealthy}, 2)
	})
	s := mustSession(t, cfg)
	first := Span{From: fixtureStart, To: fixtureStart + 70}
	last := Span{From: first.To + 1, To: fixtureStart + 139}
	feedTicks(t, s, segment(testSite, site.Records, []Span{first}, first))
	raw, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	s, inv, err := Restore(raw, cfg)
	if err != nil || inv != (Invalidation{}) {
		t.Fatalf("restore: %+v %v", inv, err)
	}
	if err = s.Evict(testSite, l1(2)); err != nil {
		t.Fatal(err)
	}
	r := NewKeyReporter(cfg.Params.W)
	ticks := feedTicks(t, s, segment(testSite, site.Records, []Span{last}, last))
	for _, tk := range ticks {
		r.Tick(tk)
	}
	if evalOf(ticks[8], l1(2)) != nil || evalOf(ticks[9], l1(2)) == nil {
		t.Fatal("eviction warmup")
	}
	reps := r.Report(s.KeyStats())
	want := []KeyID{{Level: 3}, key2(1), l1(2), l1(3), l1(4)}
	if len(reps) != len(want) {
		t.Fatalf("got %d keys", len(reps))
	}
	for i, k := range want {
		g := reps[i]
		if g.Site != testSite || g.Key != k || g.Trained || !g.Cold || g.Restored != (i < 2) || g.Evicted != (k == l1(2)) {
			t.Fatalf("cohort %d: %+v", i, g)
		}
	}
	cfg.Params.Baseline.MinAge = 0
	reset, inv, err := Restore(raw, cfg)
	if err != nil || !inv.Baselines {
		t.Fatalf("reset: %+v %v", inv, err)
	}
	for _, k := range reset.KeyStats() {
		if k.Restored || k.Trained {
			t.Fatal("invalid baseline counted")
		}
	}
}

func TestVolumeCountsCertifiedZeros(t *testing.T) {
	rows := []Volume{
		{Site: "dom-000001.example", Minute: 100, Lines: 4, Bytes: 400},
		{Site: "dom-000001.example", Minute: 105, Lines: 9, Bytes: 900}, // outside certification
		{Site: "dom-000002.example", Minute: 101, Lines: 6, Bytes: 600},
	}
	cert := map[string][]Span{"dom-000001.example": {{From: 99, To: 102}}, "dom-000002.example": {{From: 101, To: 101}}}
	v, err := SummarizeVolumeCertified(rows, cert)
	if err != nil {
		t.Fatal(err)
	}
	if v.BytesPerMinute != (Quantiles{N: 4, P50: 0, P99: 600, Max: 600}) || v.SiteBytesPerMinute != (Quantiles{N: 5, P50: 0, P99: 600, Max: 600}) {
		t.Fatalf("certified byte samples: %+v", v)
	}
	if v.LinesPerMinute.N != 4 || v.LinesPerMinute.Max != 6 { // minutes 99..102; minute 105 ignored
		t.Fatalf("host = %+v, want 4 samples, max 6", v.LinesPerMinute)
	}
	if v.SiteLinesPerMinute.N != 5 || v.SiteLinesPerMinute.P50 != 0 { // 4+1 site minutes, three of them zero
		t.Fatalf("site = %+v, want 5 samples with certified zeros", v.SiteLinesPerMinute)
	}
}

// Duplicate site-minute rows and sites sharing a minute both go through
// checked sums; spans must be chronological and disjoint.
func TestVolumeCertifiedRefusals(t *testing.T) {
	cert := map[string][]Span{"dom-000001.example": {{From: 100, To: 100}}, "dom-000002.example": {{From: 100, To: 100}}}
	for name, rows := range map[string][]Volume{
		"site": {{Site: "dom-000001.example", Minute: 100, Lines: 1, Bytes: math.MaxInt64}, {Site: "dom-000001.example", Minute: 100, Lines: 1, Bytes: 1}},
		"host": {{Site: "dom-000001.example", Minute: 100, Lines: math.MaxInt64, Bytes: 1}, {Site: "dom-000002.example", Minute: 100, Lines: 1, Bytes: 1}},
	} {
		if _, err := SummarizeVolumeCertified(rows, cert); !errors.Is(err, ErrLimits) {
			t.Errorf("%s overflow: %v", name, err)
		}
	}
	for name, spans := range map[string][]Span{
		"overlap": {{From: 100, To: 102}, {From: 102, To: 103}},
		"order":   {{From: 105, To: 106}, {From: 100, To: 101}},
		"end":     {{From: 100, To: math.MaxInt64}},
	} {
		if _, err := SummarizeVolumeCertified(nil, map[string][]Span{"dom-000001.example": spans}); err == nil {
			t.Errorf("%s spans accepted", name)
		}
	}
}

// The reporter's retained entries grow with new keys and samples and track
// the peak histogram it replaces, so a caller can charge them.
func TestKeyReporterEntries(t *testing.T) {
	r := NewKeyReporter(10)
	id := KeyID{Level: 3}
	tick := func(m, total int64, freq map[int64]int64) {
		r.Tick(Tick{Site: testSite, Minute: m, Complete: true, Scored: true,
			Evaluations: []Evaluation{{Key: id, Total: total, Frequencies: freq}}})
	}
	tick(1, 4, map[int64]int64{1: 2, 2: 1})
	// The key, one rate bucket, one share sample and a two-bucket peak.
	if got := r.Entries(); got != 5 {
		t.Fatalf("entries = %d, want 5", got)
	}
	tick(2, 8, map[int64]int64{8: 1})
	// A rate and ramp bucket and a share; the peak shrinks by one bucket.
	if got := r.Entries(); got != 7 {
		t.Fatalf("entries = %d, want 7", got)
	}
	r.Tick(Tick{Site: testSite, Minute: 3, Complete: true, Evaluations: []Evaluation{{Key: id, Total: 8}}})
	r.Tick(Tick{Site: testSite, Minute: 3, Complete: true, Scored: true, Evaluations: []Evaluation{{Key: id, Total: 8, Incomplete: true}}})
	if got := r.Entries(); got != 7 {
		t.Fatalf("unscored or incomplete evidence retained: %d", got)
	}
}
