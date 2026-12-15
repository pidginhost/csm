package crawlreplay

import (
	"bytes"
	"maps"
	"math"
	"testing"
)

func TestKeyReportOnlyJudgesCompleteFiniteWindows(t *testing.T) {
	id := KeyID{Level: 3}
	r := NewKeyReporter(2)
	for i, expected := range []float64{1, 1, math.NaN(), math.Inf(1), 1, 1} {
		total := []int64{2, 20, 30, 40, 6, 4}[i]
		r.Tick(Tick{Site: testSite, Minute: int64(i + 1), Complete: i != 1, Scored: true,
			Evaluations: []Evaluation{{Key: id, Total: total, Expected: expected, Frequencies: map[int64]int64{total: 1}}}})
	}
	got := findKeyReport(t, r.Report([]KeyStats{{Site: testSite, Key: id}}), id)
	if got.Judged != 3 || got.PeakWindow != 5 || got.TopKShare.N != 3 ||
		got.Rate != (Quantiles{N: 3, P50: 2, P99: 3, Max: 3}) || got.Ramp != (Quantiles{N: 1}) {
		t.Fatalf("judged %d, peak %d, shares %d, rate %+v, ramp %+v", got.Judged, got.PeakWindow, got.TopKShare.N, got.Rate, got.Ramp)
	}
}

func TestKeyReportExactUnderSketchAndSnapshot(t *testing.T) {
	cfg := SessionConfig{Params: fixtureParams(), Sketch: &SketchParams{M: 2, H: 4}}
	cfg.Params.W, cfg.Params.K, cfg.Params.D = 1, 1, 2
	span := Span{From: weekStart, To: weekStart + 5}
	rows := NewSynth(testSite, 1).Rotating(Traffic{From: span.From, To: span.From, PerMinute: 9}, 2)
	rows[8].Binding = ""
	seg := segment(testSite, rows, []Span{span}, span)
	plain := mustSession(t, cfg)
	if e := evalOf(feedTicks(t, plain, seg)[0], KeyID{Level: 3}); e == nil || e.Frequencies != nil {
		t.Fatalf("unexpected default histogram: %+v", e)
	}
	want, err := plain.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Frequencies = true
	s := mustSession(t, cfg)
	ticks := feedTicks(t, s, seg)
	id := KeyID{Level: 3}
	e := evalOf(ticks[0], id)
	if e == nil || e.Residual == e.ExactResidual || !maps.Equal(e.Frequencies, map[int64]int64{2: 4}) {
		t.Fatalf("expected a lossy sketch with exact binding counts, got %+v", e)
	}
	r := NewKeyReporter(cfg.Params.W)
	for _, tick := range ticks {
		r.Tick(tick)
	}
	raw, err := s.Snapshot()
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("frequencies changed snapshot: %v", err)
	}
	s, inv, err := Restore(raw, cfg)
	if err != nil || inv != (Invalidation{}) {
		t.Fatalf("restore: %+v %v", inv, err)
	}
	got := findKeyReport(t, r.Report(s.KeyStats()), id)
	if !got.Restored || got.TopKShare != (Quantiles{N: 1, P50: .25, P99: .25, Max: .25}) ||
		got.PeakFrequencies != (Quantiles{N: 4, P50: 2, P99: 2, Max: 2}) {
		t.Fatalf("restored %t, share %+v, peak %+v", got.Restored, got.TopKShare, got.PeakFrequencies)
	}
	if sl := got.Slots[0]; sl.Observations != 6 || sl.LastLearned != span.To || sl.AgeMinutes == nil || *sl.AgeMinutes != 0 {
		t.Fatalf("idle slot %+v", sl)
	}
	if raw, err := s.Snapshot(); err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("reporting or restore changed snapshot: %v", err)
	}
}

func TestCertifiedVolumeSharesSiteMinuteSums(t *testing.T) {
	const a, b, c = "dom-000001.example", "dom-000002.example", "dom-000003.example"
	certified := map[string][]Span{b: {{From: 1, To: 2}}, a: {{From: 1, To: 1}}, c: nil}
	rows := []Volume{
		{Site: b, Minute: 1, Lines: 1, Bytes: 5},
		{Site: a, Minute: 1, Lines: 2, Bytes: 20},
		{Site: b, Minute: 1, Lines: 3, Bytes: 30},
		{Site: a, Minute: 2, Lines: 8, Bytes: 80},
		{Site: c, Minute: 1, Lines: 9, Bytes: 90},
	}
	host, sites, err := SummarizeVolumeCertifiedBySite(rows, certified)
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 3 || sites[0] != (SiteVolume{a, Quantiles{1, 2, 2, 2}, Quantiles{1, 20, 20, 20}}) ||
		sites[1] != (SiteVolume{b, Quantiles{2, 0, 4, 4}, Quantiles{2, 0, 35, 35}}) || sites[2] != (SiteVolume{Site: c}) {
		t.Fatalf("site volumes %+v", sites)
	}
	if host.LinesPerMinute != (Quantiles{2, 0, 6, 6}) || host.BytesPerMinute != (Quantiles{2, 0, 55, 55}) ||
		host.SiteLinesPerMinute != (Quantiles{3, 2, 4, 4}) || host.SiteBytesPerMinute != (Quantiles{3, 20, 35, 35}) {
		t.Fatalf("host volume %+v", host)
	}
}

func TestSnapshotEntriesIncludeRebuiltWindow(t *testing.T) {
	cfg := boundaryConfig()
	cfg.Sketch = nil
	s := mustSession(t, cfg)
	span := Span{From: weekStart, To: weekStart}
	rows := NewSynth(testSite, 1).Rotating(Traffic{From: span.From, To: span.To, PerMinute: 512}, 1)
	feedTicks(t, s, segment(testSite, rows, nil, span))
	// The rebuilt window and the minute used for expiration coexist.
	if got, want := s.SnapshotEntries(), s.WindowEntries(testSite); got < want {
		t.Fatalf("snapshot reserved %d entries for %d binding and label entries alone", got, want)
	}
}

func TestRestoreValidationWorkByScope(t *testing.T) {
	s := mustSession(t, boundaryConfig())
	id := KeyID{Level: 3}
	seg := ReplaySegment{Site: testSite}
	for m := int64(1); m <= 3; m++ {
		seg.States = append(seg.States, StateSpan{From: m, To: m, State: StateNormal})
		if m < 3 {
			seg.States = append(seg.States, StateSpan{Key: &id, From: m, To: m, State: StateProtected})
		}
	}
	feedTicks(t, s, seg)
	// Three pairs at site scope and one at key scope.
	if work, err := s.RestoreValidationWork(); err != nil || work != 4 {
		t.Fatalf("restore validation work %d, want 4, error %v", work, err)
	}
}
