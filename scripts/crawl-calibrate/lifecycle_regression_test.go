package main

import (
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

func TestCalibrateShapeSurvivesBundleBoundaries(t *testing.T) {
	const start = int64(29_900_040)
	for name, spans := range map[string][]crawlreplay.Span{
		"adjacent":      {{From: start, To: start + 2}, {From: start + 3, To: start + 7}},
		"silent bundle": {{From: start, To: start + 2}, {From: start + 3, To: start + 4}, {From: start + 5, To: start + 7}},
		"gap":           {{From: start, To: start + 2}, {From: start + 5, To: start + 7}},
	} {
		t.Run(name, func(t *testing.T) {
			x := experiment{FormatVersion: experimentVersion, IdentityVersion: 1, Window: 3,
				Runs: []gridRun{}, Fixtures: []crawlreplay.Fixture{}, Truth: []crawlreplay.EpisodeTruth{}}
			syn := crawlreplay.NewSynth(attackSite, 1)
			records := syn.Pool(crawlreplay.Traffic{From: start, To: start, PerMinute: 2,
				L2: synthKey(1), L1: synthKey(2), Label: crawlreplay.LabelHealthy}, 2)
			records = append(records, syn.Pool(crawlreplay.Traffic{From: start + 2, To: start + 2, PerMinute: 2,
				L2: synthKey(1), L1: synthKey(2), Label: crawlreplay.LabelHealthy}, 2)...)
			records = append(records, syn.Pool(crawlreplay.Traffic{From: start + 5, To: start + 5, PerMinute: 2,
				L2: synthKey(1), L1: synthKey(3), Label: crawlreplay.LabelHealthy}, 2)...)
			var last bundle
			for _, span := range spans {
				last = encodeBundle(t, t.TempDir(), span, []siteRecords{{attackSite, attackAccount,
					crawlreplay.RestrictToCoverage(records, []crawlreplay.Span{span})}}, bundleOptions{})
				x.Bundles = append(x.Bundles, last.entry(roleTraining))
			}
			if err := run(last.with(t, x), testEnv()); err != nil {
				t.Fatal(err)
			}
			want := &shapeAccumulator{lateness: map[int64]int64{}, keys: map[uint8][]float64{}, newKeys: map[uint8][]float64{}}
			want.add(crawlreplay.ShapeSite(crawlreplay.Site{Records: records, Coverage: spans}, x.Window))
			wantShape, err := want.report()
			if err != nil {
				t.Fatal(err)
			}
			if got := readReport(t, last.out).Shape; !reflect.DeepEqual(got, wantShape) {
				t.Fatalf("split shape = %+v, want %+v", got, wantShape)
			}
		})
	}
}

func TestCalibrateVolumeExcludesBetweenBundleGaps(t *testing.T) {
	const start = int64(29_900_040)
	x := experiment{FormatVersion: experimentVersion, IdentityVersion: 1, Window: 3,
		Runs: []gridRun{}, Fixtures: []crawlreplay.Fixture{}, Truth: []crawlreplay.EpisodeTruth{}}
	var last bundle
	for _, from := range []int64{start, start + 60} {
		span := crawlreplay.Span{From: from, To: from + 4}
		syn := crawlreplay.NewSynth(attackSite, 1)
		records := syn.Pool(crawlreplay.Traffic{From: from, To: from, PerMinute: 4, Label: crawlreplay.LabelHealthy}, 2)
		records = append(records, syn.Pool(crawlreplay.Traffic{From: from + 4, To: from + 4,
			PerMinute: 4, Label: crawlreplay.LabelHealthy}, 2)...)
		last = encodeBundle(t, t.TempDir(), span, []siteRecords{{attackSite, attackAccount, records}}, bundleOptions{})
		x.Bundles = append(x.Bundles, last.entry(roleTraining))
	}
	if err := run(last.with(t, x), testEnv()); err != nil {
		t.Fatal(err)
	}
	// Each bundle certifies five minutes of the one site, four of them
	// without lines: ten site samples, six of them zero.
	want := crawlreplay.HostVolume{
		LinesPerMinute:     crawlreplay.Quantiles{N: 10, P50: 0, P99: 4, Max: 4},
		BytesPerMinute:     crawlreplay.Quantiles{N: 10, P50: 0, P99: 400, Max: 400},
		SiteLinesPerMinute: crawlreplay.Quantiles{N: 10, P50: 0, P99: 4, Max: 4},
		SiteBytesPerMinute: crawlreplay.Quantiles{N: 10, P50: 0, P99: 400, Max: 400},
	}
	if got := readReport(t, last.out).Volume; got != want {
		t.Fatalf("volume = %+v, want %+v", got, want)
	}
}

func TestCalibrateKeyReports(t *testing.T) {
	s := newSessionSeries(t)
	s.x.Bundles[1].RestoreBefore = true
	s.x.Bundles[1].EvictBefore = []eviction{{Site: attackSite, Key: crawlreplay.KeyID{Level: 1, Key: synthKey(2), Parent: synthKey(1)}}}
	if err := run(s.score.with(t, s.x), testEnv()); err != nil {
		t.Fatal(err)
	}
	rep := readReport(t, s.score.out)
	var restored, evicted int
	for _, k := range rep.Runs[0].KeyReports {
		if k.Site == quietSite && k.Key.Level == 3 && k.Restored && k.Judged == 20 {
			restored++
		}
		if k.Site == attackSite && k.Key.Key == synthKey(2) && k.Evicted && !k.Restored && k.Judged == 11 {
			evicted++
		}
	}
	if restored != 1 || evicted != 1 || len(rep.SiteVolumes) != 2 || rep.Volume.SiteLinesPerMinute.N != 120 {
		t.Fatalf("restored=%d evicted=%d volume=%+v", restored, evicted, rep.Volume)
	}
}

func TestCalibrateLifecycleRefusals(t *testing.T) {
	busy := crawlreplay.KeyID{Level: 1, Key: synthKey(2), Parent: synthKey(1)}
	for name, tc := range map[string]struct {
		edit func(x *experiment)
		want error
	}{
		"first bundle":   {func(x *experiment) { x.Bundles[0].RestoreBefore = true }, errExperiment},
		"no runs":        {func(x *experiment) { x.Runs = []gridRun{}; x.Bundles[1].RestoreBefore = true }, errExperiment},
		"duplicate":      {func(x *experiment) { x.Bundles[1].EvictBefore = []eviction{{attackSite, busy}, {attackSite, busy}} }, errExperiment},
		"raw site":       {func(x *experiment) { x.Bundles[1].EvictBefore = []eviction{{"secret.example", busy}} }, errExperiment},
		"unknown key":    {func(x *experiment) { x.Bundles[1].EvictBefore = []eviction{{quietSite, busy}} }, errGrid},
		"site key":       {func(x *experiment) { x.Bundles[1].EvictBefore = []eviction{{attackSite, crawlreplay.KeyID{Level: 3}}} }, errGrid},
		"active finding": {func(x *experiment) { x.Bundles[1].EvictBefore = []eviction{{attackSite, x.Truth[0].Keys[0]}} }, errGrid},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSessionSeries(t)
			tc.edit(&s.x)
			if err := run(s.score.with(t, s.x), testEnv()); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if _, err := os.Lstat(s.score.out); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refused lifecycle wrote a report")
			}
		})
	}
}

// A restore reserves its snapshot before taking it.
func TestCalibrateRestorePreflight(t *testing.T) {
	s := newSessionSeries(t)
	s.x.Bundles[1].RestoreBefore = true
	l := testLimits(t)
	c, err := newCalibration(s.x, l)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.bundle(s.x.Bundles[0]); err != nil {
		t.Fatal(err)
	}
	session := c.runs[0].session
	entries, work := c.ledger.entries, c.ledger.work
	c.ledger.l.MaxEntries = entries + session.SnapshotEntries()
	if err = c.lifecycle(s.x.Bundles[1]); !errors.Is(err, errLimits) {
		t.Fatalf("restore without room for its snapshot: %v", err)
	}
	if c.runs[0].session != session || c.ledger.entries != entries {
		t.Fatal("refused restore replaced the session or kept its reservation")
	}
	c.ledger.l.MaxEntries = l.MaxEntries
	if err = c.lifecycle(s.x.Bundles[1]); err != nil {
		t.Fatal(err)
	}
	if c.runs[0].session == session || c.ledger.entries != entries || c.ledger.work <= work {
		t.Fatalf("restore: entries %d -> %d, work %d -> %d", entries, c.ledger.entries, work, c.ledger.work)
	}
}

func TestCalibrateSketchAccuracyUsesOnlyScoredTicks(t *testing.T) {
	p := crawlreplay.Params{W: 5, R: 3, F: 1, K: 1, D: 4, C: 80,
		Baseline: crawlreplay.BaselineParams{Alpha: 0.5, MinObs: 1, FloorPerMin: 1}}
	sk := &crawlreplay.SketchParams{M: 4, H: 8, Hash: func(string) uint64 { return 0 }}
	c, err := newCalibration(experiment{Window: 1, Runs: []gridRun{{Params: p, Sketch: sk}}, Truth: siteTruth("e1", attackSite)}, testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	r := c.runs[0]
	for i, span := range []crawlreplay.Span{{From: 100, To: 109}, {From: 110, To: 119}} {
		records := crawlreplay.NewSynth(attackSite, 1).Rotating(crawlreplay.Traffic{From: span.From, To: span.To,
			PerMinute: 30, L2: synthKey(1), L1: synthKey(2), Label: crawlreplay.LabelAttack, Episode: "e1"}, 1)
		seg := crawlreplay.ReplaySegment{Site: attackSite, Records: records, Coverage: []crawlreplay.Span{span}}
		if i == 1 {
			seg.Score = []crawlreplay.Span{{From: 117, To: 119}}
		}
		if err := r.feed(seg, records); err != nil {
			t.Fatal(err)
		}
		acc := r.pairing.Accuracy()
		if i == 0 && acc != (crawlreplay.SketchAccuracy{}) {
			t.Errorf("training contributed sketch accuracy: %+v", acc)
		}
		if i == 1 && (acc.LostFindings != 0 || acc.LostDecisions != 9 || acc.ExtraDecisions != 0 || acc.Exceeded != 0) {
			t.Errorf("scored accuracy = %+v, want nine lost decisions and no new lost findings", acc)
		}
	}
}
