package main

import (
	"errors"
	"math"
	"testing"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

func TestHistogramReservedBeforeFeed(t *testing.T) {
	for _, carry := range []bool{false, true} {
		x := (bundle{}).experiment()
		x.Fixtures = nil
		x.Runs[0].Params.W = 2
		c, err := newCalibration(x, testLimits(t))
		if err != nil {
			t.Fatal(err)
		}
		r := c.runs[0]
		seg := crawlreplay.ReplaySegment{Site: attackSite, Coverage: []crawlreplay.Span{{From: 1, To: 2}},
			Records: crawlreplay.NewSynth(attackSite, 1).Rotating(crawlreplay.Traffic{From: 1, To: 1, PerMinute: 4}, 1)}
		if carry {
			seg.Coverage[0].To = 1
			if err = r.feed(seg, seg.Records); err != nil {
				t.Fatal(err)
			}
			seg.Records = nil
			seg.Coverage[0] = crawlreplay.Span{From: 2, To: 2}
		}
		// Even a training tick builds a histogram. Refusal must precede
		// advancing either session, so replaying the same segment is safe.
		g := c.ledger
		held, limit := g.entries, g.l.MaxEntries
		g.l.MaxEntries = held
		if err = r.feed(seg, seg.Records); !errors.Is(err, errLimits) || g.entries != held {
			t.Errorf("carry %t: histogram without a reservation: %v, held %d", carry, err, g.entries-held)
			continue
		}
		g.l.MaxEntries = limit
		if err = r.feed(seg, seg.Records); err != nil || g.entries != held {
			t.Fatalf("carry %t: retry: %v, held %d", carry, err, g.entries-held)
		}
	}
}

func TestReportChargesVolumeDistributions(t *testing.T) {
	c, err := newCalibration(experiment{Window: 1}, testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	g := c.ledger
	base := *g
	c.begin(experimentBundle{})
	if err = c.bundleSites([]crawlreplay.BundleSite{{Site: attackSite}, {Site: quietSite}}); err != nil {
		t.Fatal(err)
	}
	// A site without proof still has a report row.
	g.l.MaxEntries = g.entries + 1
	if _, err = c.report(calibratorTool()); !errors.Is(err, errLimits) || g.entries != base.entries {
		t.Errorf("unreserved site volumes: %v, held %d", err, g.entries-base.entries)
	}
	*g = base
	rep, err := c.report(calibratorTool())
	if err != nil || len(rep.SiteVolumes) != 2 || rep.SiteVolumes[0] != (crawlreplay.SiteVolume{Site: attackSite}) ||
		rep.SiteVolumes[1] != (crawlreplay.SiteVolume{Site: quietSite}) {
		t.Fatalf("sites without proof: %+v, %v", rep.SiteVolumes, err)
	}
	*g = base
	c.bundles = []bundleProvenance{{Period: crawlreplay.Span{From: 1, To: 1}}}
	c.volumes = []crawlreplay.Volume{{Site: attackSite, Minute: 1, Lines: 1, Bytes: 10}, {Site: quietSite, Minute: 1, Lines: 2, Bytes: 20}}
	// Two host samples plus both lines and bytes for each site.
	g.l.MaxWorkUnits = g.work + 5
	if _, err = c.volumeReport(); !errors.Is(err, errLimits) || g.entries != base.entries {
		t.Errorf("observed site byte samples not charged: %v", err)
	}
	*g = base
	c.usable[attackSite] = []crawlreplay.Span{{From: 1, To: 10}}
	// Each minute contributes lines and bytes to host, pooled and individual distributions.
	g.l.MaxWorkUnits = g.work + 59
	if _, _, err = c.certifiedVolume(); !errors.Is(err, errLimits) || g.entries != base.entries {
		t.Errorf("individual certified samples not charged: %v", err)
	}
	*g = base
	c.coverage = []siteCoverage{{UnplacedBytes: math.MaxInt64}, {UnplacedBytes: 1}}
	if _, err = c.report(calibratorTool()); !errors.Is(err, errLimits) || g.entries != base.entries {
		t.Fatalf("overflowing unplaced bytes: %v, held %d", err, g.entries-base.entries)
	}
}

func TestLifecycleReleasesEvictedWindows(t *testing.T) {
	s := newSessionSeries(t)
	s.x.Runs[0].Sketch = &crawlreplay.SketchParams{M: 10, H: 20}
	c, err := newCalibration(s.x, testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	if err = c.bundle(s.x.Bundles[0]); err != nil {
		t.Fatal(err)
	}
	r := c.runs[0]
	held := c.ledger.entries
	before := r.session.WindowEntries(attackSite) + r.exact.WindowEntries(attackSite)
	b := s.x.Bundles[1]
	b.RestoreBefore = true
	b.EvictBefore = []eviction{{attackSite, crawlreplay.KeyID{Level: 1, Key: synthKey(2), Parent: synthKey(1)}}}
	if err = c.lifecycle(b); err != nil {
		t.Fatal(err)
	}
	after := r.session.WindowEntries(attackSite) + r.exact.WindowEntries(attackSite)
	if after >= before || held-c.ledger.entries != before-after || c.windows[attackSite] != after+c.shapes[attackSite].WindowEntries() {
		t.Fatalf("freed %d entries, ledger released %d", before-after, held-c.ledger.entries)
	}
	if err = c.bundle(b); err != nil {
		t.Fatal(err)
	}
	for _, session := range []*crawlreplay.ReplaySession{r.session, r.exact} {
		var evicted, restored int
		for _, k := range session.KeyStats() {
			if k.Site == attackSite && k.Key == b.EvictBefore[0].Key && k.Evicted && !k.Restored {
				evicted++
			}
			if k.Site == quietSite && k.Key.Level == 3 && k.Restored {
				restored++
			}
		}
		if evicted != 1 || restored != 1 {
			t.Fatalf("evicted %d, restored %d", evicted, restored)
		}
	}
}

func TestRestorePreflightsSketchRebuild(t *testing.T) {
	s := newSessionSeries(t)
	s.x.Runs[0].Sketch = &crawlreplay.SketchParams{M: 10, H: 100}
	c, err := newCalibration(s.x, testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	if err = c.bundle(s.x.Bundles[0]); err != nil {
		t.Fatal(err)
	}
	r := c.runs[0]
	session := r.session
	// Writing, decoding and rebuilding the entries leaves no work for
	// reconstructing the bottom-H witness from the minute bindings.
	c.ledger.l.MaxWorkUnits = c.ledger.work + 3*session.SnapshotEntries()
	if _, err = c.renew(session, r.config, experimentBundle{RestoreBefore: true}); !errors.Is(err, errLimits) {
		t.Fatalf("restore accepted without sketch validation work: %v", err)
	}
}
