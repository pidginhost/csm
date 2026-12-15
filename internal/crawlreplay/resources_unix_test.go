//go:build linux || darwin

package crawlreplay

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFullBoundsMeasurement(t *testing.T) {
	p := fixtureParams()
	cfg := FullBoundsConfig{Params: p, Sketch: SketchParams{M: 64, H: 128, Seed: 5},
		Detail: DetailBounds{S: 3, K1: 4, K2: 2}, Inventory: 6, Minutes: 20, Seed: 9, Dir: t.TempDir(),
		Limits: testLimits(), Retired: 3, RetentionMinutes: 10080, PerKey: 300}
	s, series, err := MeasureFullBounds(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wantKeys := int64(cfg.Inventory + cfg.Detail.S*(cfg.Detail.K1+cfg.Detail.K2))
	if s.PeakKeys != wantKeys || s.Ticks != int64(cfg.Inventory*cfg.Minutes) {
		t.Fatalf("keys=%d ticks=%d, want %d and %d", s.PeakKeys, s.Ticks, wantKeys, cfg.Inventory*cfg.Minutes)
	}
	if err = s.Validate(); err != nil {
		t.Fatal(err)
	}
	if s.PeakRecords != 4500 || s.PinnedKeys != wantKeys || s.RestoredKeys != wantKeys || s.RetiredKeys != int64(cfg.Retired) ||
		s.ReintroducedKeys != 1 || s.FullKeyMinutes != wantKeys*int64(p.W) || s.PopulatedSlots != wantKeys*168 {
		t.Fatalf("unfilled state: %+v", s)
	}
	for _, v := range []Quantiles{series.MinuteSeconds, series.LagSeconds, series.Records, series.Work} {
		if v.N != cfg.Minutes || !(v.P50 > 0 && v.P50 <= v.P99 && v.P99 <= v.Max) {
			t.Fatalf("samples: %+v", v)
		}
	}
	if series.MinuteSeconds.Max != s.MaxMinuteSeconds || series.LagSeconds.Max != s.MaxLagSeconds ||
		series.Records.Max != float64(s.PeakRecords) || series.Work.Max != float64(s.PeakWork) {
		t.Fatal("peaks disagree")
	}
	checkOccupancy(t, cfg)
	fi, err := os.Stat(filepath.Join(cfg.Dir, "full-bounds.snapshot"))
	if err != nil || fi.Size() != s.CheckpointBytes {
		t.Fatalf("checkpoint %d bytes recorded, file %v, %v", s.CheckpointBytes, fi, err)
	}
	if s.WriteBytes != s.CheckpointBytes || s.ReadBytes != s.CheckpointBytes {
		t.Fatalf("I/O %d/%d differs from checkpoint %d", s.ReadBytes, s.WriteBytes, s.CheckpointBytes)
	}
	if s.MaxMinuteSeconds > s.WallSeconds {
		t.Fatalf("one minute %.3fs longer than the whole run %.3fs", s.MaxMinuteSeconds, s.WallSeconds)
	}
}

// A load too small to raise a finding on every key leaves the state
// unfilled, and the measurement says so instead of reporting it.
func TestFullBoundsUnfilledLoad(t *testing.T) {
	p := fixtureParams()
	p.R = 1000 // far above what per_key fresh clients add to a trained window
	cfg := FullBoundsConfig{Params: p, Sketch: SketchParams{M: 64, H: 128, Seed: 5},
		Detail: DetailBounds{S: 1, K1: 1, K2: 1}, Inventory: 1, Minutes: 10, Seed: 9, Dir: t.TempDir(),
		Limits: testLimits(), Retired: 1, RetentionMinutes: 10080, PerKey: 300}
	if _, _, err := MeasureFullBounds(cfg); !errors.Is(err, ErrMeasurement) {
		t.Fatalf("unfilled state accepted: %v", err)
	}
}

// checkOccupancy decodes the checkpoint a measurement wrote and checks the
// state it claims to hold, independently of the sample's counters: the site
// key on every site, K1 L1 and K2 L2 keys on exactly S sites, W full
// summaries, 168 observed slots and a pinned finding on every key, the
// retired IDs and the one reintroduced key. A compatible restore must keep
// all of it and serialize it again byte for byte.
func checkOccupancy(t *testing.T, cfg FullBoundsConfig) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cfg.Dir, "full-bounds.snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	var snap sessionSnapshot
	if err = DecodeStrictJSON(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Sites) != cfg.Inventory {
		t.Fatalf("%d sites, want %d", len(snap.Sites), cfg.Inventory)
	}
	type slotObs struct {
		site string
		key  KeyID
	}
	observed := map[slotObs][168]int{}
	var detailed, retired, reintroduced int
	for _, site := range snap.Sites {
		levels := map[uint8]int{}
		for _, k := range site.Keys {
			levels[k.Key.Level]++
			if len(k.Sketches) != cfg.Params.W {
				t.Fatalf("%s %+v: %d summaries", site.Site, k.Key, len(k.Sketches))
			}
			for _, sk := range k.Sketches {
				if len(sk.Summary.Entries) != cfg.Sketch.M || len(sk.Summary.Hashes) != cfg.Sketch.H {
					t.Fatalf("%s %+v minute %d: %d counters, %d hashes", site.Site, k.Key, sk.Minute,
						len(sk.Summary.Entries), len(sk.Summary.Hashes))
				}
			}
			if len(k.Slots) != 168 {
				t.Fatalf("%s %+v: %d slots", site.Site, k.Key, len(k.Slots))
			}
			var obs [168]int
			for _, sl := range k.Slots {
				if sl.Obs < 1 {
					t.Fatalf("%s %+v slot %d unobserved", site.Site, k.Key, sl.Slot)
				}
				obs[sl.Slot] = sl.Obs
			}
			observed[slotObs{site.Site, k.Key}] = obs
			if k.Finding == nil || len(k.Finding.PinSlots) != 168 {
				t.Fatalf("%s %+v: no complete pin", site.Site, k.Key)
			}
			if k.From != 0 {
				reintroduced++
			}
		}
		retired += len(site.Retired)
		switch {
		case levels[3] != 1:
			t.Fatalf("%s: %d site keys", site.Site, levels[3])
		case levels[1] == cfg.Detail.K1 && levels[2] == cfg.Detail.K2:
			detailed++
		case levels[1] != 0 || levels[2] != 0:
			t.Fatalf("%s: %d L1 and %d L2 keys", site.Site, levels[1], levels[2])
		}
	}
	if detailed != cfg.Detail.S || retired != cfg.Retired || reintroduced != 1 {
		t.Fatalf("detailed %d, retired %d, reintroduced %d", detailed, retired, reintroduced)
	}
	sketch := cfg.Sketch
	restored, inv, err := Restore(raw, SessionConfig{Params: cfg.Params, Sketch: &sketch})
	if err != nil || inv != (Invalidation{}) {
		t.Fatalf("restore: %+v %v", inv, err)
	}
	again, err := restored.Snapshot()
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("resnapshot differs: %v", err)
	}
	stats := restored.KeyStats()
	if len(stats) != len(observed) {
		t.Fatalf("restored %d keys, checkpoint holds %d", len(stats), len(observed))
	}
	for _, st := range stats {
		want, ok := observed[slotObs{st.Site, st.Key}]
		if !ok || !st.Restored || !st.Trained {
			t.Fatalf("restored key %s %+v: %+v", st.Site, st.Key, st)
		}
		for i, sl := range st.Slots {
			if sl.Observations != want[i] {
				t.Fatalf("restored key %s %+v slot %d: %d observations, checkpoint %d", st.Site, st.Key, i, sl.Observations, want[i])
			}
		}
	}
}
