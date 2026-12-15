//go:build unix

package crawlreplay

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"syscall"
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
