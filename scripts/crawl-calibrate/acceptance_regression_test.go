package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

func TestAcceptanceSharesReplayLimits(t *testing.T) {
	l := testLimits(t)
	x, err := loadExperiment("testdata/roundtrip-experiment.json", l)
	if err != nil {
		t.Fatal(err)
	}
	c, err := newCalibration(x, l)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.bundle(x.Bundles[0]); err != nil {
		t.Fatal(err)
	}
	r, err := c.report(calibratorTool())
	if err != nil {
		t.Fatal(err)
	}
	// The work cap fits the replay alone. The entry cap fits the
	// expansion alone and is high enough for the replay's peak.
	var checks []assertion
	for i := range 8 {
		checks = append(checks, assertion{Name: strconv.Itoa(i), Metric: "slot_observations", Statistic: "min",
			Op: ">=", MinSamples: 1, Units: "observations"})
	}
	for _, capName := range []string{"work", "entries"} {
		t.Run(capName, func(t *testing.T) {
			limits := l
			assertions := checks
			if capName == "work" {
				limits.MaxWorkUnits = c.ledger.work
				assertions = []assertion{{Name: "coverage", Metric: "certified_coverage", Statistic: "value", Op: ">=", Limit: 1, MinSamples: 1, Units: "bool"}}
			} else {
				limits.MaxEntries = int64(len(checks))*(3*scanItems(r, checks[0])+1) + 1
			}
			raw, err := json.Marshal(limits)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			args := roundTripArgs(filepath.Join(dir, "plain.json"))
			args[5] = writeExclusive(t, dir, raw)
			if err = run(args, testEnv()); err != nil {
				t.Fatalf("replay alone: %v", err)
			}
			args[3] = filepath.Join(dir, "judged.json")
			file := assertionsOf(assertions...)
			file.WorkloadRevision = x.digest
			raw, err = json.Marshal(file)
			if err != nil {
				t.Fatal(err)
			}
			args = append(args, "--assertions", writeExclusive(t, dir, raw))
			if err = run(args, testEnv()); !errors.Is(err, errLimits) {
				t.Fatalf("combined replay and acceptance: %v, want limits refusal", err)
			}
			if _, err = os.Lstat(args[3]); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("limit refusal left a report")
			}
		})
	}
}

func TestAcceptanceMismatchDoesNotExpand(t *testing.T) {
	r := acceptanceReport(t)
	a := assertionsOf(assertion{Name: "slots", Metric: "slot_observations", Statistic: "min", Op: ">=", MinSamples: 1, Units: "observations"})
	a.WorkloadRevision = strings.Repeat("0", 64)
	l := testLimits(t)
	l.MaxEntries = 2 // the control and the mismatch
	res, err := judgeWithinLimits(r, a, l)
	if err != nil || len(res.Checks) != 0 || len(res.Failures) != 1 || res.Failures[0].Reason != reasonMismatch {
		t.Fatalf("mismatch: %v, %+v", err, res)
	}
}

func TestAcceptanceKeepsSitesWithoutScoredTicks(t *testing.T) {
	span := crawlreplay.Span{From: 100, To: 109}
	r := replayScored(t, (bundle{}).experiment().Runs[0], nil, span, []string{attackSite, quietSite}, nil,
		map[string][]crawlreplay.Span{attackSite: {span}})
	r.Provenance.ExperimentSHA256 = acceptanceDigest
	a := assertion{Name: "rate", Metric: "high_events_per_day", Statistic: "max", Op: "<=", MinSamples: 1, Units: "events/day"}
	for _, site := range []string{"", quietSite} {
		a.Site = site
		f := CheckAcceptance(r, assertionsOf(a))
		if len(f) != 1 || f[0].Reason != reasonZero || f[0].Scope != "site="+quietSite {
			t.Fatalf("missing unscored site: %+v", f)
		}
	}
}

func TestAcceptanceRetainsObservedBelowMinimum(t *testing.T) {
	r := acceptanceReport(t)
	a := assertion{Name: "share", Metric: "top_k_share", Statistic: "p99", Op: "<=", Limit: 1, MinSamples: 9, Units: "ratio"}
	res := evaluateAcceptance(r, assertionsOf(a))
	if res.Passed || len(res.Checks) != 1 || len(res.Failures) != 1 || res.Failures[0].Reason != reasonTooFew {
		t.Fatalf("insufficient evidence: %+v", res)
	}
	c, f := res.Checks[0], res.Failures[0]
	if c.Samples != 8 || c.Observed == nil || *c.Observed != 0.4 || f.Samples != 8 || f.Observed == nil || *f.Observed != 0.4 {
		t.Fatal("lost the observed statistic or sample count")
	}
}

func TestAcceptanceRejectsRoundedControls(t *testing.T) {
	for _, field := range []string{`"limit":9007199254740993`, `"limit":-9007199254740993`, `"limit":9.007199254740993e15`,
		`"allowed_error":9007199254740992`, `"allowed_error":-1e-500`, `"limit":1e-500`} {
		raw := strings.Replace(oneAssertion(field), `"detection_margin"`, `"sketch_lost_findings"`, 1)
		raw = strings.Replace(raw, `"units":"ratio"`, `"units":"count"`, 1)
		if _, err := parseAssertions([]byte(raw)); !errors.Is(err, errAssertions) {
			t.Errorf("accepted %s", field)
		}
	}
}

func TestCalibrateFixtureOutcome(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	args := b.args(t)
	a := assertion{Name: "fixture", Metric: "fixture_detected", Statistic: "value", Op: ">=", Limit: 1, MinSamples: 1, Units: "bool"}
	if err := run(append(args, "--assertions", writeAssertions(t, args[1], a)), testEnv()); err != nil {
		t.Fatal(err)
	}
	r := readReport(t, b.out)
	ep := r.Runs[0].Fixtures[0].Episode
	if ep.Status != crawlreplay.OutcomeDetected || !ep.Detected || ep.Key == nil || *ep.Key != attackKeys[0] || ep.DelaySeconds != 120 ||
		ep.AtDetection != (crawlreplay.Margin{A1: 52, A2: 1}) {
		t.Fatalf("unexpected fixture result: %+v", ep)
	}
	if r.Acceptance == nil || !r.Acceptance.Passed || len(r.Acceptance.Checks) != 1 || r.Acceptance.Checks[0].Scope != "fixture=q20" {
		t.Fatal("missing fixture check")
	}
}

func TestAcceptanceSketchSoundness(t *testing.T) {
	r := acceptanceReport(t)
	r.Runs[0].Fixtures = []fixtureResult{{Fixture: "q20", Sketch: &crawlreplay.SketchAccuracy{Exceeded: 1}}}
	a := assertion{Name: "run", Metric: "sketch_exceeded", Statistic: "value", Op: "<=", Limit: 1, MinSamples: 1, Units: "count"}
	b := a
	b.Name, b.Metric = "fixture", "fixture_sketch_exceeded"
	for _, want := range []string{"fixture", "run"} {
		f := CheckAcceptance(r, assertionsOf(a, b))
		if len(f) != 1 || f[0].Assertion != want || f[0].Reason != reasonFailed || f[0].Observed == nil || *f[0].Observed != 1 {
			t.Fatalf("unsound %s: %+v", want, f)
		}
		r.Runs[0].Sketch, r.Runs[0].Fixtures[0].Sketch = r.Runs[0].Fixtures[0].Sketch, r.Runs[0].Sketch
	}
}

func TestAcceptanceRejectsInexactFrequency(t *testing.T) {
	r := acceptanceReport(t)
	r.Runs[0].KeyReports[0].PeakFrequencies.Max = maxExact + 2
	a := assertion{Name: "peak", Metric: "per_binding_frequency", Statistic: "max", Op: ">=", MinSamples: 1, Units: "requests"}
	if f := CheckAcceptance(r, assertionsOf(a)); len(f) != 1 || f[0].Reason != reasonFailed {
		t.Fatalf("out-of-range count: %+v", f)
	}
	a.Limit = maxExact + 2
	if err := validateAssertions(assertionsOf(a)); !errors.Is(err, errAssertions) {
		t.Fatal("accepted out-of-range count limit")
	}
}

func TestAcceptanceHeadroomArithmetic(t *testing.T) {
	r := acceptanceReport(t)
	r.Runs[0].FullBounds = sampleWithRSS(2)
	for _, budget := range []float64{5e-324, 1e308} {
		a := assertion{Name: "head", Metric: "headroom_peak_rss_bytes", Statistic: "value", Op: "<=", MinSamples: 1, Units: "ratio", Budget: budget}
		if budget > 1 {
			a.Metric = "headroom_max_minute_seconds"
		}
		res := evaluateAcceptance(r, assertionsOf(a))
		if res.Passed || len(res.Checks) != 1 || res.Checks[0].Reason != reasonFailed || res.Checks[0].Observed != nil || res.Checks[0].Measured == nil {
			t.Errorf("invalid ratio lost its measurement or passed: %+v", res)
		}
	}
}

func TestAcceptanceCLIRefusals(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	args := b.args(t)
	e := testEnv()
	e.calibrate = func(x experiment, _ crawlreplay.ExperimentLimits, _ crawlreplay.ToolRevision) (report, error) {
		t.Fatal("replayed with invalid assertions")
		return report{}, nil
	}
	var stderr strings.Builder
	for name, path := range map[string]string{
		"empty flag": "",
		"nonregular": b.dir,
		"malformed":  writeTemp(t, "{"),
		"invalid":    writeTemp(t, emptyAssertions()),
	} {
		stderr.Reset()
		if code := cli(append(args, "--assertions", path), &stderr, e); code != 1 || stderr.String() != "crawl-calibrate: assertions are invalid\n" {
			t.Errorf("%s: unexpected assertions refusal (exit %d)", name, code)
		}
		if _, err := os.Lstat(b.out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: invalid assertions left a report", name)
		}
	}

	// The output parent does not exist. The initial Lstat succeeds
	// at ruling out an overwrite, but creating the report must fail.
	args[3] = filepath.Join(b.dir, "missing", "report.json")
	a := assertion{Name: "never", Metric: "episode_detected", Statistic: "value", Op: ">=", Limit: 2, MinSamples: 1, Units: "bool"}
	args = append(args, "--assertions", writeAssertions(t, args[1], a))
	replayed := false
	e.calibrate = func(x experiment, _ crawlreplay.ExperimentLimits, _ crawlreplay.ToolRevision) (report, error) {
		replayed = true
		r := acceptanceReport(t)
		r.Provenance.ExperimentSHA256 = x.digest
		return r, nil
	}
	stderr.Reset()
	if cli(args, &stderr, e) != 1 || !replayed || stderr.String() != "crawl-calibrate: "+string(errOutput)+"\n" {
		t.Fatal("write refusal must win over the failed acceptance")
	}
}

func TestAcceptanceControlSizeAndEscaping(t *testing.T) {
	// The file fits. JSON escaping can make the same assertion larger
	// when re-encoded in memory.
	raw := oneAssertion(`"name":"` + strings.Repeat("<", maxControlBytes/6) + `"`)
	raw += strings.Repeat(" ", maxControlBytes-len(raw))
	a, _, err := loadAssertions(writeTemp(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(a)
	if err != nil || len(encoded) <= maxControlBytes {
		t.Fatal("expected escaping to expand the document")
	}
	if _, _, err = loadAssertions(writeTemp(t, string(encoded))); !errors.Is(err, errAssertions) {
		t.Fatal("read an oversized file")
	}
	b, err := parseAssertions(encoded)
	if err != nil || len(b.Assertions) != 1 || b.Assertions[0].Name != a.Assertions[0].Name {
		t.Fatal("could not reparse escaped assertion")
	}
}

func TestAcceptanceIntegerToleranceBoundary(t *testing.T) {
	a := assertion{Name: "limit", Metric: "sketch_lost_decisions", Statistic: "value", Op: "<=", Limit: maxExact,
		AllowedError: 1, MinSamples: 1, Units: "count"}
	if err := validateAssertions(assertionsOf(a)); !errors.Is(err, errAssertions) {
		t.Fatal("accepted a tolerance beyond the exact range")
	}
	a.Limit--
	if err := validateAssertions(assertionsOf(a)); err != nil {
		t.Fatal("refused a tolerance ending at the exact boundary")
	}
}
