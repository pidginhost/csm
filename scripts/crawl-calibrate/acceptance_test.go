package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

// emptySlot is a slot of the acceptance report's key without observations;
// the slots before it are trusted.
const emptySlot = 3

// acceptanceDigest is the synthetic experiment digest acceptanceReport
// rests on and assertionsOf binds to.
var acceptanceDigest = strings.Repeat("5a", 32)

// acceptanceReport is one run with params MinObs 1; one scored episode,
// detected, DelaySeconds 300, AtDetection {A1: 2, A2: 1.5}; one site-day,
// Minutes 1440, Events 1, Credited 1; one trained L1 key report whose slots
// have observations 5 in three slots and 0 in the rest; sketch accuracy all
// zero; coverage certified; no full_bounds.
func acceptanceReport(t *testing.T) report {
	t.Helper()
	key := attackKeys[0]
	slots := make([]crawlreplay.SlotState, 168)
	for i := range slots {
		slots[i].Slot = i
		if i < emptySlot {
			age := int64(60 * (i + 1))
			slots[i] = crawlreplay.SlotState{Slot: i, Observations: 5, LastLearned: 29_833_000, AgeMinutes: &age, Mean: 2, Trusted: true}
		}
	}
	samples := crawlreplay.Quantiles{N: 8, P50: 0.2, P99: 0.4, Max: 0.4}
	run := newRunResult(gridRun{Params: crawlreplay.Params{W: 10, R: 3, F: 5, K: 20, D: 50, C: 80,
		Baseline: crawlreplay.BaselineParams{Alpha: 0.1, MinObs: 1, MinAge: 10080, FloorPerMin: 1}},
		Sketch: &crawlreplay.SketchParams{M: 64, H: 128, Seed: 7}})
	run.Scoring = crawlreplay.Scoring{Events: []crawlreplay.ScoredEvent{}, ScoreStarts: []crawlreplay.ScoreStart{},
		Episodes: []crawlreplay.EpisodeResult{{Episode: attackEpisode, Label: crawlreplay.LabelAttack, Site: attackSite,
			Status: crawlreplay.OutcomeDetected, Onset: 29_833_060 * 60, Detected: true, DetectMinute: 29_833_064, DelaySeconds: 300,
			Key: &key, AtDetection: crawlreplay.Margin{A1: 2, A2: 1.5}}},
		SiteDays: []crawlreplay.SiteDay{{Site: attackSite, Day: 20_717, Minutes: 1440, Judged: 1440,
			Requests: map[string]int64{crawlreplay.LabelHealthy: 100}, Events: 1, Credited: 1}}}
	run.Sketch = &crawlreplay.SketchAccuracy{}
	run.KeyReports = []crawlreplay.KeyReport{{Site: attackSite, Key: key, Trained: true, Slots: slots, Judged: 8,
		Rate: samples, Ramp: samples, TopKShare: samples, PeakWindow: 29_833_064, PeakFrequencies: samples}}
	return report{Provenance: provenance{ExperimentSHA256: acceptanceDigest, Calibrator: calibratorTool(), Coverage: coverageCertified},
		Runs: []runResult{run}}
}

func assertionsOf(a ...assertion) assertionsFile {
	return assertionsFile{FormatVersion: 1, WorkloadRevision: acceptanceDigest, Assertions: a}
}

func with(a assertion, edit func(*assertion)) assertion {
	edit(&a)
	return a
}

func ptr(n int) *int { return &n }

func cloneReport(t *testing.T, r report) report {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var out report
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// sampleWithRSS is a valid measurement whose peak resident set is n bytes.
func sampleWithRSS(n int64) *crawlreplay.ResourceSample {
	return &crawlreplay.ResourceSample{WallSeconds: 2, CPUSeconds: 1.5, MaxMinuteSeconds: 0.1, MaxLagSeconds: 0.2,
		CheckpointWriteSeconds: 0.05, RestoreSeconds: 0.04, PeakRSSBytes: n, CheckpointBytes: 4096, ReadBytes: 8192,
		WriteBytes: 8192, Ticks: 40, PeakKeys: 6, PeakRecords: 1200, PeakWork: 5000, PinnedKeys: 4, RetiredKeys: 1,
		RestoredKeys: 6, ReintroducedKeys: 1, FullKeyMinutes: 80, PopulatedSlots: 672, PeakHeapBytes: 1 << 20, TotalAllocBytes: 1 << 22}
}

func TestAcceptanceFailsClosed(t *testing.T) {
	rep := acceptanceReport(t)
	pass := assertion{Name: "detect", Metric: "episode_detected", Statistic: "value", Op: ">=", Limit: 1, MinSamples: 1, Units: "bool"}
	if f := CheckAcceptance(rep, assertionsOf(pass)); len(f) != 0 {
		t.Fatalf("passing assertion failed: %+v", f)
	}
	fp := assertion{Name: "fp", Metric: "high_events_per_day", Statistic: "max", Op: "<=", Limit: 0, MinSamples: 1, Units: "events/day"}
	cases := []struct {
		name, reason string
		a            assertion
		edit         func(*report)
	}{
		{"typo-site", "missing_scope", with(pass, func(a *assertion) { a.Site = "dom-999999.example" }), nil},
		{"run-out-of-range", "missing_scope", with(pass, func(a *assertion) { a.Run = 5 }), nil},
		{"missed-episode", "failed", pass, func(r *report) {
			r.Runs[0].Scoring.Episodes[0] = crawlreplay.EpisodeResult{Site: attackSite, Episode: attackEpisode, Status: crawlreplay.OutcomeMissed}
		}},
		{"unscored", "zero_samples", pass, func(r *report) {
			r.Runs[0].Scoring.Episodes[0] = crawlreplay.EpisodeResult{Site: attackSite, Episode: attackEpisode, Status: crawlreplay.OutcomeUnscored}
		}},
		{"missing-episode", "missing_scope", with(pass, func(a *assertion) { a.Episode = "e-ffffffffffffffff" }), nil},
		{"missing-slot", "missing_scope", assertion{Name: "missing-slot", Metric: "slot_observations", Slot: ptr(167), Statistic: "min", Op: ">=", Limit: 1, MinSamples: 1, Units: "observations"},
			func(r *report) { r.Runs[0].KeyReports[0].Slots = r.Runs[0].KeyReports[0].Slots[:167] }},
		{"lost-finding", "failed", assertion{Name: "finding", Metric: "sketch_lost_findings", Statistic: "value", Op: "<=", MinSamples: 1, Units: "count"},
			func(r *report) { r.Runs[0].Sketch.LostFindings = 1 }},
		{"zero-samples", "zero_samples", fp, func(r *report) { r.Runs[0].Scoring.SiteDays[0].Minutes = 0 }},
		{"too-few", "too_few_samples", with(fp, func(a *assertion) { a.MinSamples = 2 }), nil},
		{"uncredited-high", "failed", fp, func(r *report) { r.Runs[0].Scoring.SiteDays[0].Events = 3 }},
		{"deadline", "failed", assertion{Name: "delay", Metric: "detection_delay_seconds", Statistic: "max", Op: "<=", Limit: 60, MinSamples: 1, Units: "s"}, nil},
		{"margin", "failed", assertion{Name: "margin", Metric: "detection_margin", Statistic: "min", Op: ">=", Limit: 2, MinSamples: 1, Units: "ratio"}, nil},
		{"allowed-error-is-not-a-pass", "failed", assertion{Name: "margin2", Metric: "detection_margin", Statistic: "min", Op: ">=", Limit: 2, AllowedError: 0.4, MinSamples: 1, Units: "ratio"}, nil},
		{"exceeded", "failed", assertion{Name: "sound", Metric: "sketch_exceeded", Statistic: "value", Op: "<=", Limit: 0, MinSamples: 1, Units: "count"},
			func(r *report) { r.Runs[0].Sketch.Exceeded = 1 }},
		{"lost-decision", "failed", assertion{Name: "lost", Metric: "sketch_lost_decisions", Statistic: "value", Op: "<=", Limit: 0, MinSamples: 1, Units: "count"},
			func(r *report) { r.Runs[0].Sketch.LostDecisions = 2 }},
		{"coverage", "unsupported_coverage", assertion{Name: "cov", Metric: "certified_coverage", Statistic: "value", Op: ">=", Limit: 1, MinSamples: 1, Units: "bool"},
			func(r *report) { r.Provenance.Coverage = coverageUnqualified }},
		{"resources", "missing_resources", assertion{Name: "rss", Metric: "full_bounds_peak_rss_bytes", Statistic: "value", Op: "<=", Limit: 1 << 30, MinSamples: 1, Units: "bytes"}, nil},
		{"slots", "failed", assertion{Name: "slots", Metric: "trained_slots", Statistic: "min", Op: ">=", Limit: 168, MinSamples: 1, Units: "slots"}, nil},
		{"empty-slot", "failed", assertion{Name: "slot", Metric: "slot_observations", Slot: ptr(emptySlot), Statistic: "min", Op: ">=", Limit: 1, MinSamples: 1, Units: "observations"}, nil},
		{"missing-key", "missing_scope", assertion{Name: "key", Metric: "top_k_share", Key: &crawlreplay.KeyID{Level: 1, Key: synthKey(99), Parent: synthKey(1)}, Statistic: "max", Op: "<=", Limit: 1, MinSamples: 1, Units: "ratio"}, nil},
		{"missing-cohort", "missing_scope", assertion{Name: "cohort", Metric: "top_k_share", Cohort: "restored", Statistic: "max", Op: "<=", Limit: 1, MinSamples: 1, Units: "ratio"}, nil},
		{"headroom-missing", "missing_resources", assertion{Name: "head", Metric: "headroom_peak_rss_bytes", Budget: 1 << 30, Statistic: "value", Op: ">=", Limit: 2, MinSamples: 1, Units: "ratio"}, nil},
		{"headroom", "failed", assertion{Name: "head2", Metric: "headroom_peak_rss_bytes", Budget: 1 << 30, Statistic: "value", Op: ">=", Limit: 2, MinSamples: 1, Units: "ratio"},
			func(r *report) { r.Runs[0].FullBounds = sampleWithRSS(600 << 20) }}, // 1 GiB / 600 MiB is under 2
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := cloneReport(t, rep) // JSON round trip
			if c.edit != nil {
				c.edit(&r)
			}
			f := CheckAcceptance(r, assertionsOf(c.a))
			if len(f) != 1 || f[0].Reason != c.reason || f[0].Assertion != c.a.Name {
				t.Fatalf("failures = %+v, want one %s for %s", f, c.reason, c.a.Name)
			}
			if f[0].Scope == "" {
				t.Fatal("unnamed scope")
			}
			assertAcceptanceExit(t, r, c.a, f[0])
		})
	}
}

func TestAcceptanceJudgesEachSite(t *testing.T) {
	rep := acceptanceReport(t)
	quiet := rep.Runs[0].Scoring.SiteDays[0]
	quiet.Site, quiet.Events, quiet.Credited = "dom-000002.example", 0, 0
	rep.Runs[0].Scoring.SiteDays = append(rep.Runs[0].Scoring.SiteDays, quiet)
	rep.Runs[0].Scoring.SiteDays[0].Events = 2 // one uncredited High on the first site; mean over sites is 0.5
	a := assertion{Name: "fp", Metric: "high_events_per_day", Statistic: "max", Op: "<=", Limit: 0.5, MinSamples: 1, Units: "events/day"}
	f := CheckAcceptance(rep, assertionsOf(a))
	if len(f) != 1 || f[0].Scope != "site="+rep.Runs[0].Scoring.SiteDays[0].Site {
		t.Fatalf("failures = %+v, want one scoped to the first site", f)
	}
	assertAcceptanceExit(t, rep, a, f[0])
}

func TestAcceptanceJudgesEachKey(t *testing.T) {
	r := acceptanceReport(t)
	k := &r.Runs[0].KeyReports[0]
	k.TopKShare = crawlreplay.Quantiles{N: 8, P50: 0.1, P99: 0.9, Max: 0.9}
	other := *k
	other.Key.Key = synthKey(4)
	other.TopKShare = crawlreplay.Quantiles{N: 8, P50: 0.1, P99: 0.1, Max: 0.1}
	r.Runs[0].KeyReports = append(r.Runs[0].KeyReports, other)
	a := assertion{Name: "share", Metric: "top_k_share", Statistic: "p99", Op: "<=", Limit: 0.5, MinSamples: 8, Units: "ratio"}
	f := CheckAcceptance(r, assertionsOf(a))
	if len(f) != 1 || f[0].Scope != "site="+attackSite+"/key=1:"+synthKey(1)+":"+synthKey(3) ||
		f[0].Reason != "failed" || f[0].Samples != 8 || f[0].Observed == nil || *f[0].Observed != 0.9 {
		t.Fatalf("key failure: %+v", f)
	}
	assertAcceptanceExit(t, r, a, f[0])
}

func TestAcceptanceRatesAndHeadroom(t *testing.T) {
	r := acceptanceReport(t)
	d := &r.Runs[0].Scoring.SiteDays[0]
	d.Minutes, d.Events = 720, 2
	r.Runs[0].FullBounds = sampleWithRSS(512 << 20)
	rate := assertion{Name: "rate", Metric: "high_events_per_day", Op: "<=", Limit: 1.75, AllowedError: 0.25, Statistic: "max", MinSamples: 1, Units: "events/day"}
	head := assertion{Name: "head", Metric: "headroom_peak_rss_bytes", Budget: 1 << 30, Op: ">=", Limit: 2, Statistic: "value", MinSamples: 1, Units: "ratio"}
	res := evaluateAcceptance(r, assertionsOf(rate, head))
	if !res.Passed || len(res.Checks) != 2 {
		t.Fatalf("checks: %+v", res)
	}
	for _, c := range res.Checks {
		if c.Samples != 1 || c.Observed == nil || *c.Observed != 2 || c.Numerator == "" || c.Denominator == "" {
			t.Fatalf("evidence: %+v", c)
		}
	}
	rate.AllowedError = 0
	if f := CheckAcceptance(r, assertionsOf(rate)); len(f) != 1 || f[0].Reason != "failed" {
		t.Fatalf("partial day: %+v", f)
	}
}

func TestAcceptanceRevisionAndFixture(t *testing.T) {
	r := acceptanceReport(t)
	r.Runs[0].Fixtures = []fixtureResult{{Fixture: "q20", Episode: crawlreplay.EpisodeResult{Episode: "q20", Status: crawlreplay.OutcomeMissed}}}
	a := assertion{Name: "fixture", Metric: "fixture_detected", Fixture: "q20", Statistic: "value", Op: ">=", Limit: 1, MinSamples: 1, Units: "bool"}
	file := assertionsOf(a)
	f := CheckAcceptance(r, file)
	if len(f) != 1 || f[0].Reason != "failed" || f[0].Scope != "fixture=q20" {
		t.Fatalf("fixture: %+v", f)
	}
	assertAcceptanceExit(t, r, a, f[0])
	file.WorkloadRevision = strings.Repeat("0", 64)
	if f := CheckAcceptance(r, file); len(f) != 1 || f[0].Reason != "workload_mismatch" {
		t.Fatalf("revision: %+v", f)
	}
}

// A fixture is scored against its own attack L1 key, so a finding at an
// ancestor key never detects it.
func TestFixtureTruthIsTheAttackKey(t *testing.T) {
	f := writeBundle(t, bundleOptions{}).experiment().Fixtures[0]
	truth, err := fixtureTruth(f, f.Site())
	want := []crawlreplay.EpisodeTruth{{Episode: f.Name, Label: crawlreplay.LabelAttack, Site: attackSite, Keys: attackKeys[:1]}}
	if err != nil || !reflect.DeepEqual(truth, want) {
		t.Fatalf("truth %+v (%v), want %+v", truth, err, want)
	}
	if _, err = fixtureTruth(f, crawlreplay.Site{}); !errors.Is(err, errGrid) {
		t.Fatalf("fixture without attack records: %v", err)
	}
}

// Expanding checks is held to the limits before it starts: here one
// assertion over every slot of one key scans 1 + (1 + 168 + 168) = 338
// items, each holding three entries and costing 2 + 9 work units, plus
// one entry for the assertion and one for a revision failure.
func TestAcceptanceWithinLimits(t *testing.T) {
	r := acceptanceReport(t)
	a := assertionsOf(assertion{Name: "slots", Metric: "slot_observations", Statistic: "min", Op: ">=", Limit: 0, MinSamples: 1, Units: "observations"})
	l := testLimits(t)
	l.MaxEntries, l.MaxWorkUnits = 3*338+2, 338*11
	res, err := judgeWithinLimits(r, a, l)
	if err != nil || len(res.Checks) != 168 || !res.Passed {
		t.Fatalf("at the caps: %v %+v", err, res)
	}
	for _, edit := range []func(){func() { l.MaxEntries-- }, func() { l.MaxEntries++; l.MaxWorkUnits-- }} {
		edit()
		if _, err = judgeWithinLimits(r, a, l); !errors.Is(err, errLimits) {
			t.Fatalf("past a cap: %v", err)
		}
	}
}

// Integer metrics stay within float64's exact range at the boundary: a
// limit at 2^53 loads, the next representable one does not, and a sample
// beyond it fails rather than passing a loose comparison.
func TestAcceptanceExactIntegers(t *testing.T) {
	integer := func(limit string) string {
		raw := strings.Replace(oneAssertion(`"limit":`+limit), `"detection_margin"`, `"sketch_lost_findings"`, 1)
		return strings.Replace(raw, `"units":"ratio"`, `"units":"count"`, 1)
	}
	if _, _, err := loadAssertions(writeTemp(t, integer("9007199254740992"))); err != nil {
		t.Fatalf("limit at 2^53: %v", err)
	}
	if _, _, err := loadAssertions(writeTemp(t, integer("9007199254740994"))); !errors.Is(err, errAssertions) {
		t.Fatalf("limit past 2^53: %v", err)
	}
	r := acceptanceReport(t)
	r.Runs[0].Sketch.LostFindings = 1<<53 + 1
	a := assertion{Name: "lost", Metric: "sketch_lost_findings", Statistic: "value", Op: ">=", MinSamples: 1, Units: "count"}
	if f := CheckAcceptance(r, assertionsOf(a)); len(f) != 1 || f[0].Reason != "failed" || f[0].Scope != "run=0" {
		t.Fatalf("inexact sample: %+v", f)
	}
}

func TestLoadAssertionsStrict(t *testing.T) {
	valid := oneAssertion(`"run":0`)
	if _, _, err := loadAssertions(writeTemp(t, valid)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"unknown-field":  oneAssertion(`"extra":1`),
		"trailing":       valid + " {}",
		"duplicate":      strings.Replace(valid, "{", `{"format_version":1,`, 1),
		"null":           oneAssertion(`"limit":null`),
		"missing-run":    omitAssertionField("run"),
		"missing-limit":  omitAssertionField("limit"),
		"missing-error":  omitAssertionField("allowed_error"),
		"too-long":       valid + strings.Repeat(" ", maxControlBytes),
		"empty":          emptyAssertions(),
		"duplicate-name": twoAssertions("a", "a"),
		"min-samples":    oneAssertion(`"min_samples":0`),
		"metric":         oneAssertion(`"metric":"made_up"`),
		"statistic":      oneAssertion(`"statistic":"mean"`),
		"op":             oneAssertion(`"op":"<"`),
		"cohort":         oneAssertion(`"cohort":"warm"`),
		"slot":           oneAssertion(`"slot":168`),
		"budget-missing": oneAssertion(`"metric":"headroom_peak_rss_bytes"`),
		"budget-stray":   oneAssertion(`"budget":5`),
		"error":          oneAssertion(`"allowed_error":-1`),
		"version":        strings.Replace(valid, `"format_version":1`, `"format_version":2`, 1),
		"empty-site":     oneAssertion(`"site":""`),
		"zero-budget":    strings.Replace(oneAssertion(`"metric":"headroom_peak_rss_bytes"`), `"units"`, `"budget":0,"units"`, 1),
		"bad-site":       oneAssertion(`"site":"example.com"`),
		"bad-key":        oneAssertion(`"key":{"level":1,"key":"raw-name"}`),
		"key-on-episode": strings.Replace(valid, `"units"`, `"key":{"level":3},"units"`, 1),
		"negative-run":   oneAssertion(`"run":-1`),
		"units":          oneAssertion(`"units":"bool"`),
		"revision":       strings.Replace(valid, acceptanceDigest, strings.ToUpper(acceptanceDigest), 1),
		"tolerated-soundness": strings.Replace(strings.Replace(valid, `"detection_margin"`, `"sketch_exceeded"`, 1),
			`"units":"ratio","allowed_error":0`, `"units":"count","allowed_error":1`, 1),
	} {
		if _, _, err := loadAssertions(writeTemp(t, raw)); !errors.Is(err, errAssertions) {
			t.Fatalf("%s: err = %v, want errAssertions", name, err)
		}
	}
	if _, _, err := loadAssertions(filepath.Join(t.TempDir(), "absent.json")); !errors.Is(err, errAssertions) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestCalibrateAcceptanceExit(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	never := assertion{Name: "never", Metric: "episode_detected", Statistic: "value", Op: ">=", Limit: 2, MinSamples: 1, Units: "bool"}
	args := b.args(t)
	path := writeAssertions(t, args[1], never)
	args = append(args, "--assertions", path)
	var stderr strings.Builder
	if code := cli(args, &stderr, testEnv()); code != 1 || stderr.String() != "crawl-calibrate: acceptance failed\n" {
		t.Fatalf("exit = %d, stderr %q, want 1 and the acceptance error", code, stderr.String())
	}
	rep := readReport(t, b.out)
	if rep.Acceptance == nil || rep.Acceptance.Passed || len(rep.Acceptance.Failures) != 1 {
		t.Fatalf("acceptance = %+v", rep.Acceptance)
	}
	sum := sha256.Sum256(mustRead(t, path))
	if rep.Acceptance.AssertionsSHA256 != hex.EncodeToString(sum[:]) || rep.Acceptance.WorkloadRevision != rep.Provenance.ExperimentSHA256 ||
		rep.Acceptance.Failures[0].Reason != "failed" || rep.Acceptance.Failures[0].Assertion != "never" {
		t.Fatalf("acceptance = %+v", rep.Acceptance)
	}
	before := mustRead(t, b.out)
	if err := run(args, testEnv()); !errors.Is(err, errOutput) || !bytes.Equal(before, mustRead(t, b.out)) {
		t.Fatalf("rerun err = %v, want errOutput and unchanged report", err)
	}
	never.Limit = 1
	b.out = filepath.Join(t.TempDir(), "pass.json")
	args = b.args(t)
	args = append(args, "--assertions", writeAssertions(t, args[1], never))
	stderr.Reset()
	if code := cli(args, &stderr, testEnv()); code != 0 || stderr.Len() != 0 {
		t.Fatalf("pass: %d %q", code, stderr.String())
	}
	ac := readReport(t, b.out).Acceptance
	if ac == nil || !ac.Passed || len(ac.Failures) != 0 || len(ac.Checks) != 1 {
		t.Fatalf("pass evidence: %+v", ac)
	}
}

// An invalid or empty assertions control writes nothing, and a revision
// for another experiment is judged and written as a mismatch.
func TestCalibrateAcceptanceControls(t *testing.T) {
	b := writeBundle(t, bundleOptions{})
	for name, path := range map[string]string{"invalid": writeTemp(t, emptyAssertions()), "empty flag": ""} {
		if err := run(append(b.args(t), "--assertions", path), testEnv()); !errors.Is(err, errAssertions) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Lstat(b.out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s wrote a report", name)
		}
	}
	if err := run(append(b.args(t), "--assertions", writeTemp(t, oneAssertion(`"run":0`))), testEnv()); !errors.Is(err, errAcceptance) {
		t.Fatalf("other workload: %v", err)
	}
	if ac := readReport(t, b.out).Acceptance; ac == nil || len(ac.Checks) != 0 || len(ac.Failures) != 1 || ac.Failures[0].Reason != "workload_mismatch" {
		t.Fatalf("other workload: %+v", ac)
	}
}

func assertAcceptanceExit(t *testing.T, r report, a assertion, want acceptanceFailure) {
	t.Helper()
	b := writeBundle(t, bundleOptions{})
	args := b.args(t)
	args = append(args, "--assertions", writeAssertions(t, args[1], a))
	e := testEnv()
	e.calibrate = func(x experiment, _ crawlreplay.ExperimentLimits, _ crawlreplay.ToolRevision) (report, error) {
		r.Provenance.ExperimentSHA256 = x.digest
		return r, nil
	}
	var stderr strings.Builder
	if code := cli(args, &stderr, e); code != 1 || stderr.String() != "crawl-calibrate: "+string(errAcceptance)+"\n" {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	ac := readReport(t, b.out).Acceptance
	if ac == nil || ac.Passed || len(ac.Failures) != 1 || !reflect.DeepEqual(ac.Failures[0], want) {
		t.Fatalf("CLI evidence: %+v", ac)
	}
}

// writeTemp stores raw in a new private file.
func writeTemp(t *testing.T, raw string) string {
	t.Helper()
	return writeExclusive(t, t.TempDir(), []byte(raw))
}

// writeAssertions stores the assertions beside the experiment, bound to
// the experiment file's actual digest.
func writeAssertions(t *testing.T, experimentPath string, a ...assertion) string {
	t.Helper()
	sum := sha256.Sum256(mustRead(t, experimentPath))
	raw, err := json.Marshal(assertionsFile{FormatVersion: 1, WorkloadRevision: hex.EncodeToString(sum[:]), Assertions: a})
	if err != nil {
		t.Fatal(err)
	}
	return writeExclusive(t, filepath.Dir(experimentPath), raw)
}

func writeExclusive(t *testing.T, dir string, raw []byte) string {
	t.Helper()
	f, err := os.CreateTemp(dir, "assertions-*.json")
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := f.Write(raw)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

// assertionMembers is a valid compact assertion. A case that edits a
// selector gets a metric that takes it, so only the edited value is wrong.
func assertionMembers(field string) [][2]string {
	metric, statistic, units := "detection_margin", "value", "ratio"
	switch {
	case strings.HasPrefix(field, `"cohort"`), strings.HasPrefix(field, `"key"`):
		metric, statistic = "top_k_share", "max"
	case strings.HasPrefix(field, `"slot"`):
		metric, statistic, units = "slot_observations", "min", "observations"
	}
	return [][2]string{{"name", `"a"`}, {"metric", strconv.Quote(metric)}, {"run", "0"}, {"statistic", strconv.Quote(statistic)},
		{"op", `">="`}, {"limit", "1"}, {"min_samples", "1"}, {"units", strconv.Quote(units)}, {"allowed_error", "0"}}
}

func assertionsDocument(items ...[][2]string) string {
	var list []string
	for _, members := range items {
		var parts []string
		for _, m := range members {
			parts = append(parts, strconv.Quote(m[0])+":"+m[1])
		}
		list = append(list, "{"+strings.Join(parts, ",")+"}")
	}
	return `{"format_version":1,"workload_revision":"` + acceptanceDigest + `","assertions":[` + strings.Join(list, ",") + "]}"
}

// oneAssertion replaces or inserts one member of a valid assertion.
func oneAssertion(field string) string {
	name, value, _ := strings.Cut(field, ":")
	name, _ = strconv.Unquote(name)
	members := assertionMembers(field)
	for i := range members {
		if members[i][0] == name {
			members[i][1] = value
			return assertionsDocument(members)
		}
	}
	return assertionsDocument(append(members, [2]string{name, value}))
}

// omitAssertionField removes one member of a valid assertion.
func omitAssertionField(name string) string {
	var members [][2]string
	for _, m := range assertionMembers("") {
		if m[0] != name {
			members = append(members, m)
		}
	}
	return assertionsDocument(members)
}

func twoAssertions(a, b string) string {
	first, second := assertionMembers(""), assertionMembers("")
	first[0][1], second[0][1] = strconv.Quote(a), strconv.Quote(b)
	return assertionsDocument(first, second)
}

func emptyAssertions() string { return assertionsDocument() }
