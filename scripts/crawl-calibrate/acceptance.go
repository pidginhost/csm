package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

const (
	// errAssertions refuses an assertions control that cannot be read,
	// parsed or validated. No report is written.
	errAssertions cliError = "assertions are invalid"
	// errAcceptance reports, after the report is written, that an
	// assertion failed.
	errAcceptance cliError = "acceptance failed"
)

const assertionsVersion = 1

// assertion is one private acceptance check of a report. Selectors narrow
// what it judges; an omitted selector judges every matching item alone.
type assertion struct {
	Name         string             `json:"name"`
	Metric       string             `json:"metric"`
	Run          int                `json:"run"`
	Site         string             `json:"site,omitempty"`
	Key          *crawlreplay.KeyID `json:"key,omitempty"`
	Cohort       string             `json:"cohort,omitempty"`
	Slot         *int               `json:"slot,omitempty"`
	Episode      string             `json:"episode,omitempty"`
	Fixture      string             `json:"fixture,omitempty"`
	Budget       float64            `json:"budget,omitempty"`
	Statistic    string             `json:"statistic"`
	Op           string             `json:"op"`
	Limit        float64            `json:"limit"`
	MinSamples   int                `json:"min_samples"`
	AllowedError float64            `json:"allowed_error"`
	Units        string             `json:"units"`
}

// assertionsFile is frozen with the experiment it names by digest.
type assertionsFile struct {
	FormatVersion    int         `json:"format_version"`
	WorkloadRevision string      `json:"workload_revision"`
	Assertions       []assertion `json:"assertions"`
}

// Failure reasons.
const (
	reasonMismatch  = "workload_mismatch"
	reasonMissing   = "missing_scope"
	reasonZero      = "zero_samples"
	reasonTooFew    = "too_few_samples"
	reasonResources = "missing_resources"
	reasonCoverage  = "unsupported_coverage"
	reasonFailed    = "failed"
)

type acceptanceFailure struct {
	Assertion string   `json:"assertion"`
	Reason    string   `json:"reason"`
	Scope     string   `json:"scope"`
	Observed  *float64 `json:"observed,omitempty"`
	Limit     float64  `json:"limit"`
	Samples   int      `json:"samples"`
}

// acceptanceCheck is one assertion judged on one scope, passed or not.
type acceptanceCheck struct {
	Assertion   assertion `json:"assertion"`
	Scope       string    `json:"scope"`
	Numerator   string    `json:"numerator"`
	Denominator string    `json:"denominator"`
	Reason      string    `json:"reason,omitempty"`
	Observed    *float64  `json:"observed,omitempty"`
	Measured    *float64  `json:"measured,omitempty"` // a headroom's measured value
	Samples     int       `json:"samples"`
	Passed      bool      `json:"passed"`
}

type acceptanceResult struct {
	AssertionsSHA256 string              `json:"assertions_sha256"`
	WorkloadRevision string              `json:"workload_revision"`
	Passed           bool                `json:"passed"`
	Checks           []acceptanceCheck   `json:"checks"`
	Failures         []acceptanceFailure `json:"failures"`
}

// family is what a metric reads and which selectors narrow it.
type family int

const (
	byEpisode   family = iota // the run's scored episodes, by site and episode
	byFixture                 // the run's fixtures, by name
	bySiteDay                 // the run's site days, grouped by site
	byRun                     // the run's sketch accuracy
	byKey                     // the run's key reports, by site, key and cohort
	bySlot                    // each slot of those key reports
	byReport                  // the report's coverage, run 0 by convention
	byResources               // the run's full-bounds sample
	byHeadroom                // a budget over that sample
)

type metric struct {
	family                        family
	units, numerator, denominator string
	integer                       bool // samples and limits must be exact in float64
	soundness                     bool // no allowed error
	quantiles                     bool // a stored distribution: its N, p50, p99 and max
	field                         int  // the ResourceSample field
}

// maxExact is the largest magnitude every integer up to which float64 holds.
const maxExact = 1 << 53

var metrics = func() map[string]metric {
	detected := metric{family: byEpisode, units: "bool", numerator: "1 for a detected episode, 0 for a missed one", denominator: "1", integer: true}
	delay := metric{family: byEpisode, units: "s", numerator: "seconds from onset to the end of the detecting minute", denominator: "1", integer: true}
	margin := metric{family: byEpisode, units: "ratio", numerator: "lesser of the A1 and A2 margins at detection", denominator: "1"}
	sketch := func(f family, numerator string, soundness bool) metric {
		return metric{family: f, units: "count", numerator: numerator, denominator: "1", integer: true, soundness: soundness}
	}
	const exceeded, lostDecisions, lostFindings = "sketch bounds above the exact value", "exact anomalous decisions the sketch session lacked",
		"exact findings with no sketch finding active"
	m := map[string]metric{
		"episode_detected": detected, "detection_delay_seconds": delay, "detection_margin": margin,
		"sketch_exceeded": sketch(byRun, exceeded, true), "sketch_lost_decisions": sketch(byRun, lostDecisions, false),
		"sketch_lost_findings":    sketch(byRun, lostFindings, false),
		"fixture_sketch_exceeded": sketch(byFixture, exceeded, true), "fixture_sketch_lost_decisions": sketch(byFixture, lostDecisions, false),
		"fixture_sketch_lost_findings": sketch(byFixture, lostFindings, false),
		"high_events_per_day": {family: bySiteDay, units: "events/day", numerator: "1440 times the day's uncredited High transitions, pending review",
			denominator: "scored minutes of the UTC day"},
		"trained_slots": {family: byKey, units: "slots", numerator: "trusted hour-of-week slots", denominator: "1", integer: true},
		"top_k_share": {family: byKey, units: "ratio", numerator: "bound window requests the K largest bindings hold",
			denominator: "bound window requests", quantiles: true},
		"eligible_rate": {family: byKey, units: "requests/min", numerator: "window requests", denominator: "window minutes", quantiles: true},
		"ramp_rate": {family: byKey, units: "requests/min", numerator: "rise in window requests per minute over a judged previous minute",
			denominator: "1", quantiles: true},
		"per_binding_frequency": {family: byKey, units: "requests", numerator: "requests of one binding in the peak window", denominator: "1", quantiles: true, integer: true},
		"slot_observations":     {family: bySlot, units: "observations", numerator: "minutes the slot learned", denominator: "1", integer: true},
		"slot_age_minutes":      {family: bySlot, units: "min", numerator: "minutes since the slot last learned", denominator: "1", integer: true},
		"certified_coverage":    {family: byReport, units: "bool", numerator: "1 when every bundle has a proof", denominator: "1", integer: true},
	}
	for name, f := range map[string]metric{"detected": detected, "delay_seconds": delay, "margin": margin} {
		f.family = byFixture
		m["fixture_"+name] = f
	}
	t := reflect.TypeFor[crawlreplay.ResourceSample]()
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		units := "count"
		switch {
		case strings.HasSuffix(name, "_seconds"):
			units = "s"
		case strings.HasSuffix(name, "_bytes"):
			units = "bytes"
		}
		sample := name + " of the run's full-bounds sample"
		m["full_bounds_"+name] = metric{family: byResources, units: units, numerator: sample, denominator: "1",
			integer: t.Field(i).Type.Kind() != reflect.Float64, field: i}
		m["headroom_"+name] = metric{family: byHeadroom, units: "ratio", numerator: "budget", denominator: sample, field: i}
	}
	return m
}()

var requiredMembers = []string{"name", "metric", "run", "statistic", "op", "limit", "min_samples", "allowed_error", "units"}

// loadAssertions reads the assertions control and returns it with the
// SHA-256 of its bytes. Any problem with it is errAssertions.
func loadAssertions(path string) (assertionsFile, string, error) {
	raw, err := readControl(path, maxControlBytes)
	// readControl reads up to one byte past the cap and leaves the size
	// check to its caller, so a longer file is refused here.
	if err != nil || len(raw) > maxControlBytes {
		return assertionsFile{}, "", errAssertions
	}
	a, err := parseAssertions(raw)
	if err != nil {
		return assertionsFile{}, "", err
	}
	sum := sha256.Sum256(raw)
	return a, hex.EncodeToString(sum[:]), nil
}

// parseAssertions decodes an assertions file in its closed form. Zero is
// a valid run, limit and allowed error, so each must be present; only
// selectors and the budget may be omitted, and neither may be empty.
func parseAssertions(raw []byte) (assertionsFile, error) {
	var a assertionsFile
	var top map[string]jsontext.Value
	var items []map[string]jsontext.Value
	if crawlreplay.DecodeStrictJSON(raw, &a) != nil || crawlreplay.DecodeStrictJSON(raw, &top) != nil ||
		len(top) != 3 || crawlreplay.DecodeStrictJSON(top["assertions"], &items) != nil || len(items) != len(a.Assertions) {
		return assertionsFile{}, errAssertions
	}
	for i, members := range items {
		as := a.Assertions[i]
		for _, name := range requiredMembers {
			if _, ok := members[name]; !ok {
				return assertionsFile{}, errAssertions
			}
		}
		if !validComparisonNumbers(as, members) {
			return assertionsFile{}, errAssertions
		}
		for name, empty := range map[string]bool{"site": as.Site == "", "cohort": as.Cohort == "", "episode": as.Episode == "",
			"fixture": as.Fixture == "", "budget": as.Budget == 0} {
			if _, ok := members[name]; ok && empty {
				return assertionsFile{}, errAssertions
			}
		}
	}
	if validateAssertions(a) != nil {
		return assertionsFile{}, errAssertions
	}
	return a, nil
}

// Decoding can round a nonzero number to zero, or an out-of-range
// integer back to 2^53. Consult the original decimals at those boundaries.
func validComparisonNumbers(a assertion, members map[string]jsontext.Value) bool {
	for name, v := range map[string]float64{"limit": a.Limit, "allowed_error": a.AllowedError} {
		if v == 0 {
			significand, _, _ := strings.Cut(strings.ToLower(string(members[name])), "e")
			if strings.ContainsAny(significand, "123456789") {
				return false
			}
		}
	}
	if !metrics[a.Metric].integer || math.Abs(a.Limit)+a.AllowedError != maxExact {
		return true
	}
	limit, ok := new(big.Rat).SetString(string(members["limit"]))
	tolerance, valid := new(big.Rat).SetString(string(members["allowed_error"]))
	if !ok || !valid {
		return false
	}
	limit.Abs(limit)
	return limit.Add(limit, tolerance).Cmp(big.NewRat(maxExact, 1)) <= 0
}

func validateAssertions(a assertionsFile) error {
	if a.FormatVersion != assertionsVersion || len(a.WorkloadRevision) != 64 || strings.Trim(a.WorkloadRevision, "0123456789abcdef") != "" ||
		len(a.Assertions) == 0 {
		return errAssertions
	}
	names := map[string]bool{}
	for _, as := range a.Assertions {
		if as.Name == "" || names[as.Name] || checkAssertion(as) != nil {
			return errAssertions
		}
		names[as.Name] = true
	}
	return nil
}

// checkAssertion holds one assertion to its metric: units, statistic,
// selectors, budget and finite arithmetic in its comparison.
func checkAssertion(a assertion) error {
	m, ok := metrics[a.Metric]
	low, high := a.Limit-a.AllowedError, a.Limit+a.AllowedError
	// Subtract the larger magnitude first. Adding the two can round
	// maxExact+1 back to maxExact even for exact inputs.
	x, y := math.Abs(a.Limit), a.AllowedError
	switch {
	case !ok, a.Run < 0, m.family == byReport && a.Run != 0, a.MinSamples < 1, a.Units != m.units, a.Op != "<=" && a.Op != ">=",
		!m.allows(a.Statistic), !finite(a.Limit), !finite(a.AllowedError), a.AllowedError < 0, !finite(low), !finite(high),
		m.soundness && a.AllowedError != 0, m.integer && min(x, y) > maxExact-max(x, y),
		(m.family == byHeadroom) != (a.Budget != 0), a.Budget != 0 && !(a.Budget > 0 && finite(a.Budget)),
		!m.family.narrows(a), !validNames(a):
		return errAssertions
	}
	return nil
}

// allows names the statistics a metric supports: a stored distribution
// keeps only p50, p99 and max; a single value only exists per scope where
// every scope holds at most one sample.
func (m metric) allows(statistic string) bool {
	switch statistic {
	case "p50", "p99", "max":
		return true
	case "min":
		return !m.quantiles
	case "value":
		return !m.quantiles && m.family != bySiteDay
	}
	return false
}

// narrows accepts the selectors of a family, each a valid value.
func (f family) narrows(a assertion) bool {
	keyed := f == byKey || f == bySlot
	return (a.Site == "" || f == byEpisode || f == bySiteDay || keyed) && (a.Key == nil || keyed) &&
		(a.Cohort == "" || keyed && slices.Contains([]string{"cold", "trained", "evicted", "restored"}, a.Cohort)) &&
		(a.Slot == nil || f == bySlot && *a.Slot >= 0 && *a.Slot < 168) && (a.Episode == "" || f == byEpisode) && (a.Fixture == "" || f == byFixture)
}

// validNames checks selector names by the replay's own rules: a site,
// episode and key as truth declares them, a fixture as fixtures name it.
func validNames(a assertion) bool {
	truth := crawlreplay.EpisodeTruth{Episode: cmp.Or(a.Episode, "e"), Label: crawlreplay.LabelAttack,
		Site: cmp.Or(a.Site, "dom-000000.example"), Keys: []crawlreplay.KeyID{{Level: 3}}}
	if a.Key != nil {
		truth.Keys[0] = *a.Key
	}
	fixture := crawlreplay.Fixture{Name: cmp.Or(a.Fixture, "f"), Minutes: 1, PerMinute: 1, Q: 1}
	return crawlreplay.ValidateTruth([]crawlreplay.EpisodeTruth{truth}) == nil && fixture.Validate() == nil
}

// CheckAcceptance returns the failures of a's assertions on r.
func CheckAcceptance(r report, a assertionsFile) []acceptanceFailure {
	return evaluateAcceptance(r, a).Failures
}

// evaluateAcceptance judges every assertion on every scope it expands to,
// in assertion order and then by scope, keeping passes and failures.
func evaluateAcceptance(r report, a assertionsFile) acceptanceResult {
	res := acceptanceResult{WorkloadRevision: a.WorkloadRevision, Checks: []acceptanceCheck{}, Failures: []acceptanceFailure{}}
	switch {
	case validateAssertions(a) != nil:
		res.Failures = append(res.Failures, acceptanceFailure{Reason: reasonFailed, Scope: "assertions"})
		return res
	case a.WorkloadRevision != r.Provenance.ExperimentSHA256:
		res.Failures = append(res.Failures, acceptanceFailure{Reason: reasonMismatch, Scope: "workload"})
		return res
	}
	for _, as := range a.Assertions {
		m := metrics[as.Metric]
		var checks []acceptanceCheck
		for _, sc := range scopes(r, as, m) {
			c := acceptanceCheck{Assertion: as, Scope: sc.scope, Numerator: m.numerator, Denominator: m.denominator, Measured: sc.ev.measured}
			c.Observed, c.Samples, c.Reason = judge(as, sc.ev)
			c.Passed = c.Reason == ""
			checks = append(checks, c)
		}
		slices.SortStableFunc(checks, func(x, y acceptanceCheck) int { return strings.Compare(x.Scope, y.Scope) })
		res.Checks = append(res.Checks, checks...)
	}
	for _, c := range res.Checks {
		if !c.Passed {
			res.Failures = append(res.Failures, acceptanceFailure{Assertion: c.Assertion.Name, Reason: c.Reason, Scope: c.Scope,
				Observed: c.Observed, Limit: c.Assertion.Limit, Samples: c.Samples})
		}
	}
	res.Passed = len(res.Failures) == 0
	return res
}

// judgeWithinLimits continues the replay ledger. Reserve work for visiting,
// judging and sorting each item, and space for its check, failure and sample.
func judgeWithinLimits(r report, a assertionsFile, l crawlreplay.ExperimentLimits) (*acceptanceResult, error) {
	g := r.usage
	g.l = l
	// A mismatched revision produces a single failure without scanning
	// any report item.
	if _, err := g.holdAll([2]int64{int64(len(a.Assertions)), 1}, [2]int64{1, 1}); err != nil {
		return nil, err
	}
	var items int64
	if a.WorkloadRevision == r.Provenance.ExperimentSHA256 {
		for _, as := range a.Assertions {
			var ok bool
			if items, ok = checkedAdd(items, scanItems(r, as)); !ok {
				return nil, errLimits
			}
		}
		if err := g.chargeAll([2]int64{items, 2 + int64(bits.Len64(uint64(items)))}); err != nil {
			return nil, err
		}
		if _, err := g.holdAll([2]int64{items, 3}); err != nil {
			return nil, err
		}
	} else if err := g.charge(int64(len(a.Assertions))); err != nil {
		return nil, err
	}
	res := evaluateAcceptance(r, a)
	return &res, nil
}

// scanItems bounds what one assertion scans and the checks it expands to:
// one for its own scope plus each item of its family. A key report counts
// once, with its listed slots and all 168 slot positions.
func scanItems(r report, a assertion) int64 {
	if a.Run < 0 || a.Run >= len(r.Runs) {
		return 1
	}
	run := &r.Runs[a.Run]
	switch metrics[a.Metric].family {
	case byEpisode:
		return 1 + int64(len(run.Scoring.Episodes))
	case byFixture:
		return 1 + int64(len(run.Fixtures))
	case bySiteDay:
		return 1 + int64(len(r.SiteVolumes)) + int64(len(run.Scoring.SiteDays))
	case byKey, bySlot:
		// Reports always have 168 slots. Bound the scan without first
		// walking the whole grid once per assertion outside the ledger.
		return 1 + int64(len(run.KeyReports))*(1+168+168)
	}
	return 1
}

// evidence is what one scope holds for a metric: raw samples or a stored
// distribution, or a reason it cannot be judged. An inconsistent record
// is failed evidence, never a sample.
type evidence struct {
	samples  []float64
	q        *crawlreplay.Quantiles
	measured *float64
	reason   string
}

type scoped struct {
	scope string
	ev    evidence
}

func one(v float64, ok bool) evidence {
	if !ok {
		return evidence{reason: reasonFailed}
	}
	return evidence{samples: []float64{v}}
}

func exact(n int64) (float64, bool) {
	if n < -maxExact || n > maxExact {
		return 0, false
	}
	return float64(n), true
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func match(filter, value string) bool { return filter == "" || filter == value }

func keyScope(k crawlreplay.KeyID) string {
	return strconv.Itoa(int(k.Level)) + ":" + k.Parent + ":" + k.Key
}

func runScope(run int) string { return "run=" + strconv.Itoa(run) }

// missingScope names the selectors that matched nothing, or the run.
func missingScope(a assertion) string {
	var parts []string
	for _, p := range [][2]string{{"site", a.Site}, {"cohort", a.Cohort}, {"episode", a.Episode}, {"fixture", a.Fixture}} {
		if p[1] != "" {
			parts = append(parts, p[0]+"="+p[1])
		}
	}
	if a.Key != nil {
		parts = append(parts, "key="+keyScope(*a.Key))
	}
	if a.Slot != nil {
		parts = append(parts, "slot="+strconv.Itoa(*a.Slot))
	}
	if len(parts) == 0 {
		return runScope(a.Run)
	}
	return strings.Join(parts, "/")
}

// scopes expands an assertion over the report: every item its selectors
// match, judged alone. Nothing matched is one missing scope.
func scopes(r report, a assertion, m metric) []scoped {
	if m.family == byReport {
		if r.Provenance.Coverage != coverageCertified {
			return []scoped{{runScope(0), evidence{reason: reasonCoverage}}}
		}
		return []scoped{{runScope(0), evidence{samples: []float64{1}}}}
	}
	if a.Run < 0 || a.Run >= len(r.Runs) {
		return []scoped{{runScope(a.Run), evidence{reason: reasonMissing}}}
	}
	run := &r.Runs[a.Run]
	var out []scoped
	switch m.family {
	case byRun:
		return []scoped{{runScope(a.Run), sketchEvidence(a.Metric, run.Sketch)}}
	case byResources, byHeadroom:
		return []scoped{{runScope(a.Run), resourceEvidence(m, a, run.FullBounds)}}
	case byEpisode:
		for _, e := range run.Scoring.Episodes {
			if match(a.Site, e.Site) && match(a.Episode, e.Episode) {
				out = append(out, scoped{"site=" + e.Site + "/episode=" + e.Episode, episodeEvidence(a.Metric, e)})
			}
		}
	case byFixture:
		for _, f := range run.Fixtures {
			if !match(a.Fixture, f.Fixture) {
				continue
			}
			ev := episodeEvidence(a.Metric, f.Episode)
			if strings.Contains(a.Metric, "sketch") {
				ev = sketchEvidence(a.Metric, f.Sketch)
			}
			out = append(out, scoped{"fixture=" + f.Fixture, ev})
		}
	case bySiteDay:
		out = highEvents(r.SiteVolumes, run.Scoring.SiteDays, a.Site)
	case byKey, bySlot:
		for _, k := range run.KeyReports {
			if !match(a.Site, k.Site) || (a.Key != nil && *a.Key != k.Key) || !inCohort(a.Cohort, k) {
				continue
			}
			prefix := "site=" + k.Site + "/key=" + keyScope(k.Key)
			if m.family == byKey {
				out = append(out, scoped{prefix, keyEvidence(a.Metric, k, run.Run.Params.Baseline.MinObs)})
				continue
			}
			from, to := 0, 167
			if a.Slot != nil {
				from, to = *a.Slot, *a.Slot
			}
			for n := from; n <= to; n++ {
				ev := evidence{reason: reasonMissing}
				if n < len(k.Slots) && k.Slots[n].Slot == n {
					ev = slotEvidence(a.Metric, k.Slots[n])
				}
				out = append(out, scoped{prefix + "/slot=" + strconv.Itoa(n), ev})
			}
		}
	}
	if len(out) == 0 {
		return []scoped{{missingScope(a), evidence{reason: reasonMissing}}}
	}
	return out
}

func inCohort(cohort string, k crawlreplay.KeyReport) bool {
	switch cohort {
	case "cold":
		return k.Cold
	case "trained":
		return k.Trained
	case "evicted":
		return k.Evicted
	case "restored":
		return k.Restored
	}
	return cohort == ""
}

// episodeEvidence reads one outcome, whose status and detected flag must
// agree: a detected episode is one sample, a missed one a zero only for
// the detected metric, and an absent or unscored one no sample.
func episodeEvidence(metric string, e crawlreplay.EpisodeResult) evidence {
	isDetected := strings.HasSuffix(metric, "_detected")
	switch {
	case e.Status == crawlreplay.OutcomeDetected && e.Detected:
		switch {
		case isDetected:
			return one(1, true)
		case strings.HasSuffix(metric, "_delay_seconds"):
			return one(exact(e.DelaySeconds))
		}
		return one(min(e.AtDetection.A1, e.AtDetection.A2), true)
	case e.Detected:
	case e.Status == crawlreplay.OutcomeMissed:
		if isDetected {
			return one(0, true)
		}
		return evidence{}
	case e.Status == crawlreplay.OutcomeAbsent, e.Status == crawlreplay.OutcomeUnscored:
		return evidence{}
	}
	return evidence{reason: reasonFailed}
}

func sketchEvidence(metric string, acc *crawlreplay.SketchAccuracy) evidence {
	if acc == nil {
		return evidence{reason: reasonMissing}
	}
	counts := map[string]int64{"exceeded": acc.Exceeded, "lost_decisions": acc.LostDecisions, "lost_findings": acc.LostFindings}
	_, field, _ := strings.Cut(metric, "sketch_")
	return one(exact(counts[field]))
}

// highEvents is one scope per site: one sample per UTC day with scored
// minutes. A matched site without such a day holds no sample.
func highEvents(sites []crawlreplay.SiteVolume, days []crawlreplay.SiteDay, site string) []scoped {
	bySite := map[string]*evidence{}
	// The scorer only creates a day on the first scored tick. Site
	// volumes also include sites with no usable scoring minutes.
	for _, s := range sites {
		if match(site, s.Site) {
			bySite[s.Site] = &evidence{}
		}
	}
	for _, d := range days {
		if !match(site, d.Site) {
			continue
		}
		ev := bySite[d.Site]
		if ev == nil {
			ev = &evidence{}
			bySite[d.Site] = ev
		}
		switch {
		case d.Minutes < 0, d.Minutes > 1440, d.Credited < 0, d.Events < d.Credited:
			ev.reason = reasonFailed
		case d.Minutes > 0:
			ev.samples = append(ev.samples, 1440*float64(d.Events-d.Credited)/float64(d.Minutes))
		}
	}
	out := make([]scoped, 0, len(bySite))
	for s, ev := range bySite {
		out = append(out, scoped{"site=" + s, *ev})
	}
	return out
}

// keyEvidence reads a stored distribution, or counts trusted slots. A
// trusted slot must show what trust requires: enough observations, a
// positive mean and a learned minute.
func keyEvidence(metric string, k crawlreplay.KeyReport, minObs int) evidence {
	switch metric {
	case "top_k_share":
		return evidence{q: &k.TopKShare}
	case "eligible_rate":
		return evidence{q: &k.Rate}
	case "ramp_rate":
		return evidence{q: &k.Ramp}
	case "per_binding_frequency":
		return evidence{q: &k.PeakFrequencies}
	}
	if len(k.Slots) != 168 {
		return evidence{reason: reasonFailed}
	}
	var n int64
	for i, s := range k.Slots {
		switch {
		case s.Slot != i, s.Trusted && (s.Observations < minObs || !(s.Mean > 0) || !finite(s.Mean) || s.AgeMinutes == nil):
			return evidence{reason: reasonFailed}
		case s.Trusted:
			n++
		}
	}
	return one(exact(n))
}

func slotEvidence(metric string, s crawlreplay.SlotState) evidence {
	if metric == "slot_observations" {
		return one(exact(int64(s.Observations)))
	}
	if s.AgeMinutes == nil {
		return evidence{}
	}
	return one(exact(*s.AgeMinutes))
}

// resourceEvidence reads one field of a valid sample; a headroom divides
// its budget by it and keeps the measured value.
func resourceEvidence(m metric, a assertion, s *crawlreplay.ResourceSample) evidence {
	if s == nil || s.Validate() != nil {
		return evidence{reason: reasonResources}
	}
	f := reflect.ValueOf(*s).Field(m.field)
	var v float64
	ok := true
	switch f.Kind() {
	case reflect.Int64:
		v, ok = exact(f.Int())
	case reflect.Uint64:
		v, ok = float64(f.Uint()), f.Uint() <= maxExact
	default:
		v = f.Float()
	}
	if !ok || m.family == byResources {
		return one(v, ok)
	}
	ratio := a.Budget / v
	if !finite(ratio) || ratio == 0 {
		return evidence{measured: &v, reason: reasonFailed}
	}
	return evidence{samples: []float64{ratio}, measured: &v}
}

// judge checks the sample count, then compares the statistic inclusively,
// widened by the allowed error only in the permissive direction.
func judge(a assertion, ev evidence) (*float64, int, string) {
	if ev.reason != "" {
		return nil, 0, ev.reason
	}
	n := len(ev.samples)
	if ev.q != nil {
		n = ev.q.N
	}
	if n <= 0 {
		return nil, 0, reasonZero
	}
	var v float64
	switch {
	case ev.q != nil && a.Statistic == "p50":
		v = ev.q.P50
	case ev.q != nil && a.Statistic == "p99":
		v = ev.q.P99
	case ev.q != nil && a.Statistic == "max":
		v = ev.q.Max
	case ev.q != nil:
		return nil, n, reasonFailed
	case a.Statistic == "value" && n == 1:
		v = ev.samples[0]
	case a.Statistic == "min":
		v = slices.Min(ev.samples)
	case a.Statistic == "max":
		v = slices.Max(ev.samples)
	case a.Statistic == "p50":
		v = crawlreplay.Summarize(ev.samples).P50
	case a.Statistic == "p99":
		v = crawlreplay.Summarize(ev.samples).P99
	default:
		return nil, n, reasonFailed
	}
	m := metrics[a.Metric]
	if !finite(v) || m.integer && math.Abs(v) > maxExact || slices.ContainsFunc(ev.samples, func(s float64) bool { return !finite(s) }) {
		return nil, n, reasonFailed
	}
	if n < a.MinSamples {
		return &v, n, reasonTooFew
	}
	pass := v <= a.Limit+a.AllowedError
	if a.Op == ">=" {
		pass = v >= a.Limit-a.AllowedError
	}
	if !pass || m.soundness && v != 0 {
		return &v, n, reasonFailed
	}
	return &v, n, ""
}
