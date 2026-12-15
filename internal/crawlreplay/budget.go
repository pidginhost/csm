package crawlreplay

import (
	"errors"
	"fmt"
	"io"
	"math"
)

// ErrLimits reports an experiment, or an input it reads, past the limits
// the operator set for it.
var ErrLimits = errors.New("crawlreplay: experiment exceeds its limits")

// LimitError names the cap an experiment passed: the JSON field of the
// limit, or "overflow" when checked arithmetic overflowed, and the
// expression that did.
type LimitError struct{ Limit, Expr string }

func (e *LimitError) Error() string {
	return fmt.Sprintf("%v: %s (%s)", ErrLimits, e.Limit, e.Expr)
}

// Is matches ErrLimits.
func (e *LimitError) Is(target error) bool { return target == ErrLimits }

func exceeds(limit, expr string) error { return &LimitError{Limit: limit, Expr: expr} }

func overflow(expr string) error { return &LimitError{Limit: "overflow", Expr: expr} }

// MaxLimitsFileBytes caps the limits file itself.
const MaxLimitsFileBytes = 1 << 16

// ExperimentLimits are the operator's caps on one experiment. Rows and bytes
// alone do not bound the expansion over quiet minutes, keys and runs, so
// each dimension has its own cap. Every field is required and positive.
type ExperimentLimits struct {
	MaxInputBytes      int64 `json:"max_input_bytes"`       // one bundle file, after decompression
	MaxTotalInputBytes int64 `json:"max_total_input_bytes"` // all bundle files, after decompression
	MaxRows            int64 `json:"max_rows"`              // record plus volume rows of one bundle
	MaxSiteRecords     int64 `json:"max_site_records"`      // records of one site in one bundle
	MaxSites           int   `json:"max_sites"`             // distinct sites across bundles
	MaxKeys            int64 `json:"max_keys"`              // distinct site keys per session, L3 and retired included
	MaxCoverageMinutes int64 `json:"max_coverage_minutes"`  // one bundle period
	MaxFixtureRows     int64 `json:"max_fixture_rows"`      // rows one fixture generates
	MaxRuns            int   `json:"max_runs"`
	MaxReportEvents    int64 `json:"max_report_events"` // finding events in one report
	MaxStateBytes      int64 `json:"max_state_bytes"`   // packed state reserved for concurrent sessions
	MaxEntries         int64 `json:"max_entries"`       // metadata entries held at once
	MaxWorkUnits       int64 `json:"max_work_units"`    // replay operations and samples, cumulative
}

type limitField struct {
	name  string
	value int64
}

func (l ExperimentLimits) fields() []limitField {
	return []limitField{
		{"max_input_bytes", l.MaxInputBytes}, {"max_total_input_bytes", l.MaxTotalInputBytes},
		{"max_rows", l.MaxRows}, {"max_site_records", l.MaxSiteRecords}, {"max_sites", int64(l.MaxSites)},
		{"max_keys", l.MaxKeys}, {"max_coverage_minutes", l.MaxCoverageMinutes},
		{"max_fixture_rows", l.MaxFixtureRows}, {"max_runs", int64(l.MaxRuns)},
		{"max_report_events", l.MaxReportEvents}, {"max_state_bytes", l.MaxStateBytes},
		{"max_entries", l.MaxEntries}, {"max_work_units", l.MaxWorkUnits},
	}
}

// Check refuses a limit that is not positive, naming the first in field
// order.
func (l ExperimentLimits) Check() error {
	for _, f := range l.fields() {
		if f.value < 1 {
			return exceeds(f.name, "positive")
		}
	}
	return nil
}

// ParseLimits decodes a limits file in its closed form: every field
// present once as a positive integer, nothing else, no trailing data.
func ParseLimits(raw []byte) (ExperimentLimits, error) {
	if len(raw) > MaxLimitsFileBytes {
		return ExperimentLimits{}, fmt.Errorf("%w: limits file size", ErrLimits)
	}
	var members map[string]any
	var l ExperimentLimits
	if DecodeStrictJSON(raw, &members) != nil || DecodeStrictJSON(raw, &l) != nil {
		return ExperimentLimits{}, fmt.Errorf("%w: limits syntax", ErrLimits)
	}
	if len(members) != len(l.fields()) {
		return ExperimentLimits{}, fmt.Errorf("%w: limits fields", ErrLimits)
	}
	if err := l.Check(); err != nil {
		return ExperimentLimits{}, err
	}
	return l, nil
}

// DetailBounds size the detailed key state a run plans for: S detailed
// sites with K1 L1 and K2 L2 keys each.
type DetailBounds struct {
	S  int `json:"s"`
	K1 int `json:"k1"`
	K2 int `json:"k2"`
}

// WorkloadRun is one parameter set as the limits see it. Measurement,
// when set, adds one synthetic full-bounds measurement of the run.
type WorkloadRun struct {
	Params      Params
	Sketch      *SketchParams
	Detail      *DetailBounds
	Measurement *MeasurementBounds
}

// Workload is everything an experiment replays besides its bundles.
type Workload struct {
	Runs     []WorkloadRun
	Fixtures []Fixture
}

// fixtureKeys are the keys every fixture creates: the site, the shared L2
// parent and the background and attack L1 keys.
const fixtureKeys = 4

// maxSynthBindings is the synthetic binding numbers below the marker bit
// synthBinding sets.
const maxSynthBindings = 1<<48 - 1

// exactKeyBytes is the per-key state of an exact session: the profile and
// the W window totals, without sketch arrays.
func exactKeyBytes(w int) (int64, bool) {
	totals, ok := mulInt64(int64(w), 8)
	if !ok {
		return 0, false
	}
	return checkedSum(profileBytes, totals)
}

// validate checks a run's domain. D+K is checked before it is compared,
// so an overflowing pair is a limit refusal, not a wrapped comparison.
func (r WorkloadRun) validate() error {
	if err := r.Params.Validate(); err != nil {
		return err
	}
	dk, ok := checkedSum(int64(r.Params.D), int64(r.Params.K))
	if !ok {
		return overflow("d+k")
	}
	if s := r.Sketch; s != nil && (s.M <= r.Params.K || int64(s.H) < dk) {
		return ErrParams
	}
	if d := r.Detail; d != nil && (d.S < 1 || d.K1 < 1 || d.K2 < 1) {
		return ErrParams
	}
	if m := r.Measurement; m != nil {
		return m.validate(r)
	}
	return nil
}

// composeWork is one sketch evaluation: W summaries of M counters merged
// into at most W*M+K upper bounds, each updated once per minute, plus the
// union of W*H hashes.
func composeWork(r WorkloadRun) (int64, error) {
	w, k := int64(r.Params.W), int64(r.Params.K)
	wm, ok := mulInt64(w, int64(r.Sketch.M))
	if !ok {
		return 0, overflow("w*m")
	}
	wh, ok := mulInt64(w, int64(r.Sketch.H))
	if !ok {
		return 0, overflow("w*h")
	}
	bounds, ok := checkedSum(wm, k)
	if !ok {
		return 0, overflow("w*m+k")
	}
	passes, ok := checkedSum(w, 2)
	if !ok {
		return 0, overflow("compose")
	}
	scans, ok := mulInt64(bounds, passes)
	if !ok {
		return 0, overflow("compose")
	}
	if scans, ok = checkedSum(scans, wh); !ok {
		return 0, overflow("compose")
	}
	return scans, nil
}

// keyBytes checks a run's sizes and returns the packed state one key holds
// across the run's sessions: the deciding session and, with a sketch, its
// independent exact partner.
func (l ExperimentLimits) keyBytes(r WorkloadRun) (int64, error) {
	if r.Sketch != nil {
		if _, err := composeWork(r); err != nil {
			return 0, err
		}
		// Adjacent bundles can each supply a full site's records to
		// one minute. Each of the K upper bounds may count the window.
		window, ok := mulInt64(int64(r.Params.W), l.MaxSiteRecords)
		if !ok {
			return 0, overflow("window count")
		}
		if _, ok = mulInt64(int64(r.Params.K), window); !ok {
			return 0, overflow("k*window count")
		}
	}
	if d := r.Detail; d != nil {
		perSite, ok := checkedSum(int64(d.K1), int64(d.K2))
		if !ok {
			return 0, overflow("s*(k1+k2)")
		}
		keys, ok := mulInt64(int64(d.S), perSite)
		if !ok {
			return 0, overflow("s*(k1+k2)")
		}
		if d.S > l.MaxSites {
			return 0, exceeds("max_sites", "detail sites")
		}
		// Every detailed site also holds its L3 key.
		if keys, ok = checkedSum(keys, int64(d.S)); !ok {
			return 0, overflow("s*(k1+k2)")
		}
		if keys > l.MaxKeys {
			return 0, exceeds("max_keys", "detail keys")
		}
	}
	return packedKeyBytes(r)
}

// packedKeyBytes is the packed state of one key of run r: its exact
// window totals and profile and, with a sketch, its summaries.
func packedKeyBytes(r WorkloadRun) (int64, error) {
	perKey, ok := exactKeyBytes(r.Params.W)
	if !ok {
		return 0, overflow("state bytes")
	}
	if r.Sketch != nil {
		packed, ok := FootprintChecked(r.Params, *r.Sketch)
		if !ok {
			return 0, overflow("state bytes")
		}
		if perKey, ok = checkedSum(perKey, packed); !ok {
			return 0, overflow("state bytes")
		}
	}
	return perKey, nil
}

// fixtureRows bounds the rows f generates: background over the whole
// fixture, including attack minutes, plus every attack and padding row.
// A ramp only lowers the attack rate, so it stays within Minutes*PerMinute.
func fixtureRows(f Fixture) (int64, error) {
	span, ok := checkedSum(int64(f.Train), int64(f.Minutes))
	if !ok {
		return 0, overflow("fixture end")
	}
	background, ok := mulInt64(span, int64(f.Background))
	if !ok {
		return 0, overflow("fixture rows")
	}
	attack, ok := mulInt64(int64(f.Minutes), int64(f.PerMinute))
	if !ok {
		return 0, overflow("fixture rows")
	}
	padding, ok := mulInt64(int64(f.PaddingSources), int64(f.PaddingPerSource))
	if ok {
		padding, ok = mulInt64(int64(f.Minutes), padding)
	}
	if !ok {
		return 0, overflow("fixture rows")
	}
	rows, ok := checkedSum(background, attack, padding)
	if !ok {
		return 0, overflow("fixture rows")
	}
	return rows, nil
}

// checkFixture checks the generator's times, then its sizes, before
// anything is generated, and returns its rows.
func (l ExperimentLimits) checkFixture(f Fixture) (int64, error) {
	span, ok := checkedSum(int64(f.Train), int64(f.Minutes))
	if !ok {
		return 0, overflow("fixture end")
	}
	end, ok := checkedSum(fixtureFirstMinute, span)
	if !ok {
		return 0, overflow("fixture end")
	}
	end-- // the last generated minute
	seconds, ok := mulInt64(end, 60)
	if ok {
		// The last generated second, then the end of scoring.
		_, ok = checkedSum(seconds, 59)
	}
	if ok {
		_, ok = checkedSum(seconds, 60)
	}
	if !ok {
		return 0, overflow("fixture end")
	}
	if _, ok = mulInt64(int64(f.PerMinute-1), int64(max(0, f.RampMinutes-1))); !ok {
		return 0, overflow("fixture ramp")
	}
	rows, err := fixtureRows(f)
	if err != nil {
		return 0, err
	}
	if rows > l.MaxFixtureRows {
		return 0, exceeds("max_fixture_rows", "fixture rows")
	}
	// The background pool is allocated whatever the request count.
	if int64(f.Pool) > l.MaxEntries {
		return 0, exceeds("max_entries", "fixture pool")
	}
	// Every pool client and at most every other row is a fresh binding.
	if bindings, ok := checkedSum(int64(f.Pool), rows); !ok || bindings > maxSynthBindings {
		return 0, overflow("fixture bindings")
	}
	if fixtureKeys > l.MaxKeys {
		return 0, exceeds("max_keys", "fixture keys")
	}
	return rows, nil
}

// SegmentWork estimates the work units of replaying one site segment
// through run r: rows records over minutes covered minutes and at most keys
// distinct keys, in the deciding session and, with a sketch, in its exact
// partner. Each row is bucketed once and, at each of its at most three
// keys, enters and leaves a window and is rescanned by W residuals. Each
// key-minute sums W expectations and, with a sketch, composes W summaries.
func SegmentWork(r WorkloadRun, rows, minutes, keys int64) (int64, error) {
	w := int64(r.Params.W)
	keyMinutes, ok := mulInt64(minutes, keys)
	if !ok {
		return 0, overflow("work units")
	}
	rowCost, ok := checkedSum(w, 2)
	if ok {
		rowCost, ok = mulInt64(rowCost, 3)
	}
	if ok {
		rowCost, ok = checkedSum(rowCost, 1)
	}
	keyCost, ok2 := checkedSum(w, 1)
	if !ok || !ok2 {
		return 0, overflow("work units")
	}
	exact, ok := sumProducts([2]int64{rows, rowCost}, [2]int64{keyMinutes, keyCost}, [2]int64{minutes, 1})
	if !ok {
		return 0, overflow("work units")
	}
	if r.Sketch == nil {
		return exact, nil
	}
	compose, err := composeWork(r)
	if err != nil {
		return 0, err
	}
	// A replacement scans M counters and inserting a hash shifts up to H entries.
	inserts, ok := sumProducts([2]int64{int64(r.Sketch.M), 3}, [2]int64{int64(r.Sketch.H), 3})
	if !ok {
		return 0, overflow("work units")
	}
	total, ok := sumProducts([2]int64{exact, 2}, [2]int64{rows, inserts}, [2]int64{keyMinutes, compose})
	if !ok {
		return 0, overflow("work units")
	}
	return total, nil
}

// FixtureWork estimates the work units of generating fixture f and
// replaying it through run r.
func FixtureWork(f Fixture, r WorkloadRun) (int64, error) {
	rows, err := fixtureRows(f)
	if err != nil {
		return 0, err
	}
	minutes, ok := checkedSum(int64(f.Train), int64(f.Minutes))
	if !ok {
		return 0, overflow("fixture end")
	}
	replay, err := SegmentWork(r, rows, minutes, fixtureKeys)
	if err != nil {
		return 0, err
	}
	total, ok := checkedSum(rows, replay, int64(f.Pool), int64(f.PaddingSources))
	if !ok {
		return 0, overflow("work units")
	}
	return total, nil
}

// FixtureEntries bounds the temporary entries of a single cold replay.
// Generation holds a pool or padding sources alongside generated rows.
// Replay holds records, buckets, onset minutes, per-key minute and window
// bindings, and (for paired sessions) pending decisions and transitions.
func FixtureEntries(f Fixture, r WorkloadRun) (int64, error) {
	rows, err := fixtureRows(f)
	if err != nil {
		return 0, err
	}
	minutes, ok := checkedSum(int64(f.Train), int64(f.Minutes))
	if !ok {
		return 0, overflow("fixture end")
	}
	if r.Sketch != nil {
		if _, ok = mulInt64(int64(r.Params.K), rows); !ok {
			return 0, overflow("k*fixture rows")
		}
	}
	generation, ok := sumProducts([2]int64{rows, 2}, [2]int64{int64(max(f.Pool, f.PaddingSources)), 1})
	if !ok {
		return 0, overflow("fixture entries")
	}
	sessions, pending := int64(1), int64(0)
	if r.Sketch != nil {
		sessions, pending = 2, 2*fixtureKeys
	}
	replay, ok := sumProducts([2]int64{rows, 3 + 6*sessions}, [2]int64{minutes, pending + fixtureKeys})
	if !ok {
		return 0, overflow("fixture entries")
	}
	return max(generation, replay), nil
}

// Validate refuses a workload whose settings or derived sizes pass the
// limits, before anything is allocated for it. It checks the limits, the
// run count, every run's and fixture's domain (ErrParams, ErrFixture),
// then each run's sizes and measurement, each fixture's times and sizes,
// the packed state all sessions reserve and the measurements' and
// fixtures' total work. Caps and overflow return a *LimitError.
func (l ExperimentLimits) Validate(w Workload) error {
	if err := l.Check(); err != nil {
		return err
	}
	if len(w.Runs) > l.MaxRuns {
		return exceeds("max_runs", "runs")
	}
	for _, r := range w.Runs {
		if err := r.validate(); err != nil {
			return err
		}
	}
	names := map[string]bool{}
	for _, f := range w.Fixtures {
		if err := f.Validate(); err != nil {
			return err
		}
		if names[f.Name] {
			return ErrFixture
		}
		names[f.Name] = true
	}
	// Every run's sessions live through the whole experiment, each with up
	// to max_keys keys; one fixture replay at a time adds its own keys, and
	// one measurement at a time its two sessions and checkpoint copies.
	var state, largest, measured, measureWork int64
	var logBytes, retained, temporary int64
	for _, r := range w.Runs {
		perKey, err := l.keyBytes(r)
		if err != nil {
			return err
		}
		reserved, ok := mulInt64(l.MaxKeys, perKey)
		if ok {
			state, ok = checkedSum(state, reserved)
		}
		if !ok {
			return overflow("state bytes")
		}
		largest = max(largest, perKey)
		if r.Measurement != nil {
			plan, err := l.checkMeasurement(r)
			if err != nil {
				return err
			}
			if plan.read.Bytes > 0 {
				if MeasurementLogBytes > l.MaxInputBytes {
					return exceeds("max_input_bytes", "synthetic log")
				}
				if logBytes, ok = checkedSum(logBytes, plan.read.Bytes); !ok || logBytes > l.MaxTotalInputBytes {
					return exceeds("max_total_input_bytes", "synthetic logs")
				}
				if retained, ok = checkedSum(retained, plan.read.Entries); !ok {
					return overflow("read entries")
				}
			}
			temporary = max(temporary, plan.entries)
			if retained > l.MaxEntries-temporary {
				return exceeds("max_entries", "measurement and read entries")
			}
			measured = max(measured, plan.bytes)
			if measureWork, ok = checkedSum(measureWork, plan.work); !ok {
				return overflow("work units")
			}
		}
	}
	state, ok := checkedSum(state, measured)
	if !ok {
		return overflow("state bytes")
	}
	for _, f := range w.Fixtures {
		if _, err := l.checkFixture(f); err != nil {
			return err
		}
	}
	if len(w.Fixtures) > 0 {
		reserved, ok := mulInt64(fixtureKeys, largest)
		if ok {
			state, ok = checkedSum(state, reserved)
		}
		if !ok {
			return overflow("state bytes")
		}
	}
	if state > l.MaxStateBytes {
		return exceeds("max_state_bytes", "state bytes")
	}
	work := measureWork
	if work > l.MaxWorkUnits {
		return exceeds("max_work_units", "measurements")
	}
	for _, r := range w.Runs {
		for _, f := range w.Fixtures {
			entries, err := FixtureEntries(f, r)
			if err != nil {
				return err
			}
			if entries > l.MaxEntries {
				return exceeds("max_entries", "fixture entries")
			}
			n, err := FixtureWork(f, r)
			if err != nil {
				return err
			}
			var ok bool
			if work, ok = checkedSum(work, n); !ok {
				return overflow("work units")
			}
			if work > l.MaxWorkUnits {
				return exceeds("max_work_units", "fixtures")
			}
		}
	}
	return nil
}

// mulInt64 multiplies two nonnegative values, reporting overflow.
func mulInt64(a, b int64) (int64, bool) {
	if a < 0 || b < 0 {
		return 0, false
	}
	if a == 0 || b == 0 {
		return 0, true
	}
	if a > math.MaxInt64/b {
		return 0, false
	}
	return a * b, true
}

// sumProducts adds the products of nonnegative pairs, reporting overflow.
func sumProducts(terms ...[2]int64) (int64, bool) {
	var total int64
	for _, t := range terms {
		p, ok := mulInt64(t[0], t[1])
		if !ok {
			return 0, false
		}
		if total, ok = checkedSum(total, p); !ok {
			return 0, false
		}
	}
	return total, true
}

// InputBudget counts the bytes read from bundle files, after
// decompression, against the per-file and total caps. Its first refusal is
// sticky: every later read fails with it.
type InputBudget struct {
	l     ExperimentLimits
	total int64
	err   error
}

// NewInputBudget starts an empty budget under valid limits.
func NewInputBudget(l ExperimentLimits) (*InputBudget, error) {
	if err := l.Check(); err != nil {
		return nil, err
	}
	return &InputBudget{l: l}, nil
}

// Err returns the budget's refusal, if any.
func (b *InputBudget) Err() error { return b.err }

// Reader counts one fresh file read through r.
func (b *InputBudget) Reader(r io.Reader) io.Reader { return &budgetReader{b: b, r: r} }

type budgetReader struct {
	b    *InputBudget
	r    io.Reader
	read int64
}

// Read never asks r for more than the remaining allowance. At the cap it
// reads at most one byte to tell a file that ends there from one that
// would pass it.
func (r *budgetReader) Read(p []byte) (int, error) {
	b := r.b
	if b.err != nil {
		return 0, b.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	file, total := b.l.MaxInputBytes-r.read, b.l.MaxTotalInputBytes-b.total
	allow := min(file, total)
	if allow <= 0 {
		var probe [1]byte
		n, err := r.r.Read(probe[:])
		if n == 0 {
			return 0, err
		}
		b.err = exceeds("max_total_input_bytes", "input bytes")
		if file <= total {
			b.err = exceeds("max_input_bytes", "input bytes")
		}
		return 0, b.err
	}
	if int64(len(p)) > allow {
		p = p[:allow:allow]
	}
	n, err := r.r.Read(p)
	r.read += int64(n)
	b.total += int64(n)
	return n, err
}
