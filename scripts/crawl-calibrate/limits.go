package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"io"
	"math"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

// maxControlBytes caps the experiment and assertions files, independent of
// the limits file.
const maxControlBytes = 1 << 20

// loadLimits reads the limits file once and returns its limits and the
// SHA-256 of its bytes. Any problem with it is a limits refusal.
func loadLimits(path string) (crawlreplay.ExperimentLimits, string, error) {
	raw, err := readControl(path, crawlreplay.MaxLimitsFileBytes)
	if err != nil {
		return crawlreplay.ExperimentLimits{}, "", errLimits
	}
	l, err := crawlreplay.ParseLimits(raw)
	if err != nil {
		return crawlreplay.ExperimentLimits{}, "", errLimits
	}
	sum := sha256.Sum256(raw)
	return l, hex.EncodeToString(sum[:]), nil
}

// readControl reads a small operator file, refusing a nonregular one and
// reading at most one byte past limit, so ParseLimits or the caller can
// tell a file at the cap from a longer one.
func readControl(path string, limit int64) ([]byte, error) {
	f, err := openInput(path)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, limit+1))
	if closeErr := f.Close(); readErr != nil || closeErr != nil {
		return nil, errBundle
	}
	return raw, nil
}

// workloadOf is what the limits check before any bundle is opened.
func workloadOf(x experiment) crawlreplay.Workload {
	w := crawlreplay.Workload{Fixtures: x.Fixtures}
	for _, g := range x.Runs {
		w.Runs = append(w.Runs, g.workload())
	}
	return w
}

func (g gridRun) workload() crawlreplay.WorkloadRun {
	w := crawlreplay.WorkloadRun{Params: g.Params, Sketch: g.Sketch, Detail: g.Detail}
	if f := g.FullBounds; f != nil {
		w.Measurement = &crawlreplay.MeasurementBounds{Inventory: f.Inventory, Minutes: f.Minutes, Retired: f.Retired,
			RetentionMinutes: f.RetentionMinutes, PerKey: f.PerKey, ReadBudget: f.ReadBudget}
	}
	return w
}

// sessions is how many sessions, and scorers, the run keeps: the deciding
// one and, with a sketch, its independent exact partner.
func (g gridRun) sessions() int64 {
	if g.Sketch != nil {
		return 2
	}
	return 1
}

// ledger holds an experiment to its work, entry and event limits before
// the work happens. Work and events only accumulate across bundles and
// runs. Entries are held while what they count lives: retained metadata
// for the whole experiment, transient structures until they are dropped.
type ledger struct {
	l                     crawlreplay.ExperimentLimits
	work, entries, events int64
}

func (g *ledger) charge(units int64) error {
	total, ok := checkedAdd(g.work, units)
	if !ok || total > g.l.MaxWorkUnits {
		return errLimits
	}
	g.work = total
	return nil
}

func (g *ledger) hold(n int64) error {
	total, ok := checkedAdd(g.entries, n)
	if !ok || total > g.l.MaxEntries {
		return errLimits
	}
	g.entries = total
	return nil
}

func (g *ledger) release(n int64) { g.entries -= n }

// event counts n finding events before a scorer appends them.
func (g *ledger) event(n int) error {
	total, ok := checkedAdd(g.events, int64(n))
	if !ok || total > g.l.MaxReportEvents {
		return errLimits
	}
	g.events = total
	return nil
}

// chargeAll charges the products of nonnegative pairs as one reservation.
func (g *ledger) chargeAll(terms ...[2]int64) error {
	n, ok := sumProducts(terms...)
	if !ok {
		return errLimits
	}
	return g.charge(n)
}

// holdAll holds the products of nonnegative pairs and returns what it
// held: nothing when it refuses.
func (g *ledger) holdAll(terms ...[2]int64) (int64, error) {
	n, ok := sumProducts(terms...)
	if !ok {
		return 0, errLimits
	}
	if err := g.hold(n); err != nil {
		return 0, err
	}
	return n, nil
}

// gridError maps a replay error: a limit refusal stays one, anything else
// is a grid the replay cannot run.
func gridError(err error) error {
	if errors.Is(err, crawlreplay.ErrLimits) {
		return errLimits
	}
	return errGrid
}

func checkedAdd(a, b int64) (int64, bool) {
	if b < 0 || a > math.MaxInt64-b {
		return 0, false
	}
	return a + b, true
}

func sumProducts(terms ...[2]int64) (int64, bool) {
	var total int64
	for _, t := range terms {
		a, b := t[0], t[1]
		if a < 0 || b < 0 || (b != 0 && a > math.MaxInt64/b) {
			return 0, false
		}
		var ok bool
		if total, ok = checkedAdd(total, a*b); !ok {
			return 0, false
		}
	}
	return total, true
}

// countElements counts the array elements in a JSON document with a
// streaming token pass, before decoding allocates them.
func countElements(raw []byte, remaining int64, field string, limit int) (int64, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	var n int64
	var limited bool
	for {
		depth := dec.StackDepth()
		kind, index := dec.StackIndex(depth)
		if kind == '[' && dec.PeekKind() != ']' && dec.PeekKind() != 0 {
			if n >= remaining || (depth == 2 && limited && index >= int64(limit)) {
				return 0, errLimits
			}
			n++
		}
		tok, err := dec.ReadToken()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return n, nil
			}
			return 0, err
		}
		if depth == 1 && kind == '{' && index%2 == 0 && tok.Kind() == '"' {
			limited = tok.String() == field
		}
	}
}

type episodeSite struct{ site, episode string }

// reserveControls counts the decoded controls, scorer-owned truth tables
// and per-run results before creating sessions or opening any bundle.
func (c *calibration) reserveControls() error {
	truth := int64(len(c.x.Truth))
	for _, tr := range c.x.Truth {
		truth += int64(len(tr.Keys))
	}
	runs := int64(len(c.x.Runs))
	terms := [][2]int64{{truth, c.sessions}, {int64(len(c.x.Truth)), c.sessions}, {int64(len(c.x.Fixtures)), runs}, {runs, 1}}
	if err := c.ledger.chargeAll(terms...); err != nil {
		return err
	}
	_, err := c.ledger.holdAll(append(terms, [2]int64{c.x.entries, 1})...)
	return err
}

// reserveSite accounts for keys as they arrive, before growing any key
// index. All sessions see the same eligible records and key identities.
func (c *calibration) reserveSite(name string, records, restricted []crawlreplay.Record, cov []crawlreplay.Span) (int64, error) {
	g := c.ledger
	all, rows, covered := int64(len(records)), int64(len(restricted)), minutes(cov)
	if err := g.chargeAll([2]int64{all, 1}, [2]int64{rows, 1}); err != nil {
		return 0, err
	}
	for i := range restricted {
		for _, id := range crawlreplay.SessionKeys(&restricted[i]) {
			k := siteKey{name, id}
			if c.keys[k] {
				continue
			}
			if int64(len(c.keys)) >= g.l.MaxKeys {
				return 0, errLimits
			}
			// Identity, diagnostic first-seen index and run key counts.
			if err := g.hold(2 + int64(len(c.runs))); err != nil {
				return 0, err
			}
			c.keys[k] = true
			c.siteKeys[name]++
		}
	}
	keys := c.siteKeys[name]
	if err := g.chargeAll([2]int64{covered, keys + 1}); err != nil {
		return 0, err
	}
	// Lateness has at most one new bucket per row. The other
	// diagnostics add at most seven samples per minute.
	if _, err := g.holdAll([2]int64{all, 1}, [2]int64{covered, 7}); err != nil {
		return 0, err
	}
	// Each row can add a record and a binding to the diagnostic
	// window, plus minute and aggregate binding and label counts
	// at three levels in each session.
	window, windowErr := g.holdAll([2]int64{rows, 2 + 12*c.sessions})
	if windowErr != nil {
		return 0, windowErr
	}
	c.windows[name] += window
	if c.sessions == 0 {
		return 0, nil
	}

	// Even an ineligible record may establish a fallback onset. Count
	// the distinct episode minutes before Observe retains them.
	type episodeMinute struct {
		episode string
		minute  int64
	}
	seen := map[episodeMinute]bool{}
	for _, r := range records {
		if r.Episode == "" {
			continue
		}
		es := episodeSite{name, r.Episode}
		if !c.onsets[es] {
			if err := g.hold(1 + 2*c.sessions); err != nil {
				return 0, err
			}
			c.onsets[es] = true
		}
		if r.Class == crawlreplay.ClassOther || r.Infra {
			continue
		}
		em := episodeMinute{r.Episode, r.T / 60}
		if !seen[em] {
			if err := g.hold(c.sessions); err != nil {
				return 0, err
			}
			seen[em] = true
		}
	}
	states := int64(len(c.spec.Score) + len(cov))
	for _, st := range c.spec.States {
		if st.Site == "" || st.Site == name {
			states++
		}
	}
	// Each scoring interval or coverage break can begin a scored
	// interval with active keys. Bound those starts and UTC day rows.
	var days, starts int64
	if len(c.spec.Score) > 0 {
		for _, span := range cov {
			days += span.To/1440 - span.From/1440 + 1
		}
		starts = min(covered, int64(len(c.spec.Score)+len(cov)-1))
	}
	perSession, ok := sumProducts([2]int64{states, 1}, [2]int64{days, 2}, [2]int64{starts, keys})
	if !ok {
		return 0, errLimits
	}
	if _, err := g.holdAll([2]int64{perSession, c.sessions}); err != nil {
		return 0, err
	}
	var pending int64
	for _, r := range c.runs {
		run := r.result.Run
		work, err := crawlreplay.SegmentWork(run.workload(), rows, covered, keys)
		if err != nil {
			return 0, errLimits
		}
		if err = g.chargeAll([2]int64{work, 1}, [2]int64{all, run.sessions()}); err != nil {
			return 0, err
		}
		// The deciding session builds each window's binding histogram,
		// another W scans per row at each of its three keys, which the
		// reporter reads and may copy as a peak. It visits every judged
		// key-minute once.
		histograms, fits := sumProducts([2]int64{rows, int64(run.Params.W)})
		if !fits {
			return 0, errLimits
		}
		if err = g.chargeAll([2]int64{histograms, 9}, [2]int64{covered, keys}); err != nil {
			return 0, err
		}
		if r.pairing != nil && len(c.spec.Score) > 0 {
			// Only one run has pending decisions and transitions at once.
			pending = min(covered, minutes(c.spec.Score))
		}
	}
	// Scorers visit known onsets on every tick, including training.
	scans, ok := sumProducts([2]int64{covered, c.sessions})
	if !ok {
		return 0, errLimits
	}
	// Each evaluation and each transition can check every truth key
	// at the site. Onsets without truth still take a lookup.
	comparisons := int64(len(c.onsets))
	for _, tr := range c.x.Truth {
		if tr.Site == name && c.onsets[episodeSite{name, tr.Episode}] {
			comparisons += int64(len(tr.Keys))
		}
	}
	visits, ok := sumProducts([2]int64{scans, keys})
	if !ok {
		return 0, errLimits
	}
	if err := g.chargeAll([2]int64{scans, int64(len(c.onsets))}, [2]int64{visits, comparisons}); err != nil {
		return 0, err
	}
	return g.holdAll([2]int64{pending, 2 * keys}, [2]int64{all, 1})
}

// releaseWindows keeps the actual surviving entries charged across
// bundles until the corresponding windows expire or coverage breaks.
func (c *calibration) releaseWindows(name string) {
	n := c.shapes[name].WindowEntries()
	for _, r := range c.runs {
		n += r.session.WindowEntries(name)
		if r.exact != nil {
			n += r.exact.WindowEntries(name)
		}
	}
	c.ledger.release(c.windows[name] - n)
	c.windows[name] = n
}
