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
	return crawlreplay.WorkloadRun{Params: g.Params, Sketch: g.Sketch, Detail: g.Detail}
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
func countElements(raw []byte) (int64, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	var n int64
	for {
		if depth := dec.StackDepth(); depth > 0 {
			if kind, _ := dec.StackIndex(depth); kind == '[' && dec.PeekKind() != ']' && dec.PeekKind() != 0 {
				n++
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			if errors.Is(err, io.EOF) {
				return n, nil
			}
			return 0, err
		}
	}
}
