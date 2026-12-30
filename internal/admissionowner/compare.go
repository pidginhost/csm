package admissionowner

import (
	"sort"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checkpolicy"
)

// Decisions the comparison counts. A preview is the decision a live
// attempt would have been executed on; a dry run is a forecast ending,
// counted with its prediction.
const (
	decisionRefused   = "refused"
	decisionQueued    = "queued"
	decisionCoalesced = "coalesced"
	decisionObserve   = "observe"
	decisionDryRun    = "dry_run"
)

// maxUnwrittenRows bounds history while the action log cannot be written.
const maxUnwrittenRows = 4096

type compareKey struct {
	entry      admission.Entry
	check      string
	kind       admission.Kind
	decision   string
	reason     admission.Reason
	cause      admission.Cause
	prediction admission.Prediction
	// preview is the flip a stamped preview counts under.
	preview string
}

// Funnels count without waiting on the owner. The fixed check vocabulary
// keeps malformed findings and absent derived roots from growing the map.
type comparison struct {
	mu        sync.Mutex
	start     time.Time
	counts    map[compareKey]uint64
	next      uint64
	unwritten []comparisonRow
	// dropped counts rows discarded unwritten, including at shutdown.
	dropped uint64
	// discardedThrough keeps late rows from restoring partial hours after
	// retention discarded them, even when acknowledgement makes room.
	discardedThrough time.Time
	// epoch is the ingress generation of this run, stamped on every row
	// written; zero until the ingress begins.
	epoch uint64
}

type comparisonRow struct {
	actionlog.Record
	sequence uint64
}

// registeredCheck is name when it is a registered check and "unknown"
// otherwise, so no free text reaches a summary or an example.
func registeredCheck(name string) string {
	if _, registered := checkpolicy.LookupCheck(name); !registered {
		return "unknown"
	}
	return name
}

func (c *comparison) add(k compareKey) { c.addAt(k, deliveryNow()) }

func (c *comparison) addAt(k compareKey, now time.Time) { c.addCountAt(k, 1, now) }

func (c *comparison) addCountAt(k compareKey, n uint64, now time.Time) {
	if n == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addCountLocked(k, n, now)
}

// addLedgerDecisionAt counts the decision in the ledger hour it belongs to.
// A funnel may have already opened a newer hour on wall time.
func (c *comparison) addLedgerDecisionAt(k compareKey, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hour := at.UTC().Truncate(time.Hour)
	if c.start.IsZero() || !hour.Before(c.start) {
		c.addCountLocked(k, 1, at)
		return
	}
	k.check = registeredCheck(k.check)
	c.next++
	c.unwritten = append(c.unwritten, comparisonRow{Record: k.row(hour.Add(time.Hour), 1), sequence: c.next})
	c.retain()
}

// addCountLocked requires mu.
func (c *comparison) addCountLocked(k compareKey, n uint64, now time.Time) {
	k.check = registeredCheck(k.check)
	hour := now.UTC().Truncate(time.Hour)
	if c.start.IsZero() {
		c.start = hour
	} else if hour.After(c.start) {
		c.closeHour()
		c.start = hour
	}
	if c.counts == nil {
		c.counts = map[compareKey]uint64{}
	}
	c.counts[k] += n
}

// begin advances the hour floor after a committed admission clock reading,
// including readings made by a startup that later fails.
func (c *comparison) begin(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.start.IsZero() {
		c.start = now.UTC().Truncate(time.Hour)
	} else if hour := now.UTC().Truncate(time.Hour); hour.After(c.start) {
		c.closeHour()
		c.start = hour
	}
}

// closeHour requires mu.
func (c *comparison) closeHour() {
	end := c.start.Add(time.Hour)
	for k, n := range c.counts {
		c.next++
		c.unwritten = append(c.unwritten, comparisonRow{Record: k.row(end, n), sequence: c.next})
	}
	c.counts = nil
	c.retain()
}

// row is the summary record of n decisions of k in the hour ending at end.
func (k compareKey) row(end time.Time, n uint64) actionlog.Record {
	r := actionlog.Record{
		Timestamp: end, Op: "respond.block_ip", Action: k.kind.String(), Actor: actionlog.Daemon,
		ActorDetail: k.entry.String(), Reason: k.check, Result: actionlog.Result(k.decision), Count: n,
	}
	if k.reason != 0 {
		r.Error = k.reason.String()
	}
	if k.cause != 0 {
		r.Cause = k.cause.String()
	}
	if k.prediction != 0 {
		r.Prediction = k.prediction.String()
	}
	r.Preview = k.preview
	return r
}

// retain requires mu. It sorts before trimming, so a backdated row can never
// evict newer evidence merely by append order.
func (c *comparison) retain() {
	sort.SliceStable(c.unwritten, func(i, j int) bool { return c.unwritten[i].Timestamp.Before(c.unwritten[j].Timestamp) })
	if extra := len(c.unwritten) - maxUnwrittenRows; extra > 0 {
		if through := c.unwritten[extra-1].Timestamp; through.After(c.discardedThrough) {
			c.discardedThrough = through
		}
	}
	cut := 0
	for cut < len(c.unwritten) && !c.unwritten[cut].Timestamp.After(c.discardedThrough) {
		cut++
	}
	if cut > 0 {
		copy(c.unwritten, c.unwritten[cut:])
		c.unwritten = c.unwritten[:len(c.unwritten)-cut]
		saturatingAdd(&c.dropped, uint64(cut))
	}
}

// addStep keeps one live preview step to write with the summaries.
func (c *comparison) addStep(r actionlog.Record) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	c.unwritten = append(c.unwritten, comparisonRow{Record: r, sequence: c.next})
	c.retain()
}

// setEpoch names the run the rows written from now on belong to.
func (c *comparison) setEpoch(epoch uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epoch = epoch
}

// droppedRows is how many rows retention discarded unwritten.
func (c *comparison) droppedRows() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dropped
}

// No tick can retry rows left unacknowledged by the final write.
func (c *comparison) discardUnwritten() {
	c.mu.Lock()
	defer c.mu.Unlock()
	saturatingAdd(&c.dropped, uint64(len(c.unwritten)))
	c.unwritten = nil
}

// take returns the rows still to write and the sequence they end at: those
// of earlier failed writes and, once its hour has ended by now, or at once
// when final is set, the current hour's, stamped with that hour's end.
func (c *comparison) take(now time.Time, final bool) ([]actionlog.Record, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.start.IsZero() && (final || !now.Before(c.start.Add(time.Hour))) {
		c.closeHour()
		if hour := now.UTC().Truncate(time.Hour); hour.After(c.start) {
			c.start = hour
		}
	}
	rows := make([]actionlog.Record, len(c.unwritten))
	for i, r := range c.unwritten {
		rows[i] = r.Record
		// Only a summary names its run; a step names its candidate.
		if rows[i].Count != 0 {
			rows[i].Epoch = c.epoch
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Timestamp.Before(rows[j].Timestamp) })
	return rows, c.next
}

// A writer acknowledges the immutable batch it took. Funnels can close
// newer hours while that write blocks, and retention can retire old rows.
func (c *comparison) written(through uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := c.unwritten[:0]
	for _, r := range c.unwritten {
		if r.sequence > through {
			kept = append(kept, r)
		}
	}
	c.unwritten = kept
}
