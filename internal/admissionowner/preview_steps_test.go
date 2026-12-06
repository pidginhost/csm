package admissionowner

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/store"
)

// stepOwner starts a live executing owner whose action log is sink.
func stepOwner(t *testing.T, f *ownerFixture, sink *actionSink, blocks *fakeBlocks, first ExecutionPolicy) *Owner {
	t.Helper()
	r := &policyReader{p: first}
	opts := executeOptions(f, blocks)
	opts.Policy, opts.WriteAudit = r.read, sink.write
	o := f.start(opts)
	turn(t, o)
	return o
}

// previewSteps writes the comparison rows due now and returns every
// observe step the action log holds.
func previewSteps(t *testing.T, o *Owner, sink *actionSink) []actionlog.Record {
	t.Helper()
	if err := o.do(func() error { o.writeComparison(false); return nil }); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var out []actionlog.Record
	for _, r := range sink.recs {
		if r.Count == 0 && r.Result == decisionObserve {
			out = append(out, r)
		}
	}
	return out
}

type endedPreview struct {
	id admission.CandidateID
	c  admission.Candidate
	at time.Time
}

// recordPreviewEndings records each candidate a live preview ends, with
// the ledger time it ended at.
func recordPreviewEndings(t *testing.T, o *Owner) *[]endedPreview {
	t.Helper()
	var ended []endedPreview
	setOwnerHook(t, o, &endDryRunLedger, func(l *store.AdmissionLedger, id admission.CandidateID) (admission.Candidate, bool, error) {
		c, changed, err := l.EndDryRun(id)
		if changed {
			ended = append(ended, endedPreview{id: id, c: c, at: o.now})
		}
		return c, changed, err
	})
	return &ended
}

func respondPreview(t *testing.T, o *Owner, root admission.Evidence, lifetime time.Duration) {
	t.Helper()
	if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, lifetime); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
}

func mintAt(t *testing.T, o *Owner, f *ownerFixture, cursor, addr string) admission.Evidence {
	t.Helper()
	finding := sshFinding(f.host.now(), cursor, alert.High)
	finding.SourceIP = addr
	root, err := o.Mint(finding)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// A live preview of a stamped block writes one observe step per episode
// generation, as an attempt would: its finding, target, lane, expiry and
// flip, named by its candidate. Arrivals of the same root before or after
// the preview write no second step; a new episode writes its own.
func TestLivePreviewWritesOneStepPerEpisode(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	ended := recordPreviewEndings(t, o)
	first := mintAt(t, o, f, "offset=first", "192.0.2.41")
	respondPreview(t, o, first, 7*24*time.Hour)
	respondPreview(t, o, first, 7*24*time.Hour)
	turn(t, o)
	turn(t, o)
	respondPreview(t, o, first, 7*24*time.Hour)
	turn(t, o)
	steps := previewSteps(t, o, sink)
	if len(steps) != 1 || len(*ended) != 1 {
		t.Fatalf("steps = %+v, previews ended = %d, want one each", steps, len(*ended))
	}
	checkStep(t, steps[0], (*ended)[0], first.FindingID(), 7*24*time.Hour, admission.FlipIncident7d)

	f.host.advance(2 * admission.EpisodeQuiet)
	turn(t, o)
	second := mintAt(t, o, f, "offset=second", "192.0.2.41")
	respondPreview(t, o, second, admission.LongLifetime)
	turn(t, o)
	steps = previewSteps(t, o, sink)
	if len(steps) != 2 || len(*ended) != 2 {
		t.Fatalf("steps = %+v, previews ended = %d, want two each", steps, len(*ended))
	}
	if (*ended)[0].c.Key.Episode == (*ended)[1].c.Key.Episode {
		t.Fatal("the second preview did not open a new episode")
	}
	checkStep(t, steps[1], (*ended)[1], second.FindingID(), admission.LongLifetime, admission.FlipLong)
}

func checkStep(t *testing.T, r actionlog.Record, ended endedPreview, finding string, lifetime time.Duration, flip string) {
	t.Helper()
	lane, expires, ok := strings.Cut(r.Reason, " lane, expires ")
	validLane := false
	for l := admission.Lane(1); l.Valid(); l++ {
		validLane = validLane || l.String() == lane
	}
	want := actionlog.Record{
		Timestamp: ended.at, Op: "respond.block_ip", Action: admission.KindBlockIP.String(), Actor: actionlog.Daemon,
		FindingID: finding, ActionID: string(admission.PreviewActionID(ended.id)), ActionVersion: uint64(ended.c.Transitions),
		Target: ended.c.Key.Target.Key(), Reason: r.Reason, Result: decisionObserve, Preview: flip,
	}
	at := r.Timestamp
	r.Timestamp, want.Timestamp = time.Time{}, time.Time{}
	if !ok || !validLane || expires != ended.at.Add(lifetime).UTC().Format(time.RFC3339) || !at.Equal(ended.at) ||
		!reflect.DeepEqual(r, want) || finding == "" || ended.c.Transitions == 0 {
		t.Fatalf("step = %+v, want %+v expiring %s", r, want, ended.at.Add(lifetime).UTC().Format(time.RFC3339))
	}
}

// Only a stamped live preview with a flip writes a step. An executed
// block, an unstamped preview and a stamped one whose lifetime names no
// flip write none, so the gate never matches a legacy block to them.
func TestOnlyFlippedLivePreviewsWriteSteps(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink, blocks := &actionSink{}, newFakeBlocks()
	o := stepOwner(t, f, sink, blocks, validPolicy(1))
	ended := recordPreviewEndings(t, o)
	executed := mintAt(t, o, f, "offset=execute", "192.0.2.42")
	if err := o.Respond(admission.KindBlockIP, targetOf(executed), executed, admission.EntryScan, time.Hour); err != nil {
		t.Fatal(err)
	}
	// Longer than the lease, but no flip names three days.
	respondPreview(t, o, mintAt(t, o, f, "offset=unnamed", "192.0.2.43"), 3*24*time.Hour)
	turn(t, o)
	id := queuedRequest(t, o, p, f.host, "192.0.2.44", "offset=unstamped", nil)
	pick := execPick{pick: admission.Pick{ID: id, Lane: admission.LaneGeneral, Tier: highTier}, c: candidate(t, o, id)}
	if err := o.do(func() error { return o.preview(pick) }); err != nil {
		t.Fatal(err)
	}
	if len(*ended) != 2 {
		t.Fatalf("previews ended = %d, want the unnamed and the unstamped", len(*ended))
	}
	if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || applies[0][0].IP != "192.0.2.42" {
		t.Fatalf("applied = %+v, want the executed block", applies)
	}
	if steps := previewSteps(t, o, sink); len(steps) != 0 {
		t.Fatalf("steps = %+v, want none", steps)
	}
}

// A dry run forecasts a stamped block's lifetime as a prediction and
// writes no step.
func TestDryRunWritesNoPreviewStep(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{}
	o := stepOwner(t, f, sink, newFakeBlocks(), dryPolicy(1))
	root := mintAt(t, o, f, "offset=forecast", "192.0.2.45")
	if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if st := o.status(); st.Owner.DryRun == nil || st.Owner.DryRun.Picks[admission.PredictCapacityAdmit.String()] != 1 {
		t.Fatalf("no forecast: %+v", st.Owner.DryRun)
	}
	if steps := previewSteps(t, o, sink); len(steps) != 0 {
		t.Fatalf("steps = %+v, want none", steps)
	}
}

// A step the full row buffer discards is counted lost, and an executing
// owner's status reports the comparison incomplete.
func TestLostPreviewStepMarksComparisonIncomplete(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{fail: errors.New("action log unavailable")}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	later := f.host.now().Add(time.Hour)
	for range maxUnwrittenRows {
		o.compare.addStep(actionlog.Record{Timestamp: later, Op: "respond.block_ip", Action: "block_ip", Actor: actionlog.Daemon, Result: decisionObserve})
	}
	if st := o.status(); st.Owner.DryRun == nil || st.Owner.DryRun.ComparisonIncomplete {
		t.Fatalf("comparison incomplete before any loss: %+v", st.Owner.DryRun)
	}
	respondPreview(t, o, mintAt(t, o, f, "offset=lost", "192.0.2.46"), 7*24*time.Hour)
	turn(t, o)
	if got := o.compare.droppedRows(); got != 1 {
		t.Fatalf("dropped rows = %d, want the preview step", got)
	}
	if st := o.status(); !st.Owner.Executing || st.Owner.DryRun == nil || !st.Owner.DryRun.ComparisonIncomplete {
		t.Fatalf("status after a lost step: executing %v, dry run %+v", st.Owner.Executing, st.Owner.DryRun)
	}
	sink.mu.Lock()
	sink.fail = nil
	sink.mu.Unlock()
	for _, r := range previewSteps(t, o, sink) {
		if r.Preview != "" {
			t.Fatalf("the discarded step was written: %+v", r)
		}
	}
}
