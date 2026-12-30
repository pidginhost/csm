package admissionowner

import (
	"errors"
	"reflect"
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
	root, err := mintFinding(o, finding)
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
	want := actionlog.Record{
		Timestamp: ended.at.UTC(), Op: "respond.block_ip", Action: admission.KindBlockIP.String(), Actor: actionlog.Daemon,
		FindingID: finding, ActionID: string(admission.PreviewActionID(ended.id)), ActionVersion: uint64(ended.c.Transitions),
		Target: ended.c.Key.Target.Key(), Reason: "general lane, expires " + ended.at.Add(lifetime).UTC().Format(time.RFC3339),
		Result: decisionObserve, Preview: flip,
	}
	r.Timestamp = r.Timestamp.UTC()
	if !reflect.DeepEqual(r, want) || finding == "" || ended.c.Transitions == 0 {
		t.Fatalf("step = %+v, want %+v", r, want)
	}
}

// A stamped live preview without a named flip still records its step.
// An executed block and an unstamped preview contribute none.
func TestOnlyStampedLivePreviewsWriteSteps(t *testing.T) {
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
	unnamed := mintAt(t, o, f, "offset=unnamed", "192.0.2.43")
	respondPreview(t, o, unnamed, 3*24*time.Hour)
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
	steps := previewSteps(t, o, sink)
	if len(steps) != 1 {
		t.Fatalf("steps = %+v, want only the stamped preview", steps)
	}
	checkStep(t, steps[0], (*ended)[0], unnamed.FindingID(), 3*24*time.Hour, "")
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
	respondPreview(t, o, root, 7*24*time.Hour)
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

func TestLivePreviewStepKeepsEpisodeExpiry(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks, sink := newFakeBlocks(), &actionSink{}
	o := stepOwner(t, f, sink, blocks, validPolicy(1))
	mono := heldMono(t, o)
	const addr = "192.0.2.41"
	id := observe(t, o, p, f, addr, "first")
	turn(t, o)
	first := candidate(t, o, id)
	blocks.set(func(b *fakeBlocks) { b.removed[addr] = true })
	later(t, o, f, mono)
	later(t, o, f, mono)
	later(t, o, f, mono)
	root := mintAt(t, o, f, "return", addr)
	respondPreview(t, o, root, 7*24*time.Hour)
	ended := recordPreviewEndings(t, o)
	turn(t, o)
	if len(*ended) != 1 || (*ended)[0].c.Key.Episode != first.Key.Episode || (*ended)[0].c.Key.Generation != 2 {
		t.Fatalf("want one return in the original episode, got %+v", *ended)
	}
	steps := previewSteps(t, o, sink)
	if len(steps) != 1 {
		t.Fatalf("want one preview step, got %+v", steps)
	}
	checkStep(t, steps[0], (*ended)[0], root.FindingID(), first.ExpiresAt.Sub((*ended)[0].at), admission.FlipIncident7d)
}

func TestLivePreviewSummaryKeepsStepHour(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	respondPreview(t, o, mintAt(t, o, f, "late", "192.0.2.42"), 7*24*time.Hour)
	// A funnel running on wall time can close the ledger's current hour.
	hourEnd := f.host.now().UTC().Truncate(time.Hour).Add(time.Hour)
	o.compare.addAt(compareKey{entry: admission.EntryScan, kind: admission.KindBlockIP, decision: decisionQueued}, hourEnd)
	turn(t, o)
	if err := o.do(func() error { o.writeComparison(true); return nil }); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var steps, summaries int
	for _, row := range sink.recs {
		if row.Result != decisionObserve || row.Preview != admission.FlipIncident7d {
			continue
		}
		if row.Count == 0 {
			steps++
			if !row.Timestamp.Equal(f.host.now()) {
				t.Errorf("preview time = %v, want %v", row.Timestamp, f.host.now())
			}
		} else {
			summaries++
			if row.Count != 1 || !row.Timestamp.Equal(hourEnd) {
				t.Errorf("summary = %+v, want one preview at hour end %v", row, hourEnd)
			}
		}
	}
	if steps != 1 || summaries != 1 {
		t.Errorf("got %d steps and %d summaries, want one each", steps, summaries)
	}
}

func TestStoppedOwnerReportsUnacknowledgedPreview(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{fail: actionlog.ErrDurableUnacknowledged}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	respondPreview(t, o, mintAt(t, o, f, "shutdown", "192.0.2.43"), 7*24*time.Hour)
	turn(t, o)
	if steps := previewSteps(t, o, sink); len(steps) != 0 || o.status().Owner.DryRun.ComparisonIncomplete {
		t.Fatal("an unacknowledged step should still be pending before shutdown")
	}
	o.Stop()
	if !o.Status().Owner.DryRun.ComparisonIncomplete {
		t.Fatal("final write failed but the stopped owner reports complete comparison data")
	}
}

func TestPreviewLossAfterRestartWithoutFirewall(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	o := stepOwner(t, f, &actionSink{}, newFakeBlocks(), validPolicy(1))
	root := mintAt(t, o, f, "restart", "192.0.2.44")
	respondPreview(t, o, root, 7*24*time.Hour)
	o.Stop()

	opts := previewOptions(f)
	sink := &actionSink{fail: actionlog.ErrDurableUnacknowledged}
	opts.WriteAudit = sink.write
	restarted := f.start(opts)
	turn(t, restarted)
	rows, _ := restarted.compare.take(f.host.now(), false)
	if len(rows) != 1 || rows[0].Result != decisionObserve || rows[0].Count != 0 || rows[0].FindingID != root.FindingID() || rows[0].Preview != admission.FlipIncident7d {
		t.Fatalf("queued preview after restart = %+v, want one incident_7d step", rows)
	}
	restarted.Stop()
	d := restarted.Status().Owner.DryRun
	if d == nil || d.Active || !d.ComparisonIncomplete {
		t.Fatalf("expected comparison loss on an owner without a firewall, got %+v", d)
	}
}

// A failed read of the episode cap only loses the cap from the step's
// reason: the preview still ends with its step, and the turn still runs
// the blocks it owns.
func TestLivePreviewSurvivesAFailedEpisodeRead(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks, sink := newFakeBlocks(), &actionSink{}
	o := stepOwner(t, f, sink, blocks, validPolicy(1))
	mono := heldMono(t, o)
	const addr = "192.0.2.41"
	id := observe(t, o, p, f, addr, "first")
	turn(t, o)
	first := candidate(t, o, id)
	blocks.set(func(b *fakeBlocks) { b.removed[addr] = true })
	later(t, o, f, mono)
	later(t, o, f, mono)
	later(t, o, f, mono)
	setOwnerHook(t, o, &verifiedEndLedger, func(*store.AdmissionLedger, admission.Candidate) (time.Time, bool, error) {
		return time.Time{}, false, errors.New("damaged episode")
	})
	executed := mintAt(t, o, f, "execute", "192.0.2.47")
	if err := o.Respond(admission.KindBlockIP, targetOf(executed), executed, admission.EntryScan, time.Hour); err != nil {
		t.Fatal(err)
	}
	root := mintAt(t, o, f, "return", addr)
	respondPreview(t, o, root, 7*24*time.Hour)
	ended := recordPreviewEndings(t, o)
	turn(t, o)
	if len(*ended) != 1 || (*ended)[0].c.Key.Episode != first.Key.Episode || (*ended)[0].c.Key.Generation != 2 {
		t.Fatalf("want one return in the original episode, got %+v", *ended)
	}
	applied := false
	_, applies := blocks.calls()
	for _, batch := range applies {
		for _, b := range batch {
			applied = applied || b.IP == "192.0.2.47"
		}
	}
	if !applied {
		t.Fatalf("applied = %+v, want the executed block", applies)
	}
	steps := previewSteps(t, o, sink)
	if len(steps) != 1 {
		t.Fatalf("want one preview step, got %+v", steps)
	}
	checkStep(t, steps[0], (*ended)[0], root.FindingID(), 7*24*time.Hour, admission.FlipIncident7d)
}
