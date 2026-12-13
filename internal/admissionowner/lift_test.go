package admissionowner

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

func (f *fakeBlocks) liftCalls() [][]firewall.BlockAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]firewall.BlockAction(nil), f.lifts...)
}

func (f *fakeBlocks) liftReasonsOf() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.liftReasons...)
}

func liftTarget(t *testing.T, addr string) admission.Target {
	t.Helper()
	target, err := admission.CanonicalAddress(addr, admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func centralSubmission(t *testing.T, p *admission.Producer, target admission.Target, cursor string, at time.Time) admission.Submission {
	t.Helper()
	e, err := p.Mint(admission.EvidenceInput{
		Check: "ssh_brute", Attribution: admission.AttributionPeer, FindingID: "0123456789abcdef", Severity: admission.SeverityHigh,
		Observation: admission.ObservationRef{Stream: "log:sshd_log", Cursor: cursor, Version: 1},
		ObservedAt:  at, Parser: admission.ParserRef{Name: "sshd", Version: 1}, Target: target,
	})
	if err != nil {
		t.Fatal(err)
	}
	return admission.Submission{Kind: admission.KindBlockIP, Target: target, Evidence: e, Via: admission.EntryCentral}
}

// centralBlock has central intelligence alone ask the owner to block addr
// and runs the turn that verifies it; it returns the firewall row.
func centralBlock(t *testing.T, o *Owner, p *admission.Producer, f *ownerFixture, addr string) firewall.BlockAction {
	t.Helper()
	target := liftTarget(t, addr)
	err := o.ingress.Submit(centralSubmission(t, p, target, cursorFor(addr), f.host.now()))
	if err != nil {
		t.Fatal(err)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	var row firewall.BlockAction
	if err = o.do(func() error {
		held, readErr := o.ledger.HeldEffects(10)
		for _, h := range held {
			if h.Target == target {
				row = firewall.BlockAction{Action: string(h.Action), IP: addr}
			}
		}
		return readErr
	}); err != nil || row.Action == "" {
		t.Fatalf("no verified central block of %s: %v", addr, err)
	}
	return row
}

// A lift frees the block's slot in the ledger and removes its firewall
// row at once; nothing is left to lift a second time.
func TestOwnerLiftsACentralOnlyBlock(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	row := centralBlock(t, o, p, f, "192.0.2.81")
	if st := ledgerStatus(t, o); st.Effects.General != 1 {
		t.Fatalf("effects before the lift = %+v", st.Effects)
	}
	if ok, err := o.LiftCentral(liftTarget(t, "192.0.2.81")); err != nil || !ok {
		t.Fatalf("lift = %v %v", ok, err)
	}
	if lifts := blocks.liftCalls(); len(lifts) != 1 || !reflect.DeepEqual(lifts[0], []firewall.BlockAction{row}) {
		t.Fatalf("firewall lifts = %+v, want one of %+v", lifts, row)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 0 || st.Effects.Error != "" {
		t.Fatalf("effects after the lift = %+v, want the slot free", st.Effects)
	}
	if ok, err := o.LiftCentral(liftTarget(t, "192.0.2.81")); err != nil || ok {
		t.Fatalf("second lift = %v %v, want nothing to lift", ok, err)
	}
	turn(t, o)
	if lifts := blocks.liftCalls(); len(lifts) != 1 {
		t.Fatalf("firewall lifts = %+v, want the row lifted once", lifts)
	}
}

// Local work waiting to block the address may claim the central block,
// so the owner keeps it.
func TestOwnerKeepsABlockWhileALocalRequestWaits(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	centralBlock(t, o, p, f, "192.0.2.82")
	submitObservation(t, o, p, "192.0.2.82", "offset=2", f.host.now())
	if ok, err := o.LiftCentral(liftTarget(t, "192.0.2.82")); err != nil || ok {
		t.Fatalf("lift = %v %v, want the block kept", ok, err)
	}
	if lifts := blocks.liftCalls(); len(lifts) != 0 {
		t.Fatalf("firewall lifts = %+v, want none", lifts)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 1 {
		t.Fatalf("effects = %+v, want the block counted", st.Effects)
	}
}

// A firewall lift that fails or finds the row standing stays queued and
// is retried, backing off after repeated misses; the status names the
// fault until a lift clears the row.
func TestOwnerRetriesAFailedLift(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	row := centralBlock(t, o, p, f, "192.0.2.83")
	blocks.set(func(b *fakeBlocks) { b.liftErr = errors.New("lift unavailable") })
	if ok, err := o.LiftCentral(liftTarget(t, "192.0.2.83")); err != nil || !ok {
		t.Fatalf("lift = %v %v, want the ledger lift to stand", ok, err)
	}
	if st := o.Status(); st.Owner.RetirementError == "" {
		t.Fatalf("status = %+v, want the failed lift named", st.Owner)
	}
	turn(t, o)
	blocks.set(func(b *fakeBlocks) { b.liftErr, b.liftHeld = nil, map[string]bool{"192.0.2.83": true} })
	turn(t, o)
	if lifts := blocks.liftCalls(); len(lifts) != 3 {
		t.Fatalf("firewall lifts = %d, want each turn to retry", len(lifts))
	}
	turn(t, o)
	if lifts := blocks.liftCalls(); len(lifts) != 3 {
		t.Fatalf("firewall lifts = %d, want a wait after repeated misses", len(lifts))
	}
	blocks.set(func(b *fakeBlocks) { b.liftHeld = nil })
	mono.advance(maxProbeWait)
	turn(t, o)
	mono.advance(maxProbeWait)
	turn(t, o)
	lifts := blocks.liftCalls()
	if len(lifts) != 4 || !reflect.DeepEqual(lifts[3], []firewall.BlockAction{row}) {
		t.Fatalf("firewall lifts = %+v, want one more of %+v", lifts, row)
	}
	if st := o.Status(); st.Owner.RetirementError != "" {
		t.Fatalf("status = %+v, want the fault cleared", st.Owner)
	}
}

// A row the firewall still holds when the process stops is lifted at the
// next start: a startup that could not read the ledger restores it.
func TestOwnerRequeuesLiftedRowsAtStart(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	row := centralBlock(t, o, p, f, "192.0.2.84")
	blocks.set(func(b *fakeBlocks) { b.liftErr = errors.New("lift unavailable") })
	if ok, err := o.LiftCentral(liftTarget(t, "192.0.2.84")); err != nil || !ok {
		t.Fatalf("lift = %v %v", ok, err)
	}
	o.Stop()
	read := readLiftedBlocks
	fault := errors.New("lift list unavailable")
	readLiftedBlocks = func(*store.AdmissionLedger) ([]store.HeldEffect, error) { return nil, fault }
	t.Cleanup(func() { readLiftedBlocks = read })
	next := newFakeBlocks()
	o = f.start(executeOptions(f, next))
	if !errors.Is(o.startErr, fault) || o.ingress.Health().Admitting {
		t.Errorf("startup error = %v, admitting = %v", o.startErr, o.ingress.Health().Admitting)
	}
	if err := o.do(func() error {
		readLiftedBlocks = read
		o.startErr = o.start()
		return o.startErr
	}); err != nil {
		t.Fatal(err)
	}
	// The retried generation must accept and drain real work.
	observe(t, o, p, f, "192.0.2.86", "offset=1")
	for range 2 {
		turn(t, o)
	}
	if lifts := next.liftCalls(); len(lifts) != 1 || !slices.Equal(lifts[0], []firewall.BlockAction{row}) {
		t.Fatalf("firewall lifts after the retry = %+v, want %+v once", lifts, row)
	}
	o.Stop()
	o = f.start(executeOptions(f, next))
	turn(t, o)
	if lifts := next.liftCalls(); len(lifts) != 2 || !slices.Equal(lifts[1], []firewall.BlockAction{row}) {
		t.Fatalf("firewall lifts after a successful cleanup and restart = %+v", lifts)
	}
}

// An owner that has not started, cannot retire blocks or has stopped
// cannot judge a lift: the caller asks again later.
func TestOwnerLiftUnavailableBeforeStart(t *testing.T) {
	target := liftTarget(t, "192.0.2.85")
	f := newOwnerFixture(t)
	f.host.set(func(h *fakeHost) { h.clockErr = errors.New("clock unavailable") })
	o := f.start(executeOptions(f, newFakeBlocks()))
	if ok, err := o.LiftCentral(target); ok || !errors.Is(err, ErrLiftUnavailable) {
		t.Fatalf("lift before start = %v %v", ok, err)
	}
	g := newOwnerFixture(t)
	preview := g.start(previewOptions(g))
	if ok, err := preview.LiftCentral(target); ok || !errors.Is(err, ErrLiftUnavailable) {
		t.Fatalf("lift without an engine = %v %v", ok, err)
	}
	preview.Stop()
	if ok, err := preview.LiftCentral(target); ok || !errors.Is(err, ErrLiftUnavailable) {
		t.Fatalf("lift after stop = %v %v", ok, err)
	}
}

type repairLiftBlocks struct{ *fakeBlocks }

func (b repairLiftBlocks) MarkBlockActionsUnverified(ids []string) (int, error) {
	n, err := b.fakeBlocks.MarkBlockActionsUnverified(ids)
	if err == nil && len(ids) == 0 {
		b.set(func(f *fakeBlocks) { f.liftErr = nil })
	}
	return n, err
}

func TestLiftRepairsStateAfterProbeWait(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, policies, mono := policyOwner(t, f, blocks, validPolicy(1))
	row := centralBlock(t, o, p, f, "192.0.2.87")
	setOwnerHook(t, o, &o.opts.Blocks, func() BlockEngine { return repairLiftBlocks{blocks} })
	blocks.set(func(b *fakeBlocks) { b.liftErr = firewall.ErrBlockBatchState })
	if ok, err := o.LiftCentral(liftTarget(t, row.IP)); !ok || err != nil {
		t.Fatalf("lift = %v %v", ok, err)
	}
	policies.publish(dryPolicy(2))
	mono.advance(firstProbeWait - time.Nanosecond)
	turn(t, o)
	if len(blocks.liftCalls()) != 1 || blocks.probes() != 0 {
		t.Fatal("repair ran before the probe deadline")
	}
	mono.advance(time.Nanosecond)
	turn(t, o)
	if blocks.probes() != 1 || len(blocks.liftCalls()) != 2 || o.Status().Owner.RetirementError != "" {
		t.Fatalf("repairs = %d, lifts = %v, fault = %q", blocks.probes(), blocks.liftCalls(), o.Status().Owner.RetirementError)
	}
}

func TestLiftObservesPolicyBeforeRemovingRow(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, policies, _ := policyOwner(t, f, blocks, validPolicy(1))
	row := centralBlock(t, o, p, f, "192.0.2.88")
	bad := validPolicy(2)
	bad.Observe = true
	policies.publish(bad)
	if ok, err := o.LiftCentral(liftTarget(t, row.IP)); ok || !errors.Is(err, ErrLiftUnavailable) || len(blocks.liftCalls()) != 0 {
		t.Fatalf("lift under refused policy = %v %v, calls %v", ok, err, blocks.liftCalls())
	}
}

type liftTestEngine struct {
	BlockEngine
	lift func([]firewall.BlockAction) ([]bool, error)
}

func (e liftTestEngine) LiftBlockActions(batch []firewall.BlockAction, _ string) ([]bool, error) {
	return e.lift(batch)
}

func TestLiftPendingRowDoesNotAnswerLocalGeneration(t *testing.T) {
	for _, dry := range []bool{false, true} {
		t.Run(map[bool]string{false: "live", true: "dry"}[dry], func(t *testing.T) {
			p := blockMetricsRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			o, policies, mono := policyOwner(t, f, blocks, validPolicy(1))
			const ip = "192.0.2.89"
			row := centralBlock(t, o, p, f, ip)
			_, applied := blocks.calls()
			blocks.set(func(b *fakeBlocks) {
				b.liftErr = errors.New("lift write failed")
				b.refuse[ip] = firewall.BlockRefusedExisting
				b.existing[ip] = firewall.ExistingBlock{ID: row.Action, ExpiresAt: applied[0][0].ExpiresAt}
			})
			// Submit off the owner goroutine after its ledger write and before
			// its first firewall reply. The next drain sees a new generation.
			submitted := make(chan error, 1)
			submitLocal := sync.OnceFunc(func() {
				go func() { submitted <- submitObservationError(o, p, ip, "offset=2", f.host.now()) }()
				if err := <-submitted; err != nil {
					t.Errorf("concurrent submission: %v", err)
				}
			})
			engine := liftTestEngine{blocks, func(batch []firewall.BlockAction) ([]bool, error) {
				submitLocal()
				return blocks.LiftBlockActions(batch, "")
			}}
			setOwnerHook(t, o, &o.opts.Blocks, func() BlockEngine { return engine })
			if ok, err := o.LiftCentral(liftTarget(t, ip)); !ok || err != nil {
				t.Fatalf("lift = %v %v", ok, err)
			}
			if err := o.do(o.drain); err != nil {
				t.Fatal(err)
			}
			queued := queuedCandidates(t, o)
			if len(queued) != 1 {
				t.Fatalf("local arrival queued %d candidates, want one", len(queued))
			}
			id, err := queued[0].ID()
			if err != nil {
				t.Fatal(err)
			}
			if dry {
				policies.publish(dryPolicy(2))
			}
			mono.advance(batchEvery)
			turn(t, o)
			if c := candidate(t, o, id); c.Key.Generation != 2 || c.State != admission.StateQueued || c.Reason != admission.ReasonPendingRecovery {
				t.Fatalf("local generation = %d, state = %s, reason = %s", c.Key.Generation, c.State, c.Reason)
			}
			blocks.set(func(b *fakeBlocks) {
				b.liftErr = nil
				delete(b.refuse, ip)
			})
			policies.publish(validPolicy(3))
			mono.advance(batchEvery)
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateVerified {
				t.Fatalf("local generation after cleanup = %s", c.State)
			}
		})
	}
}

func TestLiftWakeRespectsRetirementPolicy(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, policies, mono := policyOwner(t, f, blocks, validPolicy(1))
	row := centralBlock(t, o, p, f, "192.0.2.90")
	blocks.set(func(b *fakeBlocks) { b.liftErr = errors.New("lift unavailable") })
	if ok, err := o.LiftCentral(liftTarget(t, row.IP)); !ok || err != nil {
		t.Fatalf("lift = %v %v", ok, err)
	}
	mono.advance(batchEvery)
	bad := validPolicy(2)
	bad.Observe = true
	policies.publish(bad)
	if err := o.do(func() error {
		o.schedule()
		if !o.wakeAt.IsZero() && !o.wakeAt.After(mono.read()) {
			t.Errorf("disabled retirement left a due wake at %v", o.wakeAt)
		}
		return o.scheduleErr
	}); err != nil {
		t.Fatal(err)
	}
	if len(blocks.liftCalls()) != 1 {
		t.Fatal("retried under a refused policy")
	}
	blocks.set(func(b *fakeBlocks) { b.liftErr = nil })
	policies.publish(validPolicy(3))
	if err := o.do(func() error { o.schedule(); return o.scheduleErr }); err != nil {
		t.Fatal(err)
	}
	if len(blocks.liftCalls()) != 2 || o.Status().Owner.RetirementError != "" {
		t.Fatal("policy recovery did not retire the waiting row")
	}
}

func TestLiftUsesWithdrawalTimeForCentralReadmission(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	o := f.start(executeOptions(f, newFakeBlocks()))
	const ip = "192.0.2.91"
	centralBlock(t, o, p, f, ip)
	target := liftTarget(t, ip)
	f.host.advance(time.Second)
	earlier := centralSubmission(t, p, target, "offset=2", f.host.now())
	f.host.advance(time.Second)
	if ok, err := o.LiftCentral(target); !ok || err != nil {
		t.Fatalf("lift = %v %v", ok, err)
	}
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	if err := o.ingress.Submit(earlier); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	if got := queuedCandidates(t, o); len(got) != 0 {
		t.Fatalf("a pre-withdrawal central observation queued generation %d", got[0].Key.Generation)
	}
}

func TestLiftPropagatesClockFailure(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	row := centralBlock(t, o, p, f, "192.0.2.92")
	fault := errors.New("unavailable clock")
	f.host.set(func(h *fakeHost) { h.clockErr = fault })
	if ok, err := o.LiftCentral(liftTarget(t, row.IP)); ok || !errors.Is(err, fault) || !errors.Is(err, ErrLiftUnavailable) {
		t.Fatalf("lift with unreadable clock = %v %v", ok, err)
	}
	if len(blocks.liftCalls()) != 0 {
		t.Fatal("clock failure removed a firewall row")
	}
}

func TestLiftShortBatchRetriesEveryRow(t *testing.T) {
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	rows := make([]firewall.BlockAction, firewall.MaxBlockBatchMembers+1)
	for i := range rows {
		rows[i] = firewall.BlockAction{IP: fmt.Sprintf("192.0.2.%d", i+1), Action: fmt.Sprintf("act_%032x", i+1)}
	}
	short := true
	engine := liftTestEngine{blocks, func(batch []firewall.BlockAction) ([]bool, error) {
		gone, err := blocks.LiftBlockActions(batch, "")
		if short {
			short = false
			return gone[:len(gone)-1], err
		}
		return gone, err
	}}
	setOwnerHook(t, o, &o.opts.Blocks, func() BlockEngine { return engine })
	if err := o.do(func() error {
		o.lifted = slices.Clone(rows)
		o.retireLifted()
		if o.liftedErr == nil || len(o.lifted) != len(rows) {
			t.Errorf("short batch retained %d rows, error %v", len(o.lifted), o.liftedErr)
		}
		o.retireLifted()
		o.retireLifted()
		return o.liftedErr
	}); err != nil {
		t.Fatal(err)
	}
	n := firewall.MaxBlockBatchMembers
	second := append([]firewall.BlockAction{rows[n]}, rows[:n-1]...)
	want := [][]firewall.BlockAction{rows[:n], second, rows[n-1 : n]}
	if got := blocks.liftCalls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("lift batches = %v, want %v", got, want)
	}
}

func TestLiftWaitsForOutstandingApplyOutcome(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	target := liftTarget(t, "192.0.2.93")
	if err := o.ingress.Submit(centralSubmission(t, p, target, "offset=1", f.host.now())); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	finish := finishLedger
	fault := errors.New("outcome write unavailable")
	setOwnerHook(t, o, &finishLedger, func(*store.AdmissionLedger, admission.ActionID, admission.Disposition, time.Duration) (admission.Candidate, admission.AttemptRecord, error) {
		return admission.Candidate{}, admission.AttemptRecord{}, fault
	})
	if err := o.do(o.turn); !errors.Is(err, fault) {
		t.Fatalf("apply outcome = %v", err)
	}
	if ok, err := o.LiftCentral(target); ok || !errors.Is(err, fault) {
		t.Errorf("lift during uncommitted apply = %v %v", ok, err)
	}
	setOwnerHook(t, o, &finishLedger, finish)
	if ok, err := o.LiftCentral(target); !ok || err != nil {
		t.Fatalf("lift after outcome recovery = %v %v", ok, err)
	}
	_, applies := blocks.calls()
	if len(applies) != 1 || len(blocks.liftCalls()) != 1 {
		t.Fatalf("apply calls = %d, lift calls = %d", len(applies), len(blocks.liftCalls()))
	}
}

// A central lift frees its slot at once, but a short firewall lift leaves
// its element standing. A ledger slot whose element an operator removed
// must not account for it, live or in a forecast.
func TestPendingLiftOccupiesItsOwnSlot(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := rangeEngine()
	blocks.limit = 10
	policies := &policyReader{p: validPolicy(1)}
	opts := executeOptions(f, blocks)
	opts.Policy = policies.read
	opts.Blocks = func() BlockEngine { return replacementSnapshot{blocks} }
	o := f.start(opts)
	mono := heldMono(t, o)
	centralBlock(t, o, p, f, "192.0.2.81")
	mono.advance(batchEvery)
	centralBlock(t, o, p, f, "192.0.2.82")
	blocks.set(func(b *fakeBlocks) {
		b.admitted, b.temp = 1, 1
		b.liftHeld = map[string]bool{"192.0.2.81": true}
	})
	if ok, err := o.LiftCentral(liftTarget(t, "192.0.2.81")); err != nil || !ok {
		t.Fatalf("lift = %v %v", ok, err)
	}
	if set, _ := ownerSet(t, o); set == nil || set.General.Used != 1 || set.Unclaimed != 1 || set.DrainSeconds != -1 {
		t.Errorf("before the next scheduling turn = %+v, want the pending lift counted once", set)
	}
	submitObservation(t, o, p, "192.0.2.10", "offset=1", f.host.now())
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if lifts := blocks.liftCalls(); len(lifts) == 0 {
		t.Fatal("no firewall lift attempted")
	}
	if set, _ := ownerSet(t, o); set == nil || set.General.Used != 1 || set.Unclaimed != 1 || set.DrainSeconds != -1 {
		t.Fatalf("live set = %+v, want the pending lift beside the other block's slot", set)
	}
	policies.publish(dryPolicy(2))
	turn(t, o)
	if occ := dryRunState(t, o).Occupancy; occ == nil || occ.Unclaimed != 1 || occ.Actual != 1 || occ.DrainSeconds != -1 {
		t.Fatalf("forecast occupancy = %+v, want the pending lift unclaimed", occ)
	}
}

func TestLiftFaultPublishesPendingOccupancy(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	blocks := rangeEngine()
	opts := executeOptions(f, blocks)
	opts.Blocks = func() BlockEngine { return replacementSnapshot{blocks} }
	o := f.start(opts)
	mono := heldMono(t, o)
	row := centralBlock(t, o, p, f, "192.0.2.81")
	mono.advance(batchEvery)
	centralBlock(t, o, p, f, "192.0.2.82")
	blocks.set(func(b *fakeBlocks) { b.liftErr = errors.New("lift failed") })
	if ok, err := o.LiftCentral(liftTarget(t, row.IP)); !ok || err != nil {
		t.Fatalf("lift = %v %v", ok, err)
	}
	st := o.Status().Owner
	if st.RetirementError == "" || st.Set == nil || st.Set.General.Used != 1 || st.Set.Unclaimed != 1 || st.Set.DrainSeconds != -1 {
		t.Fatalf("fault = %q, set = %+v, want the failed lift counted once", st.RetirementError, st.Set)
	}
}
