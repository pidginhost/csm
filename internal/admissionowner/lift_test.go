package admissionowner

import (
	"errors"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
)

func (f *fakeBlocks) liftCalls() [][]firewall.BlockAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]firewall.BlockAction(nil), f.lifts...)
}

func liftTarget(t *testing.T, addr string) admission.Target {
	t.Helper()
	target, err := admission.CanonicalAddress(addr, admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	return target
}

// centralBlock has central intelligence alone ask the owner to block addr
// and runs the turn that verifies it; it returns the firewall row.
func centralBlock(t *testing.T, o *Owner, p *admission.Producer, f *ownerFixture, addr string) firewall.BlockAction {
	t.Helper()
	target := liftTarget(t, addr)
	e, err := p.Mint(admission.EvidenceInput{
		Check: "ssh_brute", Attribution: admission.AttributionPeer, FindingID: "0123456789abcdef", Severity: admission.SeverityHigh,
		Observation: admission.ObservationRef{Stream: "log:sshd_log", Cursor: cursorFor(addr), Version: 1},
		ObservedAt:  f.host.now(), Parser: admission.ParserRef{Name: "sshd", Version: 1}, Target: target,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = o.ingress.Submit(admission.Submission{Kind: admission.KindBlockIP, Target: target, Evidence: e, Via: admission.EntryCentral}); err != nil {
		t.Fatal(err)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	var row firewall.BlockAction
	if err = o.do(func() error {
		held, err := o.ledger.HeldEffects(10)
		for _, h := range held {
			if h.Target == target {
				row = firewall.BlockAction{Action: string(h.Action), IP: addr}
			}
		}
		return err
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
	next := newFakeBlocks()
	o = f.start(executeOptions(f, next))
	turn(t, o)
	if lifts := next.liftCalls(); len(lifts) == 0 || !reflect.DeepEqual(lifts[0], []firewall.BlockAction{row}) {
		t.Fatalf("firewall lifts after the restart = %+v, want %+v", lifts, row)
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
