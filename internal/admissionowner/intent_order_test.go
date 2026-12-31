package admissionowner

import (
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
)

// ledgerReadingBlocks looks up each action in the ledger at the moment the
// owner asks the engine for it. The lookup is a read transaction, so it only
// sees what is already committed.
type ledgerReadingBlocks struct {
	*fakeBlocks
	apply, lift func(admission.ActionID)
}

func (b ledgerReadingBlocks) ApplyBlockBatch(members []firewall.BlockMember) ([]firewall.BlockResult, error) {
	for _, m := range members {
		b.apply(admission.ActionID(m.Action))
	}
	return b.fakeBlocks.ApplyBlockBatch(members)
}

func (b ledgerReadingBlocks) LiftBlockActions(rows []firewall.BlockAction, reason string) ([]bool, error) {
	for _, row := range rows {
		b.lift(admission.ActionID(row.Action))
	}
	return b.fakeBlocks.LiftBlockActions(rows, reason)
}

// The ledger is the only record of the blocks it runs, so a block must be
// committed as running before the engine applies it, and as gone before the
// engine lifts it.
func TestLedgerIntentPrecedesEngine(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	fake := newFakeBlocks()
	opts := executeOptions(f, fake)
	var o *Owner
	var applied, lifted int
	opts.Blocks = func() BlockEngine {
		return ledgerReadingBlocks{fakeBlocks: fake,
			apply: func(id admission.ActionID) {
				applied++
				a, err := o.ledger.Attempt(id)
				if err != nil || a.State != admission.StateExecuting {
					t.Errorf("the engine applies %s while the ledger has %q: %v", id, a.State, err)
				}
			},
			lift: func(id admission.ActionID) {
				lifted++
				held, err := o.ledger.HeldEffects(10)
				if err != nil {
					t.Error(err)
				}
				for _, h := range held {
					if h.Action == id {
						t.Errorf("the engine lifts %s while the ledger still holds it", id)
					}
				}
			}}
	}
	o = f.start(opts)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	// Its turn runs all three blocks as one batch.
	centralBlock(t, o, p, f, "192.0.2.81")
	if ok, err := o.LiftCentral(liftTarget(t, "192.0.2.81")); err != nil || !ok {
		t.Fatalf("lift = %v %v", ok, err)
	}
	if applied != 3 || lifted != 1 {
		t.Fatalf("the engine was asked for %d blocks and %d lifts, want 3 and 1", applied, lifted)
	}
}
