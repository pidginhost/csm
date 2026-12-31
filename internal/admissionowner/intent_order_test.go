package admissionowner

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// ledgerReadingBlocks looks up each action in the ledger at the moment the
// owner asks the engine for it. The lookup is a read transaction, so it only
// sees what is already committed.
type ledgerReadingBlocks struct {
	*fakeBlocks
	t      *testing.T
	ledger func() *store.AdmissionLedger
}

func (b ledgerReadingBlocks) ApplyBlockBatch(members []firewall.BlockMember) ([]firewall.BlockResult, error) {
	ledger := b.ledger()
	intents, err := ledger.UnresolvedIntents()
	if err != nil || len(intents) != len(members) {
		b.t.Errorf("got %d committed intents for %d members: %v", len(intents), len(members), err)
	}
	ids := make([]admission.ActionID, len(members))
	for i, m := range members {
		ids[i] = admission.ActionID(m.Action)
	}
	batch, err := admission.NewBatchID(ids)
	if err != nil {
		b.t.Error(err)
	}
	for i, id := range ids {
		a, err := ledger.Attempt(id)
		if err != nil || a.State != admission.StateExecuting {
			b.t.Errorf("the engine applies %s while the ledger has %q: %v", id, a.State, err)
		}
		m := members[i]
		if !slices.ContainsFunc(intents, func(in admission.Intent) bool {
			addr, ok := in.Target.Addr()
			return in.Action == id && in.Batch == batch && in.Kind == admission.KindBlockIP &&
				ok && addr.String() == m.IP && !m.Net.IsValid() && in.ExpiresAt.Equal(m.ExpiresAt) &&
				in.Victim == (admission.Victim{}) && m.Victim == (firewall.BlockVictim{})
		}) {
			b.t.Errorf("no committed intent for %+v in batch %s", m, batch)
		}
	}
	return b.fakeBlocks.ApplyBlockBatch(members)
}

func (b ledgerReadingBlocks) LiftBlockActions(rows []firewall.BlockAction, reason string) ([]bool, error) {
	// A missing or unrelated action would also be absent from HeldEffects.
	// LiftedBlocks checks both the lift and the effect's gone mark.
	lifted, err := b.ledger().LiftedBlocks()
	if err != nil || len(lifted) != 1 || len(rows) != 1 || liftedRow(lifted[0]) != rows[0] {
		b.t.Errorf("engine lifts %+v with committed lifts %+v: %v", rows, lifted, err)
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
	engine := ledgerReadingBlocks{fakeBlocks: fake, t: t, ledger: func() *store.AdmissionLedger { return o.ledger }}
	opts.Blocks = func() BlockEngine { return engine }
	o = f.start(opts)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	// Its turn runs all three blocks as one batch.
	row := centralBlock(t, o, p, f, "192.0.2.81")
	if ok, err := o.LiftCentral(liftTarget(t, "192.0.2.81")); err != nil || !ok {
		t.Fatalf("lift = %v %v", ok, err)
	}
	if _, applied := fake.calls(); len(applied) != 1 || len(applied[0]) != 3 {
		t.Errorf("applied %+v, want one batch of three blocks", applied)
	}
	if lifted := fake.liftCalls(); len(lifted) != 1 || !slices.Equal(lifted[0], []firewall.BlockAction{row}) {
		t.Errorf("lifted %+v, want one lift of %+v", lifted, row)
	}
}
