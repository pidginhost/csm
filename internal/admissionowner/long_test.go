package admissionowner

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/store"
)

// longRound blocks both addresses once, then, a day later, queues each
// again in a new episode and runs that turn.
func longRound(t *testing.T, policy ExecutionPolicy, blocks *fakeBlocks) (*ownerFixture, []string) {
	t.Helper()
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	o, _, mono := policyOwner(t, f, blocks, policy)
	turn(t, o)
	addrs := []string{"192.0.2.70", "192.0.2.71"}
	for _, addr := range addrs {
		queuedRequest(t, o, p, f.host, addr, "first-"+addr, nil)
	}
	turn(t, o)
	mono.advance(25 * time.Hour)
	f.host.advance(25 * time.Hour)
	// The ledger's clock reads the host at a turn.
	turn(t, o)
	second, err := admission.ParseEpisodeID("00000000000000000000000000000002")
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		queuedRequest(t, o, p, f.host, addr, "second-"+addr, func(req *admission.CandidateRequest) { req.Episode = second })
	}
	turn(t, o)
	return f, addrs
}

// lifetimes counts the long and normal blocks of the last applied batch.
func lifetimes(t *testing.T, f *ownerFixture, blocks *fakeBlocks) (long, normal, total int) {
	t.Helper()
	_, applies := blocks.calls()
	last := applies[len(applies)-1]
	lease := f.host.now()
	for _, m := range last {
		switch m.ExpiresAt.Sub(lease) {
		case admission.LongLifetime:
			long++
		case 24 * time.Hour:
			normal++
		}
	}
	return long, normal, len(last)
}

// Review focus 5: with the rule on, a due address's next block runs with
// the long lifetime. Past the cap the next due block keeps its entry's
// lifetime and still runs.
func TestOwnerLongBlocksStayUnderTheCap(t *testing.T) {
	blocks := newFakeBlocks()
	blocks.limit = 4 // one long block
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	f, _ := longRound(t, policy, blocks)
	if long, normal, total := lifetimes(t, f, blocks); total != 2 || long != 1 || normal != 1 {
		t.Fatalf("second round: %d long, %d normal of %d; want one long and one normal block", long, normal, total)
	}
}

// With the rule off nothing is lengthened.
func TestOwnerLongBlocksOffKeepsLifetimes(t *testing.T) {
	blocks := newFakeBlocks()
	blocks.limit = 4
	f, _ := longRound(t, validPolicy(1), blocks)
	if long, normal, total := lifetimes(t, f, blocks); total != 2 || long != 0 || normal != 2 {
		t.Fatalf("second round: %d long, %d normal of %d; want two normal blocks", long, normal, total)
	}
}

// A grant the ledger no longer honours when it reserves (the rule went off,
// the cap filled or the history budget is short) never defers the block:
// it runs in the same turn with its normal lifetime.
func TestOwnerLongBlockFallsBackWhenTheReservationRefuses(t *testing.T) {
	orig := reserveLongLedger
	var refused int
	reserveLongLedger = func(l *store.AdmissionLedger, id admission.CandidateID, lane admission.Lane, expiresAt time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		l.SetLongPolicy(admission.LongPolicy{})
		c, a, granted, err := orig(l, id, lane, expiresAt)
		if err != nil {
			refused++
		}
		return c, a, granted, err
	}
	t.Cleanup(func() { reserveLongLedger = orig })
	blocks := newFakeBlocks()
	blocks.limit = 4
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	f, _ := longRound(t, policy, blocks)
	if refused != 1 {
		t.Fatalf("long reservations refused = %d, want 1", refused)
	}
	if long, normal, total := lifetimes(t, f, blocks); total != 2 || long != 0 || normal != 2 {
		t.Fatalf("second round: %d long, %d normal of %d; want two normal blocks in the same turn", long, normal, total)
	}
}
