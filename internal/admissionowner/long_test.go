package admissionowner

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

const repeatEpisode = "00000000000000000000000000000002"

// queueRepeatBlocks queues two addresses with verified blocks in an earlier episode.
func queueRepeatBlocks(t *testing.T, policy ExecutionPolicy, blocks *fakeBlocks) (*Owner, *ownerFixture, []execPick) {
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
	if policy.VerdictEnabled {
		readyAnswers(t, o, len(addrs))
		turn(t, o)
	}
	mono.advance(25 * time.Hour)
	f.host.advance(25 * time.Hour)
	// The ledger's clock reads the host at a turn.
	turn(t, o)
	second, err := admission.ParseEpisodeID(repeatEpisode)
	if err != nil {
		t.Fatal(err)
	}
	var picks []execPick
	for _, addr := range addrs {
		id := queuedRequest(t, o, p, f.host, addr, "second-"+addr, func(req *admission.CandidateRequest) { req.Episode = second })
		picks = append(picks, execPick{admission.Pick{ID: id, Lane: admission.LaneGeneral}, candidate(t, o, id)})
	}
	if err := o.do(o.readSet); err != nil {
		t.Fatal(err)
	}
	return o, f, picks
}

func longRound(t *testing.T, policy ExecutionPolicy, blocks *fakeBlocks) *ownerFixture {
	t.Helper()
	o, f, _ := queueRepeatBlocks(t, policy, blocks)
	turn(t, o)
	_, batches := blocks.calls()
	for _, batch := range batches {
		for _, m := range batch {
			a, err := o.ledger.Attempt(admission.ActionID(m.Action))
			if err != nil || !a.ExpiresAt.Equal(m.ExpiresAt) {
				t.Fatalf("applied member %+v differs from ledger attempt %+v: %v", m, a, err)
			}
		}
	}
	return f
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

// With the rule on, a due address's next block runs with
// the long lifetime. Past the cap the next due block keeps its entry's
// lifetime and still runs.
func TestOwnerLongBlocksStayUnderTheCap(t *testing.T) {
	blocks := newFakeBlocks()
	blocks.limit = 4 // one long block
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	f := longRound(t, policy, blocks)
	if long, normal, total := lifetimes(t, f, blocks); total != 2 || long != 1 || normal != 1 {
		t.Fatalf("second round: %d long, %d normal of %d; want one long and one normal block", long, normal, total)
	}
}

// With the rule off nothing is lengthened.
func TestOwnerLongBlocksOffKeepsLifetimes(t *testing.T) {
	blocks := newFakeBlocks()
	blocks.limit = 4
	f := longRound(t, validPolicy(1), blocks)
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
	f := longRound(t, policy, blocks)
	if refused != 1 {
		t.Fatalf("long reservations refused = %d, want 1", refused)
	}
	if long, normal, total := lifetimes(t, f, blocks); total != 2 || long != 0 || normal != 2 {
		t.Fatalf("second round: %d long, %d normal of %d; want two normal blocks in the same turn", long, normal, total)
	}
}

// A long reservation the history budget defers (the long mark widens the
// record) runs in the same turn at its normal lifetime, so a repeat
// offender is never left unblocked longer than a first one.
func TestOwnerLongBlockFallsBackWhenTheLongReservationIsDeferred(t *testing.T) {
	for _, reason := range []admission.Reason{admission.ReasonStorageShare, admission.ReasonPendingRecovery} {
		t.Run(reason.String(), func(t *testing.T) {
			orig := reserveLongLedger
			var refused int
			reserveLongLedger = func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
				refused++
				return admission.Candidate{}, admission.AttemptRecord{}, false, &admission.Error{Reason: reason, Detail: "no history budget for the long mark"}
			}
			t.Cleanup(func() { reserveLongLedger = orig })
			blocks := newFakeBlocks()
			blocks.limit = 4
			policy := validPolicy(1)
			policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
			f := longRound(t, policy, blocks)
			if refused != 1 {
				t.Fatalf("long reservations refused = %d, want 1", refused)
			}
			if long, normal, total := lifetimes(t, f, blocks); total != 2 || long != 0 || normal != 2 {
				t.Fatalf("second round: %d long, %d normal of %d; want two normal blocks in the same turn", long, normal, total)
			}
		})
	}
}

// The long table is bookkeeping: a failure to read it runs every block at
// its normal lifetime.
func TestOwnerLongGrantsErrorKeepsBlocking(t *testing.T) {
	orig := longGrantsLedger
	longGrantsLedger = func(*store.AdmissionLedger, []admission.Candidate) ([]bool, error) {
		return nil, errors.New("long table unreadable")
	}
	t.Cleanup(func() { longGrantsLedger = orig })
	blocks := newFakeBlocks()
	blocks.limit = 4
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	f := longRound(t, policy, blocks)
	if long, normal, total := lifetimes(t, f, blocks); total != 2 || long != 0 || normal != 2 {
		t.Fatalf("second round: %d long, %d normal of %d; want two normal blocks", long, normal, total)
	}
}

func TestOwnerLongGrantSkipsMembersThatCannotLengthen(t *testing.T) {
	for _, lifetime := range []time.Duration{0, time.Microsecond, admission.LongLifetime, 2 * admission.LongLifetime} {
		t.Run(lifetime.String(), func(t *testing.T) {
			policy := validPolicy(1)
			policy.BlockExpiry = 2 * admission.LongLifetime
			policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
			policy.Expiry = func(c admission.Candidate) time.Duration {
				if c.Key.Episode.String() == repeatEpisode && c.Key.Target.Key() == "ip:192.0.2.70" {
					return lifetime
				}
				return 24 * time.Hour
			}
			blocks := newFakeBlocks()
			blocks.limit = 4
			o, f, picks := queueRepeatBlocks(t, policy, blocks)
			if lifetime < time.Millisecond {
				blocks.set(func(b *fakeBlocks) { b.refuse["192.0.2.70"] = firewall.BlockRefusedExpired })
			}
			if err := o.do(func() error { return o.execute(picks) }); err != nil {
				t.Fatal(err)
			}
			checks, _ := blocks.calls()
			last := checks[len(checks)-1]
			if len(last) != 2 || !last[0].ExpiresAt.Equal(f.host.now().Add(lifetime)) ||
				!last[1].ExpiresAt.Equal(f.host.now().Add(admission.LongLifetime)) {
				t.Fatalf("members checked = %+v, want the first unchanged and the second long", last)
			}
			if c := candidate(t, o, picks[1].pick.ID); !c.Long || c.State != admission.StateVerified {
				t.Fatalf("second block = %+v, want verified long block", c)
			}
		})
	}
}

func TestOwnerChecksLongCoverageBeforeAskingForAVerdict(t *testing.T) {
	policy := verdictPolicy(1, newFakePanel("default"))
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, f, _ := queueRepeatBlocks(t, policy, blocks)
	turn(t, o)
	blocks.mu.Lock()
	defer blocks.mu.Unlock()
	last := blocks.snapshots[len(blocks.snapshots)-1]
	if len(last) != 2 || !last[0].ExpiresAt.Equal(f.host.now().Add(admission.LongLifetime)) ||
		!last[1].ExpiresAt.Equal(f.host.now().Add(24*time.Hour)) {
		t.Fatalf("verdict snapshot checked %+v, want the granted and ordinary expiry", last)
	}
}

func TestOwnerEndsTerminalLongRefusalWithoutReserving(t *testing.T) {
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, _, picks := queueRepeatBlocks(t, policy, blocks)
	setOwnerHook(t, o, &reserveLongLedger, func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		return admission.Candidate{}, admission.AttemptRecord{}, false, &admission.Error{Reason: admission.ReasonStale}
	})
	plain := reserveLedger
	setOwnerHook(t, o, &reserveLedger, func(l *store.AdmissionLedger, id admission.CandidateID, lane admission.Lane, expires time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		if id == picks[0].pick.ID {
			return admission.Candidate{}, admission.AttemptRecord{}, false, fmt.Errorf("plain reservation of terminal pick %s", id)
		}
		return plain(l, id, lane, expires)
	})
	if err := o.do(func() error { return o.execute(picks) }); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, picks[0].pick.ID); c.Reason != admission.ReasonStale || !c.State.Terminal() || c.Attempts != 0 {
		t.Fatalf("refused pick = %+v", c)
	}
	if c := candidate(t, o, picks[1].pick.ID); c.State != admission.StateVerified || c.Long {
		t.Fatalf("other pick = %+v, want verified ordinary block", c)
	}
}

func TestOwnerRefusesExpiredFallbackBeforeCharging(t *testing.T) {
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	policy.Expiry = func(admission.Candidate) time.Duration { return time.Second }
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, f, picks := queueRepeatBlocks(t, policy, blocks)
	used := liveUsed(t, o)
	setOwnerHook(t, o, &reserveLongLedger, func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		blocks.set(func(b *fakeBlocks) { b.lease = func() time.Time { return f.host.now().Add(time.Second) } })
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.ErrNotReady
	})
	if err := o.do(func() error { return o.execute(picks[:1]) }); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, picks[0].pick.ID); c.Reason != admission.ReasonStale || c.Attempts != 0 || liveUsed(t, o) != used {
		t.Fatalf("expired fallback = %+v, want stale without a charge", c)
	}
}

func TestOwnerUsesNormalExpiriesThroughoutTurnAfterGrantError(t *testing.T) {
	policy := verdictPolicy(1, newFakePanel("default"))
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, f, _ := queueRepeatBlocks(t, policy, blocks)
	turn(t, o)
	readyAnswers(t, o, 2)
	lookup := longGrantsLedger
	failed := false
	setOwnerHook(t, o, &longGrantsLedger, func(l *store.AdmissionLedger, cs []admission.Candidate) ([]bool, error) {
		if !failed {
			failed = true
			return nil, errors.New("long table unreadable")
		}
		return lookup(l, cs)
	})
	turn(t, o)
	if long, normal, total := lifetimes(t, f, blocks); !failed || total != 2 || normal != 2 || long != 0 {
		t.Fatalf("grant error %t, %d long and %d normal of %d after the verdict check", failed, long, normal, total)
	}
}

func TestOwnerOffersLongSlotToReadyVerdictFirst(t *testing.T) {
	policy := verdictPolicy(1, newFakePanel("default"))
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, f, picks := queueRepeatBlocks(t, policy, blocks)
	if err := o.do(func() error { return o.execute(picks[1:]) }); err != nil {
		t.Fatal(err)
	}
	readyAnswers(t, o, 1)
	if err := o.do(func() error { return o.execute(picks) }); err != nil {
		t.Fatal(err)
	}
	if long, _, total := lifetimes(t, f, blocks); total != 1 || long != 1 {
		t.Fatalf("ready repeat offender: %d long of %d, want one long block", long, total)
	}
}

func TestOwnerFinishesFallbackWithItsReservedExpiry(t *testing.T) {
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, f, picks := queueRepeatBlocks(t, policy, blocks)
	setOwnerHook(t, o, &reserveLongLedger, func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.ErrNotReady
	})
	blocks.set(func(b *fakeBlocks) {
		b.results["192.0.2.70"] = firewall.BlockResult{Effect: firewall.BlockFailed, Refusal: firewall.BlockRefusedExisting}
	})
	if err := o.do(func() error { return o.execute(picks[:1]) }); err != nil {
		t.Fatal(err)
	}
	checks, applies := blocks.calls()
	if len(checks) != 4 || len(applies) != 2 || len(checks[1]) != 1 || len(checks[2]) != 1 || len(checks[3]) != 1 || len(applies[1]) != 1 {
		t.Fatalf("checks %+v, applies %+v: want long and fallback checks, apply and finish proof for the repeat block", checks, applies)
	}
	c := candidate(t, o, picks[0].pick.ID)
	a := attemptOf(t, o, c)
	applied := applies[1][0]
	if !checks[1][0].ExpiresAt.Equal(f.host.now().Add(admission.LongLifetime)) || !applied.ExpiresAt.Equal(f.host.now().Add(24*time.Hour)) ||
		checks[2][0] != applied || checks[3][0] != applied || !a.ExpiresAt.Equal(applied.ExpiresAt) || string(a.Attempt.ID) != applied.Action ||
		c.Reason != admission.ReasonExistingEffect || c.Long {
		t.Fatalf("long check %+v, fallback %+v, applied %+v, finish proof %+v, ledger %+v", checks[1][0], checks[2][0], applied, checks[3][0], a)
	}
}
