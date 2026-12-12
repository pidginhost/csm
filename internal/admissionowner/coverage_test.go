package admissionowner

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// A fresh observation after an unblock must not wait for two held checks
// to reclaim the range's slots. The old link remains historical.
func TestOwnerBlocksAfterCoveringRangeRemoved(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	opts.Expiry = func(c admission.Candidate) time.Duration {
		if c.Key.Kind == admission.KindBlockSubnet {
			return 2 * time.Hour
		}
		return time.Hour
	}
	o := f.start(opts)
	mono := heldMono(t, o)
	id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	a := attemptOf(t, o, candidate(t, o, id))
	const ip = "198.51.100.20"
	blocks.set(func(b *fakeBlocks) {
		b.refuse[ip] = firewall.BlockRefusedExisting
		b.existing[ip] = firewall.ExistingBlock{ID: string(a.Attempt.ID), ExpiresAt: a.ExpiresAt}
	})
	mono.advance(batchEvery)
	f.host.advance(batchEvery)
	first := observe(t, o, p, f, ip, "covered")
	turn(t, o)
	link := admission.EffectLink{Effect: string(a.Attempt.ID), ExpiresAt: a.ExpiresAt}
	if c := candidate(t, o, first); c.Reason != admission.ReasonExistingEffect || c.Link != link || c.Attempts != 0 {
		t.Fatalf("covered address = %+v, want uncharged link to range", c)
	}
	blocks.set(func(b *fakeBlocks) {
		b.removed[testRange] = true
		delete(b.refuse, ip)
		delete(b.existing, ip)
	})
	mono.advance(batchEvery)
	f.host.advance(batchEvery)
	next := observe(t, o, p, f, ip, "uncovered")
	turn(t, o)
	if c := candidate(t, o, next); c.Key.Generation != 2 || c.State != admission.StateVerified || c.Attempts != 1 {
		t.Fatalf("after unblock = %s/%s attempts=%d, want a verified new generation", c.State, c.Reason, c.Attempts)
	}
	if c := candidate(t, o, first); c.Link != link || c.State != admission.StateRefused {
		t.Fatalf("prior ending changed: %+v", c)
	}
}

// A subnet too short for a long grant can still cover the fallback.
func TestOwnerRechecksCoverageOnShorterFallback(t *testing.T) {
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, f, picks := queueRepeatBlocks(t, policy, blocks)
	const ip = "192.0.2.70"
	until := f.host.now().Add(24 * time.Hour)
	const action = "act_0123456789abcdef0123456789abcdef"
	setOwnerHook(t, o, &reserveLongLedger, func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		blocks.set(func(b *fakeBlocks) {
			b.refuse[ip] = firewall.BlockRefusedExisting
			b.existing[ip] = firewall.ExistingBlock{ID: action, ExpiresAt: until}
		})
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.ErrNotReady
	})
	used := liveUsed(t, o)
	if err := o.do(func() error { return o.execute(picks[:1]) }); err != nil {
		t.Fatal(err)
	}
	c := candidate(t, o, picks[0].pick.ID)
	if c.Reason != admission.ReasonExistingEffect || c.Link != (admission.EffectLink{Effect: action, ExpiresAt: until}) || c.Attempts != 0 || liveUsed(t, o) != used {
		t.Fatalf("fallback = %s/%s attempts=%d link=%+v, want uncharged link", c.State, c.Reason, c.Attempts, c.Link)
	}
}

func TestOwnerDefersFallbackWithoutACompleteCheck(t *testing.T) {
	for _, fault := range []string{"confirmation hold", "short answer"} {
		t.Run(fault, func(t *testing.T) {
			policy := validPolicy(1)
			policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
			blocks := newFakeBlocks()
			blocks.limit = 4
			o, _, picks := queueRepeatBlocks(t, policy, blocks)
			setOwnerHook(t, o, &reserveLongLedger, func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
				blocks.set(func(b *fakeBlocks) {
					if fault == "short answer" {
						b.shortChecks = true
					} else {
						b.checkErr = firewall.ErrConfirmPending
					}
				})
				return admission.Candidate{}, admission.AttemptRecord{}, false, admission.ErrNotReady
			})
			used := liveUsed(t, o)
			if err := o.do(func() error { return o.execute(picks) }); err != nil {
				t.Fatal(err)
			}
			for _, p := range picks {
				c := candidate(t, o, p.pick.ID)
				if c.State != admission.StateQueued || c.Reason != admission.ReasonEngineUnavailable || c.Attempts != 0 {
					t.Errorf("pick = %s/%s attempts=%d, want deferred without a charge", c.State, c.Reason, c.Attempts)
				}
			}
			if _, applies := blocks.calls(); len(applies) != 1 || liveUsed(t, o) != used || o.Status().Owner.ExecutionHeld == "" {
				t.Fatalf("applies=%d, want only the first episode and execution held without a new charge", len(applies))
			}
		})
	}
}

func TestOwnerFinishesEarlierReservationOnFallbackCheckFailure(t *testing.T) {
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, _, picks := queueRepeatBlocks(t, policy, blocks)
	setOwnerHook(t, o, &longGrantsLedger, func(*store.AdmissionLedger, []admission.Candidate) ([]bool, error) {
		return []bool{false, true}, nil
	})
	setOwnerHook(t, o, &reserveLongLedger, func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		blocks.set(func(b *fakeBlocks) { b.shortChecks = true })
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.ErrNotReady
	})
	used := liveUsed(t, o)
	if err := o.do(func() error { return o.execute(picks) }); err != nil {
		t.Fatal(err)
	}
	first, second := candidate(t, o, picks[0].pick.ID), candidate(t, o, picks[1].pick.ID)
	if first.State != admission.StateVerified || first.Attempts != 1 || second.State != admission.StateQueued ||
		second.Reason != admission.ReasonEngineUnavailable || second.Attempts != 0 || liveUsed(t, o) != used+1 || o.Status().Owner.ExecutionHeld == "" {
		t.Fatalf("first = %s/%d, second = %s/%s/%d, want only the first charged and execution held", first.State, first.Attempts, second.State, second.Reason, second.Attempts)
	}
}
