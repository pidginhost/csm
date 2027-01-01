package admissionowner

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/store"
)

// A second path can block an address just before this request for the same
// block is queued. The request needs the lifetime counted from when it was
// queued, however long it then waits; a block that is really shorter still
// holds the address.
func TestOwnerJudgesAnExistingBlockFromWhenTheRequestWasQueued(t *testing.T) {
	for _, tc := range []struct {
		name  string
		short time.Duration // how much earlier the block ends than the request needs
		wait  time.Duration // how long the request waited before this turn
		state admission.State
		want  admission.Reason
	}{
		{"just before", 1030 * time.Millisecond, 0, admission.StateRefused, admission.ReasonExistingEffect},
		{"already waited", 1030 * time.Millisecond, 40 * time.Minute, admission.StateRefused, admission.ReasonExistingEffect},
		{"same end, already waited", 0, 40 * time.Minute, admission.StateRefused, admission.ReasonExistingEffect},
		{"really shorter", 10 * time.Minute, 0, admission.StateQueued, admission.ReasonPendingRecovery},
		{"really shorter, already waited", 10 * time.Minute, 40 * time.Minute, admission.StateQueued, admission.ReasonPendingRecovery},
	} {
		for _, kind := range []string{"live", "forecast"} {
			t.Run(tc.name+" "+kind, func(t *testing.T) {
				p := withTestRegistry(t)
				f := newOwnerFixture(t)
				blocks := newFakeBlocks()
				blocks.limit = 4
				var o *Owner
				var mono *fakeMono
				if kind == "live" {
					o = f.start(executeOptions(f, blocks))
					mono = heldMono(t, o)
				} else {
					o, _, mono = policyOwner(t, f, blocks, dryPolicy(1))
				}
				id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
				c := candidate(t, o, id)
				var lifetime time.Duration
				if err := o.do(func() error { lifetime = o.expiryOf(c, c.FirstQueued).Sub(c.FirstQueued); return nil }); err != nil {
					t.Fatal(err)
				}
				blocks.set(func(b *fakeBlocks) {
					b.held = map[string]time.Time{"192.0.2.10": c.FirstQueued.Add(lifetime - tc.short)}
				})
				mono.advance(tc.wait)
				f.host.advance(tc.wait)
				turn(t, o)
				c = candidate(t, o, id)
				if kind == "forecast" && tc.want == admission.ReasonExistingEffect {
					if fc := forecastOf(t, o); c.State != admission.StateDryRun || fc.picks[admission.PredictExistingActual] != 1 {
						t.Fatalf("request = state %s reason %s, forecast %v, want it answered by the existing block", c.State, c.Reason, fc.picks)
					}
					return
				}
				if c.State != tc.state || c.Reason != tc.want || c.Attempts != 0 {
					t.Fatalf("request = state %s reason %s attempts %d, want %s %s 0", c.State, c.Reason, c.Attempts, tc.state, tc.want)
				}
			})
		}
	}
}

// A granted long block outlasts an ordinary one, so it waits for that block
// to end. A long block made just before answers it, also after a wait.
func TestOwnerJudgesALongGrantByItsOwnLifetime(t *testing.T) {
	for _, tc := range []struct {
		name string
		held time.Duration
		wait time.Duration
		want admission.Reason
	}{
		{"ordinary block", 24 * time.Hour, 0, admission.ReasonPendingRecovery},
		{"long block", admission.LongLifetime - 2*time.Second, 0, admission.ReasonExistingEffect},
		{"long block after a wait", admission.LongLifetime - 2*time.Second, 40 * time.Minute, admission.ReasonExistingEffect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := validPolicy(1)
			policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
			blocks := newFakeBlocks()
			blocks.limit = 4
			o, f, picks := queueRepeatBlocks(t, policy, blocks)
			queued := picks[0].c.FirstQueued
			blocks.set(func(b *fakeBlocks) {
				b.held = map[string]time.Time{"192.0.2.70": queued.Add(tc.held)}
			})
			f.host.advance(tc.wait)
			if err := o.do(func() error { o.now = o.now.Add(tc.wait); return o.execute(picks[:1]) }); err != nil {
				t.Fatal(err)
			}
			if c := candidate(t, o, picks[0].pick.ID); c.Reason != tc.want || c.Attempts != 0 {
				t.Fatalf("request = state %s reason %s attempts %d, want %s", c.State, c.Reason, c.Attempts, tc.want)
			}
		})
	}
}

// Work behind a shorter block waits once. Every later turn finds the same
// wait, so it is neither counted nor reported as another missed response.
func TestOwnerReportsOneWaitBehindAShorterBlock(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityCritical, "192.0.2.10")
	blocks.set(func(b *fakeBlocks) {
		b.held = map[string]time.Time{"192.0.2.10": f.host.now().Add(time.Hour)}
	})
	turn(t, o)
	first, gap := candidate(t, o, id), ledgerStatus(t, o).Notices.LastCriticalGap
	if first.Reason != admission.ReasonPendingRecovery || gap.IsZero() {
		t.Fatalf("first wait = %+v, gap %v", first, gap)
	}
	for range 3 {
		mono.advance(2 * time.Second)
		f.host.advance(2 * time.Second)
		turn(t, o)
	}
	if checks, _ := blocks.calls(); len(checks) != 4 {
		t.Fatalf("the waiting request was checked %d times, want every turn", len(checks))
	}
	if c := candidate(t, o, id); c.Transitions != first.Transitions || c.Reason != first.Reason {
		t.Fatalf("the same wait was recorded again: %d transitions, want %d", c.Transitions, first.Transitions)
	}
	if again := ledgerStatus(t, o).Notices.LastCriticalGap; !again.Equal(gap) {
		t.Fatalf("the same wait was reported again at %v, first at %v", again, gap)
	}
	// The wait ends with the block.
	blocks.set(func(b *fakeBlocks) { b.held = map[string]time.Time{} })
	mono.advance(2 * time.Second)
	f.host.advance(2 * time.Second)
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateVerified || c.Reason != 0 {
		t.Fatalf("after the block ended = %+v, want it applied", c)
	}
}

// A long grant that falls back to the ordinary lifetime is judged by that
// lifetime, counted from when the request was queued.
func TestOwnerJudgesALongFallbackFromWhenTheRequestWasQueued(t *testing.T) {
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, f, picks := queueRepeatBlocks(t, policy, blocks)
	queued := picks[0].c.FirstQueued
	setOwnerHook(t, o, &reserveLongLedger, func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		blocks.set(func(b *fakeBlocks) { b.held = map[string]time.Time{"192.0.2.70": queued.Add(24 * time.Hour)} })
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.ErrNotReady
	})
	const wait = 40 * time.Minute
	f.host.advance(wait)
	if err := o.do(func() error { o.now = o.now.Add(wait); return o.execute(picks[:1]) }); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, picks[0].pick.ID); c.Reason != admission.ReasonExistingEffect || c.Attempts != 0 {
		t.Fatalf("request = state %s reason %s attempts %d, want it answered by the existing block", c.State, c.Reason, c.Attempts)
	}
}
