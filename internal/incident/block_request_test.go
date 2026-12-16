package incident

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

const blockWeek = 7 * 24 * time.Hour

// pendingFixture drives an incident due its second, week-long block, whose
// hand-off answers with answer.
type pendingFixture struct {
	*testing.T
	c       *Correlator
	f       alert.Finding
	now     time.Time
	answer  BlockAnswer
	ttls    []time.Duration
	saved   Incident
	onBlock func()
}

func newPendingFixture(t *testing.T, spray bool) *pendingFixture {
	t.Helper()
	x := &pendingFixture{T: t, answer: BlockPending}
	x.c, x.f = blockLifecycleCorrelator(t, spray, func(_, _ string, ttl time.Duration, _ string, _ PreparedRoot) BlockAnswer {
		x.ttls = append(x.ttls, ttl)
		if x.onBlock != nil {
			x.onBlock()
		}
		return x.answer
	})
	x.now = x.c.now()
	x.c.now = func() time.Time { return x.now }
	x.c.cfg.Persist = func(inc Incident) error { x.saved = inc; return nil }
	return x
}

func (x *pendingFixture) find() {
	x.Helper()
	x.f.Timestamp = x.now
	if _, _, err := x.c.OnFinding(x.f); err != nil {
		x.Fatal(err)
	}
}

func (x *pendingFixture) applied(ip string, at time.Time, lasts time.Duration) {
	x.c.BlocksApplied([]AppliedBlock{{IP: ip, At: at, ExpiresAt: at.Add(lasts)}})
}

// want checks the rung, how many blocks were requested and that only a
// block that applied is on the timeline.
func (x *pendingFixture) want(count, asked int) Incident {
	x.Helper()
	inc, ok := x.c.Get("inc_ladder")
	if !ok {
		x.Fatal("incident is gone")
	}
	actions := 0
	for _, a := range inc.Actions {
		if a.Action == "incident_block_requested" || a.Action == "credential_spray_block_requested" {
			actions++
		}
	}
	if inc.AutoBlock.Count != count || len(x.ttls) != asked || actions != count-1 {
		x.Fatalf("count=%d asked=%v recorded=%d state=%+v, want count %d asked %d times", inc.AutoBlock.Count, x.ttls, actions, inc.AutoBlock, count, asked)
	}
	return inc
}

func eachBlockPath(t *testing.T, fn func(x *pendingFixture)) {
	t.Helper()
	for _, spray := range []bool{false, true} {
		t.Run(map[bool]string{false: "generic", true: "spray"}[spray], func(t *testing.T) { fn(newPendingFixture(t, spray)) })
	}
}

// Admission can refuse a block long after it accepted it. The ladder must
// not count such a block, or the address stays unblocked for the whole
// lifetime nobody applied.
func TestPendingBlockThatNeverAppliesKeepsItsRung(t *testing.T) {
	eachBlockPath(t, func(x *pendingFixture) {
		x.find()
		x.want(1, 1)
		x.now = x.now.Add(blockRequestHold - time.Second)
		x.find()
		x.want(1, 1)
		x.now = x.now.Add(time.Second)
		x.find()
		x.want(1, 2)
		if x.ttls[1] != blockWeek {
			x.Fatalf("retry asked for %v, want the same rung", x.ttls[1])
		}
	})
}

func TestPendingBlockCountsOnceItApplies(t *testing.T) {
	eachBlockPath(t, func(x *pendingFixture) {
		x.find()
		at := x.now.Add(2 * time.Second)
		x.now = at.Add(time.Second)
		x.applied("192.0.2.10", at, blockWeek)
		// Delivery is at least once.
		x.applied("192.0.2.10", at, blockWeek)
		inc := x.want(2, 1)
		if !inc.AutoBlock.ExpiresAt.Equal(at.Add(blockWeek)) || inc.BlockRequest != (BlockRequest{}) {
			x.Fatalf("state=%+v request=%+v, want the applied block's end and no open request", inc.AutoBlock, inc.BlockRequest)
		}
		if x.saved.AutoBlock != inc.AutoBlock {
			x.Fatalf("applied rung was not saved: %+v", x.saved.AutoBlock)
		}
		x.now = at.Add(blockWeek - time.Second)
		x.find()
		x.want(2, 1)
		x.now = at.Add(blockWeek)
		x.find()
		x.want(2, 2)
		if x.ttls[1] != admission.LongLifetime {
			x.Fatalf("next rung asked for %v", x.ttls[1])
		}
	})
}

// Admission can apply and report a block before the hand-off returns.
func TestBlockAppliedBeforeTheHandOffReturns(t *testing.T) {
	eachBlockPath(t, func(x *pendingFixture) {
		x.onBlock = func() { x.applied("192.0.2.10", x.now, blockWeek) }
		x.find()
		x.want(2, 1)
	})
}

// Other blocks of the address do not answer the request: a shorter one ends
// long before the rung would, and an old request can no longer be applied.
func TestOtherBlocksDoNotAnswerAPendingRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		ip      string
		after   time.Duration
		lasts   time.Duration
		answers bool
	}{
		"another address":              {ip: "192.0.2.11", lasts: blockWeek},
		"a shorter block":              {ip: "192.0.2.10", lasts: 24 * time.Hour},
		"long after the request":       {ip: "192.0.2.10", after: 3 * time.Hour, lasts: blockWeek},
		"a block from long before":     {ip: "192.0.2.10", after: -3 * time.Hour, lasts: blockWeek},
		"a longer block":               {ip: "192.0.2.10", lasts: admission.LongLifetime, answers: true},
		"a retry of the first attempt": {ip: "192.0.2.10", after: time.Hour, lasts: blockWeek - time.Hour, answers: true},
		"mapped form of the address":   {ip: "::ffff:192.0.2.10", lasts: blockWeek, answers: true},
	} {
		t.Run(name, func(t *testing.T) {
			x := newPendingFixture(t, false)
			x.find()
			x.applied(tc.ip, x.now.Add(tc.after), tc.lasts)
			want := 1
			if tc.answers {
				want = 2
			}
			x.want(want, 1)
		})
	}
}

// A restart between the request and its block must not lose the rung.
func TestPendingBlockSurvivesARestart(t *testing.T) {
	x := newPendingFixture(t, false)
	x.find()
	raw, err := json.Marshal(x.saved)
	if err != nil {
		t.Fatal(err)
	}
	var stored Incident
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.BlockRequest.IP != "192.0.2.10" {
		t.Fatalf("pending request was not saved: %+v", stored.BlockRequest)
	}
	x.c.Restore([]Incident{stored})
	x.applied("192.0.2.10", x.now.Add(time.Second), blockWeek)
	x.want(2, 1)
}

// A settled or closed ladder takes nothing from a request made before.
func TestSettledLadderDropsItsPendingRequest(t *testing.T) {
	for name, settle := range map[string]func(x *pendingFixture) error{
		"operator block": func(x *pendingFixture) error {
			return x.c.RecordOperatorBlock("inc_ladder", "192.0.2.10", time.Hour)
		},
		"closed": func(x *pendingFixture) error { return x.c.SetStatus("inc_ladder", StatusResolved, "") },
		"reopened": func(x *pendingFixture) error {
			_ = x.c.SetStatus("inc_ladder", StatusResolved, "")
			return x.c.SetStatus("inc_ladder", StatusOpen, "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newPendingFixture(t, false)
			x.find()
			if err := settle(x); err != nil {
				t.Fatal(err)
			}
			before, _ := x.c.Get("inc_ladder")
			x.applied("192.0.2.10", x.now, blockWeek)
			if after, _ := x.c.Get("inc_ladder"); after.AutoBlock != before.AutoBlock || after.BlockRequest != (BlockRequest{}) {
				t.Fatalf("late block changed a settled ladder: %+v, request %+v, want %+v", after.AutoBlock, after.BlockRequest, before.AutoBlock)
			}
		})
	}
}

// A declined retry leaves the earlier request open: admission may still
// apply that one.
func TestDeclinedRetryKeepsTheEarlierRequest(t *testing.T) {
	x := newPendingFixture(t, false)
	x.find()
	x.now, x.answer = x.now.Add(blockRequestHold), BlockDeclined
	x.find()
	x.want(1, 2)
	// A declined request is not held.
	x.find()
	x.want(1, 3)
	x.applied("192.0.2.10", x.now, blockWeek)
	x.want(2, 3)
}

// A clock stepped back must not hold a request until it catches up.
func TestPendingRequestDatedInTheFutureIsNotHeld(t *testing.T) {
	x := newPendingFixture(t, false)
	x.find()
	x.now = x.now.Add(-time.Minute)
	x.find()
	x.want(1, 2)
}

// With a short configured lifetime the queueing allowance must not let a
// block that ended before the request answer it.
func TestExpiredBlockDoesNotAnswerAShortRequest(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	r := BlockRequest{IP: "192.0.2.10", TTL: time.Hour, At: at}
	if (AppliedBlock{IP: r.IP, At: at.Add(-time.Hour), ExpiresAt: at.Add(-time.Minute)}).answers(r) {
		t.Fatal("an expired block answered a new request")
	}
	if !(AppliedBlock{IP: r.IP, At: at, ExpiresAt: at.Add(time.Hour)}).answers(r) {
		t.Fatal("the requested block did not answer")
	}
}
