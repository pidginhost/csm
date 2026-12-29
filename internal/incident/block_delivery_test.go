package incident

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func TestCustomerStandingAtIncidentHandoff(t *testing.T) {
	eachBlockPath(t, func(x *pendingFixture) {
		customer := false
		x.c.cfg.CustomerStanding = func(string) bool { return customer }
		x.answer = BlockDeclined
		x.find()
		x.c.mu.Lock()
		pending := x.c.incidents["inc_ladder"]
		var run func()
		if pending.Kind == KindCredentialSpray {
			run = x.c.triggerSprayBlockLocked(pending, x.f.SourceIP, 3, x.now, "retry")
		} else {
			run = x.c.triggerIncidentBlockLocked(pending, x.f.SourceIP, x.now, "retry")
		}
		x.c.mu.Unlock()
		if run == nil {
			x.Fatal("no deferred block")
		}
		customer, x.answer = true, BlockLive
		run()
		inc := x.want(2, 2)
		if x.ttls[1] != 24*time.Hour || !inc.AutoBlock.ExpiresAt.Equal(x.now.Add(24*time.Hour)) {
			x.Fatalf("standing changed before handoff: ttls %v, ladder %+v", x.ttls, inc.AutoBlock)
		}
	})
}

func TestCustomerExpirySettlesIncident(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending", true: "during handoff"}[early], func(t *testing.T) {
			eachBlockPath(t, func(x *pendingFixture) {
				x.c.cfg.CustomerStanding = func(string) bool { return false }
				if x.f.Check == "modsec_csm_block_escalation" {
					x.c.cfg.Root = testRoots(x.T)
				}
				deliver := func() {
					row := AppliedBlock{IP: x.f.SourceIP, At: x.now, ExpiresAt: x.now.Add(time.Hour), CustomerTTL: time.Hour}
					row.Roots = []admission.EvidenceID{"ev_other"}
					x.c.BlocksApplied([]AppliedBlock{row})
					x.want(1, 1)
					row.Roots = nil
					if x.c.cfg.Root != nil {
						row.Roots = []admission.EvidenceID{x.c.cfg.Root(x.f).ID()}
					}
					row.ExpiresAt = row.ExpiresAt.Add(-time.Second)
					x.c.BlocksApplied([]AppliedBlock{row})
					x.want(1, 1)
					row.ExpiresAt = x.now.Add(time.Hour)
					x.c.BlocksApplied([]AppliedBlock{row})
				}
				if early {
					x.onBlock = deliver
				}
				x.find()
				if !early {
					deliver()
				}
				inc := x.want(2, 1)
				if x.ttls[0] != blockWeek || !inc.AutoBlock.ExpiresAt.Equal(x.now.Add(time.Hour)) ||
					!strings.HasSuffix(inc.Actions[len(inc.Actions)-1].Details, blockDurationLabel(time.Hour)) || x.saved.AutoBlock != inc.AutoBlock {
					x.Fatalf("applied customer expiry did not settle the request: %+v, %+v", inc.AutoBlock, inc.Actions)
				}
			})
		})
	}
}

func TestAppliedBlockMustCoverThisRequest(t *testing.T) {
	eachBlockPath(t, func(x *pendingFixture) {
		x.find()
		x.applied(x.f.SourceIP, x.now.Add(-time.Second), admission.LongLifetime)
		x.want(1, 1)
		x.applied(x.f.SourceIP, x.now, blockWeek-time.Minute)
		x.want(1, 1)
	})
}

func TestDeclineCannotPublishOrSettleAnInFlightRequest(t *testing.T) {
	eachBlockPath(t, func(x *pendingFixture) {
		x.answer = BlockDeclined
		x.onBlock = func() {
			if err := x.c.SetStatus("inc_ladder", StatusContained, ""); err != nil {
				x.Fatal(err)
			}
			if x.saved.BlockRequest.IP != "" {
				x.Error("a concurrent save published an unconfirmed request")
			}
			x.applied(x.f.SourceIP, x.now, blockWeek)
		}
		x.find()
		x.want(1, 1)
		x.onBlock = nil
		x.find()
		x.want(1, 2)
	})
}

func TestAppliedDuringRetryServesEarlierRequest(t *testing.T) {
	eachBlockPath(t, func(x *pendingFixture) {
		x.find()
		at := x.now.Add(time.Second)
		x.now = x.now.Add(3 * time.Hour)
		x.onBlock = func() { x.applied(x.f.SourceIP, at, blockWeek) }
		x.find()
		inc := x.want(2, 2)
		if !inc.AutoBlock.LastAt.Equal(at) {
			x.Fatal("lost original apply time")
		}
	})
}

func TestReopenedIncidentRejectsEarlierAppliedRow(t *testing.T) {
	x := newPendingFixture(t, false)
	x.find()
	old := x.now
	x.now = x.now.Add(time.Second)
	for _, status := range []Status{StatusResolved, StatusOpen} {
		if err := x.c.SetStatus("inc_ladder", status, ""); err != nil {
			t.Fatal(err)
		}
	}
	x.find()
	x.applied(x.f.SourceIP, old, blockWeek)
	inc, _ := x.c.Get("inc_ladder")
	if inc.AutoBlock.Count != 0 || inc.BlockRequest.TTL != 24*time.Hour {
		t.Fatalf("old row settled new ladder: %+v, %+v", inc.AutoBlock, inc.BlockRequest)
	}
}

func TestQueuedBlockKeepsItsIncidentAfterQuietInterval(t *testing.T) {
	x := newPendingFixture(t, false)
	inc, _ := x.c.Get("inc_ladder")
	inc.AutoBlock = AutoBlockState{}
	x.c.Restore([]Incident{inc})
	x.find()
	x.now = x.now.Add(incidentMergeWindow + time.Second)
	x.find()
	if x.c.OpenCount() != 1 || len(x.ttls) != 2 {
		t.Fatalf("pending ladder forked: %d incidents, requests %v", x.c.OpenCount(), x.ttls)
	}
}

// A merged block can name another finding as primary. Only its roots
// identify which requests shared it, including an earlier retry after restart.
func TestPendingEvidenceSurvivesRetryAndRestore(t *testing.T) {
	x := newPendingFixture(t, false)
	roots := testRoots(t)
	x.c.cfg.Root = roots
	x.find()
	first := roots(x.f).ID()
	at := x.now.Add(time.Second)
	x.now = x.now.Add(blockRequestHold)
	x.find()
	raw, err := json.Marshal(x.saved)
	if err != nil {
		t.Fatal(err)
	}
	var stored Incident
	if err = json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	x.c.Restore([]Incident{stored})
	x.applied(x.f.SourceIP, x.now, blockWeek)
	x.want(1, 2)
	other := x.f
	other.Timestamp = x.now.Add(time.Second)
	row := AppliedBlock{IP: x.f.SourceIP, At: x.now, ExpiresAt: x.now.Add(blockWeek), Roots: []admission.EvidenceID{roots(other).ID()}}
	x.c.BlocksApplied([]AppliedBlock{row})
	x.want(1, 2)
	row.At, row.ExpiresAt = at, at.Add(blockWeek)
	row.Roots = append(row.Roots, first)
	if !x.c.BlocksApplied([]AppliedBlock{row}) {
		t.Fatal("merged delivery was not acknowledged")
	}
	inc := x.want(2, 2)
	if !inc.AutoBlock.LastAt.Equal(at) || len(inc.EarlierBlockRequests) != 0 {
		t.Fatal("earlier request was not settled")
	}
}

func TestAppliedBlockPersistenceRetriedOnRedelivery(t *testing.T) {
	x := newPendingFixture(t, false)
	x.find()
	persist := x.c.cfg.Persist
	x.c.cfg.Persist = func(Incident) error { return errors.New("write failed") }
	row := []AppliedBlock{{IP: x.f.SourceIP, At: x.now, ExpiresAt: x.now.Add(blockWeek)}}
	if x.c.BlocksApplied(row) {
		t.Fatal("acknowledged a failed write")
	}
	x.want(2, 1)
	x.c.cfg.Persist = persist
	if !x.c.BlocksApplied(row) {
		t.Fatal("redelivery failed")
	}
	inc := x.want(2, 1)
	if x.saved.AutoBlock != inc.AutoBlock || x.saved.BlockRequest.IP != "" {
		t.Fatal("redelivery did not save the applied block")
	}
}

func TestEarlyDeliveryCannotSurviveIncidentReplacement(t *testing.T) {
	for _, change := range []string{"operator", "reopen", "restore"} {
		t.Run(change, func(t *testing.T) {
			eachBlockPath(t, func(x *pendingFixture) {
				entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
				x.onBlock = func() { close(entered); <-release }
				go func() {
					defer close(done)
					if _, _, err := x.c.OnFinding(x.f); err != nil {
						x.Error(err)
					}
				}()
				select {
				case <-entered:
				case <-done:
					x.Fatal("the hand-off did not run")
				}
				row := []AppliedBlock{{IP: x.f.SourceIP, At: x.now, ExpiresAt: x.now.Add(blockWeek)}}
				if x.c.BlocksApplied(row) {
					x.Error("acknowledged a provisional hand-off")
				}
				inc, _ := x.c.Get("inc_ladder")
				if inc.AutoBlock.Count != 1 || inc.BlockRequest.IP != "" {
					x.Error("published an unconfirmed outcome")
				}
				switch change {
				case "operator":
					if err := x.c.RecordOperatorBlock(inc.ID, x.f.SourceIP, time.Hour); err != nil {
						x.Error(err)
					}
				case "reopen":
					for _, status := range []Status{StatusResolved, StatusOpen} {
						if err := x.c.SetStatus(inc.ID, status, ""); err != nil {
							x.Error(err)
						}
					}
				case "restore":
					x.c.Restore([]Incident{inc})
				}
				before, _ := x.c.Get(inc.ID)
				close(release)
				<-done
				if !x.c.BlocksApplied(row) {
					x.Error("obsolete hand-off delayed acknowledgement")
				}
				after, _ := x.c.Get(inc.ID)
				if after.AutoBlock != before.AutoBlock || after.BlockRequest.IP != "" || len(after.Actions) != len(before.Actions) {
					x.Fatalf("outcome changed replacement: %+v", after.AutoBlock)
				}
			})
		})
	}
}

func TestFirstBlockInFlightKeepsIncidentAfterQuietInterval(t *testing.T) {
	x := newPendingFixture(t, false)
	inc, _ := x.c.Get("inc_ladder")
	inc.AutoBlock = AutoBlockState{}
	x.c.Restore([]Incident{inc})
	x.onBlock = func() {
		x.onBlock = nil
		x.now = x.now.Add(incidentMergeWindow + time.Second)
		x.find()
	}
	x.find()
	if x.c.OpenCount() != 1 || len(x.ttls) != 1 {
		t.Fatalf("in-flight request forked: %d incidents, requests %v", x.c.OpenCount(), x.ttls)
	}
}

// A block keeps at most MaxRoots findings and drops the rest, so a full one
// cannot show that it left this request out. Many findings from one attacker
// must not keep its ladder from moving.
func TestFullBlockAnswersARequestItCannotName(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	r := BlockRequest{Root: "ev_mine", IP: "192.0.2.10", TTL: time.Hour, At: at}
	b := AppliedBlock{IP: r.IP, At: at, ExpiresAt: at.Add(time.Hour)}
	for i := range admission.MaxRoots {
		if b.answers(r) {
			t.Fatalf("a block naming %d other findings answered the request", i)
		}
		b.Roots = append(b.Roots, admission.EvidenceID("ev_"+string(rune('a'+i))))
	}
	if !b.answers(r) {
		t.Fatal("a full block did not answer the request")
	}
}
