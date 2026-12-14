package store

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func TestRangeQueuePreviewUpgrade(t *testing.T) {
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	f.begin()
	f.rangeQueued("192.0.2.0/24", "192.0.2.50", admission.SeverityHigh)
	challenge := f.arrival(evidenceSpec{target: "192.0.2.51", cursor: "challenge"})
	challenge.Request.Kind = admission.KindChallenge
	preview := f.arrival(evidenceSpec{target: "192.0.2.52", cursor: "preview"})
	preview.Request.Preview = true
	initial := f.arrive(challenge, preview)
	for _, r := range initial {
		if !r.Created || r.Err != nil {
			t.Fatalf("initial arrival = %+v", r)
		}
	}
	id := initial[1].Candidate
	before := f.candidateOf(id)
	// Only the four live addresses count, across both partitions.
	reserved := f.directAt("192.0.2.10")
	live, refused := f.flood("192.0.2.%d", 1, 3)
	if len(live) != 3 || refused != 0 {
		t.Fatalf("created %d and refused %d, want all three", len(live), refused)
	}
	upgrade := f.arrival(evidenceSpec{target: "192.0.2.52", cursor: "execute", severity: admission.SeverityCritical})
	duplicate := f.arrival(evidenceSpec{target: "192.0.2.1", cursor: "more"})
	results := f.arrive(upgrade, duplicate, upgrade)
	for _, i := range []int{0, 2} {
		wantLedgerReason(t, "preview upgrade", results[i].Err, admission.ReasonQueueOverflow)
	}
	if r := results[1]; r.Err != nil || r.Created || r.Candidate != live[0] {
		t.Fatalf("coalescing into a live block at capacity = %+v", r)
	}
	if got := f.candidateOf(id); !got.Preview || !reflect.DeepEqual(got, before) {
		t.Fatalf("refused upgrade changed the preview: %+v", got)
	}
	key := admission.NoticeKey{Kind: admission.NoticeCapacity, Reason: admission.ReasonQueueOverflow, Check: "ssh_brute", Effect: admission.KindBlockIP.Effect()}
	if got := f.notices()[key]; got.Count != 2 {
		t.Fatalf("overflow notice = %+v, want both refusals together", got)
	}
	if _, err := f.l.Terminate(reserved, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	results = f.arrive(upgrade, f.arrival(evidenceSpec{target: "192.0.2.53", cursor: "next"}))
	if r := results[0]; r.Err != nil || r.Created || r.Candidate != id || f.candidateOf(id).Preview {
		t.Fatalf("upgrade after release = %+v", r)
	}
	wantLedgerReason(t, "after upgrade in the same group", results[1].Err, admission.ReasonQueueOverflow)
}

func TestRangeQueueUpgradeAfterAgeOut(t *testing.T) {
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	oldest := f.queuedAt("192.0.2.1")
	f.tickAt(f.wall.Add(time.Minute))
	for _, addr := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		f.queuedAt(addr)
	}
	_, id := f.enqueue(f.previewRequest("192.0.2.5", "preview", true))
	req := f.previewRequest("192.0.2.5", "execute", false)
	_, _, err := f.l.Enqueue(req)
	wantLedgerReason(t, "direct upgrade at capacity", err, admission.ReasonQueueOverflow)
	f.tickAt(f.candidateOf(oldest).AgeOut)
	if c, created, err := f.l.Enqueue(req); err != nil || created || c.Preview || c.State != admission.StateQueued {
		t.Fatalf("direct upgrade at age-out = %+v, %v, %v", c, created, err)
	}
	if !f.candidateOf(oldest).State.Terminal() || f.candidateOf(id).Preview {
		t.Fatal("upgrade did not take the expired block's position")
	}
}

func TestRangeQueueLargeThreshold(t *testing.T) {
	f := shareFixture(t)
	f.l.SetNetblockPolicy(admission.NetblockPolicy{Threshold: math.MaxInt})
	f.begin()
	if r := f.arrive(f.arrival(evidenceSpec{}))[0]; r.Err != nil || !r.Created {
		t.Fatalf("first block in an empty queue = %+v", r)
	}
}

func TestRangeShareWakeRepeatedLanes(t *testing.T) {
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	start := f.wall
	f.rangeCharges(1, "192.0.2.0/24", admission.LaneDirect, start, 1)
	f.tickAt(start.Add(10 * time.Minute))
	f.rangeCharges(1, "192.0.2.0/24", admission.LaneGeneral, f.wall, 2)
	a, b := f.directAt("192.0.2.1"), f.directAt("192.0.2.2")
	c := f.queuedAt("192.0.2.3")
	if picks := f.schedule(fullSchedule); len(picks) != 0 {
		t.Fatalf("picks over the share = %v", picks)
	}
	f.wantRangeShare("both lanes", a, b, c)
	// The general lane counts both charges. Only the reserved lane can
	// wake on the first release, and only while a direct item is ready.
	pending := map[admission.CandidateID]admission.Answer{a: admission.AnswerPending, b: admission.AnswerPending}
	for _, tc := range []struct {
		answers map[admission.CandidateID]admission.Answer
		want    time.Time
	}{{nil, start.Add(time.Hour)}, {pending, f.wall.Add(time.Hour)}, {nil, start.Add(time.Hour)}} {
		if got, ok, err := f.l.NextWake(tc.answers); err != nil || !ok || !got.Equal(tc.want) {
			t.Fatalf("wake = %v %v %v, want %v", got, ok, err, tc.want)
		}
	}
}
