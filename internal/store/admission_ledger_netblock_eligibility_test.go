package store

import (
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func TestNetblockClaimsInOneGroup(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	f.begin()
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("192.0.2.2", admission.SeverityHigh, time.Hour)
	var claims []admission.Arrival
	for _, addr := range []string{"192.0.2.3", "192.0.2.4"} {
		res := f.arrive(f.centralArrivalOf(addr, "central-"+addr))[0]
		if res.Err != nil || !res.Created {
			t.Fatalf("central arrival = %+v", res)
		}
		f.verifiedID(res.Candidate, time.Hour)
		claims = append(claims, f.arrival(evidenceSpec{target: addr, cursor: "claim-" + addr}))
	}
	for _, res := range f.arrive(claims...) {
		if res.Claimed == nil {
			t.Fatalf("missing claim: %+v", res)
		}
	}
	f.wantNetblock("both claims", "192.0.2.0/24", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")
	if got := f.netblockRanges(); len(got) != 1 || !slices.Equal(got[0].Roots, []admission.EvidenceID{claims[0].Evidence.ID()}) {
		t.Fatalf("want a single range rooted in the first claim, got %+v", got)
	}
}

// A local claim can arrive after the verified block stopped counting.
// It cannot trigger another preview on the strength of other members.
func TestNetblockLateClaimOutsideWindow(t *testing.T) {
	f := liveLedgerFixture(t)
	rule := netblockOn(3)
	rule.Window = time.Minute
	f.l.SetNetblockPolicy(rule)
	f.begin()
	res := f.arrive(f.centralArrivalOf("192.0.2.4", "central-4"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	f.verifiedID(res.Candidate, time.Hour)
	f.tickAt(f.wall.Add(rule.Window))
	for _, addr := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
	}
	ranges := f.netblockRanges()
	if len(ranges) != 1 {
		t.Fatalf("want one range, got %+v", ranges)
	}
	id, _ := ranges[0].ID()
	if _, changed, err := f.l.EndDryRun(id); err != nil || !changed {
		t.Fatalf("ending preview = %v, %v", changed, err)
	}
	f.tickAt(f.wall.Add(time.Second))
	claim := f.arrival(evidenceSpec{target: "192.0.2.4", cursor: "local-4"})
	if res = f.arrive(claim)[0]; res.Claimed == nil {
		t.Fatalf("missing claim: %+v", res)
	}
	if got := f.netblockRanges(); len(got) != 1 || got[0].State != admission.StateDryRun {
		t.Fatalf("claim outside the window changed the ranges: %+v", got)
	}
}

func TestNetblockReservationRechecksExecution(t *testing.T) {
	f := liveLedgerFixture(t)
	rule := netblockOn(3)
	rule.Execute = true
	f.l.SetNetblockPolicy(rule)
	for _, addr := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
	}
	ranges := f.netblockRanges()
	if len(ranges) != 1 || ranges[0].Preview {
		t.Fatalf("want one executable range, got %+v", ranges)
	}
	id, _ := ranges[0].ID()
	rule.Execute = false
	f.l.SetNetblockPolicy(rule)
	_, _, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantLedgerReason(t, "entry no longer executable", err, admission.ReasonDisabled)
}

func TestUnsupportedNetblockEndsDisabledAtAgeOut(t *testing.T) {
	f := liveLedgerFixture(t)
	rule := netblockOn(3)
	rule.Window = time.Minute
	f.l.SetNetblockPolicy(rule)
	for _, addr := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		f.verifiedWith(addr, admission.SeverityCritical, time.Hour)
	}
	ranges := f.netblockRanges()
	if len(ranges) != 1 {
		t.Fatalf("want one range, got %+v", ranges)
	}
	id, _ := ranges[0].ID()
	f.tickAt(ranges[0].AgeOut)
	_, _, err := f.l.EndDryRun(id)
	wantLedgerReason(t, "unsupported preview", err, admission.ReasonDisabled)
	if err = f.l.Revalidate(); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.Reason != admission.ReasonDisabled || c.State != admission.StateRefused {
		t.Fatalf("unsupported range ended as %+v", c)
	}
}

// A range the ledger refuses while a group of arrivals claims a block costs
// the group nothing: the claim, its count and the group's other arrivals
// commit. Here the claim's evidence predates the source range's ended
// preview, so the range is refused as stale.
func TestNetblockRefusedRangeKeepsTheGroup(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	f.begin()
	res := f.arrive(f.centralArrivalOf("192.0.2.4", "central-4"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	f.verifiedID(res.Candidate, time.Hour)
	f.tickAt(f.wall.Add(10 * time.Minute))
	for _, addr := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
	}
	ranges := f.netblockRanges()
	if len(ranges) != 1 {
		t.Fatalf("want one range, got %+v", ranges)
	}
	id, _ := ranges[0].ID()
	if _, changed, err := f.l.EndDryRun(id); err != nil || !changed {
		t.Fatalf("ending preview = %v, %v", changed, err)
	}
	f.tickAt(f.wall.Add(time.Minute))
	// Observed before the range's root: too old for the range's episode.
	claim := f.arrival(evidenceSpec{target: "192.0.2.4", cursor: "claim-4", age: 5 * time.Minute})
	other := f.arrival(evidenceSpec{target: "198.51.100.9", cursor: "other-9"})
	got := f.arrive(claim, other)
	// The claim keeps its own answer: the block already in force.
	if reason, _ := admission.ReasonOf(got[0].Err); got[0].Claimed == nil || reason != admission.ReasonExistingEffect || got[1].Err != nil || !got[1].Created {
		t.Fatalf("group = %+v", got)
	}
	f.wantNetblock("the claim", "192.0.2.0/24", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")
	if c := f.candidateOf(got[1].Candidate); c.State != admission.StateQueued {
		t.Fatalf("other arrival = %+v", c)
	}
	if ranges = f.netblockRanges(); len(ranges) != 1 || ranges[0].State != admission.StateDryRun {
		t.Fatalf("a refused range changed the ranges: %+v", ranges)
	}
}
