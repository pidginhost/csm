package store

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// mailRoot is a mail root of target, the check the test central producer
// wraps.
func mailRoot(target, cursor string) evidenceSpec {
	return evidenceSpec{check: "mail_takeover", target: target, cursor: cursor, severity: admission.SeverityCritical}
}

// centralRequest is a block of target central intelligence asked for,
// corroborated by a root of its own.
func (f *ledgerFixture) centralRequest(target, cursor string) admission.CandidateRequest {
	f.t.Helper()
	spec := mailRoot(target, cursor)
	spec.producer = f.mail
	req := f.request(target, f.published(spec))
	req.Entry = admission.EntryCentral
	return req
}

func TestAdmissionLedgerCentralArrivalSetsTheCentralFeature(t *testing.T) {
	f := liveLedgerFixture(t)
	before, _ := f.metaFeatures()
	local := mailRoot("192.0.2.30", "local-1")
	local.producer = f.mail
	if _, id := f.enqueue(f.request("192.0.2.30", f.published(local))); f.candidateOf(id).Central != 0 {
		t.Fatal("a local arrival was marked central")
	}
	if bits, _ := f.metaFeatures(); bits != before {
		t.Fatalf("a local arrival changed the features to %#x", bits)
	}
	c, id := f.enqueue(f.centralRequest("192.0.2.31", "central-1"))
	if c.Central != admission.CentralOnly || f.candidateOf(id).Central != admission.CentralOnly {
		t.Fatalf("central arrival = %+v, want the central mark", c)
	}
	if bits, _ := f.metaFeatures(); bits != before|1<<4 {
		t.Fatalf("features = %#x, want %#x", bits, before|1<<4)
	}
	f.reopen()
	if bits, _ := f.metaFeatures(); bits != before|1<<4 || f.candidateOf(id).Central != admission.CentralOnly {
		t.Fatalf("after reopen: features %#x, mark %v", bits, f.candidateOf(id).Central)
	}
}

func TestAdmissionLedgerCentralPreviewIsMarked(t *testing.T) {
	f := liveLedgerFixture(t)
	req := f.centralRequest("192.0.2.32", "central-2")
	req.Preview = true
	if c, _ := f.enqueue(req); c.Central != admission.CentralOnly || !c.Preview {
		t.Fatalf("central preview = %+v, want a marked preview", c)
	}
}

func TestAdmissionLedgerRefusesUnmarkedCentralCandidate(t *testing.T) {
	f := liveLedgerFixture(t)
	f.enqueue(f.centralRequest("192.0.2.33", "central-3"))
	bits, _ := f.metaFeatures()
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featureCentral))
	if _, err := OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
		t.Fatalf("opened a central candidate without its feature: %v", err)
	}
}

// centralArrivalOf is an arrival of target central intelligence asked for.
func (f *ledgerFixture) centralArrivalOf(target, cursor string) admission.Arrival {
	f.t.Helper()
	spec := mailRoot(target, cursor)
	spec.producer = f.mail
	a := f.arrival(spec)
	a.Request.Entry = admission.EntryCentral
	return a
}

// longPolicyOn counts strikes, two to a long block.
func (f *ledgerFixture) longPolicyOn() {
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour})
}

func (f *ledgerFixture) wantStrikes(addr string, n int) {
	f.t.Helper()
	r, found := f.longRecord(addr)
	if found != (n > 0) || r.Strikes != n {
		f.t.Fatalf("%s strikes = %d (record %v), want %d", addr, r.Strikes, found, n)
	}
}

func TestAdmissionLedgerLocalArrivalClaimsQueuedCentralBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.40"
	central := f.centralRequest(addr, "claim-1")
	root := central.Primary
	queued, id := f.enqueue(central)
	if _, created, err := f.l.Enqueue(f.request(addr, root)); err != nil || created {
		t.Fatalf("local arrival: created %v, %v", created, err)
	}
	if c := f.candidateOf(id); c.Central != 0 || c.Transitions != queued.Transitions {
		t.Fatalf("after a local arrival: mark %v, transitions %d (was %d)", c.Central, c.Transitions, queued.Transitions)
	}
	const other = "192.0.2.41"
	central = f.centralRequest(other, "claim-2")
	_, id = f.enqueue(f.request(other, central.Primary))
	if _, _, err := f.l.Enqueue(central); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.Central != 0 {
		t.Fatalf("a central arrival marked a local block: %v", c.Central)
	}
}

func TestAdmissionLedgerLocalArrivalClaimsInFlightCentralBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	f.longPolicyOn()
	f.begin()
	const addr = "192.0.2.42"
	res := f.arrive(f.centralArrivalOf(addr, "central-1"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	_, a, granted, err := f.l.Reserve(res.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil || !granted {
		t.Fatalf("reserve = %v, %v", granted, err)
	}
	if _, _, granted, err = f.l.Execute(a.Attempt.ID); err != nil || !granted {
		t.Fatalf("execute = %v, %v", granted, err)
	}
	local := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local-1"}))[0]
	wantLedgerReason(t, "local arrival", local.Err, admission.ReasonExistingEffect)
	if local.Claimed {
		t.Fatal("an in-flight claim reported a verified one")
	}
	if c := f.candidateOf(res.Candidate); c.Central != 0 {
		t.Fatalf("in-flight mark = %v, want claimed", c.Central)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	f.wantStrikes(addr, 1)
}

func TestAdmissionLedgerAnsweredLocalArrivalStrikesVerifiedCentralBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	f.longPolicyOn()
	f.begin()
	const addr = "192.0.2.43"
	res := f.arrive(f.centralArrivalOf(addr, "central-1"))[0]
	_, a, _, err := f.l.Reserve(res.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	f.wantStrikes(addr, 0)
	first := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local-1"}))[0]
	wantLedgerReason(t, "first local arrival", first.Err, admission.ReasonExistingEffect)
	if !first.Claimed || f.candidateOf(res.Candidate).Central != 0 {
		t.Fatalf("first local arrival = %+v, mark %v; want a verified claim", first, f.candidateOf(res.Candidate).Central)
	}
	f.wantStrikes(addr, 1)
	second := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local-2"}))[0]
	if second.Claimed {
		t.Fatal("a second local arrival claimed again")
	}
	f.wantStrikes(addr, 1)
}

func TestAdmissionLedgerCentralOnlyBlocksEarnNoStrike(t *testing.T) {
	for _, expired := range []bool{false, true} {
		f := liveLedgerFixture(t)
		f.longPolicyOn()
		f.begin()
		const addr = "192.0.2.44"
		res := f.arrive(f.centralArrivalOf(addr, "central-1"))[0]
		_, a, _, err := f.l.Reserve(res.Candidate, admission.LaneGeneral, f.wall.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
			t.Fatal(err)
		}
		if expired {
			f.tickAt(a.ExpiresAt)
		}
		if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
			t.Fatal(err)
		}
		f.wantStrikes(addr, 0)
	}
}

func TestAdmissionLedgerCentralOnlyGetsNoLongGrant(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.60"
	f.dueBlocks(addr)
	central := f.centralRequest(addr, "central-due")
	_, id := f.enqueue(central)
	f.wantLongGrants([]bool{false}, id)
	f.refuseLong(id)
	stale := f.candidateOf(id)
	if _, _, err := f.l.Enqueue(f.request(addr, central.Primary)); err != nil {
		t.Fatal(err)
	}
	if got, err := f.l.LongGrants([]admission.Candidate{stale}); err != nil || !got[0] {
		t.Fatalf("grants from a stale copy = %v, %v; want the claimed block's grant", got, err)
	}
}

func TestAdmissionLedgerLocalPreviewClaims(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.45"
	central := f.centralRequest(addr, "preview-claim")
	central.Preview = true
	_, id := f.enqueue(central)
	local := f.request(addr, central.Primary)
	local.Preview = true
	if _, _, err := f.l.Enqueue(local); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.Central != 0 || !c.Preview {
		t.Fatalf("after a local preview: mark %v, preview %v", c.Central, c.Preview)
	}
}
