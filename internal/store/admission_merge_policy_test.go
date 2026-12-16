package store

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// A local preview makes an executable central block local, so a withdrawal
// cannot lift what the older path applies, but it never earns that block the
// long lifetime. Only an executable local request does.
func TestLocalPreviewClaimsCentralBlockWithoutLengtheningIt(t *testing.T) {
	const addr = "192.0.2.60"
	preview := func(r admission.CandidateRequest) admission.CandidateRequest {
		r.Preview = true
		return r
	}
	for _, tc := range []struct {
		name string
		// asked lists the requests in order from the central and the local one.
		asked func(central, local admission.CandidateRequest) []admission.CandidateRequest
		long  bool
	}{
		{"central first", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{c, preview(l)}
		}, false},
		{"preview first", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{preview(l), c}
		}, false},
		{"both previewed first", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{preview(c), preview(l), c}
		}, false},
		{"repeated preview and central", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{c, preview(l), preview(l), c}
		}, false},
		{"executable local last", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{c, preview(l), l}
		}, true},
		{"executable local after an upgrade", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{preview(l), c, l}
		}, true},
		{"executable local before the preview", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{c, l, preview(l)}
		}, true},
		{"executable local first", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{l, c, preview(l)}
		}, true},
		{"local preview executed", func(c, l admission.CandidateRequest) []admission.CandidateRequest {
			return []admission.CandidateRequest{preview(c), preview(l), l, c}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.dueBlocks(addr)
			// LiftCentral looks up the verified generation through its episode.
			f.begin()
			central := f.centralArrivalOf(addr, "central-due")
			local := central.Request
			local.Entry = 0
			var id admission.CandidateID
			for i, req := range tc.asked(central.Request, local) {
				r := f.arrive(admission.Arrival{Request: req, Evidence: central.Evidence})[0]
				if i == 0 {
					id = r.Candidate
				}
				if r.Err != nil || r.Created != (i == 0) || r.Candidate != id {
					t.Fatalf("arrival %d: %+v", i, r)
				}
			}
			for range 2 {
				if c := f.candidateOf(id); c.Central != 0 || c.Preview {
					t.Fatalf("merged block = %+v, want an executable local one", c)
				}
				f.wantLongGrants([]bool{tc.long}, id)
				f.reopen()
				f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 1, Interval: 24 * time.Hour})
				f.l.SetOccupants(&admission.SetOccupancy{Limit: 4})
			}
			if tc.long {
				f.reserveLong(id)
				return
			}
			bits, _ := f.metaFeatures()
			if bits&featurePreviewClaim == 0 {
				t.Fatalf("features = %#x, want the preview claim bit", bits)
			}
			f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featurePreviewClaim))
			if _, err := OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
				t.Fatalf("opened a preview claim without its feature: %v", err)
			}
			f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits))
			f.refuseLong(id)
			_, a, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
			if err != nil || !granted {
				t.Fatalf("short reservation = %v, %v", granted, err)
			}
			if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
				t.Fatal(err)
			}
			if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
				t.Fatal(err)
			}
			episode, _ := f.episodeAt(addr)
			line, ok := episode.Line(admission.KindBlockIP)
			if !ok || line.Candidate != id || line.VerifiedGeneration != line.Generation {
				t.Fatalf("withdrawal cannot find the verified block: %+v", line)
			}
			if h, ok, err := f.l.LiftCentral(f.target(addr)); err != nil || ok {
				t.Fatalf("withdrawal lifted a block a local detection asked for: %+v, %v", h, err)
			}
			f.reopen()
		})
	}
}

// While admission only previews central blocks, a local preview stores
// nothing an older build cannot read.
func TestPreviewClaimOfCentralPreviewStoresNoMark(t *testing.T) {
	f := liveLedgerFixture(t)
	for i, addr := range []string{"192.0.2.60", "192.0.2.61"} {
		central := f.centralRequest(addr, "central-"+addr)
		local := f.request(addr, central.Primary)
		central.Preview, local.Preview = true, true
		requests := []admission.CandidateRequest{central, local}
		if i == 1 {
			slices.Reverse(requests)
		}
		_, id := f.enqueue(requests[0])
		if _, _, err := f.l.Enqueue(requests[1]); err != nil {
			t.Fatal(err)
		}
		if bits, _ := f.metaFeatures(); bits&featurePreviewClaim != 0 || f.candidateOf(id).PreviewClaimed {
			t.Fatalf("a preview stored the claim mark: features %#x, %+v", bits, f.candidateOf(id))
		}
		local.Preview = false
		for _, req := range []admission.CandidateRequest{local, central} {
			c, created, err := f.l.Enqueue(req)
			if err != nil || created || c.Preview || c.Central != 0 || c.PreviewClaimed {
				t.Fatalf("local execution with central preview = %+v, created %t, %v", c, created, err)
			}
		}
		if bits, _ := f.metaFeatures(); bits&featurePreviewClaim != 0 {
			t.Fatalf("a central preview alone required the claim feature: %#x", bits)
		}
	}
}

// An executed central preview no local detection joined stays central-only,
// so a withdrawal can lift it.
func TestExecutedCentralPreviewStaysCentralOnly(t *testing.T) {
	f := liveLedgerFixture(t)
	central := f.centralRequest("192.0.2.60", "central")
	preview := central
	preview.Preview = true
	_, id := f.enqueue(preview)
	if _, _, err := f.l.Enqueue(central); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.Preview || c.Central != admission.CentralOnly || c.PreviewClaimed {
		t.Fatalf("executed central preview = %+v, want a central-only block", c)
	}
}

// The first reservation pays for the stored block, so a claim while it waits
// for a retry adds no mark. Its lifetime is already fixed.
func TestPreviewClaimOfRetryKeepsItsCharge(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.60"
	central := f.centralRequest(addr, "central")
	_, id := f.enqueue(central)
	cost := f.cost(id)
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionFailed); err != nil {
		t.Fatal(err)
	}
	local := f.request(addr, central.Primary)
	local.Preview = true
	if _, _, err = f.l.Enqueue(local); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.State != admission.StateQueued || c.Attempts != 1 || c.Central != 0 || c.PreviewClaimed {
		t.Fatalf("claimed retry = %+v, want a local block without the mark", c)
	}
	f.reopen()
	if h, found := f.historyEntry(id); !found || h.Charged() != cost || f.cost(id) > cost {
		t.Fatalf("late claim changed the initial charge of %d: %+v", cost, h)
	}
}

// A local executable request after the first reservation cannot change
// the lifetime or the history charge of a preview-claimed block.
func TestPreviewClaimSurvivesRetry(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	const addr = "192.0.2.61"
	central := f.centralArrivalOf(addr, "central")
	local := f.arrival(evidenceSpec{target: addr, cursor: "local"})
	local.Request.Preview = true
	results := f.arrive(central, local)
	id := results[0].Candidate
	if results[0].Err != nil || !results[0].Created || results[1].Err != nil || results[1].Created || results[1].Candidate != id {
		t.Fatalf("group did not merge: %+v", results)
	}
	cost := f.cost(id)
	expiry := f.wall.Add(time.Hour)
	f.finishArrival(id, expiry, admission.DispositionFailed)
	local.Request.Preview = false
	local.Request.PreviewTTL = 2 * time.Hour
	wantLedgerReason(t, "retry", f.arrive(local)[0].Err, admission.ReasonExistingEffect)
	f.reopen()
	c := f.candidateOf(id)
	if c.State != admission.StateQueued || c.Attempts != 1 || !c.PreviewClaimed || c.Central != 0 || !c.ExpiresAt.Equal(expiry) {
		t.Fatalf("retry changed the claimed block: %+v", c)
	}
	f.longPolicyOn()
	f.tickAt(c.NotBefore)
	f.finishArrival(id, expiry, admission.DispositionApplied)
	f.wantStrikes(addr, 1)
	f.reopen()
	if h, found := f.historyEntry(id); !found || h.Charged() != cost || f.cost(id) != cost {
		t.Fatalf("retried history = %+v, want the initial charge of %d", h, cost)
	}
}

func TestMergeComparesIncomingPrimary(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.20"
	first := f.previewRequest(addr, "first", false)
	first.PreviewTTL = time.Hour
	_, id := f.enqueue(first)
	root := f.mint(evidenceSpec{target: addr, finding: "00000000000000ab", cursor: "second"})
	if _, err := f.l.PublishEvidence(root); err != nil {
		t.Fatal(err)
	}
	f.l.SetLifetime(func(c admission.Candidate) time.Duration {
		if c.FindingID == root.FindingID() && c.Check == root.Check() {
			return 2 * time.Hour
		}
		return time.Minute
	})
	if _, _, err := f.l.Enqueue(f.request(addr, root.ID())); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.PreviewTTL != 0 || c.FindingID != root.FindingID() {
		t.Fatalf("wrong primary %s lifetime %v", c.FindingID, c.PreviewTTL)
	}
}
