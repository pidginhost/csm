package store

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func TestLocalPreviewCannotGrantLongCentralBlock(t *testing.T) {
	for _, order := range []string{"central first", "local preview first", "both previewed first"} {
		t.Run(order, func(t *testing.T) {
			f := liveLedgerFixture(t)
			const addr = "192.0.2.60"
			f.dueBlocks(addr)
			central := f.centralRequest(addr, "central-due")
			local := f.request(addr, central.Primary)
			local.Preview = true
			local.PreviewTTL = admission.LongLifetime
			preview := central
			preview.Preview = true
			requests := []admission.CandidateRequest{central, local}
			if order == "local preview first" {
				requests = []admission.CandidateRequest{local, central}
			}
			if order == "both previewed first" {
				requests = []admission.CandidateRequest{preview, local, central}
			}
			_, id := f.enqueue(requests[0])
			for _, req := range requests[1:] {
				if _, _, err := f.l.Enqueue(req); err != nil {
					t.Fatal(err)
				}
			}
			f.wantLongGrants([]bool{false}, id)
			if c := f.candidateOf(id); c.Preview || c.Central != admission.CentralOnly || c.PreviewTTL != central.PreviewTTL {
				t.Fatalf("central block inherited preview: %+v", c)
			}
			local.Preview = false
			if _, _, err := f.l.Enqueue(local); err != nil {
				t.Fatal(err)
			}
			f.wantLongGrants([]bool{true}, id)
		})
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
