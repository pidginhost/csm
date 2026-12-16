package store

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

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
