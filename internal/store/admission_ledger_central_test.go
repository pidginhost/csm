package store

import (
	"encoding/binary"
	"errors"
	"testing"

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
