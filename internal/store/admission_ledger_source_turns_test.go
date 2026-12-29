package store

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// A burst of derived blocks spends the history credit as fast as it comes
// back. A block another detector asks for later must not wait behind the
// whole burst.
func TestAdmissionLedgerBurstDoesNotDelayAnotherSource(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
		t.Fatal(err)
	}
	queue := func(addr string, via admission.Entry) admission.CandidateID {
		req := f.request(addr, f.published(evidenceSpec{target: addr, cursor: "cursor=" + addr}))
		req.Entry = via
		_, id := f.enqueue(req)
		return id
	}
	for i := range 12 {
		queue(fmt.Sprintf("192.0.2.%d", i+1), admission.EntryChallengeTimeout)
	}
	f.tickAt(f.wall.Add(time.Second))
	late := queue("198.51.100.7", admission.EntryScan)
	var order []admission.CandidateID
	for range 4 {
		cost := f.cost(late)
		f.adjustStorage(func(s *admission.StorageState) { s.General.Credit = uint64(cost+cost/2) * uint64(time.Second) })
		if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.Equal(f.wall) {
			t.Fatalf("wake with credit for one block = %v %v %v, want now", wake, ok, err)
		}
		picks := f.schedule(fullSchedule)
		if len(picks) != 1 {
			t.Fatalf("picks with credit for one block = %+v", picks)
		}
		if _, _, _, err := f.l.Reserve(picks[0].ID, picks[0].Lane, f.wall.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		order = append(order, picks[0].ID)
	}
	if turn := slices.Index(order, late); turn != 1 {
		t.Fatalf("the other source was served at turn %d of %v, want the second turn", turn, order)
	}
}

// A preview of a block the older path applies takes no history from real
// blocks: it is served while the credit is spent, and its wait or ending
// raises no notice.
func TestAdmissionLedgerBlockPreviewNeedsNoHistoryCredit(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
		t.Fatal(err)
	}
	f.adjustStorage(func(s *admission.StorageState) { s.General.Credit = 0 })
	var ids []admission.CandidateID
	for i := range 3 {
		addr := fmt.Sprintf("192.0.2.%d", i+1)
		req := f.request(addr, f.published(evidenceSpec{target: addr, cursor: "cursor=" + addr, severity: admission.SeverityCritical}))
		req.Preview, req.PreviewTTL = true, 720*time.Hour
		_, id := f.enqueue(req)
		ids = append(ids, id)
	}
	picks := f.schedule(fullSchedule)
	if len(picks) != len(ids) {
		t.Fatalf("picks = %+v, want every preview", picks)
	}
	for _, p := range picks {
		if p.Bytes != 0 || p.Cost != 0 {
			t.Fatalf("preview pick takes budget: %+v", p)
		}
		if _, _, err := f.l.EndDryRun(p.ID); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.capacityNotices(admission.ReasonStorageShare); n != 0 {
		t.Fatalf("previews raised %d capacity notices", n)
	}
}
