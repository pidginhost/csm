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
		if _, _, granted, err := f.l.Reserve(picks[0].ID, picks[0].Lane, f.wall.Add(time.Hour)); err != nil || !granted {
			t.Fatalf("reserve %s = %v, %v", picks[0].ID, granted, err)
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
		if c, changed, err := f.l.EndDryRun(p.ID); err != nil || !changed || c.State != admission.StateDryRun {
			t.Fatalf("end preview %s = %v, %v, %v", p.ID, c.State, changed, err)
		}
	}
	if n := f.capacityNotices(admission.ReasonStorageShare); n != 0 {
		t.Fatalf("previews raised %d capacity notices", n)
	}
}

// Two checks enter through the same path. After the first pick only one
// member of its check is left, so it wins the second reserved turn.
func TestAdmissionLedgerPreviewCountsRemainingChecks(t *testing.T) {
	f := newLedgerFixture(t)
	var ids []admission.CandidateID
	for i, mail := range []bool{true, false, false, true} {
		addr := fmt.Sprintf("192.0.2.%d", i+1)
		spec := evidenceSpec{producer: f.c2, check: "c2_connection", target: addr, cursor: "cursor=" + addr, severity: admission.SeverityCritical}
		if mail {
			spec.producer, spec.check = f.mail, "mail_takeover"
		}
		_, id := f.enqueue(f.request(addr, f.published(spec)))
		ids = append(ids, id)
		f.tickAt(f.wall.Add(time.Second))
	}
	want := []admission.CandidateID{ids[0], ids[3], ids[1], ids[2]}
	picks := f.preview(nil)
	if !slices.Equal(pickIDs(picks), want) || picks[1].Lane != admission.LaneDirect {
		t.Fatalf("preview = %+v, want %v on the direct lane", picks, want)
	}
}

// A history promise belongs to the scope. A new source can change both
// the next member and the exact instant that the scope can afford it.
func TestAdmissionLedgerWakeFollowsHeldSourceTurn(t *testing.T) {
	f := newLedgerFixture(t)
	ids := f.fill(3, evidenceSpec{})
	credit := f.cost(ids[0])
	f.adjustStorage(func(s *admission.StorageState) { s.General.Credit = uint64(credit) * uint64(time.Second) })
	picks := f.schedule(fullSchedule)
	if len(picks) != 1 {
		t.Fatalf("first turn = %+v", picks)
	}
	if _, _, granted, err := f.l.Reserve(picks[0].ID, picks[0].Lane, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("reserve = %v, %v", granted, err)
	}
	f.tickAt(f.wall.Add(time.Second))
	primary := f.published(evidenceSpec{cursor: "primary"})
	support := f.published(evidenceSpec{cursor: "support"})
	req := f.request("192.0.2.10", primary, support)
	req.Entry = admission.EntryChallengeTimeout
	_, late := f.enqueue(req)
	need := f.cost(late)
	if need <= credit {
		t.Fatalf("new source costs %d, want more than %d", need, credit)
	}
	f.adjustStorage(func(s *admission.StorageState) { s.General.Credit = uint64(credit) * uint64(time.Second) })
	if at, ok, err := f.l.NextWake(pendingSet(late)); err != nil || !ok || !at.Equal(f.wall) {
		t.Fatalf("with the new source pending, wake = %v %v %v, want now", at, ok, err)
	}
	general, _ := admission.HistoryLanes()
	rate := admission.HistoryRate(general)
	want := f.wall.Add(time.Duration((uint64(need-credit)*uint64(time.Second) + rate - 1) / rate))
	for range 2 {
		if at, ok, err := f.l.NextWake(nil); err != nil || !ok || !at.Equal(want) {
			t.Fatalf("wake = %v %v %v, want %v", at, ok, err, want)
		}
		if picks = f.schedule(fullSchedule); len(picks) != 0 {
			t.Fatalf("served before the new head earned its credit: %+v", picks)
		}
	}
	f.tickAt(want)
	if at, ok, err := f.l.NextWake(nil); err != nil || !ok || !at.Equal(f.wall) {
		t.Fatalf("at refill, wake = %v %v %v, want now", at, ok, err)
	}
	if picks = f.schedule(fullSchedule); len(picks) != 1 || picks[0].ID != late || picks[0].Bytes != need {
		t.Fatalf("at refill = %+v, want %s costing %d", picks, late, need)
	}
}
