package store

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func smallRangeQueue(t *testing.T, ceiling uint32) *ledgerFixture {
	t.Helper()
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(ceiling); err != nil {
		t.Fatal(err)
	}
	f.begin()
	return f
}

// All arrivals share a clock reading. Merging evidence keeps a live
// position's order, while upgrading a preview takes a new range position.
func TestRangeQueueGroupOrder(t *testing.T) {
	for _, mode := range []string{"merge newest", "merge oldest", "upgrade"} {
		t.Run(mode, func(t *testing.T) {
			f := smallRangeQueue(t, 32)
			var group []admission.Arrival
			for _, addr := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
				group = append(group, f.arrival(evidenceSpec{target: addr, cursor: addr}))
			}
			target, victim := "192.0.2.1", 3
			switch mode {
			case "merge newest":
				target = "192.0.2.4"
			case "upgrade":
				group[0].Request.Preview, victim = true, 0
			}
			group = append(group, f.arrival(evidenceSpec{target: target, cursor: "merge"}),
				f.arrival(evidenceSpec{target: "192.0.2.5", cursor: "strong", severity: admission.SeverityCritical}))
			results := f.arrive(group...)
			var ids []admission.CandidateID
			for i, r := range results {
				if r.Err != nil || r.Created != (i != 4) {
					t.Fatalf("arrival %d = %+v", i, r)
				}
				if r.Created {
					ids = append(ids, r.Candidate)
				}
			}
			f.wantEnded(ids, ids[victim])
		})
	}
}

func TestRangeQueueReducedCap(t *testing.T) {
	f := smallRangeQueue(t, 64)
	ids, _ := f.floodAt(admission.SeverityWarning, "192.0.2.%d", 1, 5)
	if len(ids) != 5 {
		t.Fatalf("queued %d blocks, want 5", len(ids))
	}
	preview := f.arrival(evidenceSpec{target: "192.0.2.6", cursor: "preview"})
	preview.Request.Preview = true
	first := f.arrive(preview)[0]
	if first.Err != nil || !first.Created {
		t.Fatalf("preview = %+v", first)
	}
	before := f.candidateOf(first.Candidate)
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	f.reopen()
	// Only the preview's evidence makes the merged block stronger.
	upgrade := f.arrival(evidenceSpec{target: "192.0.2.6", cursor: "execute", severity: admission.SeverityWarning})
	newBlock := f.arrival(evidenceSpec{target: "192.0.2.7", cursor: "new"})
	for _, r := range f.arrive(upgrade, newBlock) {
		wantLedgerReason(t, "over reduced cap", r.Err, admission.ReasonQueueOverflow)
	}
	if !reflect.DeepEqual(f.candidateOf(first.Candidate), before) {
		t.Fatal("refusal changed the preview")
	}
	f.wantEnded(ids)
	if _, err := f.l.Terminate(ids[0], admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	equal := f.arrival(evidenceSpec{target: "192.0.2.8", cursor: "equal", severity: admission.SeverityWarning})
	results := f.arrive(upgrade, equal)
	if r := results[0]; r.Err != nil || r.Created || r.Candidate != first.Candidate || f.candidateOf(first.Candidate).Preview {
		t.Fatalf("upgrade at the reduced cap = %+v", r)
	}
	wantLedgerReason(t, "immediately after displacement", results[1].Err, admission.ReasonQueueOverflow)
	// Stored ties are ordered by candidate ID after the view is rebuilt.
	f.wantEnded(ids[1:], slices.Max(ids[1:]))
}

func TestRangeQueueDisplacementCommitsOnce(t *testing.T) {
	f := smallRangeQueue(t, 32)
	ids, _ := f.floodAt(admission.SeverityHigh, "192.0.2.%d", 1, 3)
	if len(ids) != 3 {
		t.Fatalf("queued %d blocks, want 3", len(ids))
	}
	// Both the executing block and the other range's block are weaker
	// than every displaceable block in the arrival's range.
	weak, _ := f.floodAt(admission.SeverityWarning, "192.0.2.%d", 4, 1)
	other, _ := f.floodAt(admission.SeverityWarning, "198.51.100.%d", 5, 1)
	if len(weak) != 1 || len(other) != 1 {
		t.Fatal("missing weak blocks")
	}
	_, a, granted, err := f.l.Reserve(weak[0], admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil || !granted {
		t.Fatalf("reserve = %v, %v", granted, err)
	}
	if _, _, granted, err = f.l.Execute(a.Attempt.ID); err != nil || !granted {
		t.Fatalf("execute = %v, %v", granted, err)
	}
	f.reopen()
	var ended []admission.CandidateID
	f.l.ObserveRefusals(func(c admission.Candidate, err error, _ time.Time) {
		wantLedgerReason(t, "displaced", err, admission.ReasonQueueOverflow)
		id, _ := c.ID()
		ended = append(ended, id)
	})
	next := f.arrival(evidenceSpec{target: "192.0.2.6", cursor: "strong", severity: admission.SeverityCritical})
	before := f.snapshot()
	f.failNext("group")
	if _, _, err = f.l.EnqueueGroup([]admission.Arrival{next}, nil); err == nil || f.l.failBeforeCommit != nil {
		t.Fatalf("did not reach the injected commit failure: %v", err)
	}
	if len(ended) != 0 || !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("failed commit reported a displacement or changed the ledger")
	}
	r := f.arrive(next)[0]
	if r.Err != nil || !r.Created {
		t.Fatalf("retry = %+v", r)
	}
	victim := slices.Max(ids)
	if !slices.Equal(ended, []admission.CandidateID{victim}) {
		t.Fatalf("reported %v, want only %s", ended, victim)
	}
	f.wantEnded(append(ids, other[0], r.Candidate), victim)
	if got := f.candidateOf(weak[0]); got.State != admission.StateExecuting {
		t.Fatalf("block in flight is %s", got.State)
	}
}

func TestRangeQueueUnsupportedUpgradeKeepsVictim(t *testing.T) {
	f := smallRangeQueue(t, 32)
	ids, _ := f.floodAt(admission.SeverityWarning, "192.0.2.%d", 1, 4)
	if len(ids) != 4 {
		t.Fatalf("queued %d blocks, want 4", len(ids))
	}
	preview := f.arrival(evidenceSpec{target: "192.0.2.5", cursor: "preview"})
	preview.Request.Preview = true
	first := f.arrive(preview)[0]
	if first.Err != nil || !first.Created {
		t.Fatalf("preview = %+v", first)
	}
	before := f.candidateOf(first.Candidate)
	upgrade := f.arrival(evidenceSpec{target: "192.0.2.5", cursor: "execute"})
	upgrade.Request.Entry = admission.EntryNetblock
	newBlock := f.arrival(evidenceSpec{target: "192.0.2.6", cursor: "new"})
	newBlock.Request.Entry = admission.EntryNetblock
	for _, r := range f.arrive(upgrade, newBlock) {
		wantLedgerReason(t, "unsupported block", r.Err, admission.ReasonDisabled)
	}
	f.wantEnded(ids)
	if !reflect.DeepEqual(f.candidateOf(first.Candidate), before) {
		t.Fatal("refusal changed the preview")
	}
}
