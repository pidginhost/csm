package store

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// An unknown attempt longer than the lease drains once the lease has
// passed: its slot and its target hold go before its expiry. Before the
// lease nothing drains.
func TestAdmissionLedgerRetireDrainedReleasesTheSlot(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 5})
	_, a := f.admitted(7 * 24 * time.Hour)
	if _, _, _, err := f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionUnknown); err != nil {
		t.Fatal(err)
	}
	f.ackAll()
	if _, _, _, err := f.l.RetireDrained(a.Attempt.ID, 24*time.Hour); err != admission.ErrNotReady {
		t.Fatalf("drain inside the lease: %v", err)
	}
	f.tickAt(f.wall.Add(25 * time.Hour))
	f.ackAll()
	if _, _, changed, err := f.l.RetireDrained(a.Attempt.ID, 24*time.Hour); err != nil || !changed {
		t.Fatalf("drain after the lease: %v %v", changed, err)
	}
	if records, tally, _ := f.effectRecords(); len(records) != 0 || tally != (admission.EffectTally{}) {
		t.Fatalf("drained unknown kept its slot: %+v %+v", records, tally)
	}
}
