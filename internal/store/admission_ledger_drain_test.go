package store

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// A drained attempt is retired before its expiry, and the ledger records
// when: the ledger reopens in that window, with the event row pending and
// once it is delivered.
func TestAdmissionLedgerReopensAfterADrain(t *testing.T) {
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
	drainedAt := f.wall.Add(25 * time.Hour)
	f.tickAt(drainedAt)
	f.ackAll()
	_, got, _, err := f.l.RetireDrained(a.Attempt.ID, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Retired || got.Drained.IsZero() || !got.Drained.Before(got.ExpiresAt) {
		t.Fatalf("drained attempt = %+v; want the drain recorded before its expiry", got)
	}
	if bits, _ := f.metaFeatures(); bits&featureDrain == 0 {
		t.Fatalf("features %b; want the drain bit", bits)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopen with the drain row pending: %v", err)
	}
	f.ackAll()
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopen after the drain row was delivered: %v", err)
	}
}

// A retirement at the expiry records no drain and sets no drain bit.
func TestAdmissionLedgerRetireAtExpiryRecordsNoDrain(t *testing.T) {
	f := liveLedgerFixture(t)
	_, a := f.admitted(time.Hour)
	if _, _, _, err := f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionUnknown); err != nil {
		t.Fatal(err)
	}
	f.tickAt(a.ExpiresAt)
	f.ackAll()
	_, got, _, err := f.l.RetireDrained(a.Attempt.ID, 24*time.Hour)
	if err != nil || !got.Retired || !got.Drained.IsZero() {
		t.Fatalf("retired at expiry = %+v, %v; want no drain", got, err)
	}
	if bits, _ := f.metaFeatures(); bits&featureDrain != 0 {
		t.Fatalf("features %b; no drain was recorded", bits)
	}
}

// An expired_unproven row for a drained attempt must follow the drain; a
// row from before it, or a drain that is not before the expiry, does not
// match.
func TestAuditStepMatchesADrainedRetirement(t *testing.T) {
	reserved := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	c := admission.Candidate{Key: admission.CandidateKey{Kind: admission.KindBlockIP}}
	a := admission.AttemptRecord{
		State: admission.StateUnknown, Disposition: admission.DispositionUnknown, Retired: true,
		Reserved: reserved, Finished: reserved.Add(time.Minute), ExpiresAt: reserved.Add(7 * 24 * time.Hour),
		Drained: reserved.Add(25 * time.Hour),
	}
	row := admission.AuditRow{Kind: c.Key.Kind, Disposition: admission.DispositionExpiredUnproven, ExpiresAt: a.ExpiresAt, At: a.Drained}
	now := a.Drained.Add(time.Hour)
	if !auditStepMatches(row, a, c, now) {
		t.Fatal("a row at the drain does not match")
	}
	early := row
	early.At = a.Drained.Add(-time.Second)
	if auditStepMatches(early, a, c, now) {
		t.Fatal("a row before the drain matches")
	}
	late := a
	late.Drained = a.ExpiresAt
	lateRow := row
	lateRow.At = late.Drained
	if auditStepMatches(lateRow, late, c, late.Drained) {
		t.Fatal("a drain at the expiry matches")
	}
	undrained := a
	undrained.Drained = time.Time{}
	if auditStepMatches(row, undrained, c, now) {
		t.Fatal("a row before the expiry matches without a drain")
	}
}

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
