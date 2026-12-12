package store

import (
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// reserveCovered reserves address work id until expires and fails unless
// the reservation ended it as an existing effect linked to link, with
// nothing spent: no attempt, ceiling unit or set slot.
func (f *ledgerFixture) reserveCovered(id admission.CandidateID, expires time.Time, link admission.EffectLink) admission.Candidate {
	f.t.Helper()
	ceiling, attempts, before := f.ceilingState(), f.attemptRows(), f.candidateOf(id)
	_, tally, _ := f.effectRecords()
	_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, expires)
	if reason, _ := admission.ReasonOf(err); granted || reason != admission.ReasonExistingEffect {
		f.t.Fatalf("Reserve: granted %v, %v; want an existing effect", granted, err)
	}
	c := f.candidateOf(id)
	if c.State != admission.StateRefused || c.Reason != admission.ReasonExistingEffect || c.Link != link || c.Attempts != before.Attempts {
		f.t.Fatalf("candidate %s/%s, link %+v, %d attempts; want refused as an existing effect linked to %+v", c.State, c.Reason, c.Link, c.Attempts, link)
	}
	if _, after, _ := f.effectRecords(); f.ceilingState() != ceiling || f.attemptRows() != attempts || after != tally {
		f.t.Fatal("a covered address spent an attempt, a ceiling unit or a set slot")
	}
	return c
}

// reserveGranted reserves address work id until expires and fails unless
// the reservation was granted.
func (f *ledgerFixture) reserveGranted(id admission.CandidateID, expires time.Time) {
	f.t.Helper()
	if _, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, expires); err != nil || !granted {
		f.t.Fatalf("Reserve: granted %v, %v; want the address reserved", granted, err)
	}
}

// An address a live verified range blocks for the block's whole lifetime
// ends as an existing effect at reservation, linked to the range, and
// nothing is spent. The ending counts once and survives a reopen; the
// owner's ending of the refused pick changes nothing. A retry ends the same
// way. An invalid expiry is refused as before. An observe preview adds no
// element, so the range leaves it alone. An address outside the range is
// reserved as before, and so is a new generation of an address whose own
// verified block lasts longer: only a range covers here.
func TestCoveredAddressIsExistingEffect(t *testing.T) {
	f := liveLedgerFixture(t)
	retry := f.queuedWith("198.51.100.30", admission.SeverityHigh)
	_, first, _, err := f.l.Reserve(retry, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	failed, _, err := f.l.Finish(first.Attempt.ID, admission.DispositionFailed)
	if err != nil {
		t.Fatal(err)
	}
	_, subnet := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
	link := admission.EffectLink{Effect: string(subnet.Attempt.ID), ExpiresAt: subnet.ExpiresAt}
	id := f.queuedWith("198.51.100.20", admission.SeverityHigh)
	tier := f.entryTier(id)
	_, _, _, err = f.l.Reserve(id, admission.LaneGeneral, f.wall)
	wantLedgerReason(t, "an expiry that has passed", err, admission.ReasonInvalid)
	if f.candidateOf(id).State != admission.StateQueued {
		t.Fatal("an invalid expiry ended the covered address")
	}
	c := f.reserveCovered(id, f.wall.Add(time.Hour), link)
	if n := f.countOf(admission.EventEnded, admission.ReasonExistingEffect, tier); n != 1 {
		t.Fatalf("existing-effect endings counted %d, want 1", n)
	}
	again, err := f.l.Terminate(id, admission.ReasonExistingEffect)
	if err != nil || !reflect.DeepEqual(again, c) {
		t.Fatalf("owner ending = %+v, %v; want %+v unchanged", again, err, c)
	}
	f.reopen()
	if back := f.candidateOf(id); !reflect.DeepEqual(back, c) {
		t.Fatalf("reopened %+v, want %+v", back, c)
	}
	f.tickAt(failed.NotBefore)
	if c = f.reserveCovered(retry, time.Time{}, link); c.Attempts != 1 {
		t.Fatalf("retry ended with %d attempts, want its one", c.Attempts)
	}
	if _, _, granted, err := f.l.Observe(f.queuedWith("198.51.100.50", admission.SeverityHigh), admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("Observe: granted %v, %v; want the preview recorded", granted, err)
	}
	f.reserveGranted(f.queuedWith("192.0.2.20", admission.SeverityHigh), f.wall.Add(time.Hour))
	f.verifiedWith("192.0.2.40", admission.SeverityHigh, 3*time.Hour)
	f.nextGeneration()
	_, again40 := f.enqueue(f.request("192.0.2.40", f.published(evidenceSpec{target: "192.0.2.40", cursor: "again-192.0.2.40", severity: admission.SeverityHigh})))
	f.reserveGranted(again40, f.wall.Add(time.Hour))
}

// A block that would outlive the covering range keeps its own lifetime: it
// is reserved beside the range. A block ending with the range is covered.
func TestBlockOutlivingRangeIsNotCovered(t *testing.T) {
	f := liveLedgerFixture(t)
	_, subnet := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	f.reserveGranted(f.queuedWith("198.51.100.20", admission.SeverityHigh), subnet.ExpiresAt.Add(time.Second))
	f.reserveCovered(f.queuedWith("198.51.100.21", admission.SeverityHigh), subnet.ExpiresAt,
		admission.EffectLink{Effect: string(subnet.Attempt.ID), ExpiresAt: subnet.ExpiresAt})
}

// A range past its expiry covers nothing: an address inside it is reserved.
func TestExpiredRangeDoesNotCover(t *testing.T) {
	f := liveLedgerFixture(t)
	_, subnet := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	f.tickAt(subnet.ExpiresAt)
	f.reserveGranted(f.queuedWith("198.51.100.20", admission.SeverityHigh), f.wall.Add(time.Minute))
}

// Only a verified range that still holds its slots covers an address: a
// range reserved, of unknown outcome or gone from the kernel does not.
func TestUnverifiedRangeDoesNotCover(t *testing.T) {
	ranged := func(f *ledgerFixture) admission.AttemptRecord {
		_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
		_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(2*time.Hour))
		if err != nil {
			f.t.Fatal(err)
		}
		return a
	}
	for name, setup := range map[string]func(f *ledgerFixture){
		"reserved": func(f *ledgerFixture) { ranged(f) },
		"unknown": func(f *ledgerFixture) {
			a := ranged(f)
			if _, _, _, err := f.l.Execute(a.Attempt.ID); err != nil {
				f.t.Fatal(err)
			}
			if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionUnknown); err != nil {
				f.t.Fatal(err)
			}
		},
		"gone": func(f *ledgerFixture) {
			f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
			for range 2 {
				asked, err := f.l.HeldEffects(10)
				if err != nil || len(asked) != 1 {
					f.t.Fatalf("held batch %+v, %v; want the range", asked, err)
				}
				if _, err = f.l.ObserveHeld(asked, []bool{false}); err != nil {
					f.t.Fatal(err)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			setup(f)
			if records, _, _ := f.effectRecords(); len(records) != 1 || records[0].Verified() && records[0].Holds() {
				t.Fatalf("records %+v; want one range that is not live and verified", records)
			}
			f.reserveGranted(f.queuedWith("198.51.100.20", admission.SeverityHigh), f.wall.Add(time.Hour))
		})
	}
}
