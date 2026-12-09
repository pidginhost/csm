package store

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// verifiedCentral is a verified block of target that central intelligence
// alone asked for.
func (f *ledgerFixture) verifiedCentral(target, cursor string) admission.AttemptRecord {
	f.t.Helper()
	spec := mailRoot(target, cursor)
	spec.producer = f.mail
	arrival := f.arrival(spec)
	arrival.Request.Entry = admission.EntryCentral
	res := f.arrive(arrival)[0]
	if res.Err != nil {
		f.t.Fatal(res.Err)
	}
	_, a, _, err := f.l.Reserve(res.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		f.t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		f.t.Fatal(err)
	}
	return a
}

// claimVictim marks h's record claimed by a pending eviction.
func (f *ledgerFixture) claimVictim(h HeldEffect) {
	f.t.Helper()
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		rec, key, eligible, err := heldRecord(tx, h)
		if err != nil || !eligible {
			return fmt.Errorf("record %+v: eligible %v, %w", h, eligible, err)
		}
		rec.EvictedBy = admission.ActionID("act_" + strings.Repeat("e", 32))
		data, err := rec.MarshalBinary()
		if err != nil {
			return err
		}
		return tx.Bucket([]byte(admissionEffectsBucket)).Put(key, data)
	}); err != nil {
		f.t.Fatal(err)
	}
}

// A lift marks a verified central-only block gone at once: its slot frees
// for waiting work, the held list drops it, and a second lift finds
// nothing to lift.
func TestAdmissionLedgerLiftsACentralOnlyBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	f.l.SetOccupants(&fullGeneral)
	const addr = "192.0.2.50"
	a := f.verifiedCentral(addr, "central-1")
	waiting := f.queuedWith("192.0.2.51", admission.SeverityWarning)
	if picks, err := f.l.Schedule(allSlots, nil); err != nil || len(picks) != 0 {
		t.Fatalf("a full partition scheduled %+v %v", picks, err)
	}
	f.tickAt(f.wall.Add(time.Minute))
	h, ok, err := f.l.LiftCentral(f.target(addr))
	want := HeldEffect{Action: a.Attempt.ID, Target: f.target(addr), ExpiresAt: a.ExpiresAt}
	if err != nil || !ok || h != want {
		t.Fatalf("lift = %+v %v %v, want %+v", h, ok, err, want)
	}
	if rec, _ := f.effectOf(a); !rec.Gone.Equal(f.wall) || rec.Holds() {
		t.Fatalf("lifted record %+v, want gone at %v", rec, f.wall)
	}
	if c := f.candidateOf(a.Attempt.Candidate); c.Central != admission.CentralLifted || c.State != admission.StateVerified {
		t.Fatalf("lifted candidate %+v", c)
	}
	if held, heldErr := f.l.HeldEffects(10); heldErr != nil || len(held) != 0 {
		t.Fatalf("held after the lift: %+v %v", held, heldErr)
	}
	picks, err := f.l.Schedule(allSlots, nil)
	if err != nil || len(picks) != 1 || picks[0].ID != waiting {
		t.Fatalf("after the lift: %+v %v", picks, err)
	}
	if _, ok, err = f.l.LiftCentral(f.target(addr)); err != nil || ok {
		t.Fatalf("second lift = %v %v", ok, err)
	}
	f.reopen()
	if c := f.candidateOf(a.Attempt.Candidate); c.Central != admission.CentralLifted {
		t.Fatalf("after reopen: %+v", c)
	}
}

// Only a verified central-only block that still holds its slot is lifted.
// Anything else answers false and changes nothing.
func TestAdmissionLedgerRefusesToLiftAClaimedBlock(t *testing.T) {
	for name, setup := range map[string]func(f *ledgerFixture) string{
		"nothing there": func(*ledgerFixture) string { return "192.0.2.57" },
		"local claim": func(f *ledgerFixture) string {
			a := f.verifiedCentral("192.0.2.52", "central-1")
			err := f.arrive(f.arrival(evidenceSpec{target: "192.0.2.52", cursor: "local-1"}))[0].Err
			if reason, ok := admission.ReasonOf(err); !ok || reason != admission.ReasonExistingEffect {
				f.t.Fatalf("local arrival = %v, want existing_effect", err)
			}
			if c := f.candidateOf(a.Attempt.Candidate); c.Central != 0 {
				f.t.Fatalf("the local arrival left %+v central", c)
			}
			return "192.0.2.52"
		},
		"local block": func(f *ledgerFixture) string {
			f.verifiedWith("192.0.2.53", admission.SeverityWarning, time.Hour)
			return "192.0.2.53"
		},
		"claimed victim": func(f *ledgerFixture) string {
			a := f.verifiedCentral("192.0.2.54", "central-2")
			// Central blocks sit at the top tier, so nothing a test can
			// queue evicts one: claim the record as a pending eviction does.
			f.claimVictim(HeldEffect{Action: a.Attempt.ID, Target: f.target("192.0.2.54"), ExpiresAt: a.ExpiresAt})
			return "192.0.2.54"
		},
		"later generation": func(f *ledgerFixture) string {
			f.verifiedCentral("192.0.2.56", "central-3")
			asked, err := f.l.HeldEffects(10)
			if err != nil || len(asked) != 1 {
				f.t.Fatalf("held %+v %v", asked, err)
			}
			f.observeHeld(asked, false)
			f.observeHeld(asked, false)
			if res := f.arrive(f.centralArrivalOf("192.0.2.56", "central-4"))[0]; res.Err != nil || !res.Created {
				f.t.Fatalf("readmission = %+v", res)
			}
			return "192.0.2.56"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.begin()
			addr := setup(f)
			before := f.snapshot()
			if h, ok, err := f.l.LiftCentral(f.target(addr)); err != nil || ok || h != (HeldEffect{}) {
				t.Fatalf("lift = %+v %v %v, want none", h, ok, err)
			}
			if !maps.Equal(before, f.snapshot()) {
				t.Fatal("a refused lift changed the ledger")
			}
		})
	}
	f := newLedgerFixture(t)
	h, ok, err := f.l.LiftCentral(f.target("192.0.2.58"))
	wantLedgerReason(t, "before live start", err, admission.ReasonEngineUnavailable)
	if ok || h != (HeldEffect{}) {
		t.Fatalf("a ledger that never started live returned %+v, %v", h, ok)
	}
}

// No local request asked for a lifted block, so a local arrival in its
// episode is a new block whatever its observation time. A central arrival
// keeps the removal gate.
func TestAdmissionLedgerLocalArrivalReadmitsALiftedBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	const addr = "192.0.2.60"
	a := f.verifiedCentral(addr, "central-1")
	first := f.candidateOf(a.Attempt.Candidate)
	f.tickAt(f.wall.Add(2 * time.Minute))
	if _, ok, err := f.l.LiftCentral(f.target(addr)); err != nil || !ok {
		t.Fatalf("lift = %v %v", ok, err)
	}
	f.tickAt(f.wall.Add(time.Minute))
	// Observed one minute before the lift.
	const early = 2 * time.Minute
	spec := mailRoot(addr, "central-2")
	spec.producer, spec.age = f.mail, early
	central := f.arrival(spec)
	central.Request.Entry = admission.EntryCentral
	wantLedgerReason(t, "central arrival from before the lift", f.arrive(central)[0].Err, admission.ReasonExistingEffect)
	res := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local-1", age: early}))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("local arrival = %+v", res)
	}
	c := f.candidateOf(res.Candidate)
	if c.Key.Episode != first.Key.Episode || c.Key.Generation != first.Key.Generation+1 || c.State != admission.StateQueued || c.Central != 0 {
		t.Fatalf("readmission %+v, want local generation %d of episode %v", c, first.Key.Generation+1, first.Key.Episode)
	}
}

// Startup settles a lifted block like a gone one, so a stop between the
// ledger lift and the firewall lift removes its row at the next start. A
// held block keeps its row.
func TestAdmissionLedgerStartupSettlesLiftedBlocks(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	lifted := f.verifiedCentral("192.0.2.10", "central-1")
	held := f.verifiedCentral("192.0.2.11", "central-2")
	if _, ok, err := f.l.LiftCentral(f.target("192.0.2.10")); err != nil || !ok {
		t.Fatalf("lift = %v %v", ok, err)
	}
	ids := []string{string(lifted.Attempt.ID), string(held.Attempt.ID)}
	readers := map[string]func(*DB, []string) ([]string, error){"settled": ReadSettledBlockActions, "unproven": ReadUnprovenBlockActions}
	for name, read := range readers {
		if got, err := read(f.db, ids); err != nil || !reflect.DeepEqual(got, []string{string(lifted.Attempt.ID)}) {
			t.Errorf("%s: %v %v, want the lifted block only", name, got, err)
		}
	}
}

// LiftedBlocks names each lifted block that has not expired, so an owner
// start can lift a row that a startup without the ledger restored.
func TestAdmissionLedgerListsLiftedBlocks(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	f.verifiedCentral("192.0.2.10", "central-1")
	f.verifiedCentral("192.0.2.11", "central-2")
	h, ok, err := f.l.LiftCentral(f.target("192.0.2.10"))
	if err != nil || !ok {
		t.Fatalf("lift = %v %v", ok, err)
	}
	if got, err := f.l.LiftedBlocks(); err != nil || !reflect.DeepEqual(got, []HeldEffect{h}) {
		t.Fatalf("lifted = %+v %v, want %+v", got, err, h)
	}
	f.tickAt(h.ExpiresAt.Add(time.Second))
	if got, err := f.l.LiftedBlocks(); err != nil || len(got) != 0 {
		t.Fatalf("lifted after expiry = %+v %v, want none", got, err)
	}
}

// Startup must not remove a row when the candidate and the effect disagree.
func TestAdmissionLedgerLiftedBlocksRequiresGoneEffect(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	a := f.verifiedCentral("192.0.2.12", "central-1")
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		c, err := loadCandidate(tx, a.Attempt.Candidate)
		if err != nil {
			return err
		}
		c.Central = admission.CentralLifted
		return putCandidate(tx, c)
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.l.LiftedBlocks(); !errors.Is(err, admission.ErrCorruptRecord) || len(got) != 0 {
		t.Fatalf("lifted = %+v, error = %v, want ledger damage", got, err)
	}
}
