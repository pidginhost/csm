package store

import (
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

func (f *ledgerFixture) lift(target string) HeldEffect {
	f.t.Helper()
	h, ok, err := f.l.LiftCentral(f.target(target))
	if err != nil || !ok {
		f.t.Fatalf("lift = %+v, %v, %v", h, ok, err)
	}
	return h
}

func TestLiftedBlockAllowsLocalEvidenceAcrossPreviews(t *testing.T) {
	const addr = "192.0.2.61"
	for _, served := range []bool{false, true} {
		t.Run(fmt.Sprintf("served=%t", served), func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.begin()
			a := f.verifiedCentral(addr, "central")
			old := f.arrival(evidenceSpec{target: addr, cursor: "local", age: time.Minute})
			f.tickAt(f.wall.Add(time.Minute))
			f.lift(addr)
			f.tickAt(f.wall.Add(time.Minute))
			f.placePreview(f.arrival(evidenceSpec{target: addr, cursor: "preview-1"}), true)
			f.tickAt(f.wall.Add(time.Minute))
			preview := f.placePreview(f.arrival(evidenceSpec{target: addr, cursor: "preview-2"}), served)

			got := f.arrive(old)[0]
			if got.Err != nil || got.Created != served || (!served && got.Candidate != preview) {
				t.Fatalf("local arrival after previews = %+v", got)
			}
			generation := uint32(3)
			if served {
				generation++
			}
			c := f.candidateOf(got.Candidate)
			row, _ := f.episodeAt(addr)
			line, _ := row.Line(admission.KindBlockIP)
			if c.State != admission.StateQueued || c.Preview || c.Key.Generation != generation || c.Key.Episode != row.ID ||
				line.VerifiedGeneration != 1 || line.Candidate != got.Candidate || !row.Verified.Equal(a.ExpiresAt) {
				t.Fatalf("local candidate %+v, episode %+v", c, row)
			}
		})
	}
}

func TestForgottenLocalReturnAfterLiftKeepsItsFrontier(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	const addr = "192.0.2.62"
	f.verifiedCentral(addr, "central")
	f.lift(addr)
	f.tickAt(f.wall.Add(time.Minute))
	local := f.arrival(evidenceSpec{target: addr, cursor: "local"})
	got := f.arrive(local)[0]
	if got.Err != nil || !got.Created {
		t.Fatalf("first return = %+v", got)
	}
	if _, err := f.l.Terminate(got.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	wantLedgerReason(t, "refused local replay", f.arrive(local)[0].Err, admission.ReasonStale)
	f.endMany(admission.MaxEndedCandidates)
	row, _ := f.episodeAt(addr)
	line, _ := row.Line(admission.KindBlockIP)
	if line.Candidate != "" || line.Generation != 2 || line.VerifiedGeneration != 1 {
		t.Fatalf("expected forgotten return, got %+v", line)
	}
	wantLedgerReason(t, "forgotten local replay", f.arrive(local)[0].Err, admission.ReasonStale)
	f.tickAt(f.wall.Add(time.Minute))
	got = f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "later"}))[0]
	if got.Err != nil || !got.Created || f.candidateOf(got.Candidate).Key.Generation != 3 {
		t.Fatalf("fresh return = %+v", got)
	}
}

func TestLiftCentralRejectsUnreadableRows(t *testing.T) {
	for _, name := range []string{"episode", "candidate", "missing candidate", "effect", "missing effect", "missing feature", "missing effects bucket"} {
		t.Run(name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.begin()
			const addr = "192.0.2.63"
			a := f.verifiedCentral(addr, "central")
			target := f.target(addr)
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
				bucket, key := admissionEpisodesBucket, []byte(target.Key())
				switch name {
				case "candidate", "missing candidate":
					bucket, key = admissionCandidatesBucket, []byte(a.Attempt.Candidate)
				case "missing feature":
					return tx.Bucket([]byte(admissionMetaBucket)).Delete(admissionFeaturesKey)
				case "missing effects bucket":
					return tx.DeleteBucket([]byte(admissionEffectsBucket))
				case "effect", "missing effect":
					bucket = admissionEffectsBucket
					var err error
					if key, err = effectKey(a); err != nil {
						return err
					}
				}
				b := tx.Bucket([]byte(bucket))
				if err := b.Delete(key); err != nil {
					return err
				}
				if name == "missing candidate" || name == "missing effect" {
					return nil
				}
				_, err := b.CreateBucket(key)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			before := f.snapshot()
			if h, ok, err := f.l.LiftCentral(target); !isCorrupt(err) || ok || h != (HeldEffect{}) {
				t.Fatalf("damaged %s gave %+v, %v, %v", name, h, ok, err)
			}
			if !maps.Equal(before, f.snapshot()) {
				t.Fatal("damaged lift changed the ledger")
			}
		})
	}
}

func TestLiftedCandidateRequiresAGoneEffect(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	const addr = "192.0.2.64"
	a := f.verifiedCentral(addr, "central")
	c := f.candidateOf(a.Attempt.Candidate)
	c.Central = admission.CentralLifted
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return putCandidate(tx, c) }); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Errorf("opened a lifted candidate with a held effect: %v", err)
	}
	local := f.arrival(evidenceSpec{target: addr, cursor: "local"})
	if _, _, err := f.l.EnqueueGroup([]admission.Arrival{local}, nil); !isCorrupt(err) {
		t.Errorf("placed against a lifted candidate with a held effect: %v", err)
	}
}

func TestCentralLiftAndHeldMissCommitOnce(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	const addr = "192.0.2.65"
	a := f.verifiedCentral(addr, "central")
	h := f.heldOf(a, addr)
	asked := []HeldEffect{h}
	if n := f.observeHeld(asked, false); n != 0 {
		t.Fatalf("first miss marked %d effects", n)
	}
	f.tickAt(f.wall.Add(time.Minute))
	before := f.snapshot()
	f.failNext("lift")
	if returned, ok, err := f.l.LiftCentral(h.Target); err == nil || ok || returned != (HeldEffect{}) || !maps.Equal(before, f.snapshot()) {
		t.Fatalf("failed lift = %+v, %v, %v", returned, ok, err)
	}
	if returned := f.lift(addr); returned != h {
		t.Fatalf("retry returned %+v, want %+v", returned, h)
	}
	liftedAt := f.wall
	if n := f.observeHeld(asked, false); n != 0 {
		t.Fatalf("late second miss marked %d effects", n)
	}
	rec, found := f.effectOf(a)
	_, tally, _ := f.effectRecords()
	if !found || !rec.Gone.Equal(liftedAt) || tally != (admission.EffectTally{}) {
		t.Fatalf("after the second miss: effect %+v, tally %+v", rec, tally)
	}
}

func TestCentralLiftNeedsAnAnchoredVerifiedGeneration(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	const addr = "192.0.2.66"
	a := f.verifiedCentral(addr, "central")
	row, _ := f.episodeAt(addr)
	line, _ := row.Line(admission.KindBlockIP)
	line.VerifiedGeneration = 0
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return putEpisode(tx, f.target(addr).Key(), row.WithLine(line)) }); err != nil {
		t.Fatal(err)
	}
	f.reopen()
	if h, ok, err := f.l.LiftCentral(f.target(addr)); err != nil || ok || h != (HeldEffect{}) {
		t.Fatalf("unanchored lift = %+v, %v, %v", h, ok, err)
	}
	got := f.arrive(f.centralArrivalOf(addr, "anchor"))[0]
	wantLedgerReason(t, "central arrival before the lift", got.Err, admission.ReasonExistingEffect)
	if h := f.lift(addr); h != f.heldOf(a, addr) {
		t.Fatalf("anchored lift returned %+v", h)
	}
}

func TestLiftedBlockRetainsCentralSupportAndEpisodeBoundaries(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	const addr = "192.0.2.67"
	a := f.verifiedCentral(addr, "central")
	old := f.published(evidenceSpec{target: addr, cursor: "old-root"})
	f.lift(addr)
	f.tickAt(f.wall.Add(time.Minute))
	queued := f.arrive(f.centralArrivalOf(addr, "post-lift"))[0]
	if queued.Err != nil || !queued.Created {
		t.Fatalf("central return = %+v", queued)
	}
	central := f.centralArrivalOf(addr, "central-with-support")
	central.Request.Support = []admission.EvidenceID{old}
	wantLedgerReason(t, "old central support", f.arrive(central)[0].Err, admission.ReasonStale)
	local := f.arrival(evidenceSpec{target: addr, cursor: "local", age: 2 * time.Minute})
	local.Request.Support = []admission.EvidenceID{old}
	got := f.arrive(local)[0]
	if got.Err != nil || got.Created || got.Candidate != queued.Candidate || f.candidateOf(got.Candidate).Central != 0 {
		t.Fatalf("local return to queued central generation = %+v", got)
	}
	f.tickAt(a.ExpiresAt)
	got = f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "before-end", age: time.Second}))[0]
	wantLedgerReason(t, "local observation at the verified end", got.Err, admission.ReasonExistingEffect)
	got = f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "next-episode"}))[0]
	if got.Err != nil || !got.Created {
		t.Fatalf("first observation in next episode = %+v", got)
	}
	if c := f.candidateOf(got.Candidate); c.Key.Generation != 1 || c.Key.Episode == f.candidateOf(a.Attempt.Candidate).Key.Episode {
		t.Fatalf("return at expiry joined %+v", c.Key)
	}
	f.reopen()
}
