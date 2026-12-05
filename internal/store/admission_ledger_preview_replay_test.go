package store

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

func (f *ledgerFixture) placePreview(a admission.Arrival, serve bool) admission.CandidateID {
	f.t.Helper()
	a.Request.Preview = true
	r := f.arrive(a)[0]
	if r.Err != nil || !r.Created {
		f.t.Fatalf("preview = %+v", r)
	}
	if serve {
		c, changed, err := f.l.EndDryRun(r.Candidate)
		if err != nil || !changed || c.State != admission.StateDryRun || !c.Preview {
			f.t.Fatalf("serving preview = %+v, %t, %v", c, changed, err)
		}
	}
	return r.Candidate
}

func TestPreviewKeepsEarlierBlockReplayStale(t *testing.T) {
	for _, attempted := range []bool{false, true} {
		for _, served := range []bool{false, true} {
			t.Run(fmt.Sprintf("attempted=%t/served=%t", attempted, served), func(t *testing.T) {
				f := liveLedgerFixture(t)
				f.begin()
				old := f.arrival(evidenceSpec{cursor: "original"})
				first := f.arrive(old)[0]
				if first.Err != nil || !first.Created {
					t.Fatalf("original block = %+v", first)
				}
				if attempted {
					f.finishArrival(first.Candidate, f.wall.Add(time.Hour), admission.DispositionFailed)
				}
				if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
					t.Fatal(err)
				}
				// Cross two previews so checking only the immediate predecessor
				// cannot establish whether the old finding is a replay.
				var last admission.CandidateID
				for i := range 2 {
					f.tickAt(f.wall.Add(time.Minute))
					a := f.arrival(evidenceSpec{cursor: fmt.Sprintf("preview-%d", i)})
					last = f.placePreview(a, i == 0 || served)
				}
				var err error
				if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
					t.Fatal(err)
				}
				f.tickAt(f.wall)
				wantLedgerReason(t, "original block replay", f.arrive(old)[0].Err, admission.ReasonStale)
				// This observation falls between the block ending and the first
				// preview. Its freshness survives both previews and the reopen.
				next := f.arrive(f.arrival(evidenceSpec{cursor: "fresh", age: 90 * time.Second}))[0]
				if next.Err != nil || next.Created != served || (!served && next.Candidate != last) {
					t.Fatalf("fresh block after previews = %+v", next)
				}
				if c := f.candidateOf(next.Candidate); c.State != admission.StateQueued || c.Preview {
					t.Fatalf("fresh block = %+v", c)
				}
			})
		}
	}
}

func TestForecastAfterLivePreviewKeepsStaleRule(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	a := f.arrival(evidenceSpec{cursor: "preview"})
	f.placePreview(a, true)
	f.l.PreviewsAnswer(false)
	block := f.arrival(evidenceSpec{cursor: "block"})
	wantLedgerReason(t, "forecast after live preview", f.arrive(block)[0].Err, admission.ReasonStale)
	f.l.PreviewsAnswer(true)
	if r := f.arrive(block)[0]; r.Err != nil || !r.Created {
		t.Fatalf("same block after execution resumes = %+v", r)
	}
}

func TestVerifiedBlockAfterPreviewKeepsItsHistory(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	preview := f.arrival(evidenceSpec{cursor: "preview"})
	previewID := f.placePreview(preview, true)
	block := f.arrive(f.arrival(evidenceSpec{cursor: "block", age: time.Minute}))[0]
	if block.Err != nil || !block.Created {
		t.Fatalf("executable block = %+v", block)
	}
	expires := f.wall.Add(time.Hour)
	f.finishArrival(block.Candidate, expires, admission.DispositionApplied)
	f.ackAll()
	row, _ := f.episodeAt("192.0.2.10")
	line, ok := row.Line(admission.KindBlockIP)
	if !ok || line.Generation != 2 || line.VerifiedGeneration != 2 || line.Candidate != block.Candidate ||
		!row.Verified.Equal(expires) || !line.Observed.Equal(preview.Evidence.ObservedAt()) {
		t.Fatalf("verified line = %+v, expiry = %v", line, row.Verified)
	}
	var err error
	if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatal(err)
	}
	f.tickAt(f.wall)
	line.VerifiedGeneration = 1
	if err = f.db.bolt.Update(func(tx *bolt.Tx) error {
		return putEpisode(tx, preview.Request.Target.Key(), row.WithLine(line))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("open accepted a preview as the verified predecessor: %v", err)
	}
	if err = f.db.bolt.Update(func(tx *bolt.Tx) error {
		return putEpisode(tx, preview.Request.Target.Key(), row)
	}); err != nil {
		t.Fatal(err)
	}
	f.endMany(admission.MaxEndedCandidates)
	if _, err = f.l.Candidate(previewID); err != errCandidateMissing {
		t.Fatalf("preview after ring eviction = %v", err)
	}
	f.stepWall(admission.HistoryTarget+time.Hour, time.Second)
	if _, found := f.historyEntry(block.Candidate); !found {
		t.Fatal("verified block lost its history before the elapsed boundary")
	}
	if _, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("open after preview eviction: %v", err)
	}
	f.tickAt(f.wall.Add(time.Hour))
	if _, found := f.historyEntry(block.Candidate); found {
		t.Fatal("verified history survived both boundaries and retention")
	}
}

func TestPreviewAfterForgottenRefusalNeedsProof(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	old := f.arrival(evidenceSpec{cursor: "refused"})
	first := f.arrive(old)[0]
	if first.Err != nil || !first.Created {
		t.Fatalf("first block = %+v", first)
	}
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	f.tickAt(f.wall.Add(2 * time.Minute))
	preview := f.arrival(evidenceSpec{cursor: "preview", age: time.Minute})
	id := f.placePreview(preview, false)
	f.tickAt(f.wall.Add(time.Minute))
	later := f.arrival(evidenceSpec{cursor: "later-preview"})
	later.Request.Preview = true
	if r := f.arrive(later)[0]; r.Err != nil || r.Created || r.Candidate != id {
		t.Fatalf("coalesced preview = %+v", r)
	}
	if _, changed, err := f.l.EndDryRun(id); err != nil || !changed {
		t.Fatalf("serving preview = %t, %v", changed, err)
	}
	f.endMany(admission.MaxEndedCandidates - 1)
	if _, err := f.l.Candidate(first.Candidate); err != errCandidateMissing {
		t.Fatalf("original block after eviction = %v", err)
	}
	wantLedgerReason(t, "forgotten refusal replay", f.arrive(old)[0].Err, admission.ReasonStale)
	next := f.arrive(preview)[0]
	if next.Err != nil || !next.Created || f.candidateOf(next.Candidate).Key.Generation != 3 {
		t.Fatalf("execution at the preview's observation time = %+v", next)
	}
}

func TestPreviewKeepsUnrecordedObservationsStale(t *testing.T) {
	for _, executing := range []bool{false, true} {
		t.Run(fmt.Sprintf("executing=%t", executing), func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.begin()
			block := f.arrive(f.arrival(evidenceSpec{cursor: "first"}))[0]
			if block.Err != nil || !block.Created {
				t.Fatalf("block = %+v", block)
			}
			var attempt admission.AttemptRecord
			if executing {
				_, a, _, err := f.l.Reserve(block.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				attempt = a
				if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				for i := 1; i < admission.MaxRoots; i++ {
					a := f.arrival(evidenceSpec{cursor: fmt.Sprintf("root-%d", i)})
					if r := f.arrive(a)[0]; r.Err != nil || r.Created || r.Candidate != block.Candidate {
						t.Fatalf("coalescing root = %+v", r)
					}
				}
			}
			f.tickAt(f.wall.Add(time.Minute))
			replay := f.arrival(evidenceSpec{cursor: "beyond-stored-roots"})
			r := f.arrive(replay)[0]
			if executing {
				wantLedgerReason(t, "running block", r.Err, admission.ReasonExistingEffect)
				if _, _, err := f.l.Finish(attempt.Attempt.ID, admission.DispositionFailed); err != nil {
					t.Fatal(err)
				}
			} else if r.Err != nil || r.Created || r.Candidate != block.Candidate {
				t.Fatalf("coalescing into full block = %+v", r)
			}
			if slices.Contains(f.candidateOf(block.Candidate).Roots, replay.Request.Primary) {
				t.Fatal("fixture retained the later observation")
			}
			if _, err := f.l.Terminate(block.Candidate, admission.ReasonPolicy); err != nil {
				t.Fatal(err)
			}
			f.tickAt(f.wall.Add(time.Minute))
			a := f.arrival(evidenceSpec{cursor: "preview"})
			f.placePreview(a, true)
			wantLedgerReason(t, "unrecorded observation replay", f.arrive(replay)[0].Err, admission.ReasonStale)
		})
	}
}

func TestLivePreviewCannotReplayPriorVerifiedEpisode(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	old := f.arrival(evidenceSpec{cursor: "verified"})
	first := f.arrive(old)[0]
	if first.Err != nil || !first.Created {
		t.Fatalf("first block = %+v", first)
	}
	expires := f.wall.Add(time.Minute)
	f.finishArrival(first.Candidate, expires, admission.DispositionApplied)
	f.ackAll()
	f.tickAt(expires)
	preview := f.placePreview(f.arrival(evidenceSpec{cursor: "preview"}), true)
	if f.candidateOf(preview).Key.Episode == f.candidateOf(first.Candidate).Key.Episode {
		t.Fatal("preview joined the expired block's episode")
	}
	wantLedgerReason(t, "verified block replay", f.arrive(old)[0].Err, admission.ReasonStale)
}
