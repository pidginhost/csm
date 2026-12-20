package store

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// Legacy places a previewed block itself, and an executable block queued
// for the same observation can meet it before the preview is drained. The
// late preview describes the block that ended the candidate, so it joins
// that candidate instead of being refused as a replay.
func TestLivePreviewJoinsTheBlockItsOwnBlockEnded(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	a := f.arrival(evidenceSpec{cursor: "offset=1"})
	block := f.arrive(a)[0]
	if block.Err != nil || !block.Created {
		t.Fatalf("block arrival = %+v", block)
	}
	if _, err := f.l.TerminateExisting(block.Candidate, testLink("eff_", f.wall.Add(7*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	want := f.l.Status()
	want.Ingress.Persisted++
	a.Request.Preview = true
	preview := f.arrive(a)[0]
	if preview.Err != nil || preview.Created || preview.Candidate != block.Candidate || preview.Claimed != nil {
		t.Fatalf("preview arrival = %+v, want it joined to %s", preview, block.Candidate)
	}
	if got := f.l.Status(); got.Ingress.Persisted != 2 || !reflect.DeepEqual(got, want) {
		t.Fatalf("only the persisted count should advance: got %+v, want %+v", got, want)
	}
	if c := f.candidateOf(block.Candidate); c.State != admission.StateRefused || c.Reason != admission.ReasonExistingEffect || c.Preview {
		t.Fatalf("ended block = %+v, want it unchanged", c)
	}
}

// Only the standing block of the preview's own observation excuses it.
// Any other late arrival is the replay the stale rule refuses.
func TestLivePreviewStaysStaleWithoutItsStandingBlock(t *testing.T) {
	type ending func(*ledgerFixture, admission.CandidateID) error
	existing := func(stands time.Duration) ending {
		return func(f *ledgerFixture, id admission.CandidateID) error {
			_, err := f.l.TerminateExisting(id, testLink("eff_", f.wall.Add(stands)))
			return err
		}
	}
	preview := func(_ *ledgerFixture, a admission.Arrival) admission.Arrival {
		a.Request.Preview = true
		return a
	}
	for name, tc := range map[string]struct {
		firstPreview bool
		end          ending
		late         func(*ledgerFixture, admission.Arrival) admission.Arrival
		wait         time.Duration
	}{
		"other observation": {end: existing(time.Hour), late: func(f *ledgerFixture, _ admission.Arrival) admission.Arrival {
			return preview(f, f.arrival(evidenceSpec{cursor: "offset=0", age: time.Minute}))
		}},
		"block gone": {end: existing(time.Minute), late: preview, wait: 2 * time.Minute},
		"unproven block": {late: preview, end: func(f *ledgerFixture, id admission.CandidateID) error {
			_, err := f.l.Terminate(id, admission.ReasonExistingEffect)
			return err
		}},
		"attempted block": {late: preview, end: func(f *ledgerFixture, id admission.CandidateID) error {
			_, a, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
			if err != nil || !granted {
				return fmt.Errorf("reserve: %t, %w", granted, err)
			}
			if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
				return err
			}
			if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionFailed); err != nil {
				return err
			}
			return existing(time.Hour)(f, id)
		}},
		"executable repeat": {end: existing(time.Hour), late: func(_ *ledgerFixture, a admission.Arrival) admission.Arrival { return a }},
		"repeated preview":  {firstPreview: true, end: existing(time.Hour), late: preview},
	} {
		t.Run(name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.begin()
			a := f.arrival(evidenceSpec{cursor: "offset=1"})
			a.Request.Preview = tc.firstPreview
			first := f.arrive(a)[0]
			if first.Err != nil || !first.Created {
				t.Fatalf("first arrival = %+v", first)
			}
			if err := tc.end(f, first.Candidate); err != nil {
				t.Fatal(err)
			}
			late := tc.late(f, a)
			f.tickAt(f.wall.Add(tc.wait))
			got := f.arrive(late)[0]
			if reason, _ := admission.ReasonOf(got.Err); reason != admission.ReasonStale {
				t.Fatalf("late arrival = %+v, want a stale refusal", got)
			}
		})
	}
}

func TestLivePreviewNeedsEveryRootAndLiveMode(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	a := f.arrival(evidenceSpec{cursor: "first"})
	block := f.arrive(a)[0]
	if block.Err != nil || !block.Created {
		t.Fatalf("block arrival = %+v", block)
	}
	if _, err := f.l.TerminateExisting(block.Candidate, testLink("eff_", time.Time{})); err != nil {
		t.Fatal(err)
	}
	a.Request.Preview = true
	a.Request.Support = []admission.EvidenceID{f.published(evidenceSpec{cursor: "other"})}
	wantLedgerReason(t, "extra root", f.arrive(a)[0].Err, admission.ReasonStale)
	a.Request.Support = nil
	f.l.PreviewsAnswer(false)
	wantLedgerReason(t, "forecast", f.arrive(a)[0].Err, admission.ReasonStale)
	f.l.PreviewsAnswer(true)
	if r := f.arrive(a)[0]; r.Err != nil || r.Created || r.Candidate != block.Candidate {
		t.Fatalf("live preview of permanent block = %+v", r)
	}
}

func TestLivePreviewFollowsOnlyRetainedRoots(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	f.l.SetLifetime(func(admission.Candidate) time.Duration { return time.Hour })
	batch := make([]admission.Arrival, admission.MaxRoots)
	for i := range batch {
		batch[i] = f.arrival(evidenceSpec{cursor: fmt.Sprintf("root-%d", i)})
	}
	results := f.arrive(batch...)
	block := results[0]
	if block.Err != nil || !block.Created {
		t.Fatalf("first block = %+v", block)
	}
	for _, r := range results[1:] {
		if r.Err != nil || r.Created || r.Candidate != block.Candidate {
			t.Fatalf("coalescing root = %+v", r)
		}
	}
	longer := f.arrival(evidenceSpec{cursor: "longer"})
	longer.Request.PreviewTTL = 2 * time.Hour
	if r := f.arrive(longer)[0]; r.Err != nil || r.Created || r.Candidate != block.Candidate {
		t.Fatalf("longer block = %+v", r)
	}
	ended, err := f.l.TerminateExisting(block.Candidate, testLink("eff_", f.wall.Add(2*time.Hour)))
	if err != nil || len(ended.Roots) != admission.MaxRoots {
		t.Fatalf("ended = %+v, %v", ended, err)
	}
	var joined, stale int
	for _, a := range append(batch, longer) {
		a.Request.Preview = true
		r := f.arrive(a)[0]
		if slices.Contains(ended.Roots, a.Request.Primary) {
			if r.Err != nil || r.Created || r.Candidate != block.Candidate || r.Claimed != nil {
				t.Fatalf("retained root = %+v", r)
			}
			joined++
		} else {
			wantLedgerReason(t, "displaced root", r.Err, admission.ReasonStale)
			stale++
		}
	}
	if joined != admission.MaxRoots || stale != 1 || !slices.Contains(ended.Roots, longer.Request.Primary) {
		t.Fatalf("joined %d, stale %d, roots %v", joined, stale, ended.Roots)
	}
	if snap, err := f.l.QueueSnapshot(); err != nil || len(snap.Items) != 0 {
		t.Fatalf("queue = %+v, %v", snap, err)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopening ledger: %v", err)
	}
}

func TestLivePreviewRetentionRejectsMissingEnding(t *testing.T) {
	f := liveLedgerFixture(t)
	id := f.endMany(1)[0]
	if ids, err := f.l.RetainedEndings(); err != nil || len(ids) != 1 || !ids[id] {
		t.Fatalf("retained = %v, %v, want %s", ids, err, id)
	}
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionRingsBucket)).Delete(ringKey(ringEnded, 1))
	}); err != nil {
		t.Fatal(err)
	}
	if ids, err := f.l.RetainedEndings(); !isCorrupt(err) {
		t.Fatalf("missing ending returned %v, %v, want corruption", ids, err)
	}
}
