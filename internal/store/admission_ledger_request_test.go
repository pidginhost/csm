package store

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func checkRequestedAt(t *testing.T, f *ledgerFixture, id admission.CandidateID, want time.Time) {
	t.Helper()
	c := f.candidateOf(id)
	if at, err := f.l.RequestedAt(c); err != nil || !at.Equal(want) {
		t.Fatalf("requested at %v, %v, want %v", at, err, want)
	}
}

// Different observations can share a finding. Only the request that
// selected the lifetime dates it, even when the root list fills up.
func TestAdmissionLedgerDatesChosenBlock(t *testing.T) {
	for _, tc := range []struct {
		kind    admission.Kind
		preview bool
	}{
		{admission.KindBlockIP, false},
		{admission.KindBlockIP, true},
		{admission.KindBlockSubnet, false},
		{admission.KindBlockSubnet, true},
	} {
		t.Run(fmt.Sprintf("%s/preview=%t", tc.kind, tc.preview), func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.begin()
			f.l.SetLifetime(func(admission.Candidate) time.Duration { return time.Hour })
			start := f.wall
			var batch []admission.Arrival
			for i := range admission.MaxRoots {
				a := f.repeatArrival(tc.kind, evidenceSpec{cursor: fmt.Sprintf("first-%d", i)})
				a.Request.Preview = tc.preview
				batch = append(batch, a)
			}
			results := f.arrive(batch...)
			id := results[0].Candidate
			for i, r := range results {
				if r.Err != nil || r.Created != (i == 0) || r.Candidate != id {
					t.Fatalf("arrival %d = %+v", i, r)
				}
			}
			first := f.candidateOf(id)
			if len(first.Roots) != admission.MaxRoots || first.Preview != tc.preview {
				t.Fatalf("initial candidate = %+v", first)
			}
			f.tickAt(start.Add(10 * time.Minute))
			next := f.repeatArrival(tc.kind, evidenceSpec{cursor: "winner", age: time.Minute})
			next.Request.PreviewTTL = 2 * time.Hour
			if tc.preview {
				next.Request.PreviewTTL = time.Hour
			}
			before := f.snapshot()
			f.failNext("group")
			if _, _, err := f.l.EnqueueGroup([]admission.Arrival{next}, nil); err == nil || !reflect.DeepEqual(before, f.snapshot()) {
				t.Fatalf("aborted replacement changed the ledger: %v", err)
			}
			checkRequestedAt(t, f, id, start)
			if r := f.arrive(next)[0]; r.Err != nil || r.Created || r.Candidate != id {
				t.Fatalf("replacement = %+v", r)
			}
			c := f.candidateOf(id)
			if c.Preview || c.PreviewTTL != next.Request.PreviewTTL || !c.FirstQueued.Equal(start) || !c.AgeOut.Equal(first.AgeOut) ||
				len(c.Roots) != admission.MaxRoots || !slices.Contains(c.Roots, next.Request.Primary) {
				t.Fatalf("replaced candidate = %+v", c)
			}
			want := start.Add(9 * time.Minute)
			checkRequestedAt(t, f, id, want)
			f.reopen()
			checkRequestedAt(t, f, id, want)
			f.setBack(time.Minute)
			checkRequestedAt(t, f, id, want.Add(-time.Minute))
		})
	}
}

func TestAdmissionLedgerRepeatCannotRedateReplacement(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	f.l.SetLifetime(func(admission.Candidate) time.Duration { return time.Hour })
	first := f.arrive(f.arrival(evidenceSpec{cursor: "original", finding: "00000000000000aa"}))[0]
	if first.Err != nil || !first.Created {
		t.Fatalf("first arrival = %+v", first)
	}
	id := first.Candidate
	f.tickAt(f.wall.Add(10 * time.Minute))
	winner := f.arrival(evidenceSpec{cursor: "winner", age: time.Minute})
	winner.Request.PreviewTTL = 2 * time.Hour
	older := f.arrival(evidenceSpec{cursor: "older", age: 5 * time.Minute})
	newer := f.arrival(evidenceSpec{cursor: "newer"})
	for _, r := range f.arrive(winner, older, newer) {
		if r.Err != nil || r.Created || r.Candidate != id {
			t.Fatalf("merged arrival = %+v", r)
		}
	}
	c := f.candidateOf(id)
	if len(c.Roots) != 4 || c.PreviewTTL != winner.Request.PreviewTTL {
		t.Fatalf("merged candidate = %+v", c)
	}
	checkRequestedAt(t, f, id, winner.Evidence.ObservedAt())

	// The stored roots identify the finding but do not say which of
	// its observations won. Reopening must not understate the lifetime.
	f.reopen()
	checkRequestedAt(t, f, id, newer.Evidence.ObservedAt())
}

// Direct enqueue tolerates a small producer clock skew. That cannot
// put the request after the reading that admitted it.
func TestAdmissionLedgerBlockDateWithinQueueWait(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetLifetime(func(admission.Candidate) time.Duration { return time.Hour })
	start := f.wall
	req := f.request("192.0.2.10", f.published(evidenceSpec{cursor: "first", age: -time.Second}))
	_, id := f.enqueue(req)
	checkRequestedAt(t, f, id, start)
	f.tickAt(start.Add(10 * time.Minute))
	req.Primary = f.published(evidenceSpec{cursor: "second", age: -time.Second, finding: "00000000000000bb"})
	req.PreviewTTL = 2 * time.Hour
	if _, created, err := f.l.Enqueue(req); err != nil || created {
		t.Fatalf("replacement created %t, %v", created, err)
	}
	checkRequestedAt(t, f, id, f.wall)
	f.reopen()
	f.tickAt(f.wall.Add(time.Minute))
	checkRequestedAt(t, f, id, start.Add(10*time.Minute))
	f.l.SetLifetime(func(admission.Candidate) time.Duration { return time.Hour })
	req.Primary = f.published(evidenceSpec{cursor: "third", age: 15 * time.Minute})
	req.PreviewTTL = 3 * time.Hour
	if _, created, err := f.l.Enqueue(req); err != nil || created {
		t.Fatalf("older replacement created %t, %v", created, err)
	}
	checkRequestedAt(t, f, id, start)
}

// Inventory refresh opens its queue against the new inventory. Like a
// normal ending, it must only forget request times after commit.
func TestAdmissionLedgerDatesLeaveWithTheQueueEntry(t *testing.T) {
	for _, op := range []string{"dry_run", "inventory"} {
		t.Run(op, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.l.SetLifetime(func(admission.Candidate) time.Duration { return time.Hour })
			owner := f.owner("alice")
			req := f.request("192.0.2.10", f.published(evidenceSpec{owner: owner, cursor: "first"}))
			_, id := f.enqueue(req)
			f.tickAt(f.wall.Add(time.Minute))
			req.Primary = f.published(evidenceSpec{owner: owner, cursor: "second"})
			req.PreviewTTL = 2 * time.Hour
			if _, created, err := f.l.Enqueue(req); err != nil || created {
				t.Fatalf("replacement created %t, %v", created, err)
			}
			end := func() error {
				if op == "inventory" {
					return f.l.RefreshInventory(admission.InventoryObservation{})
				}
				_, _, err := f.l.EndDryRun(id)
				return err
			}
			f.failNext(op)
			if err := end(); err == nil {
				t.Fatal("ending committed despite the injected failure")
			}
			checkRequestedAt(t, f, id, f.wall)
			if err := end(); err != nil {
				t.Fatal(err)
			}
			if !f.candidateOf(id).State.Terminal() || len(f.l.requested) != 0 {
				t.Fatalf("ending left a candidate or its date behind: %v", f.l.requested)
			}
		})
	}
}

// Selection has already revalidated all evidence. An extra read to
// date a member could stop the entire batch after it was selected.
func TestAdmissionLedgerDatesPicksWithoutAnotherRead(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetLifetime(func(admission.Candidate) time.Duration { return time.Hour })
	_, id := f.enqueue(f.request("192.0.2.10", f.published(evidenceSpec{cursor: "first"})))
	f.tickAt(f.wall.Add(time.Minute))
	req := f.request("192.0.2.10", f.published(evidenceSpec{cursor: "winner", finding: "00000000000000ab"}))
	req.PreviewTTL = 2 * time.Hour
	if _, _, err := f.l.Enqueue(req); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"live", "reopened"} {
		if step == "reopened" {
			f.reopen()
		}
		if picks := f.schedule(fullSchedule); len(picks) != 1 || picks[0].ID != id {
			t.Fatalf("%s picks = %+v", step, picks)
		}
		c := f.candidateOf(id)
		before := f.db.bolt.Stats()
		at, err := f.l.RequestedAt(c)
		if err != nil || !at.Equal(f.wall) {
			t.Fatalf("%s requested at %v, %v, want %v", step, at, err, f.wall)
		}
		if n := f.db.bolt.Stats().TxN - before.TxN; n != 0 {
			t.Errorf("%s request time opened %d extra read transactions", step, n)
		}
	}
}
