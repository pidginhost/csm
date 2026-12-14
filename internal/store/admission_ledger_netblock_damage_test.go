package store

import (
	"maps"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// The next applied outcome reaches the threshold for 203.0.113.0/24.
func (f *ledgerFixture) executingNetblockMember() admission.AttemptRecord {
	f.t.Helper()
	f.l.SetNetblockPolicy(netblockOn(3))
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	a := f.reservedAt("203.0.113.3", f.wall.Add(time.Hour))
	if _, _, granted, err := f.l.Execute(a.Attempt.ID); err != nil || !granted {
		f.t.Fatalf("execute = %v, %v", granted, err)
	}
	return a
}

// The block has already run. Only range placement needs the ceiling and
// a new reference to the block's root. The outcome itself still needs the
// evidence for its partial containment notice.
func TestNetblockOutcomeErrorBoundaries(t *testing.T) {
	for _, damage := range []string{"evidence", "ceiling", "missing ring entry", "commit"} {
		t.Run(damage, func(t *testing.T) {
			f := liveLedgerFixture(t)
			a := f.executingNetblockMember()
			id := a.Attempt.Candidate
			c := f.candidateOf(id)
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
				switch damage {
				case "evidence":
					return tx.Bucket([]byte(admissionEvidenceBucket)).Put([]byte(c.Roots[0]), []byte("damaged"))
				case "ceiling":
					return tx.Bucket([]byte(admissionQueueStateBucket)).Put(ceilingStateKey, []byte("damaged"))
				case "missing ring entry":
					// The range has a queue entry by the time it tries to
					// remove this root from its nonexistent loose position.
					return putRefs(tx, c.Roots[0], admission.EvidenceRefs{Loose: 1})
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if damage == "evidence" || damage == "commit" {
				before := f.snapshot()
				if damage == "commit" {
					f.failNext("finish")
				}
				_, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied)
				if err == nil || (damage == "evidence" && !isCorrupt(err)) || !maps.Equal(before, f.snapshot()) {
					t.Fatalf("outcome error = %v, want failure without ledger changes", err)
				}
				f.wantNetblock("aborted block", "203.0.113.0/24", "203.0.113.1", "203.0.113.2")
				return
			}
			if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
				t.Fatal(err)
			}
			if c = f.candidateOf(id); c.State != admission.StateVerified {
				t.Fatalf("stored block = %+v", c)
			}
			if rec, ok := f.effectOf(a); !ok || !rec.Verified() {
				t.Fatalf("stored effect = %+v, found %v", rec, ok)
			}
			f.wantNetblock("verified block", "203.0.113.0/24", "203.0.113.1", "203.0.113.2", "203.0.113.3")
			if got := f.netblockRanges(); len(got) != 0 {
				t.Fatalf("unexpected ranges = %+v", got)
			}
			if s := f.l.Status(); s.Queue.Error != "" || s.Queue.Queued != 0 || s.Unresolved.Error != "" {
				t.Fatalf("incomplete outcome or range left behind: %+v, %+v", s.Queue, s.Unresolved)
			}
			if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
				t.Fatalf("open after %s damage = %v, want corrupt record", damage, err)
			}
		})
	}
}

func TestNetblockDamagedRangeEpisodeKeepsGroup(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	f.begin()
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("192.0.2.2", admission.SeverityHigh, time.Hour)
	res := f.arrive(f.centralArrivalOf("192.0.2.3", "central-3"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	f.verifiedID(res.Candidate, time.Hour)
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionEpisodesBucket)).Put([]byte("net:192.0.2.0/24"), []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	claim := f.arrival(evidenceSpec{target: "192.0.2.3", cursor: "claim-3"})
	other := f.arrival(evidenceSpec{target: "198.51.100.9", cursor: "other-9"})
	got := f.arrive(claim, other)
	if reason, _ := admission.ReasonOf(got[0].Err); got[0].Claimed == nil || reason != admission.ReasonExistingEffect || got[1].Err != nil || !got[1].Created {
		t.Fatalf("group = %+v", got)
	}
	if f.candidateOf(res.Candidate).Central != 0 || f.candidateOf(got[1].Candidate).State != admission.StateQueued {
		t.Fatal("claim or unrelated arrival did not commit")
	}
	f.wantNetblock("local claim", "192.0.2.0/24", "192.0.2.1", "192.0.2.2", "192.0.2.3")
	if got := f.netblockRanges(); len(got) != 0 {
		t.Fatalf("unexpected ranges = %+v", got)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("open after episode damage = %v, want corrupt record", err)
	}
}

// Range placement sweeps the queue. An expired candidate can expose
// damage only when the transaction trims its ring at flush time.
func TestNetblockSweepDamageKeepsOutcome(t *testing.T) {
	f := liveLedgerFixture(t)
	expired := f.queuedWith("198.51.100.1", admission.SeverityHigh)
	due := f.candidateOf(expired).AgeOut
	f.tickAt(due.Add(-time.Minute))
	a := f.executingNetblockMember()
	f.tickAt(due)
	s := f.storageState()
	s.Ended = admission.RingState{Count: admission.MaxEndedCandidates, Last: admission.MaxEndedCandidates}
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		if err := putStorageState(tx, s); err != nil {
			return err
		}
		return tx.Bucket([]byte(admissionRingsBucket)).Put(ringKey(ringEnded, 1), []byte("cand_ffffffffffffffffffffffffffffffff"))
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	if f.candidateOf(a.Attempt.Candidate).State != admission.StateVerified || f.candidateOf(expired).State != admission.StateQueued || len(f.netblockRanges()) != 0 {
		t.Fatal("expected only the verified block to commit")
	}
	f.wantNetblock("verified block", "203.0.113.0/24", "203.0.113.1", "203.0.113.2", "203.0.113.3")
	if err := f.l.Revalidate(); !isCorrupt(err) {
		t.Fatalf("revalidation = %v, want corrupt record", err)
	}
}
