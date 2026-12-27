package learn

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/store"
)

// Root-only status exposes pending request IDs and per-cluster
// phases, so a lost CLI reply can be looked up.
func TestRequestStatusReportsPhases(t *testing.T) {
	f := newAuditFixture(t)
	f.add(t, 1, digest('a'), 2, t0, 2002)
	pendingID, doneID := "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	if err := f.ledger.Update(func(tx LedgerTx) error {
		if err := tx.PutOp(OpRecord{RequestID: pendingID, Action: ActionSpam, SnapshotSHA: "s1",
			Outcome: &OpOutcome{Clusters: []ClusterOutcome{{ClusterID: 1, Result: ResultPending}}, Outcome: ResultPending, Digests: []Digest{digest('a')}}}); err != nil {
			return err
		}
		if err := tx.PutIntent(Intent{ID: pendingID, Kind: IntentOperator, MarkID: pendingID, Clusters: []IntentCluster{{ClusterID: 1, Anchor: digest('a'), Revision: 2, NewT: 20}}}); err != nil {
			return err
		}
		if err := tx.PutTarget(Target{Digest: digest('a'), ClusterID: 1, T: 20, Revision: 2, Phase: PhaseAddSent}); err != nil {
			return err
		}
		return tx.PutOp(OpRecord{RequestID: doneID, Action: ActionForget, SnapshotSHA: "s2", Done: true,
			Outcome: &OpOutcome{Clusters: []ClusterOutcome{{ClusterID: 3, Result: ResultForgotten}}, Outcome: ResultForgotten, ExitOK: true}})
	}); err != nil {
		t.Fatal(err)
	}
	assertStatusDoesNotWrite(t, f.ledger)
	got, err := RequestStatus(f.ledger, []string{pendingID, doneID, "00000000000000000000000000000000"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Status{
		{RequestID: pendingID, Action: ActionSpam, Found: true, Outcome: ResultPending, Digests: []Digest{digest('a')},
			Clusters: []StatusCluster{{ClusterID: 1, Result: ResultPending, Phase: PhaseAddSent}}},
		{RequestID: doneID, Action: ActionForget, Found: true, Done: true, ExitOK: true, Outcome: ResultForgotten,
			Clusters: []StatusCluster{{ClusterID: 3, Result: ResultForgotten}}},
		{RequestID: "00000000000000000000000000000000"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("status\n got %+v\nwant %+v", got, want)
	}
	all, err := RequestStatus(f.ledger, nil)
	if err != nil || len(all) != 1 || all[0].RequestID != pendingID {
		t.Fatalf("pending list %+v err %v", all, err)
	}
}

// Nothing finishes a deferred request: the operator runs the command again
// under a new ID. It stays readable by its own ID.
func TestRequestStatusOmitsDeferredFromUnfinished(t *testing.T) {
	f := newAuditFixture(t)
	f.add(t, 1, digest('a'), 2, t0, 2002)
	e := newTestEngine(t, f)
	snap := f.report("operator sample", digest('a'), digest('a'), 1)
	// The anchor has an unfinished publication: the request waits.
	if err := f.ledger.Update(func(tx LedgerTx) error {
		return tx.PutTarget(Target{Digest: digest('a'), ClusterID: 1, T: 2, Revision: 1, Phase: PhaseRead})
	}); err != nil {
		t.Fatal(err)
	}
	const id, started = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	res, err := e.Operator(context.Background(), OperatorRequest{Action: ActionSpam, RequestID: id, Snapshot: snap, SnapshotSHA: sha(snap)})
	if err != nil || res.Outcome != ResultDeferred {
		t.Fatalf("result %+v err %v", res, err)
	}
	// A request with no recorded outcome is still unfinished.
	if err = f.ledger.Update(func(tx LedgerTx) error {
		return tx.PutOp(OpRecord{RequestID: started, Action: ActionSpam, SnapshotSHA: "s1"})
	}); err != nil {
		t.Fatal(err)
	}
	all, err := RequestStatus(f.ledger, nil)
	if err != nil || len(all) != 1 || all[0].RequestID != started {
		t.Fatalf("unfinished list %+v err %v", all, err)
	}
	one, err := RequestStatus(f.ledger, []string{id})
	if err != nil || len(one) != 1 || !one[0].Found || one[0].Outcome != ResultDeferred {
		t.Fatalf("status by ID %+v err %v", one, err)
	}
}

func assertStatusDoesNotWrite(t *testing.T, l *Ledger) {
	t.Helper()
	l.db = readOnlyStatusKV{kv: l.db, t: t}
}

type readOnlyStatusKV struct {
	kv
	t *testing.T
}

func (s readOnlyStatusKV) LearnUpdate(func(store.LearnTx) error) error {
	s.t.Error("status attempted a ledger write")
	return errors.New("status must only read")
}

func TestRequestStatusBeforeLearningStarts(t *testing.T) {
	l, _ := openLedger(t)
	assertStatusDoesNotWrite(t, l)
	for _, ids := range [][]string{nil, {"0123456789abcdef0123456789abcdef"}} {
		got, err := RequestStatus(l, ids)
		if err != nil || len(got) != len(ids) {
			t.Fatalf("status before startup: %+v, %v", got, err)
		}
		if len(ids) > 0 && (got[0].Found || got[0].RequestID != ids[0]) {
			t.Fatalf("invented a request before startup: %+v", got[0])
		}
	}
}

// A failed request reserved nothing, so nothing finishes it in the
// background. It must read as failed, not stay listed as unfinished.
func TestRequestStatusReportsFailedRequest(t *testing.T) {
	const id, rerun = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	for _, action := range []string{ActionSpam, ActionForget} {
		t.Run(action, func(t *testing.T) {
			f := newAuditFixture(t)
			f.add(t, 1, digest('a'), 2, t0, 2002)
			e := newTestEngine(t, f)
			// Storage does not know the file yet: the request fails after its
			// record is written.
			snap := []byte("operator sample")
			req := OperatorRequest{Action: action, RequestID: id, Snapshot: snap, SnapshotSHA: sha(snap)}
			if res, err := e.Operator(context.Background(), req); err == nil {
				t.Fatalf("result %+v, want a failure", res)
			}
			assertFailed := func(when string) {
				t.Helper()
				got, err := RequestStatus(f.ledger, []string{id})
				if err != nil || len(got) != 1 || !got[0].Found || got[0].Done || got[0].ExitOK || got[0].Outcome != ResultFailed {
					t.Fatalf("%s: status by ID %+v err %v", when, got, err)
				}
				if all, err := RequestStatus(f.ledger, nil); err != nil || len(all) != 0 {
					t.Fatalf("%s: unfinished list %+v err %v", when, all, err)
				}
			}
			assertFailed("after the failure")

			// The operator runs the command again, which makes a new request.
			f.report(string(snap), digest('a'), digest('a'), 1)
			again := req
			again.RequestID = rerun
			if res, err := e.Operator(context.Background(), again); err != nil || !res.ExitOK {
				t.Fatalf("rerun %+v err %v", res, err)
			}
			assertFailed("after the rerun")

			// The same ID can still be retried to completion.
			if action == ActionForget {
				// Storage no longer matches the forgotten file.
				f.storage.mu.Lock()
				f.storage.inspect[string(snap)] = []Result{{Queried: digest('a')}}
				f.storage.mu.Unlock()
			}
			if res, err := e.Operator(context.Background(), req); err != nil || !res.ExitOK {
				t.Fatalf("retry %+v err %v", res, err)
			}
			got, err := RequestStatus(f.ledger, []string{id})
			if err != nil || len(got) != 1 || !got[0].Done || !got[0].ExitOK {
				t.Fatalf("status after the retry %+v err %v", got, err)
			}
		})
	}
}

// A crash, an older version or a ledger write error can leave a record with
// no outcome. The next background turn settles it, but never a reservation.
func TestInterruptedRequestSettlesAsFailed(t *testing.T) {
	const id, reserved = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	t.Run("restart", func(t *testing.T) {
		f := newAuditFixture(t)
		f.add(t, 1, digest('a'), 2, t0, 2002)
		if err := f.ledger.Update(func(tx LedgerTx) error {
			if err := tx.PutOp(OpRecord{RequestID: id, Action: ActionSpam, SnapshotSHA: "s1", Outcome: &OpOutcome{Digests: []Digest{digest('a')}}}); err != nil {
				return err
			}
			if err := tx.PutOp(OpRecord{RequestID: reserved, Action: ActionSpam, SnapshotSHA: "s2"}); err != nil {
				return err
			}
			// Its publication never finishes, so the intent stays open.
			if err := tx.PutTarget(Target{Digest: digest('a'), ClusterID: 1, T: 20, Revision: 2, Phase: PhaseRead}); err != nil {
				return err
			}
			return tx.PutIntent(Intent{ID: reserved, Kind: IntentOperator, MarkID: reserved, Clusters: []IntentCluster{{ClusterID: 1, Anchor: digest('a'), Revision: 2, NewT: 20}}})
		}); err != nil {
			t.Fatal(err)
		}
		f.storage.onAdd = func(Digest, int32) (bool, error) { return false, ErrUncertain }
		newTestEngine(t, f)
		got, err := RequestStatus(f.ledger, []string{id, reserved})
		if err != nil || len(got) != 2 || got[0].Outcome != ResultFailed || len(got[0].Digests) != 1 || got[1].Outcome == ResultFailed {
			t.Fatalf("status %+v err %v", got, err)
		}
	})
	t.Run("failed ledger write", func(t *testing.T) {
		f := newAuditFixture(t)
		f.add(t, 1, digest('a'), 2, t0, 2002)
		faults := &failOperatorOutcomeKV{kv: f.ledger.db, id: id, fail: true}
		f.ledger.db = faults
		e := newTestEngine(t, f)
		snap := f.report("operator sample", digest('a'), digest('a'), 1)
		if _, err := e.Operator(context.Background(), OperatorRequest{Action: ActionSpam, RequestID: id, Snapshot: snap, SnapshotSHA: sha(snap)}); !errors.Is(err, ErrStateIO) {
			t.Fatalf("error %v", err)
		}
		if all, err := RequestStatus(f.ledger, nil); err != nil || len(all) != 1 {
			t.Fatalf("unfinished list %+v err %v", all, err)
		}
		faults.fail = false
		if err := e.do(context.Background(), func() { e.background(context.Background()) }); err != nil {
			t.Fatal(err)
		}
		got, err := RequestStatus(f.ledger, []string{id})
		if err != nil || len(got) != 1 || got[0].Outcome != ResultFailed {
			t.Fatalf("status %+v err %v", got, err)
		}
	})
}

func TestRequestStatusFailedRetryOfDeferredRequest(t *testing.T) {
	f := newAuditFixture(t)
	f.add(t, 1, digest('a'), 2, t0, 2002)
	e := newTestEngine(t, f)
	snap := f.report("operator sample", digest('a'), digest('a'), 1)
	req := OperatorRequest{Action: ActionSpam, RequestID: "0123456789abcdef0123456789abcdef", Snapshot: snap, SnapshotSHA: sha(snap)}
	if err := f.ledger.Update(func(tx LedgerTx) error {
		return tx.PutTarget(Target{Digest: digest('a'), ClusterID: 1, T: 2, Revision: 1, Phase: PhaseRead})
	}); err != nil {
		t.Fatal(err)
	}
	if res, err := e.Operator(context.Background(), req); err != nil || res.Outcome != ResultDeferred {
		t.Fatalf("first attempt %+v, %v", res, err)
	}
	f.storage.mu.Lock()
	delete(f.storage.inspect, string(snap))
	f.storage.mu.Unlock()
	if _, err := e.Operator(context.Background(), req); err == nil {
		t.Fatal("expected inspection failure")
	}
	got, err := RequestStatus(f.ledger, []string{req.RequestID})
	if err != nil || len(got) != 1 || got[0].Outcome != ResultFailed || !reflect.DeepEqual(got[0].Digests, []Digest{digest('a')}) {
		t.Fatalf("status after failed retry %+v, %v", got, err)
	}
}
