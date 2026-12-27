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
