package learn

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

func TestEngineCancelDuringPublication(t *testing.T) {
	for _, action := range []string{"report", ActionSpam} {
		t.Run(action, func(t *testing.T) {
			f := newAuditFixture(t)
			f.add(t, 1, digest('a'), 2, t0, 2002)
			f.add(t, 2, digest('b'), 2, t0, 2003)
			snap := []byte("two clusters")
			f.storage.inspect[string(snap)] = []Result{f.storage.result(digest('a')), f.storage.result(digest('b'))}
			e := newTestEngine(t, f)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			engineTurn(t, e, func() {
				e.pub.client = inspectionHook{nativeClient: f.storage, inspect: func(turn context.Context, body []byte) (Inspection, error) {
					if f.storage.bodies[string(body)] == digest('b') {
						cancel()
						<-turn.Done()
						return Inspection{}, turn.Err()
					}
					return f.storage.Inspect(turn, body)
				}}
			})
			req := opRequest(ActionSpam, snap)
			if action == "report" {
				out, err := e.SubmitReport(ctx, Candidate{UID: 1001, Ref: "sample", Snapshot: snap})
				if err != nil || out.Err != nil || out.Ref != "sample" || out.Deferred ||
					!slices.Equal(out.Committed, []uint64{1}) || !slices.Equal(out.Pending, []uint64{2}) {
					t.Fatalf("report %+v, error %v", out, err)
				}
			} else {
				res, err := e.Operator(ctx, req)
				want := []ClusterOutcome{{ClusterID: 1, Result: ResultCommitted}, {ClusterID: 2, Result: ResultPending}}
				if err != nil || res.ExitOK || res.Outcome != ResultPending || !slices.Equal(res.Clusters, want) ||
					!slices.Equal(res.Digests, []Digest{digest('a'), digest('b')}) {
					t.Fatalf("operator %+v, error %v", res, err)
				}
			}
			if ctx.Err() == nil || f.intents(t) != 1 {
				t.Fatal("expected cancellation with one outstanding reservation")
			}
			engineTurn(t, e, func() {
				e.pub.client = f.storage
				e.background(context.Background())
			})
			if _, _, adds, _ := f.storage.native(); adds != 2 || f.intents(t) != 0 {
				t.Fatalf("after recovery: %d adds, %d intents", adds, f.intents(t))
			}
			for _, id := range []uint64{1, 2} {
				c, _ := f.cluster(t, id)
				if action == "report" && countOf(c.UIDs, 1001) != 1 || action == ActionSpam && !slices.Equal(c.Marks, []string{req.RequestID}) {
					t.Fatalf("cluster %d: votes %v, marks %v", id, c.UIDs, c.Marks)
				}
			}
		})
	}
}

type cancelAfterLookup struct {
	kv
	cancel context.CancelFunc
}

func (db cancelAfterLookup) LearnView(fn func(store.LearnTx) error) error {
	err := db.kv.LearnView(fn)
	db.cancel()
	synctest.Wait()
	return err
}

func TestEngineCancelDuringPendingRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAuditFixture(t)
		f.add(t, 1, digest('a'), 2, t0, 2002)
		e := newTestEngine(t, f)
		req := opRequest(ActionSpam, f.report("sample", digest('a'), digest('a'), 1))
		f.storage.onAdd = func(Digest, int32) (bool, error) { return true, ErrUncertain }
		first, err := e.Operator(context.Background(), req)
		if err != nil || first.Outcome != ResultPending {
			t.Fatalf("reservation %+v, error %v", first, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		engineTurn(t, e, func() {
			f.ledger.db = cancelAfterLookup{kv: f.ledger.db, cancel: cancel}
		})
		got, err := e.Operator(ctx, req)
		if ctx.Err() == nil || err != nil || got.Outcome != ResultPending || got.ExitOK ||
			!slices.Equal(got.Clusters, first.Clusters) || !slices.Equal(got.Digests, first.Digests) {
			t.Fatalf("retry %+v, error %v", got, err)
		}
	})
}

func TestEnginePendingRetryKeepsStateError(t *testing.T) {
	f := newAuditFixture(t)
	f.add(t, 1, digest('a'), 2, t0, 2002)
	fault := &transactionFault{kv: f.ledger.db}
	f.ledger.db = fault
	e := newTestEngine(t, f)
	req := opRequest(ActionSpam, f.report("sample", digest('a'), digest('a'), 1))
	f.storage.onAdd = func(Digest, int32) (bool, error) { return true, ErrUncertain }
	first, err := e.Operator(context.Background(), req)
	if err != nil || first.Outcome != ResultPending {
		t.Fatalf("reservation %+v, error %v", first, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engineTurn(t, e, func() {
		fault.reject = func(store.LearnTx) error {
			cancel()
			return errors.New("state unavailable during retry")
		}
	})
	got, err := e.Operator(ctx, req)
	if ctx.Err() == nil || !errors.Is(err, ErrStateIO) || got.Outcome != ResultPending || got.ExitOK ||
		!slices.Equal(got.Clusters, first.Clusters) || !slices.Equal(got.Digests, first.Digests) {
		t.Fatalf("retry %+v, error %v", got, err)
	}
}

func TestEngineCancelKeepsInspectionError(t *testing.T) {
	for _, action := range []string{"probe", "report", ActionSpam, ActionForget} {
		t.Run(action, func(t *testing.T) {
			f := newAuditFixture(t)
			e := newTestEngine(t, f)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.storage.onInspect = cancel
			f.storage.readErr = ErrPeer
			var err error
			switch action {
			case "probe":
				err = e.ProbeStorage(ctx)
			case "report":
				var out Outcome
				out, err = e.SubmitReport(ctx, Candidate{UID: 1001, Snapshot: []byte("sample")})
				if err != nil || !out.Deferred {
					t.Fatalf("report %+v, error %v", out, err)
				}
				err = out.Err
			default:
				_, err = e.Operator(ctx, opRequest(action, []byte("sample")))
			}
			if ctx.Err() == nil || !errors.Is(err, ErrPeer) {
				t.Fatalf("inspection error %v, caller %v", err, ctx.Err())
			}
		})
	}
}

func TestEngineCancelAfterReportReservation(t *testing.T) {
	f := newAuditFixture(t)
	f.add(t, 1, digest('a'), 2, t0, 2002)
	fault := &publishFaultLedger{kv: f.ledger.db}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.ledger.db = &transactionFault{kv: fault, reject: func(tx store.LearnTx) error {
		return tx.ForEach(store.LearnIntentsBucket, func(_, _ []byte) error {
			cancel()
			fault.viewErr = errors.New("state unavailable after reservation")
			return nil
		})
	}}
	e := newTestEngine(t, f)
	snap := f.report("sample", digest('a'), digest('a'), 1)
	out, err := e.SubmitReport(ctx, Candidate{UID: 1001, Snapshot: snap})
	if ctx.Err() == nil || err != nil || !errors.Is(out.Err, ErrStateIO) || out.Deferred ||
		len(out.Committed) != 0 || !slices.Equal(out.Pending, []uint64{1}) {
		t.Fatalf("reserved report %+v, error %v, caller %v", out, err, ctx.Err())
	}
}

func TestEngineCancelKeepsPublicationStateError(t *testing.T) {
	f := newAuditFixture(t)
	f.add(t, 1, digest('a'), 2, t0, 2002)
	fault := &publishFaultLedger{kv: f.ledger.db}
	f.ledger.db = fault
	e := newTestEngine(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.storage.addWait = func(turn context.Context) error {
		cancel()
		<-turn.Done()
		fault.viewErr = errors.New("publication state unavailable")
		return turn.Err()
	}
	req := opRequest(ActionSpam, f.report("sample", digest('a'), digest('a'), 1))
	res, err := e.Operator(ctx, req)
	want := []ClusterOutcome{{ClusterID: 1, Result: ResultPending}}
	if ctx.Err() == nil || !errors.Is(err, ErrStateIO) || res.ExitOK || res.Outcome != ResultPending || !slices.Equal(res.Clusters, want) {
		t.Fatalf("pending reservation %+v, error %v", res, err)
	}
}

func TestEngineProbeDeadline(t *testing.T) {
	for _, answered := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			f := newAuditFixture(t)
			e := newTestEngine(t, f)
			engineTurn(t, e, func() {
				e.cfg.Client = inspectionHook{nativeClient: f.storage, inspect: func(turn context.Context, _ []byte) (Inspection, error) {
					<-turn.Done()
					if answered {
						return Inspection{Distinct: 1}, nil
					}
					return Inspection{}, turn.Err()
				}}
			})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := e.ProbeStorage(ctx)
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) || answered && err != nil || !answered && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("answered %v, error %v, caller %v", answered, err, ctx.Err())
			}
		})
	}
}

func TestEngineCancelWithOutcomeRollback(t *testing.T) {
	f := newAuditFixture(t)
	snap := []byte("unmatched")
	f.storage.bodies[string(snap)] = digest('a')
	req := opRequest(ActionForget, snap)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.ledger.db = &transactionFault{kv: f.ledger.db, reject: func(tx store.LearnTx) error {
		o, _, err := (LedgerView{tx: tx}).Op(req.RequestID)
		if o.Done {
			cancel()
			return errors.New("commit failed")
		}
		return err
	}}
	e := newTestEngine(t, f)
	res, err := e.Operator(ctx, req)
	if ctx.Err() == nil || !errors.Is(err, ErrStateIO) || res.ExitOK || res.Outcome != "" || len(res.Clusters) != 0 ||
		res.RequestID != req.RequestID || !slices.Equal(res.Digests, []Digest{digest('a')}) {
		t.Fatalf("rolled back result %+v, error %v", res, err)
	}
	if operatorRecord(t, f.ledger, req.RequestID).Done {
		t.Fatal("outcome survived rollback")
	}
}

// Cancel at the final write twice. Only the second transaction commits.
func TestEngineReservedRetryReturnsLastCommit(t *testing.T) {
	for _, action := range []string{ActionSpam, ActionForget} {
		t.Run(action, func(t *testing.T) {
			f := newAuditFixture(t)
			f.add(t, 1, digest('a'), 2, t0, 2002)
			fault := &transactionFault{kv: f.ledger.db}
			f.ledger.db = fault
			e := newTestEngine(t, f)
			req := opRequest(action, f.report("sample", digest('a'), digest('a'), 1))
			for _, rollback := range []bool{true, false} {
				ctx, cancel := context.WithCancel(context.Background())
				engineTurn(t, e, func() {
					fault.reject = func(tx store.LearnTx) error {
						o, _, err := (LedgerView{tx: tx}).Op(req.RequestID)
						if o.Done {
							cancel()
							if rollback {
								return errors.New("final write failed")
							}
						}
						return err
					}
				})
				got, err := e.Operator(ctx, req)
				canceled := ctx.Err() != nil
				cancel()
				want := ResultCommitted
				if action == ActionForget {
					want = ResultForgotten
				}
				if rollback {
					want = ResultPending
				}
				record := operatorRecord(t, f.ledger, req.RequestID)
				if !canceled || record.Done == rollback || record.Outcome == nil || record.Outcome.Outcome != want ||
					got.Outcome != want || got.ExitOK == rollback || !slices.Equal(got.Clusters, []ClusterOutcome{{ClusterID: 1, Result: want}}) ||
					!slices.Equal(got.Digests, []Digest{digest('a')}) {
					t.Fatalf("rollback %v: reply %+v, record %+v, canceled %v", rollback, got, record, canceled)
				}
				if rollback && action == ActionSpam {
					if !errors.Is(err, ErrStateIO) {
						t.Fatalf("missing write failure: %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			if _, _, adds, deletes := f.storage.native(); adds+deletes != 1 || f.intents(t) != 0 {
				t.Fatalf("after retry: %d adds, %d deletes, %d intents", adds, deletes, f.intents(t))
			}
		})
	}
}

func TestCancelUnsentKeepsCommittedResult(t *testing.T) {
	f := newAuditFixture(t)
	f.add(t, 1, digest('a'), 2, t0, 2002)
	fault := &transactionFault{kv: f.ledger.db}
	f.ledger.db = fault
	e := newTestEngine(t, f)
	f.failReads(digest('a'))
	snap := f.report("sample", digest('v'), digest('a'), 1)
	out, err := e.SubmitReport(context.Background(), Candidate{UID: 1001, Snapshot: snap})
	if err != nil || !slices.Equal(out.Pending, []uint64{1}) || f.intents(t) != 1 {
		t.Fatalf("reservation %+v, error %v", out, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engineTurn(t, e, func() {
		fault.reject = func(store.LearnTx) error {
			cancel()
			return nil
		}
	})
	if err := e.CancelUnsent(ctx, 1001, nil); err != nil || ctx.Err() == nil || f.intents(t) != 0 || f.usage(t, 1001) != (Usage{}) {
		t.Fatalf("opt-out error %v, caller %v, intents %d, usage %+v", err, ctx.Err(), f.intents(t), f.usage(t, 1001))
	}
}
