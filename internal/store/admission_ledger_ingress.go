package store

import (
	"errors"
	"math"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

func loadIngressState(tx *bolt.Tx) (admission.IngressState, error) {
	raw := tx.Bucket([]byte(admissionQueueStateBucket)).Get(ingressStateKey)
	if raw == nil {
		return admission.IngressState{}, admission.ErrCorruptRecord
	}
	return admission.UnmarshalIngressState(raw)
}

func putIngressState(tx *bolt.Tx, s admission.IngressState) error {
	data, err := s.MarshalBinary()
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionQueueStateBucket)).Put(ingressStateKey, data)
}

// BeginIngress starts a new ingress generation. A generation still open
// ended without a clean close: whatever its ingress held was lost, and it
// is counted as interrupted.
func (l *AdmissionLedger) BeginIngress() (admission.IngressState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out admission.IngressState
	err := l.update("ingress", func(tx *bolt.Tx) error {
		s, err := loadIngressState(tx)
		if err != nil {
			return err
		}
		if s.Open {
			s.Interrupted, s.Resumed = s.Interrupted+1, s.Generation+1
		} else {
			s.Resumed = 0
		}
		s.Generation++
		s.Open, s.Persisted = true, 0
		out = s
		return putIngressState(tx, s)
	})
	if err != nil {
		return admission.IngressState{}, err
	}
	return out, nil
}

// EndIngress closes the current generation cleanly.
func (l *AdmissionLedger) EndIngress() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.update("ingress", func(tx *bolt.Tx) error {
		s, err := loadIngressState(tx)
		if err != nil || !s.Open {
			return err
		}
		s.Open = false
		return putIngressState(tx, s)
	})
}

// EnqueueGroup persists a group of ingress arrivals in one transaction. Each
// arrival publishes its evidence, links its later reports and queues or
// coalesces its request. An arrival whose evidence differs from the stored
// record only in its finding is a later report: it is linked and queued
// against the original. A refused arrival is counted and returned in its
// result; any other error aborts the whole group.
func (l *AdmissionLedger) EnqueueGroup(arrivals []admission.Arrival, checkpoint *admission.IngressCheckpoint) ([]admission.ArrivalResult, int, error) {
	if len(arrivals) > admission.MaxArrivalGroup {
		return nil, 0, refusal(admission.ReasonInvalid, "arrival group is too large")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return nil, 0, err
	}
	var out []admission.ArrivalResult
	var revision int
	err = l.updateWithNetblock("group", func(tx *bolt.Tx, derive netblockDeriver) error {
		ingress, txErr := loadIngressState(tx)
		if txErr != nil {
			return txErr
		}
		if !ingress.Open {
			return refusal(admission.ReasonEngineUnavailable, "no ingress generation is open")
		}
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		if checkpoint != nil {
			if txErr = checkpoint.Validate(ingress.Checkpoint, ingress.Generation); txErr != nil {
				return txErr
			}
			if txErr = q.countCheckpoint(ingress.Checkpoint, checkpoint); txErr != nil {
				return txErr
			}
			ingress.Checkpoint = checkpoint
		}
		// Empty groups must meet the same shared damage as arrivals. Drain
		// uses one to distinguish a broken queue from a damaged arrival.
		if _, txErr = q.queueView(); txErr != nil {
			return txErr
		}
		if txErr = q.sweep(); txErr != nil {
			return txErr
		}
		out = make([]admission.ArrivalResult, len(arrivals))
		for i, a := range arrivals {
			id, created, claimed, arriveErr := l.arriveTx(q, a)
			if claimed != nil {
				// A claim rests its range on the claiming arrival.
				if txErr = derive(q, []admission.EvidenceID{a.Evidence.ID()}); txErr != nil {
					return txErr
				}
			}
			out[i].Candidate, out[i].Created, out[i].Claimed, out[i].Err = id, created, claimed, arriveErr
			reason, refused := admission.ReasonOf(arriveErr)
			if errors.Is(arriveErr, admission.ErrCandidateTerminal) || errors.Is(arriveErr, admission.ErrTransitionConflict) {
				// Placement never lands on an ended or in-flight
				// candidate; one that does is counted as an invalid
				// refusal, never dropped.
				reason, refused = admission.ReasonInvalid, true
			}
			switch {
			case refused:
				tier := arrivalTier(a, now)
				if txErr = q.count(admission.EventRefused, reason, tier); txErr != nil {
					return txErr
				}
				// A refused arrival names no stored candidate: its
				// notice has its own check and family, and no example.
				var repeat dryRunRepeat
				if kind := admission.GapNotice(admission.GapEnded, reason, 0, tier, false); kind != 0 && !errors.As(arriveErr, &repeat) {
					key := admission.NoticeKey{Kind: kind, Reason: reason, Check: a.Evidence.Check(), Effect: a.Request.Kind.Effect()}
					if txErr = q.raise(key, "", 0); txErr != nil {
						return txErr
					}
				}
			case arriveErr != nil:
				return arriveErr
			}
		}
		ingress.Persisted += uint64(len(arrivals))
		if txErr = putIngressState(tx, ingress); txErr != nil {
			return txErr
		}
		revision = tx.ID()
		return q.flush()
	})
	if err != nil {
		return nil, 0, err
	}
	return out, revision, nil
}

// countCheckpoint counts what the ingress decided since the previous
// checkpoint into the lifetime counters and the outcome windows and
// raises the notices of the
// Critical losses among it. They name no candidate: none was stored.
func (q *queueTx) countCheckpoint(previous, next *admission.IngressCheckpoint) error {
	var old admission.QueueCounters
	if previous != nil {
		var err error
		if old, err = admission.UnmarshalQueueCounters(previous.Counters); err != nil {
			return err
		}
	}
	counts, err := admission.UnmarshalQueueCounters(next.Counters)
	if err != nil {
		return err
	}
	for _, row := range counts.Rows() {
		n := row.N - old.Count(row.Key)
		if n == 0 {
			continue
		}
		k, tier := row.Key, admission.Tier{Class: row.Key.Class, Severity: row.Key.Severity}
		// No candidate is written for an ingress refusal, so its counts
		// must raise the schema themselves before older readers see them.
		if k.Reason == admission.ReasonDisabled {
			if err = raiseSchema(q.tx, admissionSchemaDisabled); err != nil {
				return err
			}
		}
		// The lifetime counters count every queue drop, as the windows do.
		if err = q.counters.AddCount(k, n); err != nil {
			return err
		}
		q.countsDirty = true
		if err = q.outcomes.AddCount(admission.QueueOutcome(k.Event, k.Reason, tier), n); err != nil {
			return err
		}
		if kind := admission.GapNotice(admission.GapEnded, k.Reason, 0, tier, false); kind != 0 {
			if err = q.raiseCount(admission.NoticeKey{Kind: kind, Reason: k.Reason}, n); err != nil {
				return err
			}
		}
	}
	return nil
}

// arrivalTier is the tier the arrival's own evidence supports, for
// counting a refusal; zero when that evidence cannot be assessed.
func arrivalTier(a admission.Arrival, now time.Time) admission.Tier {
	assessed, err := admission.Assess(a.Evidence.Target(), []admission.Evidence{a.Evidence}, now)
	if err != nil {
		return admission.Tier{}
	}
	return assessed.Tier
}

func (l *AdmissionLedger) arriveTx(q *queueTx, a admission.Arrival) (admission.CandidateID, bool, *admission.BlockClaim, error) {
	e := a.Evidence
	if _, err := publishTx(q, l.reg, e); errors.Is(err, admission.ErrEvidenceConflict) {
		stored, loadErr := loadEvidence(q.tx, l.reg, e.ID())
		if loadErr != nil {
			return "", false, nil, loadErr
		}
		if !stored.SameExceptFinding(e) {
			return "", false, nil, err
		}
		if !a.ReportsOnly && !a.PrimaryReported {
			if err = linkTx(q.tx, e.ID(), e.FindingID()); err != nil {
				return "", false, nil, err
			}
		}
		// Report invariants refer to the immutable original finding, not
		// the remint we just linked as a later report.
		e = stored
	} else if err != nil {
		return "", false, nil, err
	}
	for _, finding := range a.Reports {
		if err := linkTx(q.tx, e.ID(), finding); err != nil {
			return "", false, nil, err
		}
	}
	if a.Dropped != 0 {
		links, err := loadReports(q.tx, e)
		if err != nil {
			return "", false, nil, err
		}
		links.Dropped += min(a.Dropped, math.MaxUint32-links.Dropped)
		data, err := links.MarshalBinary()
		if err != nil {
			return "", false, nil, err
		}
		if err = q.tx.Bucket([]byte(admissionReportsBucket)).Put([]byte(e.ID()), data); err != nil {
			return "", false, nil, err
		}
	}
	if a.ReportsOnly {
		return "", false, nil, nil
	}
	// The evidence and its acknowledged reports are stored before the
	// request is judged, so a refused request cannot leave a later
	// report-only tail an overflow count its links do not support.
	if a.Request.Primary != a.Evidence.ID() {
		return "", false, nil, refusal(admission.ReasonInvalid, "arrival request does not name its evidence")
	}
	if !a.Request.Episode.IsZero() || a.Request.Generation != 0 {
		return "", false, nil, refusal(admission.ReasonInvalid, "an arrival names no episode: the ledger assigns it")
	}
	if err := admission.BindTarget(a.Request.Target, a.Request.Entry, e); err != nil {
		return "", false, nil, err
	}
	if a.Request.Entry != 0 {
		if err := l.reg.ValidateVia(a.Request.Entry, e); err != nil {
			return "", false, nil, err
		}
	}
	ids, err := rootSet(a.Request)
	if err != nil {
		return "", false, nil, err
	}
	if err = admission.ValidateKindTarget(a.Request.Kind, a.Request.Target); err != nil {
		return "", false, nil, err
	}
	roots, err := loadRoots(q.tx, l.reg, ids)
	if err != nil {
		return "", false, nil, err
	}
	if _, err = scopeOwner(l.Inventory(), roots); err != nil {
		return "", false, nil, err
	}
	// Evidence that cannot support its target now is no qualifying
	// observation: it changes no episode.
	if _, err = admission.Assess(a.Request.Target, []admission.Evidence{e}, q.now); err != nil {
		return "", false, nil, err
	}
	if _, err = admission.Assess(a.Request.Target, roots, q.now); err != nil {
		return "", false, nil, err
	}
	return l.placeTx(q, a.Request, e, ids)
}

// QueueSnapshot is the durable queue as the ingress sees it: every live
// position, the partition cursors, the admission time and the inventory.
// It needs a current reading, since the ingress assesses against its time.
func (l *AdmissionLedger) QueueSnapshot() (*admission.QueueSnapshot, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return nil, err
	}
	inv := l.Inventory()
	snap := &admission.QueueSnapshot{Now: now, ReadAt: l.readAt, Inventory: inv}
	err = l.db.bolt.View(func(tx *bolt.Tx) error {
		q, txErr := openQueueWith(tx, l.reg, inv, now)
		if txErr != nil {
			return txErr
		}
		live, txErr := q.live()
		if txErr != nil {
			return txErr
		}
		for _, lc := range live {
			snap.Items = append(snap.Items, queueItem(lc.id, lc.c, lc.entry, l.live))
		}
		snap.Cursors = q.state.Cursors
		snap.Revision = tx.ID()
		ingress, txErr := loadIngressState(tx)
		if txErr != nil {
			return txErr
		}
		snap.Generation, snap.Checkpoint = ingress.Generation, ingress.Checkpoint
		return nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}
