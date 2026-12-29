package store

import (
	"bytes"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
)

// futureAuditSlots is the rows an attempt in state s may still write: a
// reserved one its execution and its outcome, an executing one its outcome.
// It is the schema 5 rule, which the outbox upgrade applies.
func futureAuditSlots(s admission.State) uint64 {
	switch s {
	case admission.StateReserved:
		return 2
	case admission.StateExecuting:
		return 1
	}
	return 0
}

// heldAuditSlots is the rows attempt a may still write: those of
// futureAuditSlots, and for an unknown outcome not yet retired, the row that
// retires it.
func heldAuditSlots(a admission.AttemptRecord) uint64 {
	if a.State == admission.StateUnknown && !a.Retired {
		return 1
	}
	return futureAuditSlots(a.State)
}

// retirementProven reports whether retired attempt a may have been retired
// by at: after its outcome, and after its expiry or a recorded drain that
// followed the outcome and came before the expiry.
func retirementProven(a admission.AttemptRecord, at time.Time) bool {
	if at.Before(a.Finished) {
		return false
	}
	if a.Drained.IsZero() {
		return !at.Before(a.ExpiresAt)
	}
	return !at.Before(a.Drained) && !a.Drained.Before(a.Finished) && a.Drained.Before(a.ExpiresAt)
}

// auditStepMatches proves the row's intent and phase against its retained
// records. Retry support can grow, but roots paid for by an attempt stay.
func auditStepMatches(row admission.AuditRow, a admission.AttemptRecord, c admission.Candidate, now time.Time) bool {
	if row.Attempt != a.Attempt || row.Lane != a.Lane || !row.ExpiresAt.Equal(a.ExpiresAt) ||
		row.Kind != c.Key.Kind || row.Target != c.Key.Target || row.Check != c.Check || row.FindingID != c.FindingID ||
		row.At.Before(a.Reserved) || row.At.After(now) {
		return false
	}
	for _, root := range row.Roots {
		if !slices.Contains(c.Roots, root) {
			return false
		}
	}
	switch {
	case row.Disposition == admission.DispositionExpiredUnproven:
		return a.State == admission.StateUnknown && a.Retired && retirementProven(a, row.At) &&
			(a.Drained.IsZero() || row.At.Equal(a.Drained))
	case row.State == admission.StateReserved:
		return row.At.Equal(a.Reserved)
	case row.State == admission.StateExecuting:
		// A preview never ran: no execution row can belong to it.
		return a.State != admission.StateReserved && a.State != admission.StateObserved && row.At.Before(a.ExpiresAt) &&
			(a.Finished.IsZero() || !row.At.After(a.Finished))
	default:
		return row.State == a.State && row.Disposition == a.Disposition && row.At.Equal(a.Finished)
	}
}

// auditFollows allows acknowledged phases to be absent, but remaining rows
// must describe one unchanged intent and consecutive lifecycle transitions.
func auditFollows(previous, row admission.AuditRow) bool {
	if row.At.Before(previous.At) || row.Tier != previous.Tier || !slices.Equal(row.Roots, previous.Roots) {
		return false
	}
	steps := row.Transition - previous.Transition
	switch previous.State {
	case admission.StateReserved:
		switch row.State {
		case admission.StateExecuting, admission.StateObserved:
			return steps == 1
		case admission.StateFailed:
			return steps == 1 || steps == 2
		case admission.StateVerified, admission.StateUnknown:
			return steps == 2
		}
	case admission.StateExecuting:
		return row.State.Terminal() && steps == 1
	}
	return false
}

// writeAuditRow stores the row of the transition c is recording, to
// attempt a's state; the reservation already holds its slot. c is the
// candidate as the step leaves it, before its transition is counted.
func (q *queueTx) writeAuditRow(c admission.Candidate, a admission.AttemptRecord, tier admission.Tier) error {
	c.Transitions++
	row, err := admission.NewAuditRow(c, a, tier, q.now)
	if err != nil {
		return err
	}
	data, err := row.MarshalBinary()
	if err != nil {
		return err
	}
	outbox := q.tx.Bucket([]byte(admissionOutboxBucket))
	if outbox.Get(row.Key()) != nil {
		return admission.ErrCorruptRecord
	}
	return outbox.Put(row.Key(), data)
}

// adjustAuditSlots holds or returns audit slots in the transaction's
// storage state.
func (q *queueTx) adjustAuditSlots(hold, release uint64) error {
	// A step that changes no slot needs no storage state: the outcome of
	// running work is recorded even when that record is damaged.
	if hold == 0 && release == 0 {
		return nil
	}
	s, err := q.storageState()
	if err != nil {
		return err
	}
	next, err := s.HoldAudit(hold)
	if err != nil {
		return err
	}
	if next, err = next.ReleaseAudit(release); err != nil {
		return err
	}
	*s, q.storageDirty = next, true
	return nil
}

// auditPending reports whether any attempt of candidate id still has an
// unacknowledged row. The upgrade to schema 4 runs before the outbox
// exists, when no row can be pending.
func auditPending(tx *bolt.Tx, id admission.CandidateID) (bool, error) {
	outbox := tx.Bucket([]byte(admissionOutboxBucket))
	if outbox == nil {
		return false, nil
	}
	cur := outbox.Cursor()
	for seq := uint32(1); seq <= admission.MaxAttempts; seq++ {
		a, err := admission.NewAttempt(id, seq)
		if err != nil {
			return false, err
		}
		prefix := admission.AuditPrefix(a.ID)
		if k, _ := cur.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix) {
			return true, nil
		}
	}
	return false, nil
}

func rangeAuditPending(tx *bolt.Tx, id admission.ActionID) (bool, error) {
	prefix := admission.AuditPrefix(id)
	cur := tx.Bucket([]byte(admissionOutboxBucket)).Cursor()
	for k, v := cur.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = cur.Next() {
		row, err := admission.UnmarshalAuditRow(v)
		if err != nil || !bytes.Equal(row.Key(), k) {
			return false, admission.ErrCorruptRecord
		}
		if row.Disposition == admission.DispositionApplied {
			return true, nil
		}
	}
	return false, nil
}

// PendingAudit returns up to limit unacknowledged audit rows in key order.
// The consumer delivers them idempotently by their ID and time and
// acknowledges each with its Ack through AckAudit.
func (l *AdmissionLedger) PendingAudit(limit int) ([]admission.AuditRow, error) {
	var rows []admission.AuditRow
	var ranges map[admission.ActionID]int
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		cur := tx.Bucket([]byte(admissionOutboxBucket)).Cursor()
		for k, v := cur.Seek([]byte{'a'}); k != nil && k[0] == 'a' && len(rows) < limit; k, v = cur.Next() {
			row, err := admission.UnmarshalAuditRow(v)
			if err != nil {
				return err
			}
			if !bytes.Equal(row.Key(), k) {
				return admission.ErrCorruptRecord
			}
			if row.Kind == admission.KindBlockIP && row.Disposition == admission.DispositionApplied {
				c, err := loadCandidate(tx, row.Attempt.Candidate)
				if err != nil {
					return err
				}
				row.CentralOnly = c.Central != 0
				for _, ttl := range c.CustomerLimits {
					if ttl > 0 {
						row.CustomerTTL = ttl
					}
				}
			}
			if row.Kind == admission.KindBlockSubnet && row.Disposition == admission.DispositionApplied {
				if ranges == nil {
					ranges = make(map[admission.ActionID]int)
				}
				ranges[row.Attempt.ID] = len(rows)
			}
			rows = append(rows, row)
		}
		// All ranges in the delivery share one walk in expiry order.
		if len(ranges) != 0 {
			replaced, err := replacedRecords(tx, "")
			if err != nil {
				return err
			}
			for _, rec := range replaced {
				if i, ok := ranges[rec.ReplacedBy]; ok {
					rows[i].Replaced = append(rows[i].Replaced, rec.Target)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// AckAudit removes delivered rows and returns their slots in one
// transaction. A row already acknowledged, or one written at another time
// than its acknowledgement names, is skipped. Once an ended candidate's
// last row is acknowledged, its history may be retired: the same
// transaction writes its retirement keys.
func (l *AdmissionLedger) AckAudit(acks []admission.AuditAck) error {
	for _, ack := range acks {
		if _, err := admission.ParseActionID(string(ack.ID.Action)); err != nil || ack.ID.Transition == 0 {
			return refusal(admission.ReasonInvalid, "audit acknowledgement names no row")
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.update("audit", func(tx *bolt.Tx) error {
		q, err := l.openQueue(tx, l.now)
		if err != nil {
			return err
		}
		outbox := tx.Bucket([]byte(admissionOutboxBucket))
		touched := map[admission.CandidateID]bool{}
		var acked uint64
		for _, ack := range acks {
			raw := outbox.Get(ack.ID.Key())
			if raw == nil {
				continue
			}
			row, decodeErr := admission.UnmarshalAuditRow(raw)
			if decodeErr != nil || row.ID() != ack.ID {
				return admission.ErrCorruptRecord
			}
			if !row.At.Equal(ack.At) {
				continue
			}
			if err = outbox.Delete(ack.ID.Key()); err != nil {
				return err
			}
			touched[row.Attempt.Candidate] = true
			acked++
		}
		if acked == 0 {
			return nil
		}
		if err = q.adjustAuditSlots(0, acked); err != nil {
			return err
		}
		for id := range touched {
			pending, err := auditPending(tx, id)
			if err != nil {
				return err
			}
			if pending {
				continue
			}
			h, found, err := loadHistoryEntry(tx, id)
			if err != nil {
				return err
			}
			if !found {
				return admission.ErrCorruptRecord
			}
			if h.Released {
				c, loadErr := loadCandidate(tx, id)
				if loadErr != nil {
					return loadErr
				}
				if err = proveReleasedHistory(tx, c, h); err != nil {
					return err
				}
			}
			if err = putHistoryEntry(tx, id, h); err != nil {
				return err
			}
		}
		return q.flush()
	})
}

// AdmissionBlockOwnership reports pending central deliveries and verified
// local blocks. The latter include blocks claimed after their audit delivery.
func (db *DB) AdmissionBlockOwnership(rows map[string]firewall.BlockedEntry, pending, local map[string]bool) error {
	return db.bolt.View(func(tx *bolt.Tx) error {
		attempts := tx.Bucket([]byte(admissionAttemptsBucket))
		if attempts == nil {
			return nil
		}
		if tx.Bucket([]byte(admissionCandidatesBucket)) == nil {
			return admission.ErrCorruptRecord
		}
		for ip, row := range rows {
			if attempts.Get([]byte(row.ActionID)) == nil {
				continue
			}
			a, err := loadAttempt(tx, admission.ActionID(row.ActionID))
			if err != nil {
				return err
			}
			if !row.ExpiresAt.Equal(a.ExpiresAt) || (a.State != admission.StateExecuting && a.Disposition != admission.DispositionApplied) {
				continue
			}
			c, err := loadCandidate(tx, a.Attempt.Candidate)
			if err != nil {
				return err
			}
			addr, ok := c.Key.Target.Addr()
			if !ok || addr.String() != ip || c.Key.Kind != admission.KindBlockIP {
				continue
			}
			if c.Central == 0 {
				if a.Disposition == admission.DispositionApplied {
					local[ip] = true
				}
				continue
			}
			if a.State == admission.StateExecuting {
				pending[ip] = true
				continue
			}
			outstanding, err := auditPending(tx, a.Attempt.Candidate)
			if err != nil {
				return err
			}
			if outstanding {
				pending[ip] = true
			}
		}
		return nil
	})
}
