package store

import (
	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// LiftCentral marks the verified central-only block at target gone because
// central intelligence withdrew it: its slot frees at once and its
// candidate records the lift. It returns the block for the firewall to
// remove, or false when target holds none to lift: a local or claimed
// block, one placed before the central mark, one an eviction claimed, or
// one already gone, swept or followed by a later generation. A stop before
// the firewall lift leaves a gone verified block, whose row startup removes.
func (l *AdmissionLedger) LiftCentral(target admission.Target) (HeldEffect, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.live {
		return HeldEffect{}, false, refusal(admission.ReasonEngineUnavailable, "a lift needs a live ledger")
	}
	now, clockErr := l.clock()
	if clockErr != nil {
		return HeldEffect{}, false, clockErr
	}
	var lifted HeldEffect
	var ok bool
	if err := l.update("lift", func(tx *bolt.Tx) error {
		ep, found, err := loadEpisode(tx, target.Key())
		if err != nil || !found {
			return err
		}
		line, found := ep.Line(admission.KindBlockIP)
		if !found || line.VerifiedGeneration == 0 || line.Generation != line.VerifiedGeneration {
			return nil
		}
		c, found, err := loadVerifiedBlock(tx, ep.ID, line, target)
		if err != nil || !found || c.Central == 0 {
			return err
		}
		a, err := currentAttempt(tx, c)
		if err != nil {
			return err
		}
		if c.Central == admission.CentralLifted {
			_, _, err = candidateEffect(tx, c, a)
			return err
		}
		if err = checkLiftLayout(tx); err != nil {
			return err
		}
		h := HeldEffect{Action: a.Attempt.ID, Target: target, ExpiresAt: a.ExpiresAt}
		rec, key, eligible, err := heldRecord(tx, h)
		if err != nil {
			return err
		}
		if !eligible {
			if rec.Action == "" && now.Before(a.ExpiresAt) {
				// Reservations before the live start held no slot. A live
				// verified block cannot have been swept before its expiry.
				start, _, startErr := loadLiveStart(tx)
				if startErr != nil {
					return startErr
				}
				if !a.Reserved.Before(start.At) {
					return admission.ErrCorruptRecord
				}
			}
			return nil
		}
		if err = markGone(tx, rec, key, now); err != nil {
			return err
		}
		c.Central = admission.CentralLifted
		if err = putCandidate(tx, c); err != nil {
			return err
		}
		lifted, ok = h, true
		return nil
	}); err != nil {
		return HeldEffect{}, false, err
	}
	return lifted, ok, nil
}

// LiftedBlocks lists each lifted block that has not expired by the
// recorded clock. A startup that could not read the ledger restores their
// firewall rows, so the owner lifts them again when it starts.
func (l *AdmissionLedger) LiftedBlocks() ([]HeldEffect, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, clockErr := l.recordedClock()
	if clockErr != nil {
		return nil, clockErr
	}
	var out []HeldEffect
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionCandidatesBucket)).ForEach(func(k, v []byte) error {
			c, err := admission.UnmarshalCandidate(v)
			if err != nil || c.State != admission.StateVerified || c.Central != admission.CentralLifted {
				return err
			}
			if id, _ := c.ID(); string(id) != string(k) {
				return admission.ErrCorruptRecord
			}
			if !c.ExpiresAt.After(now) {
				return nil
			}
			a, err := currentAttempt(tx, c)
			if err != nil {
				return err
			}
			rec, _, found, err := loadEffect(tx, a)
			if err != nil {
				return err
			}
			if !found || rec.Target != c.Key.Target || rec.Gone.IsZero() || rec.EvictedBy != "" {
				return admission.ErrCorruptRecord
			}
			out = append(out, HeldEffect{Action: a.Attempt.ID, Target: c.Key.Target, ExpiresAt: a.ExpiresAt})
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReplacedBlocks lists the address blocks verified ranges replaced that
// have not expired by the recorded clock, soonest expiry first: those of
// the range by names, or of every range when by is empty. Their slots are
// already free. The owner removes their firewall rows after the range's
// outcome, and again when it starts: a startup that could not read the
// ledger restores them.
func (l *AdmissionLedger) ReplacedBlocks(by admission.ActionID) ([]HeldEffect, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, clockErr := l.recordedClock()
	if clockErr != nil {
		return nil, clockErr
	}
	var out []HeldEffect
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		replaced, err := replacedRecords(tx, by)
		for _, rec := range replaced {
			if rec.ExpiresAt.After(now) {
				out = append(out, HeldEffect{Action: rec.Action, Target: rec.Target, ExpiresAt: rec.ExpiresAt})
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// replacedRecords are the records of the address blocks the range by
// replaced, or every range when by is empty, in key order.
func replacedRecords(tx *bolt.Tx, by admission.ActionID) ([]admission.EffectRecord, error) {
	b := tx.Bucket([]byte(admissionEffectsBucket))
	if b == nil {
		return nil, nil
	}
	var out []admission.EffectRecord
	err := b.ForEach(func(k, v []byte) error {
		rec, err := admission.UnmarshalEffectRecord(k, v)
		if err == nil && rec.ReplacedBy != "" && (by == "" || rec.ReplacedBy == by) {
			out = append(out, rec)
		}
		return err
	})
	return out, err
}

// Only a live ledger with retained generations and the central feature
// can have recorded a lift.
func checkLiftLayout(tx *bolt.Tx) error {
	schema, err := admissionRow(tx.Bucket([]byte(admissionMetaBucket)), admissionSchemaKey)
	if err != nil || len(schema) != 1 || schema[0] < admissionSchemaEpisodeRetained {
		return admission.ErrCorruptRecord
	}
	if schema[0] > admissionSchemaNewest {
		return ErrAdmissionSchema
	}
	if _, err = effectLayout(tx, schema[0]); err != nil {
		return err
	}
	bits, err := loadFeatures(tx)
	if err == nil && bits&featureCentral == 0 {
		return admission.ErrCorruptRecord
	}
	return err
}

// A lift and its gone mark commit together. Only expiry can sweep the
// effect while the verified candidate still records the lift.
func candidateEffect(tx *bolt.Tx, c admission.Candidate, a admission.AttemptRecord) (admission.EffectRecord, bool, error) {
	rec, _, found, err := loadEffect(tx, a)
	if found && (rec.ReplacedBy != "" || (rec.Kind() == admission.KindBlockSubnet && rec.Verified())) && !verifiedEffectAgrees(rec, a, c) {
		return rec, false, admission.ErrCorruptRecord
	}
	if err != nil || c.Central != admission.CentralLifted {
		return rec, found, err
	}
	if err = checkLiftLayout(tx); err != nil {
		return rec, false, err
	}
	if found {
		if rec.Target != c.Key.Target || rec.Gone.IsZero() || rec.Evicted {
			return rec, false, admission.ErrCorruptRecord
		}
		return rec, true, nil
	}
	clock, err := loadLedgerClock(tx.Bucket([]byte(admissionMetaBucket)))
	if err == nil && clock.Now().Before(a.ExpiresAt) {
		err = admission.ErrCorruptRecord
	}
	return rec, false, err
}
