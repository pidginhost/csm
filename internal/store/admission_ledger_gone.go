package store

import (
	"bytes"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// HeldEffect names a verified block the ledger counts as held, for the
// owner to ask the firewall whether it still is.
type HeldEffect struct {
	Action    admission.ActionID
	Target    admission.Target
	ExpiresAt time.Time
}

// HeldEffects lists at most limit verified, held, unclaimed blocks of an
// address or a range in expiry order, wrapping after the last completed
// batch. ObserveHeld advances the cursor after two answered checks so later
// blocks get a turn.
func (l *AdmissionLedger) HeldEffects(limit int) ([]HeldEffect, error) {
	if limit <= 0 {
		return nil, refusal(admission.ReasonInvalid, "a list of held blocks needs a positive limit")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []HeldEffect
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(admissionEffectsBucket))
		if b == nil {
			return nil
		}
		cur := b.Cursor()
		k, v := cur.First()
		if len(l.heldAfter) != 0 {
			k, v = cur.Seek(l.heldAfter)
			if bytes.Equal(k, l.heldAfter) {
				k, v = cur.Next()
			}
			if k == nil {
				k, v = cur.First()
			}
		}
		start := bytes.Clone(k)
		for k != nil && len(out) < limit {
			rec, err := admission.UnmarshalEffectRecord(k, v)
			if err != nil {
				return err
			}
			if heldBlock(rec) {
				out = append(out, HeldEffect{Action: rec.Action, Target: rec.Target, ExpiresAt: rec.ExpiresAt})
			}
			k, v = cur.Next()
			if k == nil {
				k, v = cur.First()
			}
			if bytes.Equal(k, start) {
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ObserveHeld takes the firewall's answer for a list HeldEffects gave:
// held[i] says whether the block asked[i] names is still held. A block
// missed by two consecutive answers left the kernel before its expiry (an
// operator unblock, undo or flush, or a lost element), which needs no
// trusted clock: its record is gone from the first miss's
// reading and frees its slot. A record that changed in between is left to
// what changed it. It returns the blocks it marked, whose rows the owner
// retires; an error marks none and keeps all previous misses, accepting
// neither new misses nor held replies from the failed answer.
func (l *AdmissionLedger) ObserveHeld(asked []HeldEffect, held []bool) ([]HeldEffect, error) {
	if len(asked) != len(held) {
		return nil, refusal(admission.ReasonInvalid, "firewall answers do not match the held blocks")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return nil, err
	}
	missed := make(map[admission.ActionID]time.Time)
	var gone []HeldEffect
	var since []time.Time
	err = l.db.bolt.View(func(tx *bolt.Tx) error {
		for i, h := range asked {
			_, _, eligible, readErr := heldRecord(tx, h)
			if readErr != nil {
				return readErr
			}
			if !eligible || held[i] {
				continue
			}
			if first, ok := l.missed[h.Action]; ok {
				gone, since = append(gone, h), append(since, first)
			} else {
				missed[h.Action] = now
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var marked []HeldEffect
	if len(gone) > 0 {
		err = l.update("gone", func(tx *bolt.Tx) error {
			marked = nil
			for i, h := range gone {
				rec, key, eligible, txErr := heldRecord(tx, h)
				if txErr != nil {
					return txErr
				}
				if eligible {
					if txErr = markGone(tx, rec, key, since[i]); txErr != nil {
						return txErr
					}
					marked = append(marked, h)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	l.missed = missed
	l.heldPass = !l.heldPass
	if !l.heldPass && len(asked) != 0 {
		last := asked[len(asked)-1]
		// Every key was validated before accepting this answer.
		l.heldAfter, _ = admission.EffectRecordKey(last.Action, last.ExpiresAt)
	}
	return marked, nil
}

// markGone releases a record heldRecord found eligible in this transaction.
func markGone(tx *bolt.Tx, rec admission.EffectRecord, key []byte, since time.Time) error {
	if err := addEffectTally(tx, rec, -1); err != nil {
		return err
	}
	rec.Gone = since
	data, err := rec.MarshalBinary()
	if err != nil {
		return err
	}
	if err = raiseSchema(tx, admissionSchemaEffectGone); err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionEffectsBucket)).Put(key, data)
}

// heldRecord checks the identity before the answer counts as a miss.
// It returns the record when present, including when it is ineligible.
func heldRecord(tx *bolt.Tx, h HeldEffect) (admission.EffectRecord, []byte, bool, error) {
	key, err := admission.EffectRecordKey(h.Action, h.ExpiresAt)
	if err != nil {
		return admission.EffectRecord{}, nil, false, err
	}
	b := tx.Bucket([]byte(admissionEffectsBucket))
	if b == nil {
		return admission.EffectRecord{}, nil, false, nil
	}
	raw, err := admissionRow(b, key)
	if err != nil {
		return admission.EffectRecord{}, nil, false, err
	}
	if raw == nil {
		return admission.EffectRecord{}, nil, false, nil
	}
	rec, err := admission.UnmarshalEffectRecord(key, raw)
	if err != nil {
		return admission.EffectRecord{}, nil, false, err
	}
	if rec.Target != h.Target {
		return admission.EffectRecord{}, nil, false, refusal(admission.ReasonInvalid, "held answer names another target")
	}
	return rec, key, heldBlock(rec), nil
}

// The firewall answers for an address's element or a range's row.
func heldBlock(rec admission.EffectRecord) bool {
	return (rec.Kind() == admission.KindBlockIP || rec.Kind() == admission.KindBlockSubnet) && rec.Verified() && rec.Holds() && rec.EvictedBy == ""
}
