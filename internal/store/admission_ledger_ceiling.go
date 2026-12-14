package store

import (
	"net/netip"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

var ceilingStateKey = []byte("ceiling")

// upgradeLedgerToSchemaThree adds the ceiling to a schema 2 ledger inside
// the opening transaction. Its recent spend is unknown, so its buckets start
// empty rather than full; no charge is invented for earlier reservations.
// The upgrade that completes the chain records the schema.
func upgradeLedgerToSchemaThree(tx *bolt.Tx) error {
	state := tx.Bucket([]byte(admissionQueueStateBucket))
	if state.Get(ceilingStateKey) != nil || state.Bucket(ceilingStateKey) != nil {
		return admission.ErrCorruptRecord
	}
	if _, err := tx.CreateBucket([]byte(admissionChargesBucket)); err != nil {
		return err
	}
	return putCeilingState(tx, admission.CeilingState{})
}

func loadCeilingState(tx *bolt.Tx) (admission.CeilingState, error) {
	raw := tx.Bucket([]byte(admissionQueueStateBucket)).Get(ceilingStateKey)
	if raw == nil {
		return admission.CeilingState{}, admission.ErrCorruptRecord
	}
	return admission.UnmarshalCeilingState(raw)
}

func putCeilingState(tx *bolt.Tx, s admission.CeilingState) error {
	data, err := s.MarshalBinary()
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionQueueStateBucket)).Put(ceilingStateKey, data)
}

// loadCeiling loads the ceiling and proves it against the retained charges:
// they must add up to each lane's recorded usage, and none can have been
// spent after the ceiling's own elapsed time.
func loadCeiling(tx *bolt.Tx) (admission.CeilingState, error) {
	s, err := loadCeilingState(tx)
	if err != nil {
		return s, err
	}
	var general, reserved uint64
	err = tx.Bucket([]byte(admissionChargesBucket)).ForEach(func(k, v []byte) error {
		c, decodeErr := admission.UnmarshalCharge(k, v)
		if decodeErr != nil {
			return decodeErr
		}
		if c.Elapsed > s.Elapsed {
			return admission.ErrCorruptRecord
		}
		if c.Lane == admission.LaneGeneral {
			general += uint64(c.Cost)
		} else {
			reserved += uint64(c.Cost)
		}
		return nil
	})
	if err != nil {
		return s, err
	}
	if general != uint64(s.General.Used) || reserved != uint64(s.Reserved.Used) {
		return s, admission.ErrCorruptRecord
	}
	return s, nil
}

// meterCeiling credits a tick's elapsed time to the ceiling and releases the
// charges that have left the window, oldest first. Keys order charges by
// time and the ledger spends them at non-decreasing elapsed time, so the
// walk stops at the first charge still counted. Stopping can only keep a
// later charge longer, never release one early.
func meterCeiling(tx *bolt.Tx, tick admission.ClockTick) (time.Duration, error) {
	s, err := loadCeiling(tx)
	if err != nil {
		return 0, err
	}
	if s, err = s.Advance(tick.Elapsed); err != nil {
		return 0, err
	}
	var released [][]byte
	cur := tx.Bucket([]byte(admissionChargesBucket)).Cursor()
	for k, v := cur.First(); k != nil; k, v = cur.Next() {
		c, decodeErr := admission.UnmarshalCharge(k, v)
		if decodeErr != nil {
			return 0, decodeErr
		}
		if !c.Releasable(tick.Now, s.Elapsed) {
			break
		}
		if s, err = s.Release(c.Lane, c.Cost); err != nil {
			return 0, err
		}
		released = append(released, k)
	}
	for _, k := range released {
		if err = tx.Bucket([]byte(admissionChargesBucket)).Delete(k); err != nil {
			return 0, err
		}
	}
	return s.Elapsed, putCeilingState(tx, s)
}

// SetCeiling records the effective hourly ceiling. The first limit of a new
// ledger fills each bucket to its cap; every later one, including the same
// limit after a restart, only clips saved credit to the new caps.
func (l *AdmissionLedger) SetCeiling(limit uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.update("ceiling", func(tx *bolt.Tx) error {
		s, err := loadCeilingState(tx)
		if err != nil {
			return err
		}
		if s, err = s.SetLimit(limit); err != nil {
			return err
		}
		return putCeilingState(tx, s)
	})
}

// ImportLegacySpend takes a new ledger's first limit together with the
// legacy hourly counter's spend, in one transaction, so switching counters
// does not grant a fresh allowance for blocks already charged.
// A ledger that already has a limit refuses: its import is done, and a
// restart or rerun cannot create fresh credit.
func (l *AdmissionLedger) ImportLegacySpend(limit uint32, spend admission.LegacySpend) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.update("ceiling", func(tx *bolt.Tx) error {
		s, err := loadCeilingState(tx)
		if err != nil {
			return err
		}
		next, charges, err := s.Import(limit, spend)
		if err != nil {
			return err
		}
		if err = putCharges(tx, charges); err != nil {
			return err
		}
		return putCeilingState(tx, next)
	})
}

// putCharges stores new charges. An existing key is damage: overwriting
// it would leave usage the retained charges no longer prove.
func putCharges(tx *bolt.Tx, charges []admission.Charge) error {
	bucket := tx.Bucket([]byte(admissionChargesBucket))
	for _, c := range charges {
		key, err := c.Key()
		if err != nil {
			return err
		}
		data, err := c.MarshalBinary()
		if err != nil {
			return err
		}
		if bucket.Get(key) != nil {
			return admission.ErrCorruptRecord
		}
		if err = bucket.Put(key, data); err != nil {
			return err
		}
	}
	return nil
}

// Ceiling is the committed ceiling state.
func (l *AdmissionLedger) Ceiling() (admission.CeilingState, error) {
	var s admission.CeilingState
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		var err error
		s, err = loadCeilingState(tx)
		return err
	})
	return s, err
}

// CeilingSnapshot is the committed ceiling with the charges it retains, in
// key order, read in one transaction and proven against each other. A
// dry-run forecast starts from it.
func (l *AdmissionLedger) CeilingSnapshot() (admission.CeilingState, []admission.Charge, error) {
	var s admission.CeilingState
	var charges []admission.Charge
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		var err error
		if s, err = loadCeiling(tx); err != nil {
			return err
		}
		charges, err = loadCharges(tx)
		return err
	})
	if err != nil {
		return admission.CeilingState{}, nil, err
	}
	return s, charges, nil
}

// ForecastSeed is the ceiling and the retained charges a forecast session
// starts from: the committed state without the charges of observe previews,
// which are comparison work, not responses. Their units leave the window
// and their credit returns, up to the bucket's cap. Charges of the imported
// legacy hour and of genuine attempts stay. The committed ceiling is not
// changed.
func (l *AdmissionLedger) ForecastSeed() (admission.CeilingState, []admission.Charge, error) {
	var s admission.CeilingState
	var kept []admission.Charge
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		var err error
		if s, err = loadCeiling(tx); err != nil {
			return err
		}
		charges, err := loadCharges(tx)
		if err != nil {
			return err
		}
		attempts := tx.Bucket([]byte(admissionAttemptsBucket))
		for _, c := range charges {
			// A legacy hour's charge names no recorded attempt.
			if attempts.Get([]byte(c.Action)) != nil {
				a, decodeErr := loadAttempt(tx, c.Action)
				if decodeErr != nil {
					return decodeErr
				}
				candidate, candidateErr := loadCandidate(tx, a.Attempt.Candidate)
				if candidateErr != nil || !c.At.Equal(a.Reserved) || c.Lane != a.Lane || c.Cost != candidate.Key.Kind.CeilingCost() {
					return admission.ErrCorruptRecord
				}
				if a.State == admission.StateObserved {
					if s, err = s.Uncharge(c.Lane, c.Cost); err != nil {
						return err
					}
					continue
				}
			}
			kept = append(kept, c)
		}
		return nil
	})
	if err != nil {
		return admission.CeilingState{}, nil, err
	}
	return s, kept, nil
}

// laneFits rechecks a queued candidate before reservation because its pick
// was made in an earlier transaction. Any qualifying candidate may use the
// general lane; the direct and corroborated lanes also require their
// respective assessments.
func laneFits(q *queueTx, lc liveCandidate, lane admission.Lane) error {
	if !lane.Valid() {
		return refusal(admission.ReasonInvalid, "reservation names no lane")
	}
	a, reason, cause, err := q.check(lc, true)
	switch {
	case err != nil:
		return err
	case reason != 0:
		return &admission.Error{Reason: reason, Cause: cause, Detail: "candidate no longer qualifies for a response"}
	case lane == admission.LaneDirect && !a.DirectC3, lane == admission.LaneCorroborated && !a.Corroborated:
		return admission.ErrLaneIneligible
	}
	return nil
}

// chargeTx spends cost units of lane's ceiling budget for an attempt and
// records the charge, in the reservation's own transaction. A valid rng
// is the source range the charge spends the share of, rechecked here
// against threshold because the pick was made in an earlier transaction.
func chargeTx(tx *bolt.Tx, now time.Time, action admission.ActionID, lane admission.Lane, cost uint32, rng netip.Prefix, threshold int) error {
	s, err := loadCeilingState(tx)
	if err != nil {
		return err
	}
	if s, err = s.Charge(lane, cost); err != nil {
		return err
	}
	c := admission.Charge{At: now, Action: action, Lane: lane, Cost: cost, Elapsed: s.Elapsed, Range: rng}
	if rng.IsValid() {
		shares, _, shareErr := rangeShares(tx, s, threshold)
		if shareErr != nil {
			return shareErr
		}
		if !shares.Fits(rng, lane) {
			return refusal(admission.ReasonRangeShare, "the source range has spent its share of the ceiling")
		}
		// An older build reads a charge's range as damage.
		if err = addFeature(tx, featureRangeShare); err != nil {
			return err
		}
	}
	key, err := c.Key()
	if err != nil {
		return err
	}
	data, err := c.MarshalBinary()
	if err != nil {
		return err
	}
	charges := tx.Bucket([]byte(admissionChargesBucket))
	// Overwriting a stored charge would leave usage the retained charges no
	// longer prove, and the next tick would refuse it.
	if charges.Get(key) != nil {
		return admission.ErrCorruptRecord
	}
	if err = charges.Put(key, data); err != nil {
		return err
	}
	return putCeilingState(tx, s)
}

// rangeShares is what each source range has spent of its share of
// ceiling, with the retained charges it counted, in key order.
// shortcut: one walk of the retained charges (at most MaxCeiling) per call; keep a per-range index if a large ceiling shows it in profiles.
func rangeShares(tx *bolt.Tx, ceiling admission.CeilingState, threshold int) (admission.RangeShares, []admission.Charge, error) {
	charges, err := loadCharges(tx)
	if err != nil {
		return admission.RangeShares{}, nil, err
	}
	return admission.NewRangeShares(ceiling.Limit, threshold, charges), charges, nil
}

// shareRangeOf is the source range whose share schedule item it of
// candidate lc spends: charged address and service blocks only.
func shareRangeOf(it admission.ScheduleItem, lc liveCandidate) (netip.Prefix, bool) {
	if it.CeilingCost == 0 {
		return netip.Prefix{}, false
	}
	return admission.ShareRange(lc.c.Key.Kind, lc.c.Key.Target)
}

// shareReady blocks each lane on which an item's source range has spent
// its share, as slotReady blocks a lane without room: the item is never
// picked there and holds no turn that delays another range's work.
func shareReady(items []admission.ScheduleItem, byID map[admission.CandidateID]liveCandidate, shares admission.RangeShares) {
	for i := range items {
		if rng, ok := shareRangeOf(items[i], byID[items[i].ID]); ok {
			items[i].BlockedGeneral = items[i].BlockedGeneral || !shares.Fits(rng, admission.LaneGeneral)
			items[i].BlockedReserved = items[i].BlockedReserved || !shares.Fits(rng, admission.LaneDirect)
		}
	}
}

// loadCharges is every retained charge in key order, oldest first.
func loadCharges(tx *bolt.Tx) ([]admission.Charge, error) {
	var out []admission.Charge
	err := tx.Bucket([]byte(admissionChargesBucket)).ForEach(func(k, v []byte) error {
		c, err := admission.UnmarshalCharge(k, v)
		if err != nil {
			return err
		}
		out = append(out, c)
		return nil
	})
	return out, err
}

// ImportedLegacySpend reads the retained legacy charges for startup status.
// A charge of a retained attempt must match it. A charge whose attempt has
// retired is no legacy spend: after a reboot a charge waits for its
// remaining elapsed time, while history retires by wall time.
func (l *AdmissionLedger) ImportedLegacySpend() (admission.LegacySpend, error) {
	var spend admission.LegacySpend
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		if _, err := loadCeiling(tx); err != nil {
			return err
		}
		charges, err := loadCharges(tx)
		if err != nil {
			return err
		}
		var idsAt time.Time
		ids := make(map[admission.ActionID]bool)
		for _, c := range charges {
			if tx.Bucket([]byte(admissionAttemptsBucket)).Get([]byte(c.Action)) != nil {
				a, err := loadAttempt(tx, c.Action)
				if err != nil {
					return corruptRecord(err)
				}
				candidate, err := loadCandidate(tx, a.Attempt.Candidate)
				if err != nil || !c.At.Equal(a.Reserved) || c.Lane != a.Lane || c.Cost != candidate.Key.Kind.CeilingCost() {
					return admission.ErrCorruptRecord
				}
				continue
			}
			if !c.At.Equal(idsAt) {
				// Charges are time-ordered; prior timestamps never recur.
				clear(ids)
				for seq := uint32(1); seq <= (admission.MaxCeiling+admission.MaxMemberCost-1)/admission.MaxMemberCost+1; seq++ {
					ids[admission.LegacyActionID(c.At, seq)] = true
				}
				idsAt = c.At
			}
			if !ids[c.Action] {
				continue
			}
			// One import charged every legacy unit at one time.
			if spend.Units != 0 && !spend.At.Equal(c.At) {
				return admission.ErrCorruptRecord
			}
			spend.At = c.At
			spend.Units += c.Cost
		}
		return nil
	})
	if err != nil {
		return admission.LegacySpend{}, err
	}
	return spend, err
}
