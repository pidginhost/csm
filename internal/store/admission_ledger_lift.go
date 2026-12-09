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
	now, err := l.clock()
	if err != nil {
		return HeldEffect{}, false, err
	}
	var lifted HeldEffect
	var ok bool
	err = l.update("lift", func(tx *bolt.Tx) error {
		lifted, ok = HeldEffect{}, false
		ep, found, err := loadEpisode(tx, target.Key())
		if err != nil || !found {
			return err
		}
		line, found := ep.Line(admission.KindBlockIP)
		if !found || line.VerifiedGeneration == 0 || line.Generation != line.VerifiedGeneration {
			return nil
		}
		c, found, err := loadVerifiedBlock(tx, ep.ID, line, target)
		if err != nil || !found || c.Central != admission.CentralOnly {
			return err
		}
		a, err := currentAttempt(tx, c)
		if err != nil {
			return err
		}
		h := HeldEffect{Action: a.Attempt.ID, Target: target, ExpiresAt: a.ExpiresAt}
		gone, err := markGone(tx, h, now)
		if err != nil || !gone {
			return err
		}
		c.Central = admission.CentralLifted
		if err = putCandidate(tx, c); err != nil {
			return err
		}
		lifted, ok = h, true
		return nil
	})
	if err != nil {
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
	now, err := l.recordedClock()
	if err != nil {
		return nil, err
	}
	var out []HeldEffect
	err = l.db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionCandidatesBucket)).ForEach(func(_, v []byte) error {
			c, err := admission.UnmarshalCandidate(v)
			if err != nil || c.State != admission.StateVerified || c.Central != admission.CentralLifted {
				return err
			}
			a, err := currentAttempt(tx, c)
			if err != nil || !a.ExpiresAt.After(now) {
				return err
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
