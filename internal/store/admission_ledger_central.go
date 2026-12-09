package store

import (
	"github.com/pidginhost/csm/internal/admission"
)

// centralArrival reports a request central intelligence alone made: its
// entry, or its evidence's when it names none.
func centralArrival(req admission.CandidateRequest, e admission.Evidence) bool {
	entry := req.Entry
	if entry == 0 {
		entry = e.Entry()
	}
	return entry == admission.EntryCentral
}

// claimLocal makes c's central-only block local, as a local arrival does.
// A verified block on a live ledger earns the strike its central origin
// withheld. Ownership is not a transition, so the count stays.
func (q *queueTx) claimLocal(c *admission.Candidate) (bool, error) {
	if c.Central != admission.CentralOnly {
		return false, nil
	}
	c.Central = 0
	if err := putCandidate(q.tx, *c); err != nil {
		return false, err
	}
	if c.State == admission.StateVerified && q.started {
		return true, q.strike(c.Key.Target, c.Long, c.ExpiresAt)
	}
	return true, nil
}

// claimLine lets a local block arrival its episode answered claim the one
// block answering it: the line's own candidate while queued, in flight,
// verified or unknown, else the line's latest verified block. It reports a
// verified claim.
func (q *queueTx) claimLine(e admission.Episode, target admission.Target) (bool, error) {
	line, ok := e.Line(admission.KindBlockIP)
	if !ok {
		return false, nil
	}
	var c admission.Candidate
	found := false
	if line.Candidate != "" {
		cur, err := loadCandidate(q.tx, line.Candidate)
		if err != nil {
			return false, corruptRecord(err)
		}
		if !cur.State.Terminal() || cur.State == admission.StateVerified || cur.State == admission.StateUnknown {
			c, found = cur, true
		}
	}
	if !found {
		var err error
		if c, found, err = loadVerifiedBlock(q.tx, e.ID, line, target); err != nil || !found {
			return false, err
		}
	}
	claimed, err := q.claimLocal(&c)
	return claimed && c.State == admission.StateVerified, err
}
