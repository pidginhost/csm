package store

import "github.com/pidginhost/csm/internal/admission"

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
// withheld. Only that claim is reported to the caller.
func (q *queueTx) claimLocal(c *admission.Candidate) (bool, error) {
	if c.Central != admission.CentralOnly {
		return false, nil
	}
	c.Central = 0
	if err := putCandidate(q.tx, *c); err != nil {
		return false, err
	}
	if c.State == admission.StateVerified && q.started {
		return true, q.strike(*c, c.ExpiresAt)
	}
	return false, nil
}
