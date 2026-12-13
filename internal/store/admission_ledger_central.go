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
// withheld and counts toward its source range's netblock from its
// verification. Only that claim is reported to the caller.
func (q *queueTx) claimLocal(c *admission.Candidate) (*admission.BlockClaim, error) {
	if c.Central != admission.CentralOnly {
		return nil, nil
	}
	c.Central = 0
	if err := putCandidate(q.tx, *c); err != nil {
		return nil, err
	}
	if c.State == admission.StateVerified && q.started {
		a, err := currentAttempt(q.tx, *c)
		if err != nil {
			return nil, err
		}
		if err = q.strike(*c, c.ExpiresAt); err != nil {
			return nil, err
		}
		if err = q.indexBlock(*c, a.Finished); err != nil {
			return nil, err
		}
		addr, _ := c.Key.Target.Addr()
		return &admission.BlockClaim{IP: addr.String(), EffectRef: admission.EffectRef{Action: a.Attempt.ID, ExpiresAt: c.ExpiresAt}}, nil
	}
	return nil, nil
}
