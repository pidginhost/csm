package store

import "github.com/pidginhost/csm/internal/admission"

// arrivalEntry is the entry a request arrives under: its own, or its
// evidence's when it names none.
func arrivalEntry(req admission.CandidateRequest, e admission.Evidence) admission.Entry {
	if req.Entry != 0 {
		return req.Entry
	}
	return e.Entry()
}

// centralArrival reports a request central intelligence alone made.
func centralArrival(req admission.CandidateRequest, e admission.Evidence) bool {
	return arrivalEntry(req, e) == admission.EntryCentral
}

// claimLocal makes c's central-only block local, as local arrival req with
// evidence e does. A verified block on a live ledger earns the strike its
// central origin withheld and counts toward its source range's netblock
// from its verification, under req's reason: an IPv4 mail login spray
// claim does not count. Only that claim is reported to the caller.
func (q *queueTx) claimLocal(c *admission.Candidate, req admission.CandidateRequest, e admission.Evidence) (*admission.BlockClaim, error) {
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
		counted := *c
		counted.Entry, counted.PreviewTTL = arrivalEntry(req, e), req.PreviewTTL
		if err = q.countVerified(counted, a.Finished, c.ExpiresAt); err != nil {
			return nil, err
		}
		addr, _ := c.Key.Target.Addr()
		return &admission.BlockClaim{IP: addr.String(), EffectRef: admission.EffectRef{Action: a.Attempt.ID, ExpiresAt: c.ExpiresAt}}, nil
	}
	return nil, nil
}
