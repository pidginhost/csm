package admissionowner

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
)

func TestPrepareQueuedBlocksBeforeRefusal(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	policy := validPolicy(1)
	var ips []string
	policy.Prepare = func(load func() ([]string, error)) error {
		var err error
		ips, err = load()
		return err
	}
	policy.Allows = func(c admission.Candidate, _ func() []admission.Evidence) bool {
		addr, _ := c.Key.Target.Addr()
		return !slices.Contains(ips, addr.String())
	}
	o, _, _ := policyOwner(t, f, newFakeBlocks(), policy)
	first, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	second, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	turn(t, o)
	for _, id := range []admission.CandidateID{first, second} {
		if c := candidate(t, o, id); c.State != admission.StateRefused || c.Reason != admission.ReasonDisabled || c.Attempts != 0 {
			t.Errorf("queued block was not checked before execution: %+v", c)
		}
	}
}
