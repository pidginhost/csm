package incident

import (
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestGeoIPRootPreparedOutsideIncidentLock(t *testing.T) {
	var c *Correlator
	mint := testRoots(t)
	calls := 0
	c = NewCorrelator(CorrelatorConfig{
		OpenThreshold:   2,
		AddressEvidence: attestEveryCheck,
		Root: func(f alert.Finding) PreparedRoot {
			if c.mu.TryLock() {
				c.mu.Unlock()
			} else {
				t.Error("network resolution holds up every incident")
			}
			calls++
			return mint(f)
		},
	})
	first := attestingFinding("wp_login_bruteforce", alert.High, 1)
	second := attestingFinding("wp_login_bruteforce", alert.Critical, 2)
	if id, _, err := c.OnFinding(first); id != "" || err != nil {
		t.Fatalf("first finding was not pending: %q, %v", id, err)
	}
	id, created, err := c.OnFinding(second)
	if err != nil || !created || calls != 2 {
		t.Fatalf("promotion: created %v, %d root calls, %v", created, calls, err)
	}
	inc, ok := c.Get(id)
	if !ok || len(inc.Timeline) != 2 {
		t.Fatalf("incident present %v, %d events", ok, len(inc.Timeline))
	}
	for i, f := range []alert.Finding{first, second} {
		if got := inc.Timeline[i].root; got == nil || !got.Equal(mint(f).Evidence) {
			t.Errorf("event %d lost its own evidence", i)
		}
	}
}
