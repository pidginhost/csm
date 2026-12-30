//go:build linux

package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func relayQueueOverTwoLimits(t *testing.T) *relayQueue {
	t.Helper()
	q := newRelayQueue(t)
	q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 2
	q.cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients = 0
	q.cfg.EmailProtection.PHPRelay.FanoutDistinctScripts = 1
	q.p.alerter = func(f alert.Finding) { q.found = append(q.found, f) }
	q.send("usera", relayScript, relayClient)
	q.send("usera", relayScript, relayClient)
	if len(q.found) != 2 || q.found[0].Path != "fanout" || q.found[1].Path != "volume" {
		t.Fatalf("expected fanout and volume holds, got %+v", q.found)
	}
	return q
}

// Each message is tried once even when two limits hold the same queue.
// Both holds must see an exemption discovered between commands.
func TestRelayExemptionReleasesAllMatchingLimits(t *testing.T) {
	for _, path := range []string{"dispatch", "sweep"} {
		t.Run(path, func(t *testing.T) {
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			q := relayQueueOverTwoLimits(t)
			d := suppressionTestDaemon(t, q.cfg, nil)
			d.autoFreezer.Store(q.af)
			q.af.runner = changingRelayRunner{q, func() {
				if err := d.store.SaveSuppressions(checkWideSuppression(q.found[0].Check)); err != nil {
					t.Fatal(err)
				}
			}}
			if path == "dispatch" {
				d.dispatchBatch(q.found)
			} else {
				q.af.holdForLater(q.found)
				if err := q.af.sweep(t.Context(), q.eng, d.relayFreezeExemptions(q.p.ignores), q.now); err != nil {
					t.Fatal(err)
				}
			}
			if q.calls != 1 || len(q.af.holds) != 0 {
				t.Errorf("after exemption: freezes = %d, holds = %d", q.calls, len(q.af.holds))
			}
			if err := d.store.SaveSuppressions(nil); err != nil {
				t.Fatal(err)
			}
			q.tick(time.Second)
			if q.calls != 1 || len(q.frozen) != 1 {
				t.Errorf("released hold revived: freezes = %d, frozen = %v", q.calls, q.frozen)
			}
		})
	}
}

func TestRelayLateExemptionKeepsIndependentHold(t *testing.T) {
	for _, path := range []string{"fanout", "volume"} {
		t.Run(path, func(t *testing.T) {
			q := relayQueueOverTwoLimits(t)
			q.af.runner = changingRelayRunner{q, func() {
				q.exempt = func(f alert.Finding) bool { return f.Path == path }
			}}
			q.af.Apply(func() (func(alert.Finding) bool, error) { return q.exempt, nil }, q.found)
			// Dispatch acts on the first limit. If that one was exempt
			// the sweep can still act on the other.
			want := 2
			if path == "fanout" {
				want = 1
			}
			if q.calls != want || len(q.af.holds) != 1 {
				t.Fatalf("after exemption: freezes = %d, holds = %d", q.calls, len(q.af.holds))
			}
			for h := range q.af.holds {
				if h.path == path {
					t.Fatalf("exempt hold kept: %s", path)
				}
			}
			q.tick(time.Second)
			if q.calls != 2 || len(q.frozen) != 2 {
				t.Errorf("independent hold lost: freezes = %d, frozen = %v", q.calls, q.frozen)
			}
		})
	}
}
