package daemon

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// A lockout ends only when the ruleset is really restored. One failed nft run
// at the deadline, or at the startup that finds an expired window, must not
// leave the unconfirmed ruleset in place.
func TestFirewallDeadmanRetriesFailedRestore(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marker func() []byte
	}{
		{"deadline passes", func() []byte { return newFirewallConfirmMarker(time.Now().Add(20 * time.Millisecond)) }},
		{"expired during restart", func() []byte { return newFirewallConfirmMarker(time.Now().Add(-time.Minute)) }},
		{"corrupt marker", func() []byte { return []byte("not-a-deadline") }},
		{"empty marker", func() []byte { return []byte{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, confirmFile, rollbackFile, _, _ := setupFirewallDeadmanState(t)
			d.alertCh = make(chan alert.Finding, 8)
			t.Cleanup(func() { setFirewallDeadmanOnRollback(nil) })
			writeTestFile(t, confirmFile, string(tc.marker()))
			writeTestFile(t, rollbackFile, firewallTableReset)
			t.Setenv("NFT_RESTORE_FAIL", "1")
			d.recoverFirewallApplyConfirmed()

			var failed alert.Finding
			select {
			case failed = <-d.alertCh:
			case <-time.After(5 * time.Second):
				t.Fatal("the failed rollback raised no finding")
			}
			if failed.Check != "firewall" || failed.Severity != alert.Critical || !strings.Contains(failed.Details, "restore failed") {
				t.Errorf("finding = %+v", failed)
			}
			if st := firewallConfirmationStatus(d.cfg.StatePath); st == nil || !strings.Contains(st.Error, "retrying") {
				t.Errorf("status after a failed rollback = %+v", st)
			}
			firewallDeadmanMu.Lock()
			err := rejectPendingFirewallConfirmation(confirmFile)
			firewallDeadmanMu.Unlock()
			if err == nil || strings.Contains(err.Error(), "wait for its rollback at") {
				t.Errorf("refusal names a deadline that has passed: %v", err)
			}

			t.Setenv("NFT_RESTORE_FAIL", "0")
			until := time.Now().Add(20 * time.Second)
			for {
				if _, statErr := os.Stat(confirmFile); os.IsNotExist(statErr) {
					break
				}
				if time.Now().After(until) {
					t.Fatal("the rollback was never retried")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if st := firewallConfirmationStatus(d.cfg.StatePath); st != nil {
				t.Errorf("settled window still reported: %+v", st)
			}
			if len(d.alertCh) != 0 {
				t.Errorf("a retry repeated the finding: %+v", <-d.alertCh)
			}
		})
	}
}

// Confirming between two attempts keeps the new ruleset.
func TestFirewallDeadmanRetryStopsOnConfirm(t *testing.T) {
	d, confirmFile, rollbackFile, _, seenFile := setupFirewallDeadmanState(t)
	d.alertCh = make(chan alert.Finding, 8)
	t.Cleanup(func() { setFirewallDeadmanOnRollback(nil) })
	writeTestFile(t, confirmFile, string(newFirewallConfirmMarker(time.Now().Add(-time.Minute))))
	writeTestFile(t, rollbackFile, firewallTableReset)
	t.Setenv("NFT_RESTORE_FAIL", "1")
	d.recoverFirewallApplyConfirmed()
	t.Setenv("NFT_RESTORE_FAIL", "0")
	if _, err := (&ControlListener{d: d}).handleFirewallConfirm(nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(seenFile); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	requirePathMissing(t, seenFile)
}
