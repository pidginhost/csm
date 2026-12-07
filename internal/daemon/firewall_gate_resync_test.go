package daemon

import (
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// countGateResyncs counts the engine gate re-reads that rollbacks request.
func countGateResyncs(t *testing.T) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	setFirewallGateResync(func() { n.Add(1) })
	t.Cleanup(func() { setFirewallGateResync(nil) })
	return &n
}

// A rollback restores a ruleset dump, not an Apply, so the engine's view of
// the block gate is read back from the kernel after every restore that
// reached it: at the deadline, and at startup for a corrupt marker or a
// window that expired during the restart.
func TestFirewallRollbackResyncsTheGate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marker string
		fail   bool
		want   int32
	}{
		{name: "deadman", want: 1},
		{name: "corrupt marker", marker: "not-a-deadline", want: 1},
		{name: "expired during restart", marker: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), want: 1},
		{name: "restore failed", marker: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), fail: true},
		{name: "window still open", marker: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, confirmFile, rollbackFile, _, seenFile := setupFirewallDeadmanState(t)
			if tc.fail {
				t.Setenv("NFT_RESTORE_FAIL", "1")
			}
			writeTestFile(t, rollbackFile, "flush ruleset\n")
			resyncs := countGateResyncs(t)
			if tc.name != "deadman" {
				writeTestFile(t, confirmFile, tc.marker)
				d.recoverFirewallApplyConfirmed()
				t.Cleanup(func() {
					firewallDeadmanMu.Lock()
					firewallDeadmanArmed = nil
					firewallDeadmanMu.Unlock()
				})
			} else {
				marker := newFirewallConfirmMarker(time.Now())
				writeTestFile(t, confirmFile, string(marker))
				firewallDeadmanMu.Lock()
				armFirewallDeadman(confirmFile, rollbackFile, marker, time.Millisecond)
				firewallDeadmanMu.Unlock()
				deadline := time.Now().Add(5 * time.Second)
				for {
					if _, err := os.Stat(confirmFile); os.IsNotExist(err) {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("the deadman never restored the ruleset")
					}
					time.Sleep(5 * time.Millisecond)
				}
				requirePathExists(t, seenFile)
			}
			if got := resyncs.Load(); got != tc.want {
				t.Fatalf("gate re-reads = %d, want %d", got, tc.want)
			}
		})
	}
}
