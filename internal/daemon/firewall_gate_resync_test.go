package daemon

import (
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type countingRollbackMonitor struct {
	calls atomic.Int32
}

func (*countingRollbackMonitor) AppliedRuleset() string                    { return "" }
func (*countingRollbackMonitor) CaptureRuleset(capture func() error) error { return capture() }
func (m *countingRollbackMonitor) RestoreRuleset(_ string, restore func() error) (error, error) {
	if err := restore(); err != nil {
		return err, nil
	}
	m.calls.Add(1)
	return nil, nil
}

// countGateResyncs counts the engine gate re-reads that rollbacks request.
func countGateResyncs(t *testing.T) *atomic.Int32 {
	t.Helper()
	m := new(countingRollbackMonitor)
	setFirewallRollbackMonitor(m)
	t.Cleanup(func() { setFirewallRollbackMonitor(nil) })
	return &m.calls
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
		{name: "failed candidate", want: 1},
		{name: "corrupt marker", marker: "not-a-deadline", want: 1},
		{name: "expired during restart", marker: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), want: 1},
		{name: "restore failed", marker: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), fail: true},
		{name: "window still open", marker: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, confirmFile, rollbackFile, legacyRollbackFile, seenFile := setupFirewallDeadmanState(t)
			if tc.fail {
				t.Setenv("NFT_RESTORE_FAIL", "1")
			}
			writeTestFile(t, rollbackFile, "flush ruleset\n")
			resyncs := countGateResyncs(t)
			switch tc.name {
			case "failed candidate":
				rejected := errors.New("candidate rejected")
				err := applyFirewallDeadman(confirmFile, rollbackFile, legacyRollbackFile, time.Hour, func() error { return rejected })
				if !errors.Is(err, rejected) {
					t.Fatalf("apply error = %v, want candidate rejection", err)
				}
				requirePathExists(t, seenFile)
				requirePathMissing(t, confirmFile)
			case "deadman":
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
			default:
				writeTestFile(t, confirmFile, tc.marker)
				d.recoverFirewallApplyConfirmed()
				t.Cleanup(func() {
					firewallDeadmanMu.Lock()
					firewallDeadmanArmed = nil
					firewallDeadmanMu.Unlock()
				})
			}
			if got := resyncs.Load(); got != tc.want {
				t.Fatalf("gate re-reads = %d, want %d", got, tc.want)
			}
		})
	}
}
