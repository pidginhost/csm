//go:build linux

package daemon

import "testing"

// Startup installs the re-read before recovery can restore a window.
func TestFirewallStartupInstallsTheGateResync(t *testing.T) {
	unproven := false
	_, _, start := gatedFirewall(t, &unproven)
	t.Cleanup(func() { setFirewallGateResync(nil) })
	setFirewallGateResync(nil)
	start()
	firewallDeadmanMu.Lock()
	installed := firewallGateResync != nil
	firewallDeadmanMu.Unlock()
	if !installed {
		t.Fatal("startup left no gate re-read for a rollback")
	}
}
