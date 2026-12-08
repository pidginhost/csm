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

// The re-read also makes the restored rules the integrity baseline, so the
// check does not report CSM's own rollback as an outside edit.
func TestFirewallRollbackResyncRebaselines(t *testing.T) {
	unproven := false
	d, _, start := gatedFirewall(t, &unproven)
	t.Setenv("NFT_TABLE_TEXT", "table inet csm {\n}\n")
	start()
	firewallDeadmanMu.Lock()
	resync := firewallGateResync
	firewallDeadmanMu.Unlock()
	if resync == nil || d.fwEngine == nil {
		t.Fatal("startup left no engine or re-read")
	}
	resync()
	snap, err := d.fwEngine.RulesetSnapshot()
	if err != nil || snap.Applied == "" || snap.Applied != snap.Current {
		t.Fatalf("baseline after the re-read: applied=%q current=%q err=%v", snap.Applied, snap.Current, err)
	}
}
