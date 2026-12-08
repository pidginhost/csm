//go:build linux

package daemon

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// Startup installs the re-read before recovery can restore a window.
func TestFirewallStartupInstallsTheGateResync(t *testing.T) {
	unproven := false
	_, _, start := gatedFirewall(t, &unproven)
	t.Cleanup(func() { setFirewallRollbackMonitor(nil) })
	setFirewallRollbackMonitor(nil)
	start()
	firewallDeadmanMu.Lock()
	installed := firewallRollbackMonitor != nil
	firewallDeadmanMu.Unlock()
	if !installed {
		t.Fatal("startup left no gate re-read for a rollback")
	}
}

// Restoring the saved baseline keeps a clean rollback from reporting drift.
func TestFirewallRollbackResyncRebaselines(t *testing.T) {
	unproven := false
	d, _, start := gatedFirewall(t, &unproven)
	t.Setenv("NFT_TABLE_TEXT", "table inet csm {\n}\n")
	start()
	rollback := filepath.Join(t.TempDir(), "rollback.nft")
	writeTestFile(t, rollback, "flush ruleset\n")
	writeTestFile(t, firewallConfigSnapshotPath(rollback), `{"applied_ruleset":"table inet csm {\n}\n"}`)
	firewallDeadmanMu.Lock()
	err := applyFirewallRollbackFile(rollback)
	firewallDeadmanMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := d.fwEngine.RulesetSnapshot()
	if err != nil || snap.Applied == "" || snap.Applied != snap.Current {
		t.Fatalf("baseline after the re-read: applied=%q current=%q err=%v", snap.Applied, snap.Current, err)
	}
}

// The dump can contain an edit made before the window, and the live table
// can change again after nft restores it. Neither listing is an Apply proof.
func TestRecoveredRollbackRetainsOnlyTheSavedBaseline(t *testing.T) {
	const expected = "table inet csm {\n}\n"
	const edited = "table inet csm {\n chain changed {}\n}\n"
	for _, tc := range []struct {
		name, saved, live string
		badBaseline       bool
	}{
		{"unchanged", expected, expected, false},
		{"outside edit", expected, edited, false},
		{"legacy window", "", edited, false},
		{"invalid baseline", "", edited, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unproven := false
			d, _, start := gatedFirewall(t, &unproven)
			t.Setenv("NFT_TABLE_TEXT", tc.live)
			start()
			confirm, rollback, _ := firewallRollbackFiles(d.cfg.StatePath)
			writeTestFile(t, confirm, string(newFirewallConfirmMarker(time.Now().Add(-time.Minute))))
			writeTestFile(t, rollback, "flush ruleset\n"+tc.live)
			cfg := map[string]any{"enabled": true, "TCPIn": []int{2222}}
			if tc.badBaseline {
				cfg["applied_ruleset"] = 42
			}
			if tc.saved != "" {
				cfg["applied_ruleset"] = tc.saved
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, firewallConfigSnapshotPath(rollback), string(raw))
			d.recoverFirewallApplyConfirmed()
			requirePathMissing(t, confirm)
			if cfg := d.fwEngine.Config(); !cfg.Enabled || len(cfg.TCPIn) != 1 || cfg.TCPIn[0] != 2222 {
				t.Fatal("previous engine configuration was not restored")
			}
			snap, err := d.fwEngine.RulesetSnapshot()
			if err != nil || snap.Applied != tc.saved || snap.Current != tc.live {
				t.Fatalf("restored snapshot = %+v, %v; want baseline %q and live %q", snap, err, tc.saved, tc.live)
			}
		})
	}
}

// A reload must not re-install an unconfirmed candidate over a restored
// ruleset while the window still owns its configuration.
func TestSignalFirewallReloadHonorsPendingWindow(t *testing.T) {
	d, confirm, _, _, _ := setupFirewallDeadmanState(t)
	saved := applyFirewallEngine
	t.Cleanup(func() { applyFirewallEngine = saved })
	calls := 0
	applyFirewallEngine = func(*Daemon) error {
		if firewallDeadmanMu.TryLock() {
			firewallDeadmanMu.Unlock()
			t.Error("reload applied outside the confirmation window lock")
		}
		calls++
		return nil
	}
	writeTestFile(t, confirm, "pending")
	if err := d.reloadFirewall(); err == nil || calls != 0 {
		t.Fatalf("reload with pending window: err=%v calls=%d", err, calls)
	}
	if err := removeFileIfExists(confirm); err != nil {
		t.Fatal(err)
	}
	if err := d.reloadFirewall(); err != nil || calls != 1 {
		t.Fatalf("reload without a window: err=%v calls=%d", err, calls)
	}
}
