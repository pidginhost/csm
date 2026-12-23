package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
)

// Turning the firewall off leaves its table enforcing until it is removed.
// Status and the health snapshot must say so, and say when they cannot tell.
func TestDisabledFirewallReportsRulesLeft(t *testing.T) {
	old := firewallTablePresent
	t.Cleanup(func() { firewallTablePresent = old })
	for name, tc := range map[string]struct {
		enabled, present bool
		readErr          error
		wantLeft         bool
		wantErr          string
	}{
		"removed":    {},
		"left":       {present: true, wantLeft: true},
		"unreadable": {readErr: errors.New("no permission"), wantErr: "no permission"},
		"enabled":    {enabled: true, present: true, readErr: errors.New("no permission")},
	} {
		t.Run(name, func(t *testing.T) {
			firewallTablePresent = func() (bool, error) { return tc.present, tc.readErr }
			cfg := &config.Config{StatePath: t.TempDir(), Firewall: &firewall.FirewallConfig{Enabled: tc.enabled}}
			c := newListenerForTest(t)
			c.d.cfg = cfg
			config.SetActive(cfg)

			raw, err := c.handleFirewallStatus(nil)
			if err != nil {
				t.Fatal(err)
			}
			status := raw.(control.FirewallStatusResult)
			if status.RulesLeft != tc.wantLeft || status.RulesLeftError != tc.wantErr {
				t.Errorf("status = %t, %q; want %t, %q", status.RulesLeft, status.RulesLeftError, tc.wantLeft, tc.wantErr)
			}
			got := c.d.AutomationStatus()
			if got.FirewallRulesLeft != tc.wantLeft || got.FirewallRulesLeftError != tc.wantErr {
				t.Errorf("snapshot = %t, %q; want %t, %q", got.FirewallRulesLeft, got.FirewallRulesLeftError, tc.wantLeft, tc.wantErr)
			}
		})
	}
}

func TestDisabledFirewallStatusWithUnreadableBlockState(t *testing.T) {
	old := firewallTablePresent
	t.Cleanup(func() { firewallTablePresent = old })
	firewallTablePresent = func() (bool, error) { return true, nil }
	c := newListenerForTest(t)
	c.d.cfg.StatePath = t.TempDir()
	if err := os.Mkdir(filepath.Join(c.d.cfg.StatePath, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(c.d.cfg.StatePath, "firewall", "state.json"), "{")
	raw, err := c.handleFirewallStatus(nil)
	if err != nil {
		t.Fatal(err)
	}
	status := raw.(control.FirewallStatusResult)
	if !status.RulesLeft || status.StateError == "" {
		t.Fatalf("want leftover table and unknown block counts, got %+v", status)
	}
}
