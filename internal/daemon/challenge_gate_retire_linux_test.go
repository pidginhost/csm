//go:build linux

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// Once the operator has removed the rules of a disabled firewall, the gate only
// keeps a port closed. While those rules are there, or may be, it still guards
// the port they accept.
func TestDisabledFirewallRetiresGatesOnlyWithoutItsRules(t *testing.T) {
	oldPresent, oldRetire := firewallTablePresent, retirePortGates
	t.Cleanup(func() { firewallTablePresent, retirePortGates = oldPresent, oldRetire })
	for name, tc := range map[string]struct {
		enabled, present, pending bool
		readErr                   error
		want                      bool
	}{
		"rules removed":           {want: true},
		"rules left":              {present: true},
		"rules unknown":           {readErr: errors.New("no permission")},
		"enabled but not started": {enabled: true},
		"rollback pending":        {pending: true},
	} {
		t.Run(name, func(t *testing.T) {
			firewallTablePresent = func() (bool, error) { return tc.present, tc.readErr }
			retired := false
			retirePortGates = func(active int) error { retired = active == 0; return nil }
			d := New(&config.Config{StatePath: t.TempDir(), Firewall: &firewall.FirewallConfig{Enabled: tc.enabled}}, nil, nil, "")
			if tc.pending {
				marker, _, _ := firewallRollbackFiles(d.cfg.StatePath)
				if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
					t.Fatal(err)
				}
				writeTestFile(t, marker, "pending")
			}
			d.retireChallengeGates()
			if retired != tc.want {
				t.Errorf("gates retired = %v, want %v", retired, tc.want)
			}
		})
	}
}
