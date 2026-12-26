//go:build linux && nftkernel

package daemon

import (
	"testing"
	"time"

	"github.com/google/nftables"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// The first Cloudflare refresh waits on the network, so the ruleset startup
// applies must already accept the cached ranges, and only while enabled.
func TestKernelFirewallStartupAcceptsCachedCloudflareRanges(t *testing.T) {
	for name, tc := range map[string]struct {
		enabled bool
		want    int
	}{"enabled": {true, 2}, "disabled": {false, 0}} {
		t.Run(name, func(t *testing.T) {
			isolatedNetns(t)
			cfg := &config.Config{Firewall: &firewall.FirewallConfig{Enabled: true}, StatePath: t.TempDir()}
			cfg.Cloudflare.Enabled = tc.enabled
			if err := firewall.SaveCFState(cfg.StatePath, []string{"192.0.2.0/24"}, nil, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := New(cfg, nil, nil, "").prepareFirewall(cfg.Firewall, firewallStartupOps{
				newEngine:  firewall.NewEngine,
				apply:      (*firewall.Engine).Apply,
				unproven:   func([]string) ([]string, error) { return nil, nil },
				settled:    func([]string) ([]string, error) { return nil, nil },
				leaseFloor: func() (time.Time, error) { return time.Time{}, nil },
			}); err != nil {
				t.Fatal(err)
			}
			conn, err := nftables.New()
			if err != nil {
				t.Fatal(err)
			}
			table := &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}
			set, err := conn.GetSetByName(table, "cf_whitelist")
			if err != nil {
				t.Fatal(err)
			}
			elements, err := conn.GetSetElements(set)
			if err != nil || len(elements) != tc.want {
				t.Fatalf("cf_whitelist holds %d boundaries (%v), want %d", len(elements), err, tc.want)
			}
		})
	}
}
