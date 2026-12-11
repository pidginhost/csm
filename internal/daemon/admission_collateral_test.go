package daemon

import (
	"net"
	"net/netip"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/threatintel"
)

// The owner's collateral lookup names what a range would cut off with the
// attack, from the live config and the in-memory ranges: an infra_ips
// entry, a DoS-exempt range, a verified bot range, a built-in CDN edge or
// a trusted proxy inside it. A range clear of every one of them misses.
func TestDaemonCollateralLookup(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	bots := threatintel.FetchedRangesSnapshot()
	t.Cleanup(func() { threatintel.PublishFetchedRanges(bots) })
	attacked, clean := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")
	for name, tc := range map[string]struct {
		setup func(t *testing.T, cfg *config.Config)
		want  string
	}{
		"infra address": {func(_ *testing.T, cfg *config.Config) { cfg.InfraIPs = []string{"198.51.100.20"} }, "infra_range"},
		"dos exempt range": {func(_ *testing.T, cfg *config.Config) {
			cfg.Firewall = &firewall.FirewallConfig{DOSExemptRanges: []string{"198.51.100.128/25"}}
		}, "dos_exempt_range"},
		"verified bot range": {func(t *testing.T, _ *config.Config) {
			_, bot, err := net.ParseCIDR("198.51.100.64/26")
			if err != nil {
				t.Fatal(err)
			}
			threatintel.PublishFetchedRanges(map[string][]*net.IPNet{"examplebot": {bot}})
		}, "verified_bot_range"},
		"built-in cdn edge": {func(t *testing.T, _ *config.Config) {
			t.Cleanup(checks.SetKnownProxyPrefixesForTest([]netip.Prefix{netip.MustParsePrefix("198.51.100.32/27")}))
		}, "cdn_edge_range"},
		"trusted proxy": {func(_ *testing.T, cfg *config.Config) { cfg.WebServer.TrustedProxies = []string{"198.51.100.10"} }, "trusted_proxy_range"},
	} {
		t.Run(name, func(t *testing.T) {
			threatintel.PublishFetchedRanges(nil)
			cfg := &config.Config{}
			tc.setup(t, cfg)
			config.SetActive(cfg)
			lookup := (&Daemon{cfg: cfg}).admissionOptions(nil).Collateral
			if lookup == nil {
				t.Fatal("the owner has no collateral lookup")
			}
			if what, hit := lookup(attacked); !hit || what != tc.want {
				t.Errorf("lookup(%s) = %q, %v; want %q", attacked, what, hit, tc.want)
			}
			if what, hit := lookup(clean); hit || what != "" {
				t.Errorf("lookup(%s) = %q, %v; want a miss", clean, what, hit)
			}
		})
	}
}
