package daemon

import (
	"net"
	"net/netip"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/emailspool"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/mailranges"
	"github.com/pidginhost/csm/internal/threatintel"
)

// The owner's collateral lookup names what a range would cut off with the
// attack, from the live config and the in-memory ranges: an infra_ips
// entry, a DoS-exempt range, a verified bot range, a built-in CDN edge or
// a trusted proxy inside it. A range clear of every one of them misses.
func TestDaemonCollateralLookup(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	attacked, clean := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")
	lookup := (&Daemon{cfg: &config.Config{}}).admissionOptions(nil).Collateral
	if lookup == nil {
		t.Fatal("the owner has no collateral lookup")
	}
	for name, tc := range map[string]struct {
		setup func(t *testing.T, cfg *config.Config)
		want  string
	}{
		"infra address": {func(_ *testing.T, cfg *config.Config) { cfg.InfraIPs = []string{"198.51.100.20"} }, "infra_range"},
		"firewall infra range": {func(_ *testing.T, cfg *config.Config) {
			cfg.Firewall = &firewall.FirewallConfig{InfraIPs: []string{"198.51.100.128/25"}}
		}, "infra_range"},
		"dos exempt range": {func(_ *testing.T, cfg *config.Config) {
			cfg.Firewall = &firewall.FirewallConfig{DOSExemptRanges: []string{"198.51.100.128/25"}}
		}, "dos_exempt_range"},
		"verified bot range": {func(t *testing.T, _ *config.Config) {
			bots := threatintel.FetchedRangesSnapshot()
			t.Cleanup(func() { threatintel.PublishFetchedRanges(bots) })
			_, bot, err := net.ParseCIDR("198.51.100.64/26")
			if err != nil {
				t.Fatal(err)
			}
			threatintel.PublishFetchedRanges(map[string][]*net.IPNet{"examplebot": {bot}})
		}, "verified_bot_range"},
		"trusted proxy": {func(_ *testing.T, cfg *config.Config) { cfg.WebServer.TrustedProxies = []string{"198.51.100.10"} }, "trusted_proxy_range"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{}
			tc.setup(t, cfg)
			config.SetActive(cfg)
			if what, hit := lookup(attacked); !hit || what != tc.want {
				t.Errorf("lookup(%s) = %q, %v; want %q", attacked, what, hit, tc.want)
			}
			if what, hit := lookup(clean); hit || what != "" {
				t.Errorf("lookup(%s) = %q, %v; want a miss", clean, what, hit)
			}
		})
	}
	t.Run("mail provider exemption", func(t *testing.T) {
		providers := mailranges.ProviderSnapshot()
		t.Cleanup(func() { mailranges.PublishProviderSnapshot(providers) })
		config.SetActive(&config.Config{})
		_, provider, err := net.ParseCIDR("192.0.2.128/25")
		if err != nil {
			t.Fatal(err)
		}
		mailranges.PublishProviderSnapshot(map[string][]*net.IPNet{"example": {provider}})
		p := netip.MustParsePrefix("192.0.2.0/24")
		if what, hit := lookup(p); !hit || what != "dos_exempt_range" {
			t.Fatalf("mail provider = %q, %v; want dos_exempt_range", what, hit)
		}
		off := false
		config.SetActive(&config.Config{Firewall: &firewall.FirewallConfig{DOSExemptKnownMailProviders: &off}})
		if what, hit := lookup(p); hit || what != "" {
			t.Fatalf("mail provider after disabling exemption = %q, %v; want a miss", what, hit)
		}
	})
	t.Run("built-in CDN edge", func(t *testing.T) {
		config.SetActive(&config.Config{})
		for _, provider := range emailspool.BuiltInProxyProviders() {
			if provider.Name == "Cloudflare (IPv4)" && len(provider.Prefixes) > 0 {
				if what, hit := lookup(provider.Prefixes[0]); !hit || what != "cdn_edge_range" {
					t.Fatalf("built-in edge = %q, %v; want cdn_edge_range", what, hit)
				}
				return
			}
		}
		t.Fatal("built-in Cloudflare ranges missing")
	})
}

// The owner's C2 lookup reads c2_blocklist from the live config: a listed
// server's blocks never count toward a netblock.
func TestDaemonC2ListedLookup(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	listed := (&Daemon{cfg: &config.Config{}}).admissionOptions(nil).C2Listed
	if listed == nil {
		t.Fatal("the owner has no C2 lookup")
	}
	config.SetActive(&config.Config{C2Blocklist: []string{"203.0.113.9", "2001:db8::9"}})
	for addr, want := range map[string]bool{"203.0.113.9": true, "2001:db8::9": true, "203.0.113.8": false} {
		if got := listed(netip.MustParseAddr(addr)); got != want {
			t.Errorf("listed(%s) = %v, want %v", addr, got, want)
		}
	}
}
