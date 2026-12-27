package checks

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/threatintel"
)

// An automatic range block must spare the proxies and CDN edges that the
// per-address path and admission's RangeCollateral already spare.
func TestLegacyRangeBlocksSpareProxiesAndEdges(t *testing.T) {
	const v4, v6 = "198.51.100.0/24", "2001:db8:1:2::/64"
	guards := map[string]func(*config.Config, string){
		"none":                       func(*config.Config, string) {},
		"web_server.trusted_proxies": func(c *config.Config, ip string) { c.WebServer.TrustedProxies = []string{ip} },
		"challenge.trusted_proxies":  func(c *config.Config, ip string) { c.Challenge.TrustedProxies = []string{ip} },
		"cdn edge": func(_ *config.Config, ip string) {
			a := netip.MustParseAddr(ip)
			knownProxyPrefixes = []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
		},
	}
	for name, guard := range guards {
		for _, r := range []struct {
			cidr, edge string
			ips        []string
		}{
			{v4, "198.51.100.200", []string{"198.51.100.10", "198.51.100.20", "198.51.100.30"}},
			{v6, "2001:db8:1:2::200", []string{"2001:db8:1:2::10", "2001:db8:1:2::20", "2001:db8:1:2::30"}},
		} {
			setup := func(t *testing.T) *config.Config {
				prev := knownProxyPrefixes
				knownProxyPrefixes = nil
				t.Cleanup(func() { knownProxyPrefixes = prev })
				cfg := netblockWindowConfig(t)
				guard(cfg, r.edge)
				return cfg
			}
			want := 0
			if name == "none" {
				want = 1
			}
			run := func(kind string, findings []alert.Finding) {
				t.Run(name+"/"+r.cidr+"/"+kind, func(t *testing.T) {
					cfg := setup(t)
					blocker := newNetblockBlocker()
					if kind == "netblock" {
						for _, ip := range r.ips[:2] {
							blocker.live[ip] = struct{}{}
						}
					}
					swapBlocker(t, blocker)
					AutoBlockIPs(cfg, findings)
					if len(blocker.subnets) != want {
						t.Fatalf("subnet blocks %v, want %d", blocker.subnets, want)
					}
					if _, ok := blocker.live[r.ips[2]]; kind == "netblock" && !ok {
						t.Fatal("the attacking address was not blocked")
					}
				})
			}
			run("netblock", bruteForceFrom(r.ips[2]))
			run("mail", []alert.Finding{{Check: "mail_subnet_spray", Severity: alert.Critical, Message: "Mail spray from " + r.cidr}})
			run("crawl", []alert.Finding{{Check: "http_asn_crawl", Severity: alert.Critical, CIDRs: []string{r.cidr}, Message: "crawl"}})
			t.Run(name+"/"+r.cidr+"/prune", func(t *testing.T) {
				cfg := setup(t)
				p := netip.MustParsePrefix(r.cidr)
				if _, col := RangeCollateral(cfg, p); col == (name == "none") {
					t.Fatalf("RangeCollateral = %v", col)
				}
				sm := &subnetManagerBlocker{subnets: []firewall.SubnetEntry{
					{CIDR: r.cidr, Automatic: true, Source: firewall.SourceAutoResponse},
					{CIDR: r.cidr, Source: firewall.SourceCLI},
				}}
				if n := PruneExemptAutoSubnets(cfg, sm); n != 1-want {
					t.Fatalf("pruned %d, want %d", n, 1-want)
				}
			})
		}
	}
}

// A proposed /16 that holds a proxy or edge must fall back to the observed
// /24s, or an attacker near one would have the whole crawl left unblocked. The
// spared /24 must not take a prefix slot from one that can be blocked.
func TestCollapseASNCrawlCIDRsAroundProxies(t *testing.T) {
	var ips []string
	for _, block := range []string{"203.0.110.", "203.0.111.", "203.0.112.", "203.0.113."} {
		ips = append(ips, ipsIn(block, 1, 10)...)
	}
	siblings := []string{"203.0.110.0/24", "203.0.111.0/24", "203.0.112.0/24"}
	for name, guard := range map[string]func(*testing.T, *config.Config){
		"trusted proxy": func(_ *testing.T, c *config.Config) { c.WebServer.TrustedProxies = []string{"203.0.113.200"} },
		"cdn edge":      func(t *testing.T, _ *config.Config) { withKnownProxyPrefixes(t, "203.0.113.200/32") },
	} {
		t.Run(name, func(t *testing.T) {
			withKnownProxyPrefixes(t)
			cfg := configWithASNCrawlDefaults(t)
			cfg.Thresholds.HTTPASNCrawlMaxPrefix = len(siblings)
			guard(t, cfg)
			if got := collapseASNCrawlCIDRs(newAggWithIPs(t, ips), cfg); !slices.Equal(got, siblings) {
				t.Fatalf("crawl targets = %v, want %v", got, siblings)
			}
			// With room to spare the finding still names the spared subnet.
			cfg.Thresholds.HTTPASNCrawlMaxPrefix = 8
			if got, want := collapseASNCrawlCIDRs(newAggWithIPs(t, ips), cfg), append(slices.Clone(siblings), "203.0.113.0/24"); !slices.Equal(got, want) {
				t.Fatalf("crawl targets with spare slots = %v, want %v", got, want)
			}
		})
	}
}

// A second exemption must never put a verified crawler back in the
// suggested subnets, even when there is room left under the cap.
func TestCollapseASNCrawlExcludesBotWithDOSExemption(t *testing.T) {
	previous := threatintel.FetchedRangesSnapshot()
	t.Cleanup(func() { threatintel.PublishFetchedRanges(previous) })
	_, bot, err := net.ParseCIDR("192.0.2.16/28")
	if err != nil {
		t.Fatal(err)
	}
	threatintel.PublishFetchedRanges(map[string][]*net.IPNet{"crawler": {bot}})
	cfg := configWithASNCrawlDefaults(t)
	cfg.Firewall = &firewall.FirewallConfig{DOSExemptRanges: []string{"192.0.2.240/28", "198.51.100.240/28"}}
	a := newAggWithIPs(t, []string{"192.0.2.1", "198.51.100.1", "203.0.113.1"})
	want := []string{"198.51.100.0/24", "203.0.113.0/24"}
	if got := collapseASNCrawlCIDRs(a, cfg); !slices.Equal(got, want) {
		t.Fatalf("suggested ranges = %v, want %v", got, want)
	}
}
