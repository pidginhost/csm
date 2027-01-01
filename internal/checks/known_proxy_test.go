package checks

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/emailspool"
)

// withKnownProxyPrefixes replaces the built-in CDN edges with documentation
// ranges for the test.
func withKnownProxyPrefixes(t *testing.T, prefixes ...string) {
	t.Helper()
	var set []netip.Prefix
	for _, p := range prefixes {
		set = append(set, netip.MustParsePrefix(p))
	}
	prev := knownProxyPrefixes
	prevLookup := asnLookup.Load()
	knownProxyPrefixes = set
	t.Cleanup(func() {
		knownProxyPrefixes = prev
		asnLookup.Store(prevLookup)
	})
}

// The built-in CDN and website-firewall blocks are known proxies; the list's
// payment webhook senders are callers, not proxies.
func TestKnownProxyPeerSelectsTheCDNBlocks(t *testing.T) {
	prevLookup := CurrentASNLookup()
	t.Cleanup(func() { SetASNLookup(prevLookup) })
	SetASNLookup(nil)
	byName := map[string]emailspool.ProxyProvider{}
	for _, p := range emailspool.BuiltInProxyProviders() {
		byName[p.Name] = p
	}
	for _, name := range knownProxyProviders {
		p, ok := byName[name]
		if !ok {
			t.Fatalf("no built-in %q block; a renamed heading must not drop a CDN", name)
		}
		for _, prefix := range p.Prefixes {
			if !KnownProxyPeer(prefix.Addr().String(), nil) {
				t.Errorf("%s range %v is not a known proxy", name, prefix)
			}
		}
	}
	for name, p := range byName {
		if slices.Contains(knownProxyProviders, name) {
			continue
		}
		for _, prefix := range p.Prefixes {
			if KnownProxyPeer(prefix.Addr().String(), nil) {
				t.Errorf("%s range %v (not a proxy) is a known proxy", name, prefix)
			}
		}
	}
}

func TestKnownProxyPeerReadsBareAddresses(t *testing.T) {
	withKnownProxyPrefixes(t, "198.51.100.0/24", "2001:db8:1::/48")
	SetASNLookup(nil)
	for addr, want := range map[string]bool{
		"198.51.100.7":        true,
		"::ffff:198.51.100.7": true,
		"2001:db8:1::5":       true,
		"203.0.113.9":         false,
		"198.51.100.7:443":    false,
		"2001:db8:1::5%eth0":  false,
		"proxy.example":       false,
		"":                    false,
	} {
		if got := KnownProxyPeer(addr, nil); got != want {
			t.Errorf("KnownProxyPeer(%q) = %v, want %v", addr, got, want)
		}
	}
}

// A network in thresholds.http_asn_crawl_reverse_proxy_asns is a known proxy
// when the ASN database can name it; without the database, only the built-in
// ranges count.
func TestKnownProxyPeerReadsTheReverseProxyASNs(t *testing.T) {
	withKnownProxyPrefixes(t)
	SetASNLookup(func(ip string) (uint, string) {
		if ip == "203.0.113.9" {
			return 64512, "Edge"
		}
		return 64513, "Other"
	})
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	if !KnownProxyPeer("203.0.113.9", cfg) {
		t.Fatal("an address in a reverse-proxy ASN is not a known proxy")
	}
	if KnownProxyPeer("198.51.100.7", cfg) {
		t.Fatal("an address outside the reverse-proxy ASNs is a known proxy")
	}
	if KnownProxyPeer("203.0.113.9", &config.Config{}) || KnownProxyPeer("203.0.113.9", nil) {
		t.Fatal("an empty or absent ASN list names a known proxy")
	}
	SetASNLookup(nil)
	if KnownProxyPeer("203.0.113.9", cfg) {
		t.Fatal("without the ASN database an ASN-only address is a known proxy")
	}
}

func TestKnownProxyPeerPinsProviderRoles(t *testing.T) {
	prev := CurrentASNLookup()
	SetASNLookup(nil)
	t.Cleanup(func() { SetASNLookup(prev) })
	wantEdges := []string{"Cloudflare (IPv4)", "Cloudflare (IPv6)", "QUIC.cloud", "Sucuri firewall"}
	if !slices.Equal(knownProxyProviders, wantEdges) {
		t.Fatalf("selected providers = %v, want %v", knownProxyProviders, wantEdges)
	}
	roles := map[string]bool{
		"Cloudflare (IPv4)": true,
		"Cloudflare (IPv6)": true,
		"QUIC.cloud":        true,
		"Sucuri firewall":   true,
		"Stripe webhooks":   false,
		"PayPal (server endpoints, live and sandbox)": false,
		"Braintree webhooks (production outbound)":    false,
		"PayU Europe notifications (production)":      false,
		"Revolut Merchant webhooks (production)":      false,
		"Mollie":                                      false,
	}
	seen := map[string]bool{}
	for _, p := range emailspool.BuiltInProxyProviders() {
		want, ok := roles[p.Name]
		if !ok || seen[p.Name] || len(p.Prefixes) == 0 {
			t.Fatalf("unreviewed, duplicate or empty provider %q", p.Name)
		}
		seen[p.Name] = true
		for _, prefix := range p.Prefixes {
			if got := KnownProxyPeer(prefix.Addr().String(), nil); got != want {
				t.Errorf("provider %q range %v: proxy = %v, want %v", p.Name, prefix, got, want)
			}
		}
	}
	for name := range roles {
		if !seen[name] {
			t.Errorf("reviewed provider %q is missing or renamed", name)
		}
	}
}

func TestKnownProxyPeerRejectsDecoratedASNAddresses(t *testing.T) {
	for _, raw := range []string{
		"198.51.100.7", "::ffff:198.51.100.7", "2001:db8:1::5",
		" 198.51.100.7 ", "2001:db8:1::5%eth0", "::ffff:198.51.100.7%eth0",
		"198.51.100.7:443", "[2001:db8:1::5]", "[2001:db8:1::5]:443",
		"198.51.100.7, 203.0.113.9", "proxy.example", "",
	} {
		t.Run(raw, func(t *testing.T) { checkKnownProxyAddressBoundary(t, raw) })
	}
}

func checkKnownProxyAddressBoundary(t *testing.T, raw string) {
	t.Helper()
	withKnownProxyPrefixes(t)
	calls := 0
	SetASNLookup(func(string) (uint, string) {
		calls++
		return 64512, "Edge"
	})
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	want := err == nil && a.Zone() == ""
	if got := KnownProxyPeer(raw, cfg); got != want {
		t.Fatalf("KnownProxyPeer(%q) = %v, want %v", raw, got, want)
	}
	if !want && calls != 0 {
		t.Fatalf("decorated or invalid address reached ASN lookup %d times", calls)
	}
}

// While the network database cannot be asked, no web address is blocked that
// may be a CDN edge, and none is trusted as one.
func TestUnresolvedNetworkRefusesABlock(t *testing.T) {
	withKnownProxyPrefixes(t, "192.0.2.0/24")
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{54113}
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(cfg)
	for _, known := range []bool{true, false} {
		SetASNResolver(func(string) (uint, string, bool) { return 0, "", known })
		if KnownProxyPeer("203.0.113.9", cfg) {
			t.Error("an unknown address passes for a proxy")
		}
		if got := MayBeKnownProxy("203.0.113.9", cfg); got == known {
			t.Errorf("network known %v: may be a proxy = %v", known, got)
		}
		w := WebAddress{ip: "203.0.113.9", kind: admission.AttributionHTTPPeer, producer: checkpolicy.ProducerHAProxyJournal}
		_, err := w.Verify(&WebPeerReads{})
		if got := admission.CauseOf(err) == admission.CauseProxyPeer; got == known {
			t.Errorf("network known %v: err = %v", known, err)
		}
	}
}

// Every step that turns a finding into a block asks the same question.
func TestUnresolvedNetworkRefusesEveryNewBlock(t *testing.T) {
	withHTTPRewrite(t, HTTPRewrite{State: RewriteNone})
	withKnownProxyPrefixes(t)
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{54113}
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(cfg)
	f := httpPeerFinding("203.0.113.9")
	for _, known := range []bool{true, false} {
		SetASNResolver(func(string) (uint, string, bool) { return 0, "", known })
		_, _, mintErr := AdmissionEvidence(f)
		finalErr := ApplyBlockRequest{IP: f.SourceIP, RootFinding: f}.finalRefusal(cfg)
		for step, err := range map[string]error{"mint": mintErr, "block": finalErr} {
			if got := admission.CauseOf(err) == admission.CauseProxyPeer; got == known {
				t.Errorf("network known %v: %s = %v", known, step, err)
			}
		}
		_, edge, _, _ := selectCrawlConstituents([]alert.SprayConstituent{{Address: f.SourceIP, Attribution: f.Attribution}}, cfg, &WebPeerBatch{}, time.Time{})
		if edge == known {
			t.Errorf("network known %v: the crawl range is held = %v", known, edge)
		}
	}
}

// A queued block passed this question when it was made. An outage is no news
// about its address, and ending it would lose it for good.
func TestUnresolvedNetworkKeepsQueuedBlocks(t *testing.T) {
	withHTTPRewrite(t, HTTPRewrite{State: RewriteNone})
	withKnownProxyPrefixes(t)
	SetASNLookup(nil)
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{54113}
	root := realRoot(t, httpPeerFinding("203.0.113.9"))
	target, err := admission.CanonicalAddress("203.0.113.9", admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	c := admission.Candidate{Key: admission.CandidateKey{Kind: admission.KindBlockIP, Target: target}, Entry: admission.EntryScan}
	SetASNResolver(func(string) (uint, string, bool) { return 0, "", false })
	if BlocksAProxy(cfg, c, nil, func() []admission.Evidence { return []admission.Evidence{root} }) {
		t.Error("an outage ended a queued block")
	}
}

func TestUnknownNetworkCannotIdentifyAPeer(t *testing.T) {
	withKnownProxyPrefixes(t)
	t.Cleanup(ResetWebPeersForTest())
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	SetASNResolver(func(string) (uint, string, bool) { return 64512, "Edge", false })
	peer := netip.MustParseAddr("203.0.113.31")
	if KnownProxyPeer(peer.String(), cfg) || !MayBeKnownProxy(peer.String(), cfg) {
		t.Error("an unresolved network was trusted or exposed to a block")
	}
	if n, org := CurrentASNLookup()(peer.String()); n != 0 || org != "" {
		t.Errorf("outbound classification used an unknown network %d %q", n, org)
	}
	SetASNResolver(func(string) (uint, string, bool) { return 0, "", false })
	client := netip.MustParseAddr("192.0.2.10")
	other := netip.MustParseAddr("192.0.2.11")
	now := time.Now()
	ObserveWebPeer(now, client, client, cfg)
	ObserveWebPeer(now, other, other, cfg)
	if got := ObserveWebPeer(now, peer, client, cfg); got != PeerUnknown {
		t.Errorf("unresolved relay classified as %s", got)
	}
	if got := WebPeerVerdict(client, now); got != PeerUnknown {
		t.Errorf("earlier direct visit or unresolved relay established %s", got)
	}
	if got := WebPeerVerdict(other, now); got != PeerDirect {
		t.Errorf("unrelated direct visit changed to %s", got)
	}
}

func TestUnresolvedPartialCrawlStillProtectsRange(t *testing.T) {
	withKnownProxyPrefixes(t)
	SetASNResolver(func(string) (uint, string, bool) { return 0, "", false })
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	const ip = "203.0.113.9"
	a := &asnCrawlASN{ips: map[string]scanRecord{ip: {}}}
	got := (&domlogStats{}).asnCrawlConstituents("account", a, []string{"203.0.113.0/24"}, cfg)
	if len(got) != 1 || got[0].Address != ip {
		t.Fatalf("possible edge missing from crawl evidence: %+v", got)
	}
	if _, edge, _, _ := selectCrawlConstituents(got, cfg, &WebPeerBatch{}, time.Time{}); !edge {
		t.Error("possible edge did not hold the range")
	}
}

func TestQueuedRecheckNeverCallsTheWorker(t *testing.T) {
	withKnownProxyPrefixes(t)
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	target, err := admission.CanonicalAddress("203.0.113.31", admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	c := admission.Candidate{Key: admission.CandidateKey{Kind: admission.KindBlockIP, Target: target}}
	SetASNResolver(func(string) (uint, string, bool) {
		t.Error("worker called inside the ledger write transaction")
		return 0, "", false
	})
	if BlocksAProxy(cfg, c, nil, func() []admission.Evidence { return nil }) {
		t.Error("an outage ended a queued block")
	}
}

// An operator must see why an attacker is not blocked during an outage.
func TestHeldBlocksAreLogged(t *testing.T) {
	withKnownProxyPrefixes(t)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(nil)
	listed := &config.Config{}
	listed.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	listed.AutoResponse.Enabled, listed.AutoResponse.BlockIPs = true, true
	unlisted := &config.Config{AutoResponse: listed.AutoResponse}
	for _, tc := range []struct {
		name  string
		cfg   *config.Config
		known bool
		want  bool
	}{
		{"outage", listed, false, true},
		{"answered", listed, true, false},
		{"no network listed", unlisted, false, false},
	} {
		SetASNResolver(func(string) (uint, string, bool) { return 0, "", tc.known })
		got := captureStderr(t, func() { scanNetworks(tc.cfg, []alert.Finding{httpPeerFinding("203.0.113.9")}) })
		if strings.Contains(got, "no new block for now") != tc.want || strings.Contains(got, "203.0.113.9") != tc.want {
			t.Errorf("%s: logged %q", tc.name, got)
		}
	}
}

func TestHeldBlocksLogOnlyCandidates(t *testing.T) {
	withKnownProxyPrefixes(t)
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	cfg.InfraIPs = []string{"192.0.2.1"}
	cfg.WebServer.TrustedProxies = []string{"192.0.2.2"}
	SetASNResolver(func(string) (uint, string, bool) { return 0, "", false })
	ignored := []alert.Finding{
		httpPeerFinding("192.0.2.1"), httpPeerFinding("192.0.2.2"),
		{Check: "http_asn_crawl", Severity: alert.Warning, CIDRs: []string{"192.0.2.0/24"},
			SprayConstituents: []alert.SprayConstituent{{Address: "192.0.2.3"}}},
		{Check: "http_asn_crawl", Severity: alert.Critical,
			SprayConstituents: []alert.SprayConstituent{{Address: "192.0.2.4"}}},
	}
	if got := captureStderr(t, func() { scanNetworks(cfg, ignored) }); got != "" {
		t.Errorf("reported a hold where no block was requested: %q", got)
	}
	// A held range names the affected constituents. Repeated addresses
	// count once, and the limit on the log must not limit protection.
	f := alert.Finding{Check: "http_asn_crawl", Severity: alert.Critical, CIDRs: []string{"203.0.113.0/24"}}
	for i := 21; i >= 10; i-- {
		f.SprayConstituents = append(f.SprayConstituents, alert.SprayConstituent{Address: fmt.Sprintf("203.0.113.%d", i)})
	}
	var networks proxyNetworks
	got := captureStderr(t, func() { networks = scanNetworks(cfg, []alert.Finding{f, f}) })
	want := "(12): 203.0.113.10, 203.0.113.11, 203.0.113.12, 203.0.113.13, 203.0.113.14, 203.0.113.15, 203.0.113.16, 203.0.113.17, 203.0.113.18, 203.0.113.19\n"
	if !strings.HasSuffix(got, want) || strings.Count(got, "\n") != 1 {
		t.Errorf("held addresses = %q", got)
	}
	if _, known := networks.peer("203.0.113.21", proxyASNs(cfg)); known {
		t.Error("the log limit also limited the hold")
	}
}

// A crawl prefix without any matching constituent uses the finding's
// own address for admission, even when a sibling prefix has constituents.
func TestHeldBlocksResolveCrawlFallback(t *testing.T) {
	withKnownProxyPrefixes(t)
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	SetASNResolver(func(string) (uint, string, bool) { return 64513, "", true })
	f := alert.Finding{
		Check: "http_asn_crawl", Severity: alert.Critical, SourceIP: "192.0.2.1",
		CIDRs:             []string{"192.0.2.0/24", "203.0.113.0/24"},
		SprayConstituents: []alert.SprayConstituent{{Address: "203.0.113.1"}},
	}
	networks := scanNetworks(cfg, []alert.Finding{f})
	if len(networks) != 2 || networks[f.SourceIP] != 64513 || networks["203.0.113.1"] != 64513 {
		t.Errorf("missing an admission address: %v", networks)
	}
}
