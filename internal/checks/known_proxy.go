package checks

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/emailspool"
)

// knownProxyProviders names the built-in blocks of CDN and website-firewall
// edges. The same list's payment webhook senders are callers, not proxies.
var knownProxyProviders = []string{"Cloudflare (IPv4)", "Cloudflare (IPv6)", "QUIC.cloud", "Sucuri firewall"}

// knownProxyPrefixes is the edge ranges of knownProxyProviders, read once.
var knownProxyPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range emailspool.BuiltInProxyProviders() {
		if slices.Contains(knownProxyProviders, p.Name) {
			out = append(out, p.Prefixes...)
		}
	}
	return out
}()

// cloudflarePrefixes is Cloudflare's own edge ranges: the only edges that set
// CF-Connecting-IP themselves rather than pass on a client's copy.
var cloudflarePrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range emailspool.BuiltInProxyProviders() {
		if p.Name == "Cloudflare (IPv4)" || p.Name == "Cloudflare (IPv6)" {
			out = append(out, p.Prefixes...)
		}
	}
	return out
}()

// SetCloudflarePrefixesForTest replaces Cloudflare's edge ranges and returns
// the function that restores them.
func SetCloudflarePrefixesForTest(set []netip.Prefix) func() {
	prev := cloudflarePrefixes
	cloudflarePrefixes = set
	return func() { cloudflarePrefixes = prev }
}

// KnownProxyPeer reports whether addr, a bare address, is a known CDN or
// website-firewall edge: inside a built-in edge range, or, when the ASN
// database names it, in a network cfg lists under
// thresholds.http_asn_crawl_reverse_proxy_asns. Such an address carries many
// visitors, so it is never the attacker an HTTP, cPanel or reputation finding
// names, whether or not cloudflare.enabled is set.
func KnownProxyPeer(addr string, cfg *config.Config) bool {
	proxy, _ := proxyPeer(addr, cfg)
	return proxy
}

// MayBeKnownProxy is KnownProxyPeer for a caller about to block addr. While
// the ASN database is interrupted it is also true for an address only that
// database could tell from an edge.
func MayBeKnownProxy(addr string, cfg *config.Config) bool {
	proxy, known := proxyPeer(addr, cfg)
	return proxy || !known
}

func proxyPeer(addr string, cfg *config.Config) (proxy, known bool) {
	// ASN readers use address bytes and can discard a zone.
	a, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil || a.Zone() != "" {
		return false, true
	}
	a = a.Unmap()
	for _, p := range knownProxyPrefixes {
		if p.Contains(a) {
			return true, true
		}
	}
	h := asnLookup.Load()
	if h == nil || cfg == nil || len(cfg.Thresholds.HTTPASNCrawlReverseProxyASNs) == 0 {
		return false, true
	}
	asn, _, known := h.fn(a.String())
	return asn != 0 && slices.Contains(cfg.Thresholds.HTTPASNCrawlReverseProxyASNs, asn), known
}
