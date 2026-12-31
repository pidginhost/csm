package checks

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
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

func (b *WebPeerBatch) mayBeKnownProxy(addr string, cfg *config.Config) bool {
	var networks proxyNetworks
	if b != nil {
		networks = b.networks
	}
	proxy, known := networks.peer(addr, proxyASNs(cfg))
	return proxy || !known && (b == nil || !b.recheck)
}

func proxyPeer(addr string, cfg *config.Config) (proxy, known bool) {
	return proxyNetworks(nil).peer(addr, proxyASNs(cfg))
}

func proxyASNs(cfg *config.Config) []uint {
	if cfg == nil {
		return nil
	}
	return cfg.Thresholds.HTTPASNCrawlReverseProxyASNs
}

// A nil map permits a live lookup. A scan supplies its own answers and
// must never call the worker under the automatic block lock.
type proxyNetworks map[string]uint

func (networks proxyNetworks) peer(addr string, asns []uint) (proxy, known bool) {
	// ASN readers use address bytes and can discard a zone.
	a, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil || a.Zone() != "" {
		return false, true
	}
	a = a.Unmap()
	if builtinProxy(a) {
		return true, true
	}
	h := asnLookup.Load()
	if h == nil || len(asns) == 0 {
		return false, true
	}
	if networks != nil {
		asn, known := networks[a.String()]
		return proxyNetwork(asns, asn), known
	}
	answer := h.lookup([]string{a.String()})[0]
	return !answer.Interrupted && proxyNetwork(asns, answer.ASN), !answer.Interrupted
}

func builtinProxy(a netip.Addr) bool {
	for _, p := range knownProxyPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func proxyNetwork(asns []uint, asn uint) bool {
	return asn != 0 && slices.Contains(asns, asn)
}

// scanNetworks resolves addresses once before the block state is locked.
// The list of proxy ASNs can change during the scan, so retain the numbers
// and check the live list at each decision. A missing answer is unknown.
func scanNetworks(cfg *config.Config, findings []alert.Finding) proxyNetworks {
	networks := make(proxyNetworks)
	h := asnLookup.Load()
	if h == nil {
		return networks
	}
	add := func(raw string) {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err == nil && a.Zone() == "" && !builtinProxy(a.Unmap()) {
			networks[a.Unmap().String()] = 0
		}
	}
	for i := range findings {
		f := &findings[i]
		if f.AutoIPResponseEvaluated {
			continue
		}
		// Only the requests that reach a proxy check can be held by an
		// interrupted lookup. In particular a crawl warning asks for none.
		switch checkpolicy.ResponsePolicyFor(f.Check).Subnet {
		case admission.EntryASNCrawl:
			if f.Severity != alert.Critical || len(f.CIDRs) == 0 {
				continue
			}
			for _, cidr := range f.CIDRs {
				inside := constituentsIn(f.SprayConstituents, cidr)
				if len(inside) == 0 && mayRelayRequest(f.Check, f.Attribution, f.Observation.Producer) {
					add(extractIPFromFinding(*f))
				}
				for _, c := range inside {
					add(c.Address)
				}
			}
		case admission.EntryMailSubnet:
			if writableSpray(*f) || extractCIDRFromFinding(*f) == "" {
				continue
			}
			if len(f.SprayConstituents) == 0 && mayRelayRequest(f.Check, f.Attribution, f.Observation.Producer) {
				add(extractIPFromFinding(*f))
			}
			for _, c := range f.SprayConstituents {
				if mayRelayRequest(f.Check, c.Attribution, c.Observation.Producer) {
					add(c.Address)
				}
			}
		default:
			if !BlockableFinding(cfg, *f) || !mayRelayRequest(f.Check, f.Attribution, f.Observation.Producer) {
				continue
			}
			ip := extractIPFromFinding(*f)
			if ip != "" && !isInfraIP(ip, cfg.InfraIPs) && !IsTrustedProxy(ip, cfg) {
				add(ip)
			}
		}
	}
	if len(networks) != 0 {
		ips := slices.Sorted(maps.Keys(networks))
		var held []string
		for i, answer := range h.lookup(ips) {
			if answer.Interrupted {
				delete(networks, ips[i])
				held = append(held, ips[i])
			} else {
				networks[ips[i]] = answer.ASN
			}
		}
		if len(held) != 0 && len(fallbackASNs(cfg)) != 0 {
			fmt.Fprintf(os.Stderr, "auto-block: no new block for now, GeoIP cannot tell whether these are CDN edges (%d): %s\n",
				len(held), strings.Join(held[:min(len(held), maxHeldLogged)], ", "))
		}
	}
	return networks
}

// maxHeldLogged bounds the addresses one log line names.
const maxHeldLogged = 10

// A replay or a challenge timeout can retain only the check. It can
// still name a shared edge even when there is no evidence to mint.
func mayRelayRequest(check string, attribution admission.Attribution, producer string) bool {
	p := admission.ProducerID(producer)
	if attribution != admission.AttributionUnknown && (attribution != admission.AttributionPeer || p != "") {
		return mayBeProxyEdge(attribution, p)
	}
	switch checkpolicy.ResponsePolicyFor(check).Evidence {
	case admission.FamilyHTTP, admission.FamilyPanel, admission.FamilyReputation:
		return true
	}
	return producerMayRelay(p)
}

// Legacy can still act when admission is previewing or unavailable. Use
// the address it would actually block and include proxies added by reload.
func (b *WebPeerBatch) unresolvedFinding(f alert.Finding, cfg *config.Config) bool {
	if !mayRelayRequest(f.Check, f.Attribution, f.Observation.Producer) {
		return false
	}
	_, known := b.networks.peer(extractIPFromFinding(f), fallbackASNs(cfg))
	return !known
}

// Only the presence of a list matters for an interrupted lookup.
func fallbackASNs(cfg *config.Config) []uint {
	if asns := proxyASNs(cfg); len(asns) > 0 {
		return asns
	}
	return proxyASNs(config.Active())
}

func (b *WebPeerBatch) unresolvedRange(f alert.Finding, cidr string, cfg *config.Config) bool {
	if len(f.SprayConstituents) == 0 {
		return b.unresolvedFinding(f, cfg)
	}
	asns := fallbackASNs(cfg)
	if len(asns) == 0 {
		return false
	}
	crawl := checkpolicy.ResponsePolicyFor(f.Check).Subnet == admission.EntryASNCrawl
	for _, c := range constituentsIn(f.SprayConstituents, cidr) {
		if crawl || mayRelayRequest(f.Check, c.Attribution, c.Observation.Producer) {
			if _, known := b.networks.peer(c.Address, asns); !known {
				return true
			}
		}
	}
	return false
}
