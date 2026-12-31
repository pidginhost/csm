// Package checks: http_asn_crawl detector — single-ASN distributed crawl of
// uncacheable URLs saturating one account's PHP pool.
package checks

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/crawlid"
)

// Keep one extension heuristic for both crawl classifiers.
var httpASNCrawlStaticExts = crawlid.StaticExtensions

// httpASNCrawlExpensive selects GET/HEAD requests with nonempty queries and
// non-static raw extensions. This heuristic does not prove backend cost.
func httpASNCrawlExpensive(rec accessLogRecord) bool {
	if rec.Method != "GET" && rec.Method != "HEAD" {
		return false
	}
	p, q, ok := crawlid.SplitTarget(rec.URI)
	if !ok || q == "" {
		return false
	}
	_, isStatic := httpASNCrawlStaticExts[crawlid.PathExtension(p)]
	return !isStatic
}

// httpASNCrawlAmplifyKeys are query parameter names that signal an
// expensive layered-nav/search request; their presence raises severity.
var httpASNCrawlAmplifyKeys = map[string]struct{}{
	"orderby": {}, "add-to-cart": {}, "s": {}, "paged": {}, "product-page": {},
}

// httpASNCrawlAmplified reports whether the URI's query carries a known
// expensive layered-nav/search parameter. Key names are matched
// case-insensitively; values alone never match.
func httpASNCrawlAmplified(uri string) bool {
	q := strings.IndexByte(uri, '?')
	if q < 0 {
		return false
	}
	for raw := range strings.SplitSeq(uri[q+1:], "&") {
		key, _, _ := strings.Cut(raw, "=")
		key, err := url.QueryUnescape(key)
		if err != nil {
			continue
		}
		lk := strings.ToLower(key)
		if strings.HasPrefix(lk, "filter_") || strings.HasPrefix(lk, "query_type_") {
			return true
		}
		if _, ok := httpASNCrawlAmplifyKeys[lk]; ok {
			return true
		}
	}
	return false
}

// asnCrawlASN accumulates one ASN's footprint within one scope.
type asnCrawlASN struct {
	org       string
	expensive int
	total     int
	amplified int
	domains   map[string]struct{}
	samples   []string              // up to 5 distinct expensive URIs (<=200 bytes)
	ips       map[string]scanRecord // distinct source IPs, capped, each with its newest kept line
	ipsCapped bool
	cidr24    map[string]int // observed /24 (v4) or /64 (v6) -> count

	partial map[string]time.Time
}

func (a *asnCrawlASN) distinctIPs() int {
	// saturated at cap; callers may render as ">=cap" at emit
	return len(a.ips)
}

// asnCrawlScope is one account-or-domain scope's per-ASN map plus the
// scope-wide expensive denominator (excludes reverse-proxy traffic).
type asnCrawlScope struct {
	byASN          map[uint]*asnCrawlASN
	scopeExpensive int
}

// ASNCrawlDetectorEnabled reports whether cfg runs the ASN crawl detector.
func ASNCrawlDetectorEnabled(cfg *config.Config) bool {
	return asnCrawlEnabled(cfg) && !runnerDisabled(cfg, "wp_bruteforce")
}

// The runner has already checked disabled_checks before scanning. Only
// the address minimum needs checking on each log record.
func asnCrawlEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Thresholds.HTTPASNCrawlMinIPs > 0
}

// observeASNCrawl counts rec, read from ip, toward its ASN. r is the line
// that names rec, and direct is false when a trusted proxy forwarded it.
func (s *domlogStats) observeASNCrawl(ip string, rec accessLogRecord, cfg *config.Config, r scanRecord, direct bool) {
	if !asnCrawlEnabled(cfg) {
		return
	}
	if rec.Domain == "" {
		// Central access logs (and malformed paths) carry no domain/account,
		// so they cannot be PHP-pool correlated and must not feed this
		// detector. Per-domain domlogs always set Domain;
		// without this guard they key a degenerate catch-all "domain:" scope
		// and double-count the share denominator.
		return
	}
	if !httpASNCrawlExpensive(rec) {
		return
	}
	lookup := CurrentASNLookup()
	if lookup == nil {
		return
	}
	asn, org := lookup(ip)
	counted := 1
	if s.siteCopy(copyCrawl, rec, ip) {
		counted = 0
	}
	if asn == 0 {
		// Unknown ASN: still counts in the scope denominator so known-ASN
		// share is not inflated, but cannot form its own fingerprint.
		s.asnCrawlScopeFor(rec).scopeExpensive += counted
		return
	}
	if uintInSlice(asn, cfg.Thresholds.HTTPASNCrawlReverseProxyASNs) {
		return // reverse-proxy: dropped from numerator AND denominator
	}
	// v1 limitation: real-client attribution behind a
	// reverse proxy/CDN depends on the domlog resolver restoring the client
	// from XFF, which only happens for a peer listed in
	// web_server.trusted_proxies or challenge.trusted_proxies. Operators
	// fronting hosts with a CDN MUST list it so the real client IP (and its
	// ASN) is attributed here; without it a CDN-fronted
	// distributed crawl is seen as proxy-ASN traffic and not flagged (a false
	// negative). The catastrophic false positive is still prevented because the
	// proxy ASN is never emitted or tempbanned. A general CDN-aware fix spans
	// all http-abuse detectors and is out of scope for this detector.
	scope := s.asnCrawlScopeFor(rec)
	scope.scopeExpensive += counted
	a := scope.byASN[asn]
	if a == nil {
		a = &asnCrawlASN{
			org:     org,
			domains: map[string]struct{}{},
			ips:     map[string]scanRecord{},
			cidr24:  map[string]int{},
		}
		scope.byASN[asn] = a
	}
	a.total += counted
	a.expensive += counted
	if httpASNCrawlAmplified(rec.URI) {
		a.amplified += counted
	}
	if rec.Domain != "" {
		a.domains[rec.Domain] = struct{}{}
	}
	if len(a.samples) < 5 && counted > 0 {
		a.samples = append(a.samples, truncate(rec.URI, 200))
	}
	if _, ok := a.ips[ip]; !ok {
		maxIPs := cfg.Thresholds.HTTPASNCrawlMaxTrackedIPs
		if maxIPs <= 0 {
			maxIPs = config.DefaultHTTPASNCrawlMaxTrackedIPs
		}
		if len(a.ips) >= maxIPs {
			a.ipsCapped = true
			return
		}
		a.ips[ip] = scanRecord{}
		if g := asnCrawlGroupCIDR(ip); g != "" {
			a.cidr24[g]++
		}
	}
	// Only a tracked address can answer for a subnet, so only its lines
	// and forwarded mark are kept.
	keepNewest(a.ips, ip, r, s.now())
	// A partial line cannot supply evidence, but its time still
	// determines which direct visits the peer index can show.
	if r.stream == "" && rec.Time.After(a.partial[ip]) {
		if a.partial == nil {
			a.partial = make(map[string]time.Time)
		}
		a.partial[ip] = rec.Time
	}
	s.markForwarded(asnCrawlForwardKey(asnCrawlScopeKey(rec)), ip, direct)
}

// asnCrawlScopeKey is the account rec was served for, or its domain.
func asnCrawlScopeKey(rec accessLogRecord) string {
	if rec.Account == "" {
		return "domain:" + rec.Domain
	}
	return rec.Account
}

// asnCrawlForwardKey names a scope's forwarded marks.
func asnCrawlForwardKey(scopeKey string) string { return "http_asn_crawl:" + scopeKey }

func (s *domlogStats) asnCrawlScopeFor(rec accessLogRecord) *asnCrawlScope {
	if s.asnCrawl == nil {
		s.asnCrawl = map[string]*asnCrawlScope{}
	}
	key := asnCrawlScopeKey(rec)
	sc := s.asnCrawl[key]
	if sc == nil {
		sc = &asnCrawlScope{byASN: map[uint]*asnCrawlASN{}}
		s.asnCrawl[key] = sc
	}
	return sc
}

func uintInSlice(v uint, list []uint) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// asnCrawlGroupCIDR returns the /24 (IPv4) or /64 (IPv6) the ip belongs to.
func asnCrawlGroupCIDR(ip string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if v4 := p.To4(); v4 != nil {
		return net.IP(v4.Mask(net.CIDRMask(24, 32))).String() + "/24"
	}
	return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// asnCrawlWithinWindow gates a record to the detector's own lookback window
// (thresholds.http_asn_crawl_window_min). A zero/absent timestamp is excluded,
// and future timestamps beyond a small clock-skew allowance are ignored.
func asnCrawlWithinWindow(ts time.Time, cfg *config.Config, now time.Time) bool {
	if ts.IsZero() || cfg == nil {
		return false
	}
	win := cfg.Thresholds.HTTPASNCrawlWindowMin
	if win <= 0 {
		win = config.DefaultHTTPASNCrawlWindowMin
	}
	cutoff := now.Add(-time.Duration(win) * time.Minute)
	return !ts.Before(cutoff) && !ts.After(now.Add(time.Minute))
}

// phpWorkersByUserFn is a seam for testing; production code uses phpWorkersByUser.
var phpWorkersByUserFn = phpWorkersByUser

// asnCrawlSaturated reports whether account's live lsphp worker count meets or
// exceeds the saturation threshold. Returns false for empty account (domain-scoped
// findings never escalate) or when no positive threshold is configured.
func asnCrawlSaturated(account string, workers map[string][]string, cfg *config.Config) bool {
	if account == "" {
		return false
	}
	threshold := cfg.Thresholds.HTTPASNCrawlSaturation
	if threshold <= 0 {
		threshold = cfg.Performance.PHPProcessWarnPerUser
	}
	if threshold <= 0 {
		return false
	}
	return len(workers[account]) >= threshold
}

// emitASNCrawl produces Warning/High findings for each (scope, ASN) pair that
// passes all stage-1 gates. When an accounted scope is PHP-pool saturated the
// severity is escalated to Critical (stage 2).
func (s *domlogStats) emitASNCrawl(cfg *config.Config) []alert.Finding {
	if !asnCrawlEnabled(cfg) || s.asnCrawl == nil {
		return nil
	}
	th := cfg.Thresholds
	minIPs := th.HTTPASNCrawlMinIPs
	minExpensive := th.HTTPASNCrawlMinExpensive
	if minExpensive <= 0 {
		minExpensive = config.DefaultHTTPASNCrawlMinExpensive
	}
	minSharePct := th.HTTPASNCrawlMinSharePct
	if minSharePct <= 0 {
		minSharePct = config.DefaultHTTPASNCrawlMinSharePct
	}
	highAmpPct := th.HTTPASNCrawlHighAmpPct
	if highAmpPct <= 0 {
		highAmpPct = config.DefaultHTTPASNCrawlHighAmpPct
	}
	highVolMult := th.HTTPASNCrawlHighVolumeMult
	if highVolMult <= 0 {
		highVolMult = config.DefaultHTTPASNCrawlHighVolMult
	}

	var out []alert.Finding
	var workers map[string][]string
	workersLoaded := false
	for scopeKey, scope := range s.asnCrawl {
		for asn, a := range scope.byASN {
			if uintInSlice(asn, th.HTTPASNCrawlAllowlistASNs) ||
				uintInSlice(asn, th.HTTPASNCrawlReverseProxyASNs) {
				continue
			}
			if a.distinctIPs() < minIPs {
				continue
			}
			if a.expensive < minExpensive {
				continue
			}
			if scope.scopeExpensive == 0 ||
				a.expensive*100 < minSharePct*scope.scopeExpensive {
				continue
			}
			sev := alert.Warning
			ampHigh := a.expensive > 0 && a.amplified*100 >= highAmpPct*a.expensive
			volHigh := a.expensive >= highVolMult*minExpensive
			if ampHigh || volHigh {
				sev = alert.High
			}
			account, domain := asnCrawlScopeParts(scopeKey, a)
			if account != "" && !s.accountLog {
				if !workersLoaded {
					workers = phpWorkersByUserFn()
					workersLoaded = true
				}
				if asnCrawlSaturated(account, workers, cfg) {
					sev = alert.Critical
				}
			}
			var cidrs []string
			if !s.accountLog {
				cidrs = dropFirewallAllowedCIDRs(collapseASNCrawlCIDRs(a, cfg), a)
			}
			out = append(out, alert.Finding{
				Severity:          sev,
				Check:             "http_asn_crawl",
				TenantID:          account,
				Domain:            domain,
				Message:           fmt.Sprintf("Distributed crawl from AS%d (%s) against %s", asn, a.org, asnCrawlScopeLabel(scopeKey)),
				Details:           asnCrawlDetails(asn, a, scope, cfg, cidrs),
				CIDRs:             cidrs,
				Claims:            asnCrawlClaims(a.domains),
				SprayConstituents: s.asnCrawlConstituents(scopeKey, a, cidrs, cfg),
				Timestamp:         time.Now(),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Message < out[j].Message })
	return out
}

// asnCrawlConstituentsPerCIDR bounds the newest addresses a crawl subnet
// carries: a pending finding keeps them, and each may cost a mint.
const asnCrawlConstituentsPerCIDR = 4 * admission.MaxRoots

// asnCrawlConstituents keeps each subnet's newest addresses and up to
// four older ones so the cap cannot hide an edge, a forwarded-only
// client, a client seen only by proxy in the peer log or a direct visit.
func (s *domlogStats) asnCrawlConstituents(scopeKey string, a *asnCrawlASN, cidrs []string, cfg *config.Config) []alert.SprayConstituent {
	forwarded := s.forwarded[asnCrawlForwardKey(scopeKey)]
	var batch *WebPeerBatch // Only the response waits for the peer log.
	var out []alert.SprayConstituent
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		var in []alert.SprayConstituent
		for ip, r := range a.ips {
			addr, err := netip.ParseAddr(ip)
			if err != nil || !prefix.Contains(addr.Unmap()) {
				continue
			}
			c := alert.SprayConstituent{Address: ip, LastSeen: r.at, Observation: r.observation(checkpolicy.ProducerDomlogScan), Attribution: r.kind}
			if at := a.partial[ip]; at.After(c.LastSeen) && (forwarded[ip] || r.stream == "") {
				c.LastSeen = at
			}
			if forwarded[ip] {
				// An address that also connected itself is no client
				// behind a proxy and no single peer either: it refuses
				// without protecting the range.
				c.Attribution = admission.AttributionUnknown
				if !s.seenDirect[ip] {
					c.Attribution = admission.AttributionTrustedHTTPChain
				}
			} else if c.Observation == (alert.Observation{}) {
				// The peer log can still show a visit for an incomplete
				// request. Without it a possible edge still holds the range.
				if (c.LastSeen.IsZero() || !batch.needsWebPeerLog()) && !MayBeKnownProxy(ip, cfg) {
					continue
				}
				c.Attribution = admission.AttributionHTTPPeer
			}
			in = append(in, c)
		}
		slices.SortFunc(in, newestConstituentFirst)
		kept, _, _, _ := selectCrawlConstituents(in, cfg, batch, time.Time{})
		out = append(out, kept...)
	}
	return out
}

// asnCrawlScopeParts returns (account, domain) for a finding. account is the
// scope key unless it is a domain-scoped fallback ("domain:<d>"); domain is set
// only when exactly one domain was observed.
func asnCrawlScopeParts(scopeKey string, a *asnCrawlASN) (account, domain string) {
	if !strings.HasPrefix(scopeKey, "domain:") {
		account = scopeKey
	}
	if len(a.domains) == 1 {
		for d := range a.domains {
			domain = d
		}
	}
	return account, domain
}

func asnCrawlScopeLabel(scopeKey string) string {
	return strings.TrimPrefix(scopeKey, "domain:")
}

func asnCrawlDetails(asn uint, a *asnCrawlASN, scope *asnCrawlScope, cfg *config.Config, cidrs []string) string {
	maxTracked := cfg.Thresholds.HTTPASNCrawlMaxTrackedIPs
	if maxTracked <= 0 {
		maxTracked = config.DefaultHTTPASNCrawlMaxTrackedIPs
	}
	ipCount := fmt.Sprintf("%d", a.distinctIPs())
	if a.ipsCapped {
		ipCount = fmt.Sprintf(">=%d", maxTracked)
	}
	share := 0
	if scope.scopeExpensive > 0 {
		share = a.expensive * 100 / scope.scopeExpensive
	}
	var b strings.Builder
	fmt.Fprintf(&b, "ASN: AS%d (%s)\n", asn, a.org)
	fmt.Fprintf(&b, "Distinct source IPs: %s\n", ipCount)
	fmt.Fprintf(&b, "Expensive/total reqs: %d/%d (%d%% of scope expensive)\n", a.expensive, a.total, share)
	fmt.Fprintf(&b, "Amplified (layered-nav/search) reqs: %d\n", a.amplified)
	if len(a.samples) > 0 {
		fmt.Fprintf(&b, "Sample URIs: %s\n", strings.Join(a.samples, " | "))
	}
	if len(cidrs) > 0 {
		fmt.Fprintf(&b, "Suggested subnets: %s\n", strings.Join(cidrs, ", "))
	}
	return b.String()
}

// collapseASNCrawlCIDRs reduces an ASN's observed IPs to a sorted, capped set
// of /24 (IPv4) / /64 (IPv6) subnets. When a single /16 covers >=
// http_asn_crawl_16_pref_pct of the IPv4 IPs across >= 4 distinct /24s, that
// /16 replaces its member /24s if an automatic block may cover it. Remaining
// /24s and /64s are eligible when they avoid crawler ranges. Those no automatic
// block may cover for another reason fill only the slots the others leave.
// The result is sorted and capped to http_asn_crawl_max_prefix entries.
func collapseASNCrawlCIDRs(a *asnCrawlASN, cfg *config.Config) []string {
	if len(a.cidr24) == 0 {
		return nil
	}
	th := cfg.Thresholds
	pct16 := th.HTTPASNCrawl16PrefPct
	if pct16 <= 0 {
		pct16 = config.DefaultHTTPASNCrawl16PrefPct
	}

	// Count total IPv4 IPs and group /24s by their /16 parent.
	totalV4 := 0
	bySixteen := map[string][]string{} // "x.y.0.0/16" -> member /24 CIDRs
	for cidr, n := range a.cidr24 {
		if strings.HasSuffix(cidr, "/24") {
			totalV4 += n
			sl := strings.SplitN(cidr, ".", 4)
			s16 := sl[0] + "." + sl[1] + ".0.0/16"
			bySixteen[s16] = append(bySixteen[s16], cidr)
		}
	}

	dosNets, proxies := dosExemptNets(cfg), config.TrustedProxies(cfg)

	chosen := map[string]struct{}{}
	covered := map[string]struct{}{} // /24s replaced by their /16

	// Promote a /16 when >= 4 member /24s cover >= pct16% of all IPv4 IPs.
	for s16, members := range bySixteen {
		if len(members) < 4 {
			continue
		}
		count := 0
		for _, m := range members {
			count += a.cidr24[m]
		}
		if totalV4 > 0 && count*100 >= pct16*totalV4 && autoSubnetExemptReason(s16, dosNets, proxies) == "" {
			chosen[s16] = struct{}{}
			for _, m := range members {
				covered[m] = struct{}{}
			}
		}
	}

	// Keep observed siblings of exempt ranges eligible before applying the cap.
	// Admission still records its refusal of a range around a proxy or edge.
	var spared []string
	for cidr := range a.cidr24 {
		if _, done := covered[cidr]; done {
			continue
		}
		switch autoSubnetExemptReason(cidr, dosNets, proxies) {
		case "":
			chosen[cidr] = struct{}{}
		case "verified_bot_range":
		default:
			spared = append(spared, cidr)
		}
	}

	out := make([]string, 0, len(chosen))
	for c := range chosen {
		out = append(out, c)
	}
	sort.Strings(out)
	sort.Strings(spared)
	out = append(out, spared...)

	maxPrefix := th.HTTPASNCrawlMaxPrefix
	if maxPrefix <= 0 {
		maxPrefix = config.DefaultHTTPASNCrawlMaxPrefix
	}
	if len(out) > maxPrefix {
		out = out[:maxPrefix]
	}
	sort.Strings(out)
	return out
}

// dropFirewallAllowedCIDRs removes any candidate CIDR that contains an observed
// source IP already firewall-allowed (whitelisted). This
// only ever REMOVES subnets, so it is strictly more conservative and can never
// cause over-blocking. When no blocker is wired, or it does not implement
// allowChecker, all CIDRs are kept. Each allowed observed IP is tested against
// the (<=8) collapsed CIDRs only.
func dropFirewallAllowedCIDRs(cidrs []string, a *asnCrawlASN) []string {
	if len(cidrs) == 0 {
		return cidrs
	}
	ac, ok := getIPBlocker().(allowChecker)
	if !ok {
		return cidrs
	}
	drop := map[string]struct{}{}
	for ipStr := range a.ips {
		if !ac.IsAllowed(ipStr) {
			continue
		}
		parsed := net.ParseIP(ipStr)
		if parsed == nil {
			continue
		}
		for _, cidr := range cidrs {
			if _, dropped := drop[cidr]; dropped {
				continue
			}
			_, ipnet, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			if ipnet.Contains(parsed) {
				drop[cidr] = struct{}{}
			}
		}
	}
	if len(drop) == 0 {
		return cidrs
	}
	kept := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		if _, dropped := drop[cidr]; !dropped {
			kept = append(kept, cidr)
		}
	}
	return kept
}

// Preserve the vhost identities instead of promoting their inferred owner
// to an authenticated account. Admission verifies all domains together.
func asnCrawlClaims(observedDomains map[string]struct{}) []admission.Claim {
	var domains []string
	for domain := range observedDomains {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	var claims []admission.Claim
	for _, domain := range domains {
		claims = append(claims, admission.Claim{Kind: admission.ClaimDomain, Value: domain})
	}
	return claims
}
