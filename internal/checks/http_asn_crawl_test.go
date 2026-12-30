package checks

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/threatintel"
)

// configWithASNCrawlDefaults returns a config with all HTTPASNCrawl* thresholds
// at their defaults (min_ips=25, etc.).
func configWithASNCrawlDefaults(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.LoadBytes([]byte("thresholds: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// mustTime parses an RFC3339 timestamp and panics on error.
func mustTime(s string) time.Time {
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return ts
}

func TestObserveASNCrawlAggregates(t *testing.T) {
	prev := CurrentASNLookup
	_ = prev
	SetASNLookup(func(ip string) (uint, string) {
		switch {
		case strings.HasPrefix(ip, "203.0.113."):
			return 45102, "Alibaba"
		case strings.HasPrefix(ip, "198.51.100."):
			return 45102, "Alibaba"
		case strings.HasPrefix(ip, "192.0.2."):
			return 64500, "OtherNet"
		}
		return 0, ""
	})
	t.Cleanup(func() { SetASNLookup(nil) })

	cfg := configWithASNCrawlDefaults(t) // helper: Thresholds.HTTPASNCrawl* at defaults
	s := newDomlogStatsAt(mustTime("2026-06-24T12:30:00Z"))

	// 30 Alibaba IPs, each one expensive amplified request to acmeradio.
	for i := 1; i <= 30; i++ {
		rec := accessLogRecord{
			RemoteIP: fmt.Sprintf("203.0.113.%d", i), Method: "GET",
			URI: "/categorie/coliere/?filter_x=1&query_type_x=or", Status: 200,
			Time: mustTime("2026-06-24T12:29:00Z"), Domain: "acmeradio.example", Account: "acmeradio",
		}
		s.observeASNCrawl(normalizeHTTPClientIP(rec.RemoteIP), rec, cfg, scanRecord{}, true)
	}
	// One OtherNet expensive request to same account (denominator only).
	recOther := accessLogRecord{RemoteIP: "192.0.2.5", Method: "GET", URI: "/shop/?q=1", Status: 200,
		Time: mustTime("2026-06-24T12:29:00Z"), Domain: "acmeradio.example", Account: "acmeradio"}
	s.observeASNCrawl("192.0.2.5", recOther, cfg, scanRecord{}, true)

	sc := s.asnCrawl["acmeradio"]
	if sc == nil {
		t.Fatal("no scope accumulated for acmeradio")
	}
	a := sc.byASN[45102]
	if a == nil || a.distinctIPs() != 30 || a.expensive != 30 || a.amplified != 30 {
		t.Fatalf("Alibaba agg wrong: %+v", a)
	}
	if sc.scopeExpensive != 31 {
		t.Fatalf("scope expensive denominator = %d want 31", sc.scopeExpensive)
	}
}

func TestObserveASNCrawlReverseProxyDropped(t *testing.T) {
	SetASNLookup(func(ip string) (uint, string) { return 13335, "Cloudflare" })
	t.Cleanup(func() { SetASNLookup(nil) })
	cfg := configWithASNCrawlDefaults(t)
	s := newDomlogStatsAt(mustTime("2026-06-24T12:30:00Z"))
	for i := 1; i <= 40; i++ {
		rec := accessLogRecord{RemoteIP: fmt.Sprintf("203.0.113.%d", i), Method: "GET",
			URI: "/c/?filter_x=1", Status: 200, Time: mustTime("2026-06-24T12:29:00Z"),
			Domain: "acmeradio.example", Account: "acmeradio"}
		s.observeASNCrawl(normalizeHTTPClientIP(rec.RemoteIP), rec, cfg, scanRecord{}, true)
	}
	sc := s.asnCrawl["acmeradio"]
	if sc != nil && sc.byASN[13335] != nil {
		t.Fatal("reverse-proxy ASN 13335 must not be accumulated")
	}
	if sc != nil && sc.scopeExpensive != 0 {
		t.Fatalf("reverse-proxy expensive must be excluded from denominator, got %d", sc.scopeExpensive)
	}
}

func TestHTTPASNCrawlExpensive(t *testing.T) {
	cases := []struct {
		name string
		rec  accessLogRecord
		want bool
	}{
		{"dynamic GET with query", accessLogRecord{Method: "GET", URI: "/categorie/coliere/?filter_x=1"}, true},
		{"dynamic HEAD with query", accessLogRecord{Method: "HEAD", URI: "/shop/?orderby=price"}, true},
		{"no query string", accessLogRecord{Method: "GET", URI: "/categorie/coliere/"}, false},
		{"POST excluded", accessLogRecord{Method: "POST", URI: "/cart/?add=1"}, false},
		{"static jpg with query", accessLogRecord{Method: "GET", URI: "/img/a.jpg?v=2"}, false},
		{"static CSS uppercase ext with query", accessLogRecord{Method: "GET", URI: "/a.CSS?v=2"}, false},
		{"dot only in query, no ext", accessLogRecord{Method: "GET", URI: "/path?file=a.css"}, true},
		{"woff2 font with query", accessLogRecord{Method: "GET", URI: "/f.woff2?d=1"}, false},
		{"query-led target served at root", accessLogRecord{Method: "GET", URI: "?s=ring"}, true},
		{"absolute form with asset-like host", accessLogRecord{Method: "GET", URI: "http://example.css?s=ring"}, true},
		{"absolute form static path", accessLogRecord{Method: "GET", URI: "https://example.com/a.js?v=1"}, false},
		{"unsupported scheme", accessLogRecord{Method: "GET", URI: "ftp://example.com/?s=ring"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := httpASNCrawlExpensive(c.rec); got != c.want {
				t.Fatalf("httpASNCrawlExpensive(%q %q)=%v want %v", c.rec.Method, c.rec.URI, got, c.want)
			}
		})
	}
}

func TestHTTPASNCrawlAmplified(t *testing.T) {
	cases := []struct {
		uri  string
		want bool
	}{
		{"/c/?filter_color=red", true},
		{"/c/?query_type_x=or", true},
		{"/shop/?orderby=price", true},
		{"/?s=ring", true},
		{"/?add-to-cart=42", true},
		{"/c/?paged=3", true},
		{"/c/?product-page=2", true},
		{"/c/?color=red", false},               // value not key
		{"/c/?ORDERBY=price", true},            // case-insensitive key
		{"/c/?x=orderby", false},               // orderby only as value
		{"/c/", false},                         // no query
		{"/c/?%zz", false},                     // malformed query, no match
		{"/c/?filter_color=red&bad=%zz", true}, // malformed value cannot hide a valid key
	}
	for _, c := range cases {
		t.Run(c.uri, func(t *testing.T) {
			if got := httpASNCrawlAmplified(c.uri); got != c.want {
				t.Fatalf("httpASNCrawlAmplified(%q)=%v want %v", c.uri, got, c.want)
			}
		})
	}
}

// asnCrawlStatsWith builds a *domlogStats with one scope/ASN pre-populated
// for emitASNCrawl unit tests. IPs are synthesised from RFC 5737/3849 ranges.
func asnCrawlStatsWith(t *testing.T, cfg *config.Config, account string, asn uint, org string,
	distinctIPs, expensive, amplified, scopeExpensive int) *domlogStats {
	t.Helper()
	s := newDomlogStatsAt(mustTime("2026-06-24T12:30:00Z"))
	a := &asnCrawlASN{
		org:       org,
		expensive: expensive,
		total:     expensive,
		amplified: amplified,
		domains:   map[string]struct{}{},
		ips:       map[string]scanRecord{},
		cidr24:    map[string]int{},
	}
	// Populate distinct IPs from RFC 5737 ranges (203.0.113.x and 198.51.100.x).
	for i := 0; i < distinctIPs; i++ {
		var ip string
		if i < 256 {
			ip = fmt.Sprintf("203.0.113.%d", i%256)
		} else {
			ip = fmt.Sprintf("198.51.100.%d", (i-256)%256)
		}
		a.ips[ip] = scanRecord{}
		if g := asnCrawlGroupCIDR(ip); g != "" {
			a.cidr24[g]++
		}
	}
	s.asnCrawl = map[string]*asnCrawlScope{
		account: {
			byASN:          map[uint]*asnCrawlASN{asn: a},
			scopeExpensive: scopeExpensive,
		},
	}
	return s
}

func TestEmitASNCrawlStage1Fires(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)
	s := asnCrawlStatsWith(t, cfg, "acmeradio", 45102, "Alibaba",
		/*distinctIPs*/ 30 /*expensive*/, 600 /*amplified*/, 600 /*scopeExpensive*/, 600)

	out := s.emitASNCrawl(cfg)
	if len(out) != 1 {
		t.Fatalf("want 1 finding, got %d", len(out))
	}
	f := out[0]
	if f.Check != "http_asn_crawl" || f.Severity != alert.High || f.TenantID != "acmeradio" || f.SourceIP != "" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}

func TestEmitASNCrawlStage1Gates(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)
	// Below min_ips (25): no finding.
	s1 := asnCrawlStatsWith(t, cfg, "acmeradio", 45102, "Alibaba", 10, 600, 600, 600)
	if len(s1.emitASNCrawl(cfg)) != 0 {
		t.Fatal("min_ips gate failed")
	}
	// Below share (ASN 600 of 2000 scope = 30% < 50%): no finding.
	s2 := asnCrawlStatsWith(t, cfg, "acmeradio", 45102, "Alibaba", 30, 600, 600, 2000)
	if len(s2.emitASNCrawl(cfg)) != 0 {
		t.Fatal("share gate failed")
	}
	// Allowlisted ASN: no finding.
	cfgAllow := configWithASNCrawlDefaults(t)
	cfgAllow.Thresholds.HTTPASNCrawlAllowlistASNs = []uint{45102}
	s3 := asnCrawlStatsWith(t, cfgAllow, "acmeradio", 45102, "Alibaba", 30, 600, 600, 600)
	if len(s3.emitASNCrawl(cfgAllow)) != 0 {
		t.Fatal("allowlist gate failed")
	}
}

func TestEmitASNCrawlSeverityWarningWhenLowAmp(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)
	// Meets min_expensive (250) but not high-volume (4x=1000) and amp 0%.
	s := asnCrawlStatsWith(t, cfg, "acmeradio", 45102, "Alibaba", 30, 300, 0, 300)
	out := s.emitASNCrawl(cfg)
	if len(out) != 1 || out[0].Severity != alert.Warning {
		t.Fatalf("want one Warning, got %+v", out)
	}
}

// ipsIn returns a slice of IP strings "prefix+i" for i in [lo, hi].
func ipsIn(prefix string, lo, hi int) []string {
	out := make([]string, 0, hi-lo+1)
	for i := lo; i <= hi; i++ {
		out = append(out, prefix+strconv.Itoa(i))
	}
	return out
}

// newAggWithIPs builds an *asnCrawlASN whose ips set and cidr24 map reflect
// the given IPs (via asnCrawlGroupCIDR).
func newAggWithIPs(t *testing.T, ips []string) *asnCrawlASN {
	t.Helper()
	a := &asnCrawlASN{
		ips:    map[string]scanRecord{},
		cidr24: map[string]int{},
	}
	for _, ip := range ips {
		a.ips[ip] = scanRecord{}
		if g := asnCrawlGroupCIDR(ip); g != "" {
			a.cidr24[g]++
		}
	}
	return a
}

// withPHPWorkers swaps phpWorkersByUserFn with a stub that returns worker slices
// of the given lengths and restores the original on cleanup.
func withPHPWorkers(t *testing.T, counts map[string]int) {
	t.Helper()
	orig := phpWorkersByUserFn
	phpWorkersByUserFn = func() map[string][]string {
		m := make(map[string][]string, len(counts))
		for user, n := range counts {
			m[user] = make([]string, n)
		}
		return m
	}
	t.Cleanup(func() { phpWorkersByUserFn = orig })
}

func TestEmitASNCrawlStage2Escalates(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)
	cfg.Performance.PHPProcessWarnPerUser = 40
	// account "acmeradio" saturated at 50 lsphp.
	withPHPWorkers(t, map[string]int{"acmeradio": 50})

	s := asnCrawlStatsWith(t, cfg, "acmeradio", 45102, "Alibaba", 30, 600, 600, 600)
	out := s.emitASNCrawl(cfg)
	if len(out) != 1 || out[0].Severity != alert.Critical || len(out[0].CIDRs) == 0 {
		t.Fatalf("want one Critical with CIDRs, got %+v", out)
	}
}

func TestEmitASNCrawlStage2NoEscalationWhenNotSaturated(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)
	cfg.Performance.PHPProcessWarnPerUser = 40
	withPHPWorkers(t, map[string]int{"acmeradio": 5})
	s := asnCrawlStatsWith(t, cfg, "acmeradio", 45102, "Alibaba", 30, 600, 600, 600)
	out := s.emitASNCrawl(cfg)
	if len(out) != 1 || out[0].Severity == alert.Critical {
		t.Fatalf("must stay High/Warning, got %+v", out)
	}
}

func TestEmitASNCrawlStage2NoEscalationWhenAccountless(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)
	withPHPWorkers(t, map[string]int{"acmeradio": 50})
	// domain-scoped (no account): cannot escalate.
	s := asnCrawlStatsWith(t, cfg, "domain:acmeradio.example", 45102, "Alibaba", 30, 600, 600, 600)
	out := s.emitASNCrawl(cfg)
	if len(out) != 1 || out[0].Severity == alert.Critical {
		t.Fatalf("accountless must not escalate, got %+v", out)
	}
}

func TestCollapseASNCrawlCIDRs(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)

	// Spread across two /24s, neither dominating a /16: expect two /24s.
	a := newAggWithIPs(t, append(ipsIn("203.0.113.", 1, 20), ipsIn("198.51.100.", 1, 20)...))
	got := collapseASNCrawlCIDRs(a, cfg)
	wantTwo := map[string]bool{"203.0.113.0/24": true, "198.51.100.0/24": true}
	if len(got) != 2 || !wantTwo[got[0]] || !wantTwo[got[1]] {
		t.Fatalf("two-/24 collapse = %v", got)
	}

	// All within one /16 across >=4 /24s, >=60%: expect the /16.
	var many []string
	for blk := 0; blk < 5; blk++ {
		many = append(many, ipsIn(fmt.Sprintf("203.0.%d.", blk), 1, 10)...)
	}
	a16 := newAggWithIPs(t, many)
	got16 := collapseASNCrawlCIDRs(a16, cfg)
	if len(got16) != 1 || got16[0] != "203.0.0.0/16" {
		t.Fatalf("/16 collapse = %v want [203.0.0.0/16]", got16)
	}

	// max_prefix cap.
	cfgCap := configWithASNCrawlDefaults(t)
	cfgCap.Thresholds.HTTPASNCrawlMaxPrefix = 1
	if got := collapseASNCrawlCIDRs(a, cfgCap); len(got) != 1 {
		t.Fatalf("max_prefix cap not applied: %v", got)
	}

	// A crawler inside the proposed /16 must not exempt its other observed /24s.
	_, bot, err := net.ParseCIDR("203.0.113.16/28")
	if err != nil {
		t.Fatal(err)
	}
	overlay := threatintel.FetchedRangesSnapshot()
	t.Cleanup(func() { threatintel.PublishFetchedRanges(overlay) })
	threatintel.PublishFetchedRanges(map[string][]*net.IPNet{"crawler": {bot}})
	want := slices.Sorted(maps.Keys(a16.cidr24))
	a16.cidr24["203.0.113.0/24"] = 1
	if got := collapseASNCrawlCIDRs(a16, cfg); !slices.Equal(got, want) {
		t.Fatalf("crawl targets with a mixed /16 = %v, want %v", got, want)
	}

	// A skipped /24 must not use up the prefix limit.
	a = newAggWithIPs(t, []string{"192.0.2.1", "198.51.100.1"})
	_, bot, err = net.ParseCIDR("192.0.2.16/28")
	if err != nil {
		t.Fatal(err)
	}
	threatintel.PublishFetchedRanges(map[string][]*net.IPNet{"crawler": {bot}})
	if got := collapseASNCrawlCIDRs(a, cfgCap); !slices.Equal(got, []string{"198.51.100.0/24"}) {
		t.Fatalf("capped crawl targets = %v", got)
	}
}

// TestScanFeedsASNCrawlOutsideFloodWindow drives records through scan() and
// asserts the detector's own 60-min window governs accumulation, not the
// 5-min flood window. Records 30 min old (inside asn window, outside flood)
// must accumulate; a 90-min-old record must not.
func TestScanFeedsASNCrawlOutsideFloodWindow(t *testing.T) {
	SetASNLookup(func(ip string) (uint, string) { return 45102, "Alibaba" })
	t.Cleanup(func() { SetASNLookup(nil) })
	cfg := configWithASNCrawlDefaults(t)
	scanTime := mustTime("2026-06-24T12:30:00Z")
	s := newDomlogStatsAt(scanTime)

	// 30 expensive records 30 min old: inside the 60-min asn window but
	// well outside the default 5-min flood window.
	inWindow := scanTime.Add(-30 * time.Minute)
	for i := 1; i <= 30; i++ {
		rec := accessLogRecord{
			RemoteIP: fmt.Sprintf("203.0.113.%d", i), Method: "GET",
			URI: "/categorie/coliere/?filter_x=1", Status: 200,
			Time: inWindow, Domain: "acmeradio.example", Account: "acmeradio",
		}
		s.scan(rec, cfg, nopBotClassifier{})
	}
	sc := s.asnCrawl["acmeradio"]
	if sc == nil || sc.byASN[45102] == nil {
		t.Fatal("scan() must accumulate asn-crawl records 30 min old (inside 60-min window)")
	}
	if got := sc.byASN[45102].expensive; got != 30 {
		t.Fatalf("expensive=%d want 30 (records inside asn window dropped by flood gate?)", got)
	}

	// A 90-min-old record is outside the 60-min window and must not accumulate.
	old := scanTime.Add(-90 * time.Minute)
	recOld := accessLogRecord{
		RemoteIP: "198.51.100.7", Method: "GET", URI: "/c/?filter_y=2", Status: 200,
		Time: old, Domain: "acmeradio.example", Account: "acmeradio",
	}
	s.scan(recOld, cfg, nopBotClassifier{})
	if got := s.asnCrawl["acmeradio"].byASN[45102].expensive; got != 30 {
		t.Fatalf("90-min-old record must not accumulate; expensive=%d want 30", got)
	}

	// A record more than one minute in the future is outside the rolling
	// window and must not accumulate.
	future := scanTime.Add(2 * time.Minute)
	recFuture := accessLogRecord{
		RemoteIP: "198.51.100.8", Method: "GET", URI: "/c/?filter_z=3", Status: 200,
		Time: future, Domain: "acmeradio.example", Account: "acmeradio",
	}
	s.scan(recFuture, cfg, nopBotClassifier{})
	if got := s.asnCrawl["acmeradio"].byASN[45102].expensive; got != 30 {
		t.Fatalf("future record must not accumulate; expensive=%d want 30", got)
	}
}

// TestObserveASNCrawlSkipsEmptyDomain asserts central-log records (empty
// Domain) feed no scope or accumulation.
func TestObserveASNCrawlSkipsEmptyDomain(t *testing.T) {
	SetASNLookup(func(ip string) (uint, string) { return 45102, "Alibaba" })
	t.Cleanup(func() { SetASNLookup(nil) })
	cfg := configWithASNCrawlDefaults(t)
	s := newDomlogStatsAt(mustTime("2026-06-24T12:30:00Z"))
	rec := accessLogRecord{
		RemoteIP: "203.0.113.9", Method: "GET", URI: "/c/?filter_x=1", Status: 200,
		Time: mustTime("2026-06-24T12:29:00Z"), Domain: "", Account: "",
	}
	s.observeASNCrawl("203.0.113.9", rec, cfg, scanRecord{}, true)
	if len(s.asnCrawl) != 0 {
		t.Fatalf("empty-Domain record must not create any scope, got %v", s.asnCrawl)
	}
}

// allowFake implements both IPBlocker and allowChecker so emitASNCrawl can
// drop candidate CIDRs containing a firewall-allowed observed IP. It is a
// SEPARATE type from recordingIPBlocker so existing autoblock tests, which
// rely on recordingIPBlocker NOT implementing allowChecker, are unaffected.
type allowFake struct {
	allowed map[string]bool
}

func (f *allowFake) BlockIP(string, string, time.Duration) error { return nil }
func (f *allowFake) UnblockIP(string) error                      { return nil }
func (f *allowFake) IsBlocked(string) bool                       { return false }
func (f *allowFake) IsAllowed(ip string) bool                    { return f.allowed[ip] }

// TestEmitASNCrawlDropsFirewallAllowedCIDR asserts a candidate /24 containing a
// firewall-allowed observed IP is removed from the emitted finding's CIDRs,
// while a clean /24 remains.
func TestEmitASNCrawlDropsFirewallAllowedCIDR(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)
	s := newDomlogStatsAt(mustTime("2026-06-24T12:30:00Z"))
	a := &asnCrawlASN{
		org:       "Alibaba",
		expensive: 600,
		total:     600,
		amplified: 600,
		domains:   map[string]struct{}{"acmeradio.example": {}},
		ips:       map[string]scanRecord{},
		cidr24:    map[string]int{},
	}
	// 20 IPs in 203.0.113.0/24 (allowed) and 20 in 198.51.100.0/24 (clean).
	for i := 1; i <= 20; i++ {
		for _, ip := range []string{fmt.Sprintf("203.0.113.%d", i), fmt.Sprintf("198.51.100.%d", i)} {
			a.ips[ip] = scanRecord{}
			if g := asnCrawlGroupCIDR(ip); g != "" {
				a.cidr24[g]++
			}
		}
	}
	s.asnCrawl = map[string]*asnCrawlScope{
		"acmeradio": {byASN: map[uint]*asnCrawlASN{45102: a}, scopeExpensive: 600},
	}

	prev := getIPBlocker()
	SetIPBlocker(&allowFake{allowed: map[string]bool{"203.0.113.5": true}})
	t.Cleanup(func() { SetIPBlocker(prev) })

	out := s.emitASNCrawl(cfg)
	if len(out) != 1 {
		t.Fatalf("want 1 finding, got %d", len(out))
	}
	for _, c := range out[0].CIDRs {
		if c == "203.0.113.0/24" {
			t.Fatalf("firewall-allowed /24 must be dropped, got CIDRs %v", out[0].CIDRs)
		}
	}
	found := false
	for _, c := range out[0].CIDRs {
		if c == "198.51.100.0/24" {
			found = true
		}
	}
	if !found {
		t.Fatalf("clean /24 must remain, got CIDRs %v", out[0].CIDRs)
	}
	// Details "Suggested subnets" must reflect the filtered list too.
	if strings.Contains(out[0].Details, "203.0.113.0/24") {
		t.Fatalf("Details must not list the dropped /24: %q", out[0].Details)
	}
}

// TestEmitASNCrawlStage2UsesSaturationConfig asserts the primary
// http_asn_crawl_saturation threshold (not only the PHPProcessWarnPerUser
// fallback) drives Stage-2 escalation.
func TestEmitASNCrawlStage2UsesSaturationConfig(t *testing.T) {
	cfg := configWithASNCrawlDefaults(t)
	cfg.Thresholds.HTTPASNCrawlSaturation = 50
	cfg.Performance.PHPProcessWarnPerUser = 999 // would block escalation if used
	withPHPWorkers(t, map[string]int{"acmeradio": 50})
	s := asnCrawlStatsWith(t, cfg, "acmeradio", 45102, "Alibaba", 30, 600, 600, 600)
	out := s.emitASNCrawl(cfg)
	if len(out) != 1 || out[0].Severity != alert.Critical {
		t.Fatalf("saturation config must drive Critical escalation, got %+v", out)
	}
}

// The ASN crawl counts the clients the domlog scan resolves: never a trusted
// proxy whose chain names nobody, never client text left of the client.
func TestDomlogASNCrawlCountsOnlyResolvedClients(t *testing.T) {
	SetASNLookup(func(ip string) (uint, string) {
		switch {
		case strings.HasPrefix(ip, "203.0.113."):
			return 64512, "ClientNet"
		case strings.HasPrefix(ip, "192.0.2."):
			return 64513, "ProxyNet"
		case strings.HasPrefix(ip, "198.51.100."):
			return 64514, "TextNet"
		}
		return 0, ""
	})
	t.Cleanup(func() { SetASNLookup(nil) })
	cfg := configWithASNCrawlDefaults(t)
	cfg.WebServer.TrustedProxies = []string{"192.0.2.0/24"}
	s := newDomlogStatsAt(mustTime("2026-06-24T12:30:00Z"))
	for _, xff := range []string{"", "not-an-address", "192.0.2.11", "198.51.100.9, 203.0.113.9"} {
		s.scan(accessLogRecord{RemoteIP: "192.0.2.10", XFF: xff, Method: "GET", URI: "/categorie/coliere/?filter_x=1&query_type_x=or",
			Status: 200, Time: mustTime("2026-06-24T12:29:00Z"), Domain: "acmeradio.example", Account: "acmeradio"}, cfg, nopBotClassifier{})
	}
	sc := s.asnCrawl["acmeradio"]
	if sc == nil || sc.byASN[64512] == nil || sc.byASN[64512].distinctIPs() != 1 {
		t.Fatalf("the resolved client did not contribute: %+v", sc)
	}
	if sc.byASN[64513] != nil || sc.byASN[64514] != nil || sc.scopeExpensive != 1 {
		t.Fatalf("a proxy or client text contributed: proxy %+v text %+v expensive %d", sc.byASN[64513], sc.byASN[64514], sc.scopeExpensive)
	}
}

// normalizeHTTPClientIP reduces a logged peer spelling to a bare address,
// or "" for one the detectors never count.
func normalizeHTTPClientIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	ip := net.ParseIP(raw)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// A crawl finding carries, for each address inside its subnets, the newest
// domlog line that named it, read as the HTTP peer or, when a trusted proxy
// forwarded all of its lines, as a trusted chain. A direct address mints
// and a forwarded one is refused as unreachable. The aggregate finding
// itself stays unstamped.
func TestASNCrawlFindingCarriesConstituents(t *testing.T) {
	SetASNLookup(func(ip string) (uint, string) {
		if strings.HasPrefix(ip, "203.0.113.") || strings.HasPrefix(ip, "198.51.100.") {
			return 64500, "DocNet"
		}
		return 0, ""
	})
	t.Cleanup(func() { SetASNLookup(nil) })
	cfg := configWithASNCrawlDefaults(t)
	cfg.Thresholds.HTTPASNCrawlMinIPs, cfg.Thresholds.HTTPASNCrawlMinExpensive = 3, 3
	cfg.WebServer.TrustedProxies = []string{domlogProxy}
	line := func(ip string, second int) string {
		return domlogTestLine(ip, second, "GET", "/shop/?filter_color=red", 200, "Mozilla/5.0")
	}
	lines := []string{line("203.0.113.1", 0), line("203.0.113.2", 1), forwardedVia(line("203.0.113.3", 2), "203.0.113.3"),
		line("198.51.100.4", 3), line("203.0.113.1", 4)}
	path, findings := scanDomlogFile(t, cfg, nopBotClassifier{}, lines)
	crawl := oneScanFinding(t, findings, "http_asn_crawl")
	if crawl.Observation != (alert.Observation{}) || crawl.SourceIP != "" {
		t.Fatalf("aggregate crawl stamped %q %+v", crawl.SourceIP, crawl.Observation)
	}
	if !slices.Equal(crawl.CIDRs, []string{"198.51.100.0/24", "203.0.113.0/24"}) {
		t.Fatalf("subnets %v", crawl.CIDRs)
	}
	want := map[string]struct {
		line int
		kind admission.Attribution
	}{
		"203.0.113.1": {4, admission.AttributionHTTPPeer}, "203.0.113.2": {1, admission.AttributionHTTPPeer},
		"203.0.113.3": {2, admission.AttributionTrustedHTTPChain}, "198.51.100.4": {3, admission.AttributionHTTPPeer},
	}
	if len(crawl.SprayConstituents) != len(want) {
		t.Fatalf("constituents %+v, want one per address", crawl.SprayConstituents)
	}
	for _, c := range crawl.SprayConstituents {
		w, ok := want[c.Address]
		if !ok || c.Attribution != w.kind || !c.LastSeen.Equal(domlogTestTime(w.line)) {
			t.Fatalf("constituent %+v, want line %d read as %s", c, w.line, w.kind)
		}
		root := alert.Finding{Check: crawl.Check, Severity: crawl.Severity, SourceIP: c.Address, Observation: c.Observation, Attribution: c.Attribution}
		wantScanObservation(t, root, checkpolicy.ProducerDomlogScan, lineRef(t, path, lines, w.line), domlogTestTime(w.line))
		if w.kind == admission.AttributionHTTPPeer {
			wantPeerMints(t, root)
		} else {
			wantChainRefused(t, root)
		}
	}
}

// Each subnet carries and mints only the newest addresses, plus the newest
// direct address, forwarded address and known edge if older. A direct
// address without a kept line supplies no evidence.
func TestASNCrawlConstituentsBoundPerCIDR(t *testing.T) {
	withKnownProxyPrefixes(t, "198.51.100.200/31")
	SetASNLookup(func(string) (uint, string) { return 64500, "DocNet" })
	t.Cleanup(func() { SetASNLookup(nil) })
	cfg := configWithASNCrawlDefaults(t)
	cfg.Thresholds.HTTPASNCrawlMinIPs, cfg.Thresholds.HTTPASNCrawlMinExpensive = 1, 1
	cfg.Thresholds.HTTPASNCrawlSaturation = 1
	withPHPWorkers(t, map[string]int{"shop": 1})
	scan := mustTime("2026-11-09T12:30:00Z")
	s := newDomlogStatsAt(scan)
	seen := func(ip string, ago int, direct, kept bool) {
		rec := accessLogRecord{RemoteIP: ip, Method: "GET", URI: "/shop/?filter_x=1", Status: 200,
			Time: scan.Add(-time.Duration(ago) * time.Second), Domain: "shop.example", Account: "shop"}
		var r scanRecord
		if kept {
			r = scanRecord{stream: "domlog", cursor: "c-" + ip, offset: int64(ago), at: rec.Time}
			if direct {
				r.kind = admission.AttributionHTTPPeer
			}
		}
		s.observeASNCrawl(ip, rec, cfg, r, direct)
	}
	const bound = 4 * admission.MaxRoots
	var wantFirst []string
	for i := 1; i <= bound+5; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		seen(ip, 100-i, true, true)
		if i > 5 {
			wantFirst = append(wantFirst, ip)
		}
	}
	seen("198.51.100.100", 200, false, true)
	seen("198.51.100.101", 300, false, true)
	seen("198.51.100.200", 400, true, true)
	seen("198.51.100.201", 500, true, true)
	seen("198.51.100.150", 10, true, false)
	seen("192.0.2.50", 10, true, false)
	seen("203.0.113.1", 20, true, true)
	seen("203.0.113.2", 30, true, true)
	wantFirst = append(wantFirst, "198.51.100.5", "198.51.100.100", "198.51.100.200")
	out := s.emitASNCrawl(cfg)
	if len(out) != 1 {
		t.Fatalf("findings %+v, want one crawl", out)
	}
	if got, want := len(out[0].SprayConstituents), bound+3+2; got != want {
		t.Fatalf("scan kept %d addresses, want %d: the newest of each subnet and its veto picks", got, want)
	}
	a, minted := withCrawlAdmission(t)
	a.executes = true
	withBlocker(t)
	withChallengeList(t, nil)
	AutoBlockIPs(liveAutoBlockConfig(t), out)
	got := map[string][]string{}
	for _, c := range *minted {
		if c.SourceIP == "" {
			continue // the range with no observation answers as an aggregate
		}
		subnet := asnCrawlGroupCIDR(c.SourceIP)
		got[subnet] = append(got[subnet], c.SourceIP)
		wantKind := admission.AttributionHTTPPeer
		if c.SourceIP == "198.51.100.100" {
			wantKind = admission.AttributionTrustedHTTPChain
		}
		if c.Attribution != wantKind || c.Observation.Cursor != "c-"+c.SourceIP || c.Observation.Producer != string(checkpolicy.ProducerDomlogScan) {
			t.Fatalf("constituent %+v, want its own line read as %s", c, wantKind)
		}
	}
	for _, addrs := range got {
		slices.Sort(addrs)
	}
	slices.Sort(wantFirst)
	want := map[string][]string{"198.51.100.0/24": wantFirst, "203.0.113.0/24": {"203.0.113.1", "203.0.113.2"}}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("constituents by subnet %v, want %v", got, want)
	}
	if n := len(got["198.51.100.0/24"]); n != bound+3 {
		t.Fatalf("subnet carries %d addresses to mint, want %d", n, bound+3)
	}
}

// Only a client no line named as its own peer is behind a trusted proxy.
// An address that also crawled directly refuses without protecting its
// subnet, or one forwarded request would shield a direct crawl. A
// forwarded-only client does not protect a subnet whose direct crawlers
// supply evidence either.
func TestASNCrawlMixedAddressDoesNotVeto(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(fmt.Sprint("mixed=", mixed), func(t *testing.T) {
			SetASNLookup(func(string) (uint, string) { return 64500, "DocNet" })
			t.Cleanup(func() { SetASNLookup(nil) })
			cfg := configWithASNCrawlDefaults(t)
			cfg.Thresholds.HTTPASNCrawlMinIPs, cfg.Thresholds.HTTPASNCrawlMinExpensive = 3, 3
			cfg.WebServer.TrustedProxies = []string{domlogProxy}
			line := func(ip string, second int) string {
				return domlogTestLine(ip, second, "GET", "/shop/?filter_color=red", 200, "Mozilla/5.0")
			}
			lines := []string{line("203.0.113.1", 0), line("203.0.113.2", 1), forwardedVia(line("203.0.113.3", 3), "203.0.113.3")}
			if mixed {
				lines = append(lines, line("203.0.113.3", 2))
			}
			_, findings := scanDomlogFile(t, cfg, nopBotClassifier{}, lines)
			crawl := oneScanFinding(t, findings, "http_asn_crawl")
			f := crawlFinding(crawl.CIDRs)
			f.SprayConstituents = crawl.SprayConstituents
			a, _ := withCrawlAdmission(t)
			b := withBlocker(t)
			withChallengeList(t, nil)
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
			if !slices.Equal(b.blockedSubnet, []string{"203.0.113.0/24"}) {
				t.Fatalf("legacy subnets %v; direct crawlers with evidence must leave the subnet to legacy", b.blockedSubnet)
			}
			if !slices.Equal(a.refusedVia, []admission.Entry{admission.EntryASNCrawl}) {
				t.Fatalf("refusals through %v, want the forwarded address refused once", a.refusedVia)
			}
		})
	}
}

// Crawlers that also sent requests through the trusted proxy supply no
// evidence, but they still connected directly, so a client seen only
// through the proxy cannot shield their subnet.
func TestASNCrawlMixedCrawlersExposeForwardedSibling(t *testing.T) {
	SetASNLookup(func(string) (uint, string) { return 64500, "DocNet" })
	t.Cleanup(func() { SetASNLookup(nil) })
	cfg := configWithASNCrawlDefaults(t)
	cfg.Thresholds.HTTPASNCrawlMinIPs, cfg.Thresholds.HTTPASNCrawlMinExpensive = 3, 3
	cfg.WebServer.TrustedProxies = []string{domlogProxy}
	line := func(ip string, second int) string {
		return domlogTestLine(ip, second, "GET", "/shop/?filter_color=red", 200, "Mozilla/5.0")
	}
	lines := []string{line("203.0.113.1", 0), line("203.0.113.2", 1)}
	for i, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		lines = append(lines, forwardedVia(line(ip, 2+i), ip))
	}
	_, findings := scanDomlogFile(t, cfg, nopBotClassifier{}, lines)
	crawl := oneScanFinding(t, findings, "http_asn_crawl")
	f := crawlFinding(crawl.CIDRs)
	f.SprayConstituents = crawl.SprayConstituents
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if !slices.Equal(b.blockedSubnet, []string{"203.0.113.0/24"}) || len(a.responses()) != 0 || len(a.refusedVia) != 3 {
		t.Fatalf("legacy %v, roots %d, refusals %v; want the subnet left to legacy", b.blockedSubnet, len(a.responses()), a.refusedVia)
	}
}

// A crawl finding is kept with the pending findings, so each subnet carries
// only its newest addresses and, beyond them, the newest address of each
// kind that vetoes the subnet: a client only a trusted proxy forwarded, a
// known edge, and a client the peer log already shows behind a proxy. It
// also carries the newest older direct visit, preferring a mixed address
// over one the peer log has yet to verify.
func TestASNCrawlFindingBoundsConstituents(t *testing.T) {
	const tracked, bound = 180, 4 * admission.MaxRoots
	for _, tc := range []struct {
		name        string
		veto, mixed bool
		// set makes each of the two oldest addresses one of a kind.
		set func(t *testing.T, s *domlogStats, asn *asnCrawlASN, ips ...string)
	}{
		{"none", false, false, func(*testing.T, *domlogStats, *asnCrawlASN, ...string) {}},
		{"forwarded", true, false, func(_ *testing.T, s *domlogStats, _ *asnCrawlASN, ips ...string) {
			for _, ip := range ips {
				s.markForwarded(asnCrawlForwardKey("shop"), ip, false)
			}
		}},
		{"mixed", false, true, func(_ *testing.T, s *domlogStats, _ *asnCrawlASN, ips ...string) {
			s.seenDirect = map[string]bool{}
			for _, ip := range ips {
				s.markForwarded(asnCrawlForwardKey("shop"), ip, false)
				s.seenDirect[ip] = true
			}
		}},
		{"edge", true, false, func(t *testing.T, _ *domlogStats, _ *asnCrawlASN, ips ...string) {
			withKnownProxyPrefixes(t, ips[0]+"/32", ips[1]+"/32")
		}},
		{"peer log", true, false, func(_ *testing.T, _ *domlogStats, asn *asnCrawlASN, ips ...string) {
			for _, ip := range ips {
				webPeers.observe(asn.ips[ip].at, netip.MustParseAddr(ip), PeerProxied)
			}
		}},
		{"mixed peer log", false, true, func(_ *testing.T, _ *domlogStats, asn *asnCrawlASN, ips ...string) {
			for _, ip := range ips {
				webPeers.observe(asn.ips[ip].at, netip.MustParseAddr(ip), PeerProxied)
				webPeers.observe(asn.ips[ip].at.Add(-10*time.Minute), netip.MustParseAddr(ip), PeerDirect)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(ResetWebPeersForTest())
			withHTTPRewrite(t, activeRewrite)
			f := crawlFinding([]string{"198.51.100.0/24", "203.0.113.0/24"})
			s := newDomlogStatsAt(f.Timestamp)
			asn := &asnCrawlASN{ips: map[string]scanRecord{}}
			var newest []string
			for i := 1; i <= tracked; i++ {
				ip := fmt.Sprintf("198.51.100.%d", i)
				asn.ips[ip] = scanRecord{stream: "domlog", cursor: "crawl-" + ip, at: f.Timestamp.Add(time.Duration(i-tracked-10) * time.Second), kind: admission.AttributionHTTPPeer}
				if i > tracked-bound {
					newest = append(newest, ip)
				}
			}
			// Of the two oldest addresses, of one kind, only the newer
			// one is kept.
			tc.set(t, s, asn, "198.51.100.2", "198.51.100.1")
			asn.ips["203.0.113.1"] = scanRecord{stream: "domlog", cursor: "crawl-203.0.113.1", at: f.Timestamp, kind: admission.AttributionHTTPPeer}
			f.SprayConstituents = s.asnCrawlConstituents("shop", asn, f.CIDRs, liveAutoBlockConfig(t))
			direct := fmt.Sprintf("198.51.100.%d", tracked-bound)
			if tc.mixed {
				direct = "198.51.100.2"
			}
			want := append(slices.Clone(newest), "203.0.113.1", direct)
			if tc.veto {
				want = append(want, "198.51.100.2")
			}
			var got []string
			for _, c := range f.SprayConstituents {
				got = append(got, c.Address)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("finding carries %d addresses %v, want %d %v", len(got), got, len(want), want)
			}
			_, _ = withCrawlAdmission(t)
			b := withBlocker(t)
			withChallengeList(t, nil)
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
			wantLegacy := f.CIDRs
			if tc.veto {
				wantLegacy = f.CIDRs[1:]
			}
			if !slices.Equal(b.blockedSubnet, wantLegacy) {
				t.Fatalf("legacy subnets %v, want %v", b.blockedSubnet, wantLegacy)
			}
		})
	}
}
