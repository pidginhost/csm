// HTTP abuse detection.
//
// This file holds the access-log line parser, the per-scan aggregator
// struct (domlogStats), the UA classifier, the bot-classifier interface,
// and the static allowlist classifier that consults embedded bot IP ranges.
package checks

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/clientaddr"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/threatintel"
)

// accessLogRecord is the parsed shape of one access-log line. Combined
// Log Format plus the cPanel final-vhost extension:
//
//	IP - - [time] "METHOD URI PROTO" status bytes "referer" "ua" "vhost"
//
// The parser tolerates either the 9-field plain CLF or the 10-field
// cPanel variant. Bad lines return ok=false; callers must skip them.
type accessLogRecord struct {
	RemoteIP string
	Time     time.Time
	Method   string
	URI      string
	// fullURI preserves long request targets during the scheduled domlog scan.
	fullURI    string
	commentLog commentLogKind
	Status     int
	UserAgent  string
	XFF        string // optional; only trusted when RemoteIP is a trusted proxy
	// XFFPartial reports that the log kept only the right end of XFF.
	XFFPartial bool
	Domain     string // vhost the line came from (per-domain domlog); empty for the central log
	Account    string // cPanel account owning Domain; empty when unknown/non-cPanel
	// Central is set only for a recognized central access log on cPanel.
	Central bool
	// writer names who, other than the server, can write the log at path and
	// so may have invented the line; empty for the server's own logs.
	writer, path string
	// proxyPath is classified before the URI is truncated for aggregation.
	proxyPath bool
	// ref is the log record the line was read from; zero when the caller
	// read no file.
	ref syslogRecord
}

// target is the request target as logged, not cut to the display limit.
func (rec accessLogRecord) target() string {
	if rec.fullURI != "" {
		return rec.fullURI
	}
	return rec.URI
}

// uaKind is the User-Agent classification produced by classifyUA and
// consumed by domlogStats.scan and the http_ua_spoof emit logic.
type uaKind int

const (
	uaKindBrowser uaKind = iota
	uaKindClaimedBot
	uaKindClaimedBotNegative
	// uaKindClaimedBotPending is a claimed-bot UA whose rDNS verification has
	// not resolved yet (cache miss, async job in flight). It is neither trusted
	// (would have returned early via IsVerifiedBot) nor a confirmed spoof. Such
	// an IP's flood/scanner abuse is routed to the reversible
	// http_claimed_bot_unverified check instead of a hard block, so a real
	// crawler is not blocked during the verification window.
	uaKindClaimedBotPending
	uaKindKnownScanner
	uaKindScriptingLang
	uaKindHeadless
	uaKindEmpty
)

// botClassifier decides whether the source IP is a known verified bot
// the detector should NOT count or flag. Returns true to skip. The
// real implementation lives in internal/threatintel; tests use the
// nopBotClassifier below.
type botClassifier interface {
	IsVerifiedBot(ip string, ua string) bool
}

type confirmedNegativeBotClassifier interface {
	ConfirmedNegative(ip, ua string) bool
}

type pendingBotVerificationClassifier interface {
	VerificationPending(ip, ua string) bool
}

type nopBotClassifier struct{}

func (nopBotClassifier) IsVerifiedBot(string, string) bool { return false }

// httpSample is one representative request kept per IP for forensic
// display in the finding Details field. First-seen wins; subsequent
// requests increment counters only.
type httpSample struct {
	Method string
	URI    string
	UA     string
}

// domlogStats is the per-scan aggregator. One instance per CheckWPBruteForce
// invocation. Every counter is map[ip] -> int so emit can produce findings
// per source IP without a second pass.
type domlogStats struct {
	// Requests that claim loopback through a proxy, or stand in a log an
	// account can write, can raise alerts, but cannot identify a client for
	// enforcement or distributed counts.
	unverified *domlogStats
	// accountLogs holds the counters of each log an account can write.
	accountLogs map[string]*accountLog
	// accountLog marks the counters of one such log. A crawl it shows names
	// no subnet and is not held responsible for the load of an account.
	accountLog bool
	wpLogin    map[string]int
	xmlrpc     map[string]int
	userEnum   map[string]int
	// userEnumIDs holds, per address, the users it looked up by site and id.
	userEnumIDs map[string]map[string]struct{}
	httpReqs    map[string]int
	uaCat       map[string]map[uaKind]int
	samples     map[string]httpSample
	// commentPosts counts in-window WordPress comment and review posts per IP.
	commentPosts  map[string]int
	commentSites  map[string]map[string]struct{}
	commentCopies commentLogCopies
	// siteCopies matches the two records Plesk can log for one HTTPS request,
	// per site, among those that fall inside the windows counted here.
	siteCopies map[string]map[siteRequest]int
	// Keep the request digests needed to match copies across log owners.
	wpRequests map[string]map[string][]commentPost
	sharedTLS  map[string]*tlsOverlap
	// domains tracks the set of distinct vhosts each IP touched, so the
	// per-IP aggregate findings can report cross-site spread (one IP
	// scanning many vhosts on a shared host). Empty-domain records (the
	// central access log) do not contribute.
	domains map[string]map[string]struct{}
	// abuseDomains tracks the in-window vhosts where each source made the
	// request shape for a specific HTTP-abuse finding. The distributed
	// rollup uses this instead of all in-window touches so an IP that was
	// abusive elsewhere cannot make a normal hit count against a vhost.
	abuseDomains map[string]map[string]map[string]struct{}
	// scannerErr counts in-window non-asset requests per IP whose status
	// matched the configured probe-error set. scannerReqs is the matching
	// denominator, so the two counters must be gated by the same window
	// check and the same display-asset exclusion.
	scannerErr map[string]int
	// scannerReqs is the per-IP scanner-profile denominator: in-window
	// requests excluding static display assets (see isDisplayAssetProbe),
	// so broken images, styles, scripts, and fonts neither dilute the
	// error rate nor pad the volume gate. Separate from httpReqs so the
	// flood detector's denominator is unchanged.
	scannerReqs map[string]int
	// scannerPaths is the distinct error-status path set per IP, query
	// strings stripped, capped at httpScannerMaxTrackedPaths to bound
	// memory under a flood of unique probe URLs.
	scannerPaths map[string]map[string]struct{}
	// scannerSamples keeps the first error-status request per IP for the
	// finding Details field; the generic samples map can hold a 200 hit.
	scannerSamples map[string]httpSample
	// scannerDomainReqs and friends track the scanner profile per vhost so
	// the distributed rollup only attributes a source to domains where the
	// scanner shape actually crossed the detector gates. scannerDomainReqs is
	// flat-keyed by ip+"\x00"+domain so a busy host's tens of thousands of
	// one-off client IPs do not each allocate a nested map that the gates only
	// read for the few IPs with errors.
	scannerDomainReqs map[string]int
	scannerDomainErr  map[string]map[string]int
	scanTime          time.Time
	now               func() time.Time

	// asnCrawl accumulates per-(scope, ASN) crawl fingerprints. Populated by
	// observeASNCrawl from scan(); read by emitASNCrawl. Lazily allocated.
	asnCrawl map[string]*asnCrawlScope

	// newest is each address's newest record that counted toward a finding,
	// by finding check (or User-Agent kind), so the finding names it.
	newest map[string]map[string]scanRecord
	// forwarded marks, by the same key, the addresses a forwarded header
	// supplied for any counted record: such a count is not the HTTP peer's
	// and reads as a trusted chain.
	forwarded map[string]map[string]bool
	// seenDirect marks the addresses any record named as its own connecting
	// peer, whatever it counted toward: such an address is a packet source.
	seenDirect map[string]bool

	// callers collects requests for flagged files; nil when none is flagged.
	callers *webshellCallers

	// trusted is the trust list scan resolves clients against, parsed from
	// cfg once per scan like the thresholds below.
	trusted    clientaddr.Trusted
	trustedSet bool

	// Scanner thresholds are derived from cfg once per scan -- cfg is stable
	// across a single domlogStats lifetime -- instead of on every parsed record.
	scannerThreshComputed bool
	scannerMinReq         int
	scannerPct            int
	scannerMinPaths       int
	scannerEnabled        bool
	// passes holds when each address last passed a challenge, read once per
	// scan.
	passes     map[string]time.Time
	passesSet  bool
	passCutoff time.Time

	// previous is the live scan before this one; zero when none is known.
	previous scannerScan
	// Scanner-only counters by distance from the current window. Slot zero
	// isolates new probes from the other counts after a recent report.
	scannerWindows map[int]*domlogStats
	// scannerOnly marks a member of scannerWindows.
	scannerOnly  bool
	scannerTimes map[string]scannerSpan
}

func newDomlogStats() *domlogStats {
	return newDomlogStatsWithClock(time.Now)
}

func newDomlogStatsWithClock(now func() time.Time) *domlogStats {
	return &domlogStats{
		wpLogin:           make(map[string]int),
		commentPosts:      make(map[string]int),
		xmlrpc:            make(map[string]int),
		userEnum:          make(map[string]int),
		httpReqs:          make(map[string]int),
		uaCat:             make(map[string]map[uaKind]int),
		samples:           make(map[string]httpSample),
		domains:           make(map[string]map[string]struct{}),
		abuseDomains:      make(map[string]map[string]map[string]struct{}),
		scannerErr:        make(map[string]int),
		scannerReqs:       make(map[string]int),
		scannerPaths:      make(map[string]map[string]struct{}),
		scannerSamples:    make(map[string]httpSample),
		scannerDomainReqs: make(map[string]int),
		scannerDomainErr:  make(map[string]map[string]int),
		newest:            make(map[string]map[string]scanRecord),
		scanTime:          now(),
		now:               now,
	}
}

// uaObservationKey names the newest-record slot of a User-Agent kind.
func uaObservationKey(kind uaKind) string { return "ua:" + itoa(int(kind)) }

// markForwarded notes, for key, a counted record whose address a forwarded
// header supplied. Every record that decides a finding is marked, whether
// or not it can be the finding's observation.
func (s *domlogStats) markForwarded(key, ip string, direct bool) {
	if direct {
		return
	}
	if s.forwarded == nil {
		s.forwarded = make(map[string]map[string]bool)
	}
	if s.forwarded[key] == nil {
		s.forwarded[key] = make(map[string]bool)
	}
	s.forwarded[key][ip] = true
}

// observe keeps r as ip's newest record for key, and notes a record whose
// address a forwarded header supplied.
func (s *domlogStats) observe(key, ip string, r scanRecord, direct bool) {
	s.markForwarded(key, ip, direct)
	if r.at.IsZero() {
		return
	}
	if s.newest == nil {
		s.newest = make(map[string]map[string]scanRecord)
	}
	m := s.newest[key]
	if m == nil {
		m = make(map[string]scanRecord)
		s.newest[key] = m
	}
	// A later file can contain requests made after this scan started.
	keepNewest(m, ip, r, s.now())
}

// stamp names the newest record of f's address kept under key as f's
// observation, read as the HTTP peer only when every counted record was and
// as a trusted chain otherwise.
func (s *domlogStats) stamp(f *alert.Finding, key string) {
	r := s.newest[key][f.SourceIP]
	r.stamp(f, checkpolicy.ProducerDomlogScan)
	// A forwarded client keeps its kind without a record. It is a proxied
	// client only when no record in the scan came from the address itself.
	if s.forwarded[key][f.SourceIP] {
		f.Attribution = admission.AttributionTrustedHTTPChain
		f.ProxiedClient = !s.seenDirect[f.SourceIP]
	}
}

// trustedFor returns cfg's trusted proxies, parsed on the first record.
func (s *domlogStats) trustedFor(cfg *config.Config) clientaddr.Trusted {
	if !s.trustedSet {
		s.trusted, s.trustedSet = config.TrustedProxies(cfg), true
	}
	return s.trusted
}

func (s *domlogStats) loadPasses() {
	if !s.passesSet {
		s.passes, s.passCutoff = challengePasses()
		s.passesSet = true
	}
}

// answeredBefore reports whether a line was answered by a pass or is older
// than the retained pass history. Unknown timestamps still count.
func (s *domlogStats) answeredBefore(ip string, at time.Time) bool {
	s.loadPasses()
	if at.IsZero() {
		return false
	}
	// While passes are tracked, evidence cannot outlive them: otherwise a
	// quiet site's next request revives the lines an expired pass answered.
	if !s.passCutoff.IsZero() && !at.After(s.passCutoff) {
		return true
	}
	passed, ok := s.passes[ip]
	return ok && !at.After(passed)
}

// scan updates counters for one parsed record. cfg may be nil
// (parity tests pass nil); otherwise thresholds come from it. bot is
// consulted before any count so a verified Googlebot does not contribute
// to either legacy or new metrics.
func (s *domlogStats) scan(rec accessLogRecord, cfg *config.Config, bot botClassifier) {
	// A per-vhost domlog never names a proxied request by path.
	if rec.Central && rec.proxyPath {
		return
	}
	// A record no client can be resolved for counts against nobody: a
	// trusted proxy's own address names a shared transport (L6).
	client, err := recordClient(rec, s.trustedFor(cfg))
	if err != nil || client.Client.IsUnspecified() {
		return
	}
	ip := client.Client.String()
	if client.Client.IsLoopback() {
		if client.Chained || CurrentHTTPRewrite().State != RewriteNone {
			s.countUnverified(rec, cfg, nil, ip)
		}
		return
	}
	infra := cfg != nil && isInfraIP(ip, cfg.InfraIPs)
	verifiedBot := !infra && bot != nil && bot.IsVerifiedBot(ip, rec.UserAgent)
	callers := s.callers
	if rec.writer != "" {
		callers = s.accountLogFor(rec).stats.callers
	}
	// Exempt clients still show that a URL is public, but never get caller findings.
	callers.record(rec, ip, s.scanTime, !infra && !verifiedBot)
	if infra {
		return
	}
	if verifiedBot {
		if rec.writer == "" {
			removeChallengeIP(ip)
		}
		return
	}
	if rec.writer != "" {
		s.countUnverified(rec, cfg, bot, ip)
		return
	}
	direct := !client.Chained
	r := s.countRequest(rec, cfg, bot, ip, direct)
	// ASN crawling has a wider lookback than the flood window.
	if asnCrawlWithinWindow(rec.Time, cfg, s.scanTime) {
		s.observeASNCrawl(ip, rec, cfg, r, direct)
	}
}

// countUnverified counts a record whose address may be anyone's apart from
// the records that identify a client.
func (s *domlogStats) countUnverified(rec accessLogRecord, cfg *config.Config, bot botClassifier, ip string) {
	if rec.writer != "" {
		u := s.accountLogFor(rec).stats
		r := u.countRequest(rec, cfg, bot, ip, false)
		if asnCrawlWithinWindow(rec.Time, cfg, s.scanTime) {
			u.observeASNCrawl(ip, rec, cfg, r, false)
		}
		return
	}
	if s.unverified == nil {
		s.unverified = s.newUnverified()
	}
	s.unverified.countRequest(rec, cfg, bot, ip, false)
}

func (s *domlogStats) newUnverified() *domlogStats {
	u := newDomlogStatsWithClock(s.now)
	u.scanTime = s.scanTime
	u.previous.at = s.previous.at
	s.loadPasses()
	u.passes, u.passCutoff, u.passesSet = s.passes, s.passCutoff, true
	if s.commentCopies.site != nil {
		u.commentCopies.site = make(map[commentRequest]int)
	}
	return u
}

func (s *domlogStats) countRequest(rec accessLogRecord, cfg *config.Config, bot botClassifier, ip string, direct bool) scanRecord {
	// The record the counters below name. Its address is the HTTP peer only
	// when no trusted proxy chain supplied it; stamp reads a count with any
	// chained record as a trusted chain.
	if direct {
		if s.seenDirect == nil {
			s.seenDirect = make(map[string]bool)
		}
		s.seenDirect[ip] = true
	}
	var r scanRecord
	if rec.ref.stream != "" {
		r = scanned(rec.ref, rec.Time)
		if direct {
			r.kind = admission.AttributionHTTPPeer
		}
	}

	// These counts read each site's last log lines, which can be days old;
	// lines from before an address passed a challenge are what it answered.
	answered := s.answeredBefore(ip, rec.Time)
	paths := RequestPaths(rec.target())
	wpLoginHit := rec.Method == "POST" && PathsNameScript(paths, "wp-login.php")
	xmlrpcHit := rec.Method == "POST" && PathsNameScript(paths, "xmlrpc.php")
	if !answered {
		if wpLoginHit {
			s.recordWPRequest("wp_login_bruteforce", rec, ip, "")
			s.observe("wp_login_bruteforce", ip, r, direct)
			s.recordAbuseDomain(anyAge+"wp_login_bruteforce", ip, rec.Domain)
		}
		if xmlrpcHit {
			s.recordWPRequest("xmlrpc_abuse", rec, ip, "")
			s.observe("xmlrpc_abuse", ip, r, direct)
			s.recordAbuseDomain(anyAge+"xmlrpc_abuse", ip, rec.Domain)
		}
	}
	userEnumHit := false
	if !answered {
		var id string
		if id, userEnumHit = wpUserLookup(paths, rec); userEnumHit {
			s.recordWPRequest("wp_user_enumeration", rec, ip, id)
		}
	}
	// A repeat still dates the lookups that count.
	if userEnumHit {
		s.observe("wp_user_enumeration", ip, r, direct)
		s.recordAbuseDomain(anyAge+"wp_user_enumeration", ip, rec.Domain)
	}
	if rec.Method == "POST" && !answered && withinCommentFloodWindow(rec.Time, s.scanTime) {
		s.countCommentPost(rec, ip, r, direct, cfg)
	}

	// Rate and UA counters only fire for requests that fall inside the
	// flood window. Malformed timestamp lines still feed the legacy POST
	// counters above but not rate or UA findings.
	if withinHTTPFloodWindow(rec.Time, cfg, s.scanTime) {
		if rec.Domain != "" {
			if wpLoginHit && !answered {
				s.recordAbuseDomain("wp_login_bruteforce", ip, rec.Domain)
			}
			if xmlrpcHit && !answered {
				s.recordAbuseDomain("xmlrpc_abuse", ip, rec.Domain)
			}
			if userEnumHit {
				s.recordAbuseDomain("wp_user_enumeration", ip, rec.Domain)
			}
		}
		kind := requestUAKind(rec, ip, bot)
		s.countInWindow(rec, ip, r, direct, cfg, kind)
		if last, ok := s.previous.reported[ip]; ok && s.scannerEnabled && rec.Time.After(last) {
			s.scannerWindow(0).countInWindow(rec, ip, r, direct, cfg, kind)
		}
	} else if w := s.earlierWindow(rec.Time, ip, cfg); w != nil && !answered {
		w.countInWindow(rec, ip, r, direct, cfg, requestUAKind(rec, ip, bot))
	}
	return r
}

// repeatsUserLookup reports whether ip already asked the site for this one
// user. Editors ask for the author of a post again and again.
func (s *domlogStats) repeatsUserLookup(ip, domain, id string) bool {
	if id == "" {
		return false
	}
	key := domain + "\x00" + id
	seen := s.userEnumIDs[ip]
	if _, ok := seen[key]; ok {
		return true
	}
	if seen == nil {
		seen = make(map[string]struct{})
		if s.userEnumIDs == nil {
			s.userEnumIDs = make(map[string]map[string]struct{})
		}
		s.userEnumIDs[ip] = seen
	}
	if len(seen) < httpScannerMaxTrackedPaths {
		seen[key] = struct{}{}
	}
	return false
}

func requestUAKind(rec accessLogRecord, ip string, bot botClassifier) uaKind {
	kind := classifyUA(rec.UserAgent, rec.Method)
	if kind == uaKindClaimedBot {
		// Static allowlist hits returned early through IsVerifiedBot
		// above. For IPs outside the static range, check whether the
		// async rDNS verifier has confirmed a negative result. Only
		// promote to uaKindClaimedBotNegative when the cache has a
		// definitive negative. The reversible pending-bot route is only
		// safe when an active verifier can resolve the cache miss later;
		// static-only/no-verifier paths keep the old flood/scanner
		// behavior instead of softening spoofed bot UAs forever.
		if cv, ok := bot.(confirmedNegativeBotClassifier); ok && cv.ConfirmedNegative(ip, rec.UserAgent) {
			kind = uaKindClaimedBotNegative
		} else if pv, ok := bot.(pendingBotVerificationClassifier); ok && pv.VerificationPending(ip, rec.UserAgent) {
			// Verification still pending: not a confirmed spoof, so do not
			// flag ua_spoof. Tracked separately so a flood/scan crawl from
			// this IP routes to the reversible challenge, not a hard block.
			kind = uaKindClaimedBotPending
		} else {
			kind = uaKindBrowser
		}
	}
	return kind
}

// countInWindow counts one record toward the rate, scanner and User-Agent
// findings of the window s covers.
func (s *domlogStats) countInWindow(rec accessLogRecord, ip string, r scanRecord, direct bool, cfg *config.Config, kind uaKind) {
	if rec.Domain != "" {
		set := s.domains[ip]
		if set == nil {
			set = make(map[string]struct{})
			s.domains[ip] = set
		}
		set[rec.Domain] = struct{}{}
		s.recordAbuseDomain("http_request_flood", ip, rec.Domain)
	}
	if _, ok := s.samples[ip]; !ok {
		s.samples[ip] = httpSample{Method: rec.Method, URI: rec.URI, UA: rec.UserAgent}
	}
	// A second record of one request counts nothing, but can still be the
	// newest one or show that the address was forwarded.
	copied := s.siteCopy(copyRequests, rec, ip)
	if !copied {
		s.httpReqs[ip]++
	}
	s.observe("http_request_flood", ip, r, direct)
	// Every in-window request decides a pending claimed bot: its
	// majority and its flood or scanner gate, whatever its User-Agent.
	s.markForwarded(uaObservationKey(uaKindClaimedBotPending), ip, direct)

	_, _, _, scannerEnabled := s.scannerThresholds(cfg)
	// Static display assets (images, styles, scripts, fonts, media)
	// are excluded from the scanner profile entirely: a 404 on a
	// browser sub-resource is a broken-asset signal, not URL
	// enumeration. Dropping them from both the numerator (scannerErr)
	// and the denominator (scannerReqs) stops a site with a missing
	// CDN from making ordinary visitors look like scanners, without
	// blinding the profile to real probes in the same window.
	_, separate := s.previous.reported[ip]
	if scannerEnabled && !separate && !isDisplayAssetProbe(rec.URI) {
		s.trackScannerTime(ip, rec.Time)
		s.siteCopy(copyScanner, rec, ip)
		if !copied {
			s.scannerReqs[ip]++
		}
		// The whole denominator decides the profile, not only errors.
		s.markForwarded("http_scanner_profile", ip, direct)
		if rec.Domain != "" && !copied {
			s.recordScannerDomainRequest(ip, rec.Domain)
		}
		if isScannerErrorStatus(rec.Status, cfg.Thresholds.HTTPScannerStatusCodes) {
			path := probePath(rec.URI)
			// The two records can differ in status: a proxy logs its own for
			// a client that hung up.
			copiedError := s.siteCopy(copyErrors, rec, ip)
			if !copiedError {
				s.scannerErr[ip]++
			}
			s.observe("http_scanner_profile", ip, r, direct)
			if _, ok := s.scannerSamples[ip]; !ok {
				s.scannerSamples[ip] = httpSample{Method: rec.Method, URI: rec.URI, UA: rec.UserAgent}
			}
			paths := s.scannerPaths[ip]
			if paths == nil {
				paths = make(map[string]struct{})
				s.scannerPaths[ip] = paths
			}
			if len(paths) < httpScannerMaxTrackedPaths {
				paths[path] = struct{}{}
			}
			if rec.Domain != "" && !copiedError {
				s.recordScannerDomainError(ip, rec.Domain)
			}
		}
	}

	if _, ok := s.uaCat[ip]; !ok {
		s.uaCat[ip] = make(map[uaKind]int)
	}
	// The tails can contain different subsets of requests to the same URL.
	// Match each agent class independently, as for error statuses above.
	if !s.siteCopy(copyAgent+copyUse(kind), rec, ip) {
		s.uaCat[ip][kind]++
	}
	s.observe(uaObservationKey(kind), ip, r, direct)
	if rec.Domain != "" && kind != uaKindBrowser && kind != uaKindClaimedBotPending {
		s.recordAbuseDomain("http_ua_spoof", ip, rec.Domain)
	}
}

func (s *domlogStats) recordAbuseDomain(check, ip, domain string) {
	byIP := s.abuseDomains[check]
	if byIP == nil {
		byIP = make(map[string]map[string]struct{})
		s.abuseDomains[check] = byIP
	}
	set := byIP[ip]
	if set == nil {
		set = make(map[string]struct{})
		byIP[ip] = set
	}
	set[domain] = struct{}{}
}

// scannerDomainKey joins an IP and a domain into the flat scannerDomainReqs
// key. The NUL separator cannot appear in either part, so distinct (ip,domain)
// pairs never collide.
func scannerDomainKey(ip, domain string) string {
	return ip + "\x00" + domain
}

// scannerThresholds returns the scanner-profile gates derived from cfg, caching
// them on first use. cfg does not change across a single scan, so this avoids
// re-deriving the thresholds on every parsed access-log record.
func (s *domlogStats) scannerThresholds(cfg *config.Config) (minReq, pct, minPaths int, ok bool) {
	if !s.scannerThreshComputed {
		s.scannerMinReq, s.scannerPct, s.scannerMinPaths, s.scannerEnabled = scannerProfileThresholds(cfg)
		s.scannerThreshComputed = true
	}
	return s.scannerMinReq, s.scannerPct, s.scannerMinPaths, s.scannerEnabled
}

func (s *domlogStats) recordScannerDomainRequest(ip, domain string) {
	s.scannerDomainReqs[scannerDomainKey(ip, domain)]++
}

func (s *domlogStats) recordScannerDomainError(ip, domain string) {
	byDomain := s.scannerDomainErr[ip]
	if byDomain == nil {
		byDomain = make(map[string]int)
		s.scannerDomainErr[ip] = byDomain
	}
	byDomain[domain]++
}

// legacyDomlogDetails stands for the number of logs read, which only the
// scan knows.
const legacyDomlogDetails = "Aggregated across per-vhost access logs"

// emitLegacy returns the three pre-existing finding kinds. Kept
// separate from the new emit() (Tasks 3/4) so the parity test can
// assert "no new findings yet".
func (s *domlogStats) emitLegacy(cfg *config.Config) []alert.Finding {
	var out []alert.Finding
	// Evidence can expire while the scan is reading other sites.
	cutoff := s.now().Add(-admission.RootFreshness)
	answerable := func(check, ip string) bool {
		at := s.newest[check][ip].at
		return at.IsZero() || at.After(cutoff)
	}
	// xmlrpc_threshold is operator-tunable; <= 0 disables the check entirely.
	// Fall back to the package default only when called without a config (tests).
	xmlrpcThr := xmlrpcThreshold
	if cfg != nil {
		xmlrpcThr = cfg.Thresholds.XMLRPCThreshold
	}
	for ip, count := range s.wpLogin {
		if count >= wpLoginThreshold && answerable("wp_login_bruteforce", ip) {
			f := alert.Finding{
				Severity: alert.Critical,
				Check:    "wp_login_bruteforce",
				SourceIP: ip,
				Message:  formatLegacyMessage("WordPress login brute force", ip, count, "attempts"),
				Details:  legacyDomlogDetails,
			}
			s.stamp(&f, f.Check)
			out = append(out, f)
		}
	}
	for ip, count := range s.xmlrpc {
		if xmlrpcThr > 0 && count >= xmlrpcThr && answerable("xmlrpc_abuse", ip) {
			f := alert.Finding{
				Severity: alert.Critical,
				Check:    "xmlrpc_abuse",
				SourceIP: ip,
				Message:  formatLegacyMessage("XML-RPC abuse", ip, count, "requests"),
				Details:  legacyDomlogDetails,
			}
			s.stamp(&f, f.Check)
			out = append(out, f)
		}
	}
	for ip, count := range s.userEnum {
		if count >= 5 && answerable("wp_user_enumeration", ip) {
			f := alert.Finding{
				Severity: alert.High,
				Check:    "wp_user_enumeration",
				SourceIP: ip,
				Message:  formatLegacyMessage("WordPress user enumeration", ip, count, "requests"),
				Details:  "Requests to /wp-json/wp/v2/users or ?author=",
			}
			s.stamp(&f, f.Check)
			out = append(out, f)
		}
	}
	return out
}

// emit produces all finding kinds from a single populated domlogStats.
// Legacy three kinds come first (so existing callers still get them when
// running through emit), then wp_comment_flood, http_request_flood and
// http_ua_spoof.
func (s *domlogStats) emit(cfg *config.Config) []alert.Finding {
	return s.emitScan(cfg, nil)
}

// emitScan leaves the scanner, claimed-bot and distributed findings in held
// when it is set.
func (s *domlogStats) emitScan(cfg *config.Config, held *scannerBatch) []alert.Finding {
	out := s.emitLegacy(cfg)
	out = append(out, s.emitCommentFlood()...)
	out = append(out, s.callers.emit()...)

	if cfg != nil && cfg.Thresholds.HTTPFloodThreshold > 0 {
		for ip, count := range s.httpReqs {
			if count < cfg.Thresholds.HTTPFloodThreshold {
				continue
			}
			if s.isPendingClaimedBot(ip) {
				// Routed to http_claimed_bot_unverified (challenge) below so a
				// real crawler mid-verification is not hard-blocked.
				continue
			}
			sample := s.samples[ip]
			f := alert.Finding{
				Severity: alert.High,
				Check:    "http_request_flood",
				SourceIP: ip,
				Domain:   s.singleDomain(ip),
				Message:  "HTTP request flood from " + ip + ": " + itoa(count) + " requests" + s.vhostSuffix(ip),
				Details:  "Sample: " + sample.Method + " " + sample.URI + " UA=" + truncate(sample.UA, 120),
			}
			s.stamp(&f, f.Check)
			out = append(out, f)
		}
	}

	if cfg != nil {
		threshold := cfg.Thresholds.HTTPUASpoofThreshold
		if threshold <= 0 {
			threshold = 30
		}
		for ip, byKind := range s.uaCat {
			// Require sustained spoofing before a hard block. A single
			// rDNS-failed bot-UA request is too often a legitimate residential
			// or mobile client that happens to send a bot-like User-Agent;
			// gating on the same threshold as the other spoof kinds keeps real
			// spoof-crawlers (which make many requests) blocked.
			if hits, ok := byKind[uaKindClaimedBotNegative]; ok && hits >= threshold {
				out = append(out, s.makeUASpoofFinding(ip, uaKindClaimedBotNegative,
					"claimed search-engine bot failed rDNS verification",
					s.samples[ip], hits))
				continue
			}
			if hits, ok := byKind[uaKindKnownScanner]; ok && hits > 0 {
				out = append(out, s.makeUASpoofFinding(ip, uaKindKnownScanner, "known scanner UA",
					s.samples[ip], hits))
				continue
			}
			if cfg.Thresholds.HTTPUAScriptingEnabled {
				if hits := byKind[uaKindScriptingLang]; hits >= threshold {
					out = append(out, s.makeUASpoofFinding(ip, uaKindScriptingLang,
						"scripting-language UA (curl/python/etc.)",
						s.samples[ip], hits))
					continue
				}
			}
			if cfg.Thresholds.HTTPUAHeadlessEnabled {
				if hits := byKind[uaKindHeadless]; hits >= threshold {
					out = append(out, s.makeUASpoofFinding(ip, uaKindHeadless,
						"headless browser UA", s.samples[ip], hits))
					continue
				}
			}
			if cfg.Thresholds.HTTPUAEmptyEnabled {
				if hits := byKind[uaKindEmpty]; hits >= threshold {
					out = append(out, s.makeUASpoofFinding(ip, uaKindEmpty,
						"empty/dash User-Agent", s.samples[ip], hits))
					continue
				}
			}
		}
	}

	if _, _, _, enabled := s.scannerThresholds(cfg); !enabled {
		for _, c := range s.emitClaimedBotUnverified(cfg) {
			out = append(out, c.finding)
		}
		out = append(out, s.emitDistributedFlood(cfg, out)...)
	} else if held != nil {
		held.prepare(s, cfg, out)
	} else {
		var batch scannerBatch
		batch.prepare(s, cfg, out)
		out = append(out, batch.results(cfg, nil, nil)...)
	}
	setDomlogClaims(out)
	out = append(out, s.emitASNCrawl(cfg)...)
	if s.unverified != nil {
		for _, f := range emitUnverified(s.unverified, cfg) {
			// Distinct claims do not establish distinct visitors.
			if f.SourceIP == "" {
				continue
			}
			// The logged value groups repeat alerts only.
			key := "unverified:" + hashBytes([]byte(f.SourceIP))
			f = withoutClient(f)
			f.DedupKey = key
			out = append(out, f)
		}
	}
	out = append(out, s.emitAccountLogs(cfg)...)
	return out
}

func setDomlogClaims(out []alert.Finding) {
	// Domain is set only from a per-vhost log path, which server
	// configuration names, so it is a domain claim. A stamped finding
	// claims none: the vhosts an address touched change with the window and
	// would change the evidence of an unchanged record, and the newest
	// record's vhost is the client's choice. Its evidence stays host-owned.
	for i := range out {
		if out[i].Domain != "" && out[i].Observation == (alert.Observation{}) {
			out[i].Claims = []admission.Claim{{Kind: admission.ClaimDomain, Value: out[i].Domain}}
		}
	}
}

// httpScannerMaxTrackedPaths bounds the per-IP distinct probe-path set.
// A scanner cycling unique URLs past the cap keeps incrementing the
// error counter, and any sane min_distinct_paths threshold sits far
// below the cap, so detection quality does not depend on growth beyond it.
const httpScannerMaxTrackedPaths = config.HTTPScannerMaxDistinctPaths

// emitScannerProfile produces http_scanner_profile findings: source IPs
// whose in-window traffic is almost entirely probe-error responses spread
// across many distinct paths -- the shape of URL enumeration for
// downloadable files, exposed backups, and dormant shells. Volume,
// error-rate, and path-breadth gates must all pass so that dead
// bookmarks, broken assets, and site migrations stay out of scope.
func (s *domlogStats) emitScannerProfile(cfg *config.Config) []scannerCandidate {
	minReq, pct, minPaths, ok := s.scannerThresholds(cfg)
	if !ok {
		return nil
	}
	var out []scannerCandidate
	for ip, errs := range s.scannerErr {
		total := s.scannerReqs[ip]
		paths := len(s.scannerPaths[ip])
		if !scannerProfilePasses(total, errs, paths, minReq, pct, minPaths) {
			continue
		}
		if s.isPendingClaimedBot(ip) {
			// Routed to http_claimed_bot_unverified (challenge) instead of a
			// hard scanner-profile block while verification is pending.
			continue
		}
		for _, domain := range s.scannerProfileDomains(ip, minReq, pct) {
			s.recordAbuseDomain("http_scanner_profile", ip, domain)
		}
		sample := s.scannerSamples[ip]
		f := alert.Finding{
			Severity: alert.High,
			Check:    "http_scanner_profile",
			SourceIP: ip,
			Domain:   s.singleDomain(ip),
			Message: "URL scanner profile from " + ip + ": " + itoa(errs) + " of " + itoa(total) +
				" requests hit probe-error statuses across " + itoa(paths) + " distinct paths" + s.vhostSuffix(ip),
			Details: "Sample: " + sample.Method + " " + sample.URI + " UA=" + truncate(sample.UA, 120),
		}
		s.stamp(&f, f.Check)
		// Display assets can defeat a pending-bot majority even though
		// they do not count toward the scanner profile itself.
		if s.uaCat[ip][uaKindClaimedBotPending] > 0 && s.forwarded[uaObservationKey(uaKindClaimedBotPending)][ip] {
			f.Attribution = admission.AttributionTrustedHTTPChain
			f.ProxiedClient = !s.seenDirect[ip]
		}
		c := scannerCandidate{finding: f, domains: s.abuseDomains[f.Check][ip], span: s.scannerTimes[ip]}
		out = append(out, c)
	}
	return out
}

// isPendingClaimedBot reports whether ip's in-window traffic is dominated by a
// claimed-bot UA whose rDNS verification has not resolved. The claimed-bot
// requests must be a strict majority so an attacker cannot downgrade a hard
// block to the softer challenge route by mixing in bot-UA requests.
func (s *domlogStats) isPendingClaimedBot(ip string) bool {
	pending := s.uaCat[ip][uaKindClaimedBotPending]
	if pending == 0 {
		return false
	}
	return pending*2 > s.httpReqs[ip]
}

// emitClaimedBotUnverified emits one http_claimed_bot_unverified finding per
// pending-claimed-bot IP whose flood or scanner-profile volume crossed a hard
// threshold. The check is challengeable (routes to the PoW gate when challenge
// is enabled) and blockable (hard-blocked when it is not), so a real crawler
// mid-verification clears itself while a spoofer that cannot solve the
// challenge stays blocked.
func (s *domlogStats) emitClaimedBotUnverified(cfg *config.Config) []scannerCandidate {
	if cfg == nil {
		return nil
	}
	minReq, pct, minPaths, scannerOK := s.scannerThresholds(cfg)
	floodThreshold := cfg.Thresholds.HTTPFloodThreshold
	var out []scannerCandidate
	for ip := range s.uaCat {
		if !s.isPendingClaimedBot(ip) {
			continue
		}
		total := s.httpReqs[ip]
		flood := !s.scannerOnly && floodThreshold > 0 && total >= floodThreshold
		scanner := scannerOK && scannerProfilePasses(s.scannerReqs[ip], s.scannerErr[ip], len(s.scannerPaths[ip]), minReq, pct, minPaths)
		if !flood && !scanner {
			continue
		}
		reason := "request flood"
		sample := s.samples[ip]
		if scanner && !flood {
			reason = "scanner-profile crawl"
			sample = s.scannerSamples[ip]
		}
		s.recordClaimedBotUnverifiedDomains(ip, flood, scanner, minReq, pct)
		f := alert.Finding{
			Severity: alert.High,
			Check:    "http_claimed_bot_unverified",
			SourceIP: ip,
			Domain:   s.singleDomain(ip),
			Message: "Unverified claimed bot from " + ip + ": " + reason + " (" + itoa(total) +
				" requests, rDNS not yet confirmed)" + s.vhostSuffix(ip),
			Details: "Sample: " + sample.Method + " " + sample.URI + " UA=" + truncate(sample.UA, 120),
		}
		s.stamp(&f, uaObservationKey(uaKindClaimedBotPending))
		c := scannerCandidate{finding: f, domains: s.abuseDomains[f.Check][ip], flood: flood}
		if scanner {
			c.span = s.scannerTimes[ip]
		}
		out = append(out, c)
	}
	return out
}

func (s *domlogStats) recordClaimedBotUnverifiedDomains(ip string, flood, scanner bool, minReq, pct int) {
	if flood {
		for domain := range s.abuseDomains["http_request_flood"][ip] {
			s.recordAbuseDomain("http_claimed_bot_unverified", ip, domain)
		}
	}
	if scanner {
		for _, domain := range s.scannerProfileDomains(ip, minReq, pct) {
			s.recordAbuseDomain("http_claimed_bot_unverified", ip, domain)
		}
	}
}

func scannerProfileThresholds(cfg *config.Config) (minReq, pct, minPaths int, ok bool) {
	if cfg == nil {
		return 0, 0, 0, false
	}
	minReq = cfg.Thresholds.HTTPScannerMinRequests
	if minReq <= 0 {
		return 0, 0, 0, false
	}
	pct = cfg.Thresholds.HTTPScannerErrorPct
	if pct <= 0 {
		pct = config.DefaultHTTPScannerErrorPct
	}
	if pct > 100 {
		pct = 100
	}
	minPaths = cfg.Thresholds.HTTPScannerMinDistinctPaths
	if minPaths <= 0 {
		minPaths = config.DefaultHTTPScannerMinDistinctPaths
	}
	if minPaths > httpScannerMaxTrackedPaths {
		minPaths = httpScannerMaxTrackedPaths
	}
	return minReq, pct, minPaths, true
}

func scannerProfilePasses(total, errs, paths, minReq, pct, minPaths int) bool {
	if total < minReq {
		return false
	}
	if errs*100 < total*pct {
		return false
	}
	return paths >= minPaths
}

// scannerDomainDefaultMinErrors is the small absolute floor of probe-error
// hits a single vhost must receive before a confirmed per-IP scanner is
// attributed to it for the distributed rollup. The per-IP gates (minReq,
// minPaths) already proved the source is a scanner; per vhost we only require
// a few errors plus the same error-rate gate, so a scanner spread thin across
// many vhosts still feeds the rollup while the default scanner thresholds do
// not attribute a vhost that caught one incidental 404.
const scannerDomainDefaultMinErrors = 3

func scannerDomainErrorFloor(minReq int) int {
	if minReq <= 0 {
		return scannerDomainDefaultMinErrors
	}
	if minReq < scannerDomainDefaultMinErrors {
		return minReq
	}
	return scannerDomainDefaultMinErrors
}

// scannerProfileDomains returns the vhosts a confirmed scanner IP should be
// attributed to in the distributed rollup. The full per-IP minimum-request and
// min-path gates are deliberately NOT reused per vhost: a scanner that sprays a
// few probes across many vhosts trips the per-IP profile in aggregate but lands
// only a handful of hits on each vhost, so requiring the per-IP minimums per
// vhost would drop it from the rollup. Instead each vhost needs a small
// absolute error floor and the same error-rate gate.
func (s *domlogStats) scannerProfileDomains(ip string, minReq, pct int) []string {
	errsByDomain := s.scannerDomainErr[ip]
	if len(errsByDomain) == 0 {
		return nil
	}
	var domains []string
	errorFloor := scannerDomainErrorFloor(minReq)
	for domain, errs := range errsByDomain {
		total := s.scannerDomainReqs[scannerDomainKey(ip, domain)]
		if scannerDomainAttributes(total, errs, pct, errorFloor) {
			domains = append(domains, domain)
		}
	}
	sort.Strings(domains)
	return domains
}

func scannerDomainAttributes(total, errs, pct, minErrors int) bool {
	if errs < minErrors {
		return false
	}
	return errs*100 >= total*pct
}

// isScannerErrorStatus reports whether status belongs to the configured
// probe-error set. Linear scan: the set is a handful of entries, so this
// beats building a lookup map on a per-record hot path.
func isScannerErrorStatus(status int, codes []int) bool {
	if status == 0 {
		return false
	}
	if len(codes) == 0 {
		return status == 404 || status == 403
	}
	for _, c := range codes {
		if status == c {
			return true
		}
	}
	return false
}

// probePath strips the query string and fragment so cache-buster style
// queries on one missing endpoint count as a single probe path.
func probePath(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if uri == "" {
		return "/"
	}
	return uri
}

// displayAssetExts are static, browser-rendered sub-resource extensions.
// A 404 on one of these is a broken-asset signal -- the static-file
// handler looked for a file and did not find it, executing no code and
// disclosing nothing -- not URL enumeration. Excluding them keeps a site
// whose CDN is missing its images, styles, or scripts from making every
// ordinary visitor look like a scanner. Archives, code, configs, dumps,
// and extensionless paths -- the targets a real scanner enumerates -- are
// deliberately absent and keep counting toward the profile.
var displayAssetExts = map[string]struct{}{
	".gif": {}, ".jpg": {}, ".jpeg": {}, ".png": {}, ".webp": {}, ".bmp": {},
	".svg": {}, ".ico": {}, ".avif": {}, ".tif": {}, ".tiff": {},
	".css": {}, ".js": {}, ".mjs": {}, ".cjs": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {}, ".otf": {},
	".mp4": {}, ".webm": {}, ".ogg": {}, ".mp3": {}, ".wav": {},
	".m4a": {}, ".mov": {}, ".avi": {}, ".flac": {},
}

// scannerProbeExts are extensions commonly used when probing for code,
// configs, source maps, dumps, archives, and backups. If one appears before a
// final display-asset suffix (for example shell.php.gif), the request still
// has scanner shape and must not be hidden by the asset exclusion.
var scannerProbeExts = map[string]struct{}{
	".php": {}, ".phtml": {}, ".phps": {}, ".php3": {}, ".php4": {}, ".php5": {}, ".php7": {},
	".asp": {}, ".aspx": {}, ".ashx": {}, ".asmx": {}, ".jsp": {}, ".jspx": {}, ".cfm": {},
	".cgi": {}, ".pl": {}, ".py": {}, ".rb": {}, ".sh": {}, ".bash": {}, ".zsh": {},
	".env": {}, ".conf": {}, ".config": {}, ".ini": {}, ".yaml": {}, ".yml": {}, ".json": {}, ".xml": {},
	".sql": {}, ".dump": {}, ".db": {}, ".sqlite": {}, ".sqlite3": {}, ".log": {},
	".zip": {}, ".rar": {}, ".7z": {}, ".tar": {}, ".tgz": {}, ".gz": {}, ".bz2": {}, ".xz": {},
	".bak": {}, ".backup": {}, ".old": {}, ".orig": {}, ".save": {}, ".swp": {}, ".tmp": {},
	".map": {},
}

// isDisplayAssetProbe reports whether uri's final path segment ends in one
// of displayAssetExts. The query string and fragment are stripped first so
// a cache-buster suffix cannot hide the extension.
func isDisplayAssetProbe(uri string) bool {
	path := probePath(uri)
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		path = path[i+1:]
	}
	if unescaped, err := url.PathUnescape(path); err == nil {
		path = unescaped
	}
	dot := strings.LastIndexByte(path, '.')
	if dot <= 0 {
		return false
	}
	if _, ok := displayAssetExts[strings.ToLower(path[dot:])]; !ok {
		return false
	}
	return !hasEmbeddedScannerProbeExt(path[:dot])
}

func hasEmbeddedScannerProbeExt(pathPrefix string) bool {
	parts := strings.Split(strings.ToLower(pathPrefix), ".")
	for _, part := range parts[1:] {
		if part == "" {
			continue
		}
		if _, ok := scannerProbeExts["."+part]; ok {
			return true
		}
	}
	return false
}

// httpAbuseChecks are the per-IP finding kinds that mark a source IP as
// abusive for the distributed-attack rollup.
var httpAbuseChecks = map[string]struct{}{
	"wp_login_bruteforce":         {},
	"wp_comment_flood":            {},
	"xmlrpc_abuse":                {},
	"wp_user_enumeration":         {},
	"http_request_flood":          {},
	"http_claimed_bot_unverified": {},
	"http_ua_spoof":               {},
	"http_scanner_profile":        {},
}

// emitDistributedFlood rolls the per-IP HTTP-abuse findings up per vhost:
// when at least HTTPDistributedMinIPs distinct abusive IPs hit one vhost
// in this window, it emits a single http_distributed_flood finding for
// that vhost. The per-IP findings still stand; this adds the
// many-IPs-one-target view (botnet / distributed brute-force) that the
// per-IP and per-source-IP-spray paths cannot see. Disabled when the
// threshold is <= 0.
func (s *domlogStats) emitDistributedFlood(cfg *config.Config, prior []alert.Finding) []alert.Finding {
	return distributedFindings(cfg, s.distributedSources(cfg, prior))
}

type domainSources map[string]map[string]struct{}

func (d domainSources) add(ip string, domains map[string]struct{}) {
	for dom := range domains {
		if d[dom] == nil {
			d[dom] = make(map[string]struct{})
		}
		d[dom][ip] = struct{}{}
	}
}

func (s *domlogStats) distributedSources(cfg *config.Config, prior []alert.Finding) domainSources {
	if cfg == nil || cfg.Thresholds.HTTPDistributedMinIPs <= 0 {
		return nil
	}
	sources := make(domainSources)
	for _, f := range prior {
		if _, ok := httpAbuseChecks[f.Check]; ok && f.SourceIP != "" {
			sources.add(f.SourceIP, s.abuseDomains[f.Check][f.SourceIP])
		}
	}
	return sources
}

func distributedFindings(cfg *config.Config, domainIPs domainSources) []alert.Finding {
	if len(domainIPs) == 0 {
		return nil
	}
	minIPs := cfg.Thresholds.HTTPDistributedMinIPs
	domains := make([]string, 0, len(domainIPs))
	for dom := range domainIPs {
		domains = append(domains, dom)
	}
	sort.Strings(domains)
	var out []alert.Finding
	for _, dom := range domains {
		n := len(domainIPs[dom])
		if n < minIPs {
			continue
		}
		out = append(out, alert.Finding{
			Severity: alert.High,
			Check:    "http_distributed_flood",
			Domain:   dom,
			Message:  fmt.Sprintf("Distributed HTTP attack on %s: %d distinct abusive source IPs", dom, n),
			Details: fmt.Sprintf("%d source IPs each tripped an HTTP-abuse threshold against %s in this window. "+
				"Likely a botnet or distributed brute-force; consider edge rate-limiting or a challenge.", n, dom),
			Timestamp: time.Now(),
		})
	}
	return out
}

func (s *domlogStats) makeUASpoofFinding(ip string, kind uaKind, reason string, sample httpSample, hits int) alert.Finding {
	f := alert.Finding{
		Severity: alert.Critical,
		Check:    "http_ua_spoof",
		SourceIP: ip,
		Domain:   s.singleDomain(ip),
		Message:  "User-Agent spoof from " + ip + ": " + reason + s.vhostSuffix(ip),
		Details: "Hits: " + itoa(hits) + ", Sample: " + sample.Method + " " +
			sample.URI + " UA=" + truncate(sample.UA, 200),
	}
	s.stamp(&f, uaObservationKey(kind))
	return f
}

// singleDomain returns the one vhost ip touched, or "" when zero or more
// than one (the per-IP aggregate spans several vhosts, so no single domain
// attributes the finding). vhostSuffix renders the cross-site spread for
// the operator-facing message.
func (s *domlogStats) singleDomain(ip string) string {
	set := s.domains[ip]
	if len(set) != 1 {
		return ""
	}
	for d := range set {
		return d
	}
	return ""
}

func (s *domlogStats) vhostSuffix(ip string) string {
	if n := len(s.domains[ip]); n > 1 {
		return " across " + itoa(n) + " vhosts"
	}
	return ""
}

// httpFloodWindow returns the configured rate window, or its default.
func httpFloodWindow(cfg *config.Config) time.Duration {
	windowMin := cfg.Thresholds.HTTPFloodWindowMin
	if windowMin <= 0 {
		windowMin = 5
	}
	return time.Duration(windowMin) * time.Minute
}

// withinHTTPFloodWindow reports whether a log timestamp falls inside the
// configured flood rate window relative to the scan start time. Timestamps
// in the future (up to one clock-skew minute) are accepted. Zero timestamps
// from malformed lines return false so they do not contribute to rate counts.
func withinHTTPFloodWindow(ts time.Time, cfg *config.Config, now time.Time) bool {
	if ts.IsZero() || cfg == nil {
		return false
	}
	cutoff := now.Add(-httpFloodWindow(cfg))
	return !ts.Before(cutoff) && !ts.After(now.Add(time.Minute))
}

// emitCommentFlood flags each address that posted wpCommentFloodThreshold
// or more comments or reviews within the window, across all sites.
func (s *domlogStats) emitCommentFlood() []alert.Finding {
	var out []alert.Finding
	for ip, count := range s.commentPosts {
		if count < wpCommentFloodThreshold {
			continue
		}
		sites := sortedKeys(s.commentSites[ip])
		_, unknown := s.commentSites[ip][""]
		if unknown {
			sites = sites[1:] // The empty name sorts first.
		}
		f := alert.Finding{
			Severity: alert.Critical,
			Check:    "wp_comment_flood",
			SourceIP: ip,
			Message:  formatLegacyMessage("WordPress comment flood", ip, count, "posts"),
		}
		switch {
		case len(sites) == 1 && !unknown:
			f.Domain = sites[0]
		case len(sites) > 1 && unknown:
			f.Message += " across at least " + itoa(len(sites)) + " sites"
		case len(sites) > 1:
			f.Message += " across " + itoa(len(sites)) + " sites"
		}
		if len(sites) > 0 {
			shown := sites
			if len(shown) > 10 {
				shown = shown[:10]
			}
			f.Details = "Sites: " + strings.Join(shown, ", ")
			if extra := len(sites) - len(shown); extra > 0 {
				f.Details += " (+" + itoa(extra) + " more)"
			}
		}
		s.stamp(&f, f.Check)
		out = append(out, f)
	}
	return out
}

func formatLegacyMessage(kind, ip string, n int, unit string) string {
	return kind + " from " + ip + ": " + itoa(n) + " " + unit
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

const accessLogURILimit = 4096

// parseAccessLogRecord parses one Combined Log Format line into an
// accessLogRecord. It does NOT use strings.Fields because quoted
// request/referer/user-agent fields can contain spaces.
//
// Format:
//
//	<ip> <ident> <user> [<time>] "<method> <uri> <proto>" <status> <bytes> "<ref>" "<ua>" ["<vhost>"]
//
// Returns ok=false for any line that cannot be parsed. Never panics.
func parseAccessLogRecord(line string) (accessLogRecord, bool) {
	return parseAccessLogRecordWithURILimit(line, accessLogURILimit)
}

// The scheduled scan classifies the full target but keeps display samples bounded.
func parseDomlogScanRecord(line string) (accessLogRecord, bool) {
	rec, ok := parseAccessLogRecordWithURILimit(line, len(line))
	if len(rec.URI) > accessLogURILimit {
		rec.fullURI = rec.URI
		rec.URI = rec.URI[:accessLogURILimit]
	}
	return rec, ok
}

// Callers grouping by request target must retain its full identity rather than
// grouping by the truncated URI used by the general traffic summaries.
func parseAccessLogRecordWithURILimit(line string, maxURILen int) (accessLogRecord, bool) {
	const maxUALen = 512

	var rec accessLogRecord
	// IP is everything up to the first space.
	sp := strings.IndexByte(line, ' ')
	if sp <= 0 {
		return rec, false
	}
	rec.RemoteIP = line[:sp]
	timeStr, rest, ok := patternSplitHeader(line[sp+1:])
	if !ok {
		return rec, false
	}
	// time format: 02/Jan/2006:15:04:05 -0700
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", timeStr)
	if err == nil {
		rec.Time = t
	}

	// Request quoted field.
	request, rest, ok := patternQuotedField(rest)
	if !ok {
		return rec, false
	}
	parts := strings.SplitN(request, " ", 3)
	if len(parts) >= 1 {
		rec.Method = parts[0]
	}
	if len(parts) >= 2 {
		uri, _ := patternDecodeField(parts[1], len(parts[1]))
		rec.proxyPath = IsProxiedPanelRequest(uri, true)
		if len(uri) > maxURILen {
			uri = uri[:maxURILen]
		}
		rec.URI = uri
	}

	// status (skip leading spaces)
	rest = strings.TrimLeft(rest, " ")
	end := strings.IndexByte(rest, ' ')
	if end > 0 {
		rec.Status = atoiSafe(rest[:end])
		rest = rest[end+1:]
	}

	// bytes field -- skip leading spaces then advance past the token
	rest = strings.TrimLeft(rest, " ")
	end = strings.IndexByte(rest, ' ')
	if end > 0 {
		rest = rest[end+1:]
	} else {
		// no more fields after bytes
		return rec, true
	}

	// referer quoted field (skipped).
	_, rest, ok = patternQuotedField(rest)
	if !ok {
		// Optional client fields cannot invalidate a server-written request.
		return rec, true
	}

	// UA quoted field.
	ua, rest, ok := patternQuotedField(rest)
	if !ok {
		return rec, true
	}
	rec.UserAgent, _ = patternDecodeField(ua, maxUALen)

	// Supported proxy formats put XFF after UA or after a cPanel host:port.
	// Later extensions are client text, not a second source of attribution.
	extra, rest, ok := patternQuotedField(rest)
	if !ok {
		return rec, true
	}
	extra, _ = patternDecodeField(extra, len(extra))
	if patternVhostExtension(extra) {
		extra, _, ok = patternQuotedField(rest)
		if !ok {
			return rec, true
		}
		extra, _ = patternDecodeField(extra, len(extra))
	}
	rec.XFF, rec.XFFPartial, _ = patternXFFSuffix(extra)

	return rec, true
}

func atoiSafe(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// errListedClient refuses a resolved address that is itself a listed proxy.
var errListedClient = errors.New("the resolved address is a listed proxy")

// recordClient resolves rec's client: the direct peer, or the client a
// trusted proxy chain names. A trusted peer whose chain resolves
// to nobody is refused, never read as the client, and so is a listed address
// whose header is not trusted (an address of this host, or any listed address
// while the interface set cannot be read).
func recordClient(rec accessLogRecord, trusted clientaddr.Trusted) (clientaddr.Result, error) {
	res, err := clientaddr.Resolve(rec.RemoteIP, rec.XFF, !rec.XFFPartial, trusted)
	if err != nil {
		return clientaddr.Result{}, err
	}
	if trusted.Covers(res.Client) {
		return clientaddr.Result{}, errListedClient
	}
	return res, nil
}

// IsTrustedProxy reports whether addr, a bare address as a log writes a
// peer, is listed in cfg's one trusted proxy list: web_server.trusted_proxies
// and challenge.trusted_proxies together. A listed address stands for every
// visitor behind it even where its header is not trusted (an address of this
// host, or any while the interface set cannot be read), so callers never
// count, escalate or sight it. A spelling with a port, brackets or a zone is
// not an address.
func IsTrustedProxy(addr string, cfg *config.Config) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(addr))
	return err == nil && a.Zone() == "" && config.TrustedProxies(cfg).Covers(a)
}

// classifyUA maps a User-Agent string to a uaKind. Matching is performed
// on a lower-cased copy of the UA because scanner and impersonation tools
// routinely vary case. Precedence order: scanner
// signatures win over claimed-bot, claimed-bot wins over headless, etc.
func classifyUA(ua, method string) uaKind {
	const maxUALen = 512
	if len(ua) > maxUALen {
		ua = ua[:maxUALen]
	}
	if ua == "" || ua == "-" {
		return uaKindEmpty
	}
	low := strings.ToLower(ua)

	for _, s := range knownScannerSubstrings {
		if strings.Contains(low, s) {
			return uaKindKnownScanner
		}
	}
	for _, s := range claimedBotSubstrings {
		if strings.Contains(low, s) {
			return uaKindClaimedBot
		}
	}
	// Operator-configured bots (reputation.verified_bots) classify as
	// claimed bots too, so an impostor reusing the UA is caught as a spoof.
	if threatintel.OperatorBotFromUA(low) != "" {
		return uaKindClaimedBot
	}
	for _, s := range headlessSubstrings {
		if strings.Contains(low, s) {
			return uaKindHeadless
		}
	}
	for _, s := range scriptingSubstrings {
		if strings.Contains(low, s) {
			return uaKindScriptingLang
		}
	}
	// WordPress names itself on everything it requests from another site. Its
	// pingbacks are POSTs that ordinary blogs send unprompted.
	if method == "GET" && strings.HasPrefix(low, "wordpress/") {
		return uaKindScriptingLang
	}
	return uaKindBrowser
}

var (
	knownScannerSubstrings = []string{
		"nikto", "sqlmap", "acunetix", "nmap ", "masscan", "wpscan",
		"nuclei", "dirbuster", "gobuster", "feroxbuster",
	}
	claimedBotSubstrings = []string{
		"googlebot", "bingbot", "applebot", "duckduckbot", "yandexbot",
		"baiduspider", "facebookexternalhit", "twitterbot",
		// Appendix A bots plus AI crawlers verified by published ranges.
		"amazonbot", "gptbot", "chatgpt-user", "oai-searchbot",
		"claudebot", "claude-user", "claude-searchbot",
		"perplexitybot", "meta-externalagent", "meta-webindexer", "bravebot",
		"seranking",
	}
	headlessSubstrings = []string{
		"headlesschrome", "phantomjs", "puppeteer", "playwright",
	}
	scriptingSubstrings = []string{
		"python-requests/", "curl/", "go-http-client/", "java/", "wget/",
		"libwww-perl/", "node-fetch/",
	}
)

// staticAllowlistClassifier consults only DNS-free bot verification: embedded
// static IP ranges and operator-configured IP ranges. rDNS verification for
// IPs outside those ranges is handled by verifyingClassifier.
type staticAllowlistClassifier struct{}

func (staticAllowlistClassifier) IsVerifiedBot(ipStr, ua string) bool {
	bot := threatintel.ClaimedBotFromUA(ua)
	if bot == "" {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if threatintel.DefaultRanges().IPInBot(ip, bot) {
		return true
	}
	return threatintel.OperatorBotIPVerified(bot, ip)
}

// verifyingClassifier consults the static allowlist first, then the
// rDNS verify cache. Cache misses enqueue an async job and return
// false (treat as unverified for this scan cycle).
type verifyingClassifier struct {
	async    *threatintel.AsyncBotVerifier
	cacheGet func(net.IP, string) (bool, bool)
}

func newVerifyingClassifier(async *threatintel.AsyncBotVerifier,
	cacheGet func(net.IP, string) (bool, bool)) verifyingClassifier {
	return verifyingClassifier{async: async, cacheGet: cacheGet}
}

func (c verifyingClassifier) IsVerifiedBot(ipStr, ua string) bool {
	bot := threatintel.ClaimedBotFromUA(ua)
	if bot == "" {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	// Static range is the fast positive path.
	if threatintel.DefaultRanges().IPInBot(ip, bot) {
		return true
	}
	// Operator IP-range bots (AI agents) verify synchronously, no rDNS.
	if threatintel.OperatorBotIPVerified(bot, ip) {
		return true
	}
	// Cache lookup: valid positive -> verified, valid negative -> false
	// (ConfirmedNegative handles it), no entry -> enqueue and fail open.
	if c.cacheGet != nil {
		if verified, valid := c.cacheGet(ip, bot); valid {
			return verified
		}
	}
	// Enqueue async verification only when a later scan can read the result;
	// otherwise there is no bounded pending window to route through challenge.
	if c.async != nil && c.cacheGet != nil {
		c.async.Enqueue(ip, bot)
	}
	return false
}

// ConfirmedNegative reports whether the rDNS cache has a definitive
// negative result for this IP+UA pair. Called from scan() to decide
// whether to promote uaKindClaimedBot to uaKindClaimedBotNegative.
func (c verifyingClassifier) ConfirmedNegative(ipStr, ua string) bool {
	bot := threatintel.ClaimedBotFromUA(ua)
	if bot == "" {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil || c.cacheGet == nil {
		return false
	}
	verified, valid := c.cacheGet(ip, bot)
	return valid && !verified
}

func (c verifyingClassifier) VerificationPending(ipStr, ua string) bool {
	bot := threatintel.ClaimedBotFromUA(ua)
	if bot == "" {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil || c.async == nil || c.cacheGet == nil {
		return false
	}
	if threatintel.DefaultRanges().IPInBot(ip, bot) || threatintel.OperatorBotIPVerified(bot, ip) {
		return false
	}
	if _, valid := c.cacheGet(ip, bot); valid {
		return false
	}
	return c.async.Pending(ip, bot)
}

var (
	globalBotVerifier *threatintel.AsyncBotVerifier
	globalBotGet      func(net.IP, string) (bool, bool)
	botMu             sync.RWMutex
)

// SetBotVerifier installs the daemon-lifetime async verifier and cache
// reader. Called from daemon.go after the store and goroutine are ready.
func SetBotVerifier(v *threatintel.AsyncBotVerifier, get func(net.IP, string) (bool, bool)) {
	botMu.Lock()
	defer botMu.Unlock()
	globalBotVerifier = v
	globalBotGet = get
}

// currentBotClassifier returns the appropriate botClassifier based on
// config. When bot_verify_enabled is false, falls back to the
// static-only classifier so DNS calls are never made.
func currentBotClassifier(cfg *config.Config) botClassifier {
	if cfg == nil || !cfg.BotVerifyEnabled() {
		return staticAllowlistClassifier{}
	}
	botMu.RLock()
	defer botMu.RUnlock()
	return newVerifyingClassifier(globalBotVerifier, globalBotGet)
}
