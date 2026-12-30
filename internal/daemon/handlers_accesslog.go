package daemon

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
)

// Real-time access log handler for detecting wp-login.php brute force and
// xmlrpc.php abuse. Watches the LiteSpeed/Apache Combined Log Format access
// log and tracks per-IP POST counts using a sliding time window.
//
// Emits the same check names as the periodic CheckWPBruteForce
// (wp_login_bruteforce, xmlrpc_abuse) so the existing auto-block pipeline
// handles them automatically.

const (
	// Sliding window for counting requests per IP.
	accessLogWindow = 5 * time.Minute

	// Threshold within the window. Lower than periodic checks because
	// we're watching in real-time and want fast response.
	accessLogWPLoginThreshold = 10

	// phpMyAdmin and the Joomla administrator run all their work through the
	// script that also takes the password, and the log cannot tell the two
	// apart, so ordinary work must stay below this.
	accessLogAdminPanelThreshold = 100

	// Eviction: how often to prune expired trackers.
	accessLogEvictInterval = 5 * time.Minute

	// Cooldown after an IP is flagged: don't re-alert for this long.
	// Prevents alert spam while auto-block processes the finding.
	accessLogBlockCooldown = 30 * time.Minute
)

// accessLogTracker tracks POST timestamps per endpoint for a single IP.
type accessLogTracker struct {
	mu              sync.Mutex
	wpLoginTimes    []time.Time
	xmlrpcTimes     []time.Time
	adminPanelTimes []time.Time
	wpLoginAlerted  bool
	xmlrpcAlerted   bool
	// adminPanelAlertedAt is when the last admin panel alert fired. No scan
	// counts these requests again, so the alert expires by its own age: an
	// address that passes its challenge and never pauses is counted anew.
	adminPanelAlertedAt time.Time
	lastSeen            time.Time
	generation          uint64
	evicting            bool
}

// accessLogTrackers holds per-IP state. sync.Map for concurrent handler access.
var accessLogTrackers sync.Map // key: source + IP string → value: *accessLogTracker

// accessLogTrackerCount approximates the live entry count in
// accessLogTrackers. sync.Map exposes no Len(); maintaining a side
// counter is the canonical workaround. Used to trigger eager
// eviction during a DDoS burst, where the 5-min timer alone would
// let the map grow into the hundreds of thousands of unique IPs
// before the next prune.
var (
	accessLogTrackerCount   atomic.Int64
	accessLogEagerEvictTrip = make(chan struct{}, 1)
)

// accessLogEvictSoftCap is the live-entry threshold above which the
// hot path nudges the eviction goroutine to run sooner than the
// 5-min ticker. Picked to be well below typical memory limits even
// at the worst per-tracker size (~256 bytes) so a 100k entry
// burst stays under 32 MB.
const (
	accessLogEvictSoftCap       int64 = 50000
	accessLogEvictTargetPercent int64 = 95
)

type accessLogEvictionCandidate struct {
	key        string
	tracker    *accessLogTracker
	lastSeen   time.Time
	generation uint64
}

// discoverAccessLogPath returns the first access log path that exists,
// consulting the platform detector for OS/web-server specific candidates.
func discoverAccessLogPath() string {
	info := platform.Detect()
	for _, p := range info.AccessLogPaths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// WatchedAccessLog is the web access log the daemon watches, empty when no
// candidate exists.
func WatchedAccessLog() string { return discoverAccessLogPath() }

// AccessLogLineReadable reports whether the access log handler can read the
// client and request of line.
func AccessLogLineReadable(line string) bool {
	raw, method, _, ok := accessLogIPMethodPath(line)
	if !ok || method == "" || method == "-" {
		return false
	}
	addr, err := netip.ParseAddr(raw)
	return err == nil && addr.Zone() == ""
}

// parseAccessLogBruteForce is the LogLineHandler for the Apache/LiteSpeed
// Combined Log Format access log. It parses each line, tracks per-IP POST
// counts to wp-login.php and xmlrpc.php, and emits findings when thresholds
// are crossed.
func parseAccessLogBruteForce(line string, cfg *config.Config) []alert.Finding {
	return parseAccessLogBruteForceForLog(line, cfg, true)
}

func accessLogHandlerForPath(path string) LogLineHandler {
	central := platform.Detect().IsCPanelCentralAccessLog(path)
	return func(line string, cfg *config.Config) []alert.Finding {
		return parseAccessLogBruteForceForLog(line, cfg, central)
	}
}

func parseAccessLogBruteForceForLog(line string, cfg *config.Config, central bool) []alert.Finding {
	// Fast reject: only care about POST requests to known attack targets.
	if !strings.Contains(line, "POST") {
		return nil
	}

	raw, method, path, ok := accessLogIPMethodPath(line)
	if !ok {
		return nil
	}
	return webLoginFindings("", raw, method, path, cfg, central)
}

// webLoginFindings counts one logged request toward its client's login brute
// force totals and reports those that reach a threshold. Each log counts
// under its own source: a request a proxy passed to a web server on the same
// host is in both logs and is still one attempt.
func webLoginFindings(producer admission.ProducerID, raw, method, path string, cfg *config.Config, central bool) []alert.Finding {
	// The web server writes the peer as a bare address; act only on its
	// canonical form, so a block names what the firewall matches.
	peer, err := netip.ParseAddr(raw)
	if err != nil || peer.Zone() != "" {
		return nil
	}
	ip := peer.Unmap().String()
	// The panel's own log carries requests a cPanel proxy subdomain passed
	// through the web server. The reader identifies the log's provenance.
	if checks.IsProxiedPanelRequest(path, central) {
		return nil
	}

	// A replacement supplied by a proxy or header cannot establish a
	// local connection. Keep the alert without naming a block target.
	unverified := peer.Unmap().IsLoopback() && (producer == checkpolicy.ProducerHAProxyRewritten ||
		producer == "" && checks.CurrentHTTPRewrite().State != checks.RewriteNone)
	if !unverified && checks.IsLocalOrInfraIP(ip, cfg) {
		return nil
	}

	if method != "POST" {
		return nil
	}

	paths := checks.RequestPaths(path)
	isWPLogin := checks.PathsNameScript(paths, "wp-login.php")
	isXMLRPC := checks.PathsNameScript(paths, "xmlrpc.php")
	isAdminPanel := isAdminPanelRequest(paths)
	xmlrpcThreshold := effectiveAccessLogXMLRPCThreshold(cfg)
	if isXMLRPC && xmlrpcThreshold <= 0 {
		isXMLRPC = false
	}

	if !isWPLogin && !isXMLRPC && !isAdminPanel {
		return nil
	}
	// A trusted proxy's address stands for every visitor behind it. This
	// path reads only the direct peer, so it leaves forwarded requests to
	// the scheduled scan, which reads the client from X-Forwarded-For when
	// the log records it.
	if !unverified && checks.IsTrustedProxy(ip, cfg) {
		return nil
	}

	source := ""
	if producer != "" {
		source = string(producer) + " "
	}
	now := logNow()
	if replayTooOldToAct(now) {
		source = "historical " + source
	}
	tracker := loadAccessLogTracker(source+ip, now)
	defer tracker.mu.Unlock()

	tracker.lastSeen = now
	tracker.generation++
	cutoff := now.Add(-accessLogWindow)

	var results []alert.Finding
	label, attribution := ip, admission.AttributionHTTPPeer
	if unverified {
		ip, label, attribution = "", "an unverified client", admission.AttributionUnknown
	}

	// Once a per-tier alert has fired, skip pruneAndAppend until cooldown
	// clears the `alerted` flag. The slice would otherwise grow on every
	// event during a sustained burst (potentially tens of thousands of
	// entries for a 5-min window at 100 rps), wasting CPU on prune passes
	// whose result is never consumed: the `alerted` flag already prevents
	// re-alerts, and the eviction loop trims the slice on its own schedule.
	//
	// Safety: evictAccessLogState resets `alerted` once `lastSeen` is older
	// than `cooldownCutoff` (30 min of silence by default). By that point
	// the same eviction call has also pruned the slice to empty (window is
	// 5 min, so any remaining timestamp is far past cutoff), so the next
	// matching event correctly starts a fresh count from 1. An alert the full
	// queue refused clears the flag at once, so only the entries that decide
	// the threshold are kept.
	if isWPLogin && !tracker.wpLoginAlerted {
		tracker.wpLoginTimes = newestTimes(pruneAndAppend(tracker.wpLoginTimes, cutoff, now), accessLogWPLoginThreshold)

		if len(tracker.wpLoginTimes) >= accessLogWPLoginThreshold {
			tracker.wpLoginAlerted = true
			results = append(results, alert.Finding{
				Severity:    alert.Critical,
				Check:       "wp_login_bruteforce",
				Message:     fmt.Sprintf("WordPress login brute force from %s: %d POSTs in %v (real-time)", label, len(tracker.wpLoginTimes), accessLogWindow),
				Details:     "Real-time detection: high rate of POST requests to wp-login.php",
				Timestamp:   now,
				SourceIP:    ip,
				Attribution: attribution,
			})
		}
	}

	if isXMLRPC && !tracker.xmlrpcAlerted {
		tracker.xmlrpcTimes = newestTimes(pruneAndAppend(tracker.xmlrpcTimes, cutoff, now), xmlrpcThreshold)

		if len(tracker.xmlrpcTimes) >= xmlrpcThreshold {
			tracker.xmlrpcAlerted = true
			results = append(results, alert.Finding{
				Severity:    alert.Critical,
				Check:       "xmlrpc_abuse",
				Message:     fmt.Sprintf("XML-RPC abuse from %s: %d POSTs in %v (real-time)", label, len(tracker.xmlrpcTimes), accessLogWindow),
				Details:     "Real-time detection: high rate of POST requests to xmlrpc.php (brute force or amplification)",
				Timestamp:   now,
				SourceIP:    ip,
				Attribution: attribution,
			})
		}
	}

	// Only the last window of the cooldown can contribute to the next alert.
	if isAdminPanel && now.Sub(tracker.adminPanelAlertedAt) >= accessLogBlockCooldown-accessLogWindow {
		tracker.adminPanelTimes = newestTimes(pruneAndAppend(tracker.adminPanelTimes, cutoff, now), accessLogAdminPanelThreshold)
		if len(tracker.adminPanelTimes) >= accessLogAdminPanelThreshold && now.Sub(tracker.adminPanelAlertedAt) >= accessLogBlockCooldown {
			tracker.adminPanelAlertedAt = now
			results = append(results, alert.Finding{
				Severity:    alert.Critical,
				Check:       "admin_panel_bruteforce",
				Message:     fmt.Sprintf("Admin panel brute force from %s: %d POSTs in %v (real-time)", label, len(tracker.adminPanelTimes), accessLogWindow),
				Details:     "Real-time detection: high rate of POST requests to phpMyAdmin or the Joomla administrator",
				Timestamp:   now,
				SourceIP:    ip,
				Attribution: attribution,
			})
		}
	}

	return results
}

// releaseAccessLogAlert undoes the alert claim of f, which the full alert
// queue refused, so its client's next request raises it again. line is the
// request that raised it. A tracker records nothing after its alert, so the
// newest entry tells whether the claim is still f's.
func releaseAccessLogAlert(f alert.Finding, line string) {
	raw, _, _, _ := accessLogIPMethodPath(line)
	peer, err := netip.ParseAddr(raw)
	if err != nil {
		return
	}
	v, ok := accessLogTrackers.Load(peer.Unmap().String())
	if !ok {
		return
	}
	tracker := v.(*accessLogTracker)
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	alerted, times := &tracker.wpLoginAlerted, tracker.wpLoginTimes
	switch f.Check {
	case "xmlrpc_abuse":
		alerted, times = &tracker.xmlrpcAlerted, tracker.xmlrpcTimes
	case "admin_panel_bruteforce":
		if tracker.adminPanelAlertedAt.Equal(f.Timestamp) {
			tracker.adminPanelAlertedAt = time.Time{}
		}
		return
	}
	if len(times) > 0 && times[len(times)-1].Equal(f.Timestamp) {
		*alerted = false
	}
}

func effectiveAccessLogXMLRPCThreshold(cfg *config.Config) int {
	if cfg == nil {
		return config.DefaultXMLRPCThreshold
	}
	return cfg.Thresholds.XMLRPCThreshold
}

func loadAccessLogTracker(ip string, now time.Time) *accessLogTracker {
	for {
		val, loaded := accessLogTrackers.LoadOrStore(ip, &accessLogTracker{lastSeen: now})
		tracker := val.(*accessLogTracker)
		if !loaded && accessLogTrackerCount.Add(1) > accessLogEvictSoftCap {
			signalAccessLogEagerEviction()
		}

		tracker.mu.Lock()
		if !tracker.evicting {
			return tracker
		}
		tracker.mu.Unlock()

		if accessLogTrackers.CompareAndDelete(ip, tracker) {
			decrementAccessLogTrackerCount()
		}
	}
}

func signalAccessLogEagerEviction() {
	select {
	case accessLogEagerEvictTrip <- struct{}{}:
	default:
	}
}

// pruneAndAppend removes entries older than cutoff and appends now.
func pruneAndAppend(times []time.Time, cutoff, now time.Time) []time.Time {
	recent := times[:0]
	for _, t := range times {
		if !t.Before(cutoff) {
			recent = append(recent, t)
		}
	}
	return append(recent, now)
}

// newestTimes keeps the last limit entries.
func newestTimes(times []time.Time, limit int) []time.Time {
	return times[max(0, len(times)-limit):]
}

// StartAccessLogEviction starts a background goroutine that prunes expired
// tracker entries to prevent unbounded memory growth. Same pattern as
// StartModSecEviction.
func StartAccessLogEviction(stopCh <-chan struct{}) {
	obs.Go("accesslog-eviction", func() {
		ticker := time.NewTicker(accessLogEvictInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				evictAccessLogState(now)
			case <-accessLogEagerEvictTrip:
				// Soft-cap signal from the hot path. Run an
				// immediate eviction so a DDoS burst of unique
				// IPs cannot grow the tracker map past memory
				// budget before the next 5-min tick.
				evictAccessLogState(time.Now())
			}
		}
	})
}

func evictAccessLogState(now time.Time) {
	evictAccessLogStateWithCap(now, accessLogEvictSoftCap)
}

func evictAccessLogStateWithCap(now time.Time, cap int64) {
	cutoff := now.Add(-accessLogWindow)
	cooldownCutoff := now.Add(-accessLogBlockCooldown)
	candidates := make([]accessLogEvictionCandidate, 0)

	accessLogTrackers.Range(func(key, value any) bool {
		ip := key.(string)
		tracker := value.(*accessLogTracker)
		tracker.mu.Lock()
		if tracker.evicting {
			tracker.mu.Unlock()
			return true
		}

		// Prune old timestamps.
		tracker.wpLoginTimes = pruneSlice(tracker.wpLoginTimes, cutoff)
		tracker.xmlrpcTimes = pruneSlice(tracker.xmlrpcTimes, cutoff)
		tracker.adminPanelTimes = pruneSlice(tracker.adminPanelTimes, cutoff)

		// Reset alerted flags after cooldown so the IP can be re-detected
		// if it comes back after the block expires.
		if tracker.wpLoginAlerted && tracker.lastSeen.Before(cooldownCutoff) {
			tracker.wpLoginAlerted = false
		}
		if tracker.xmlrpcAlerted && tracker.lastSeen.Before(cooldownCutoff) {
			tracker.xmlrpcAlerted = false
		}

		empty := len(tracker.wpLoginTimes) == 0 && len(tracker.xmlrpcTimes) == 0 &&
			len(tracker.adminPanelTimes) == 0 && tracker.lastSeen.Before(cooldownCutoff)

		if empty {
			deleteAccessLogTrackerLocked(ip, tracker)
		} else {
			candidates = append(candidates, accessLogEvictionCandidate{
				key:        ip,
				tracker:    tracker,
				lastSeen:   tracker.lastSeen,
				generation: tracker.generation,
			})
		}
		tracker.mu.Unlock()
		return true
	})

	enforceAccessLogTrackerCap(candidates, cap)
}

func enforceAccessLogTrackerCap(candidates []accessLogEvictionCandidate, cap int64) {
	if cap <= 0 || accessLogTrackerCount.Load() <= cap {
		return
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].lastSeen.Before(candidates[j].lastSeen)
	})

	target := cap * accessLogEvictTargetPercent / 100
	for _, candidate := range candidates {
		if accessLogTrackerCount.Load() <= target {
			return
		}

		tracker := candidate.tracker
		tracker.mu.Lock()
		if !tracker.evicting &&
			tracker.generation == candidate.generation &&
			tracker.lastSeen.Equal(candidate.lastSeen) {
			deleteAccessLogTrackerLocked(candidate.key, tracker)
		}
		tracker.mu.Unlock()
	}
}

func deleteAccessLogTrackerLocked(key string, tracker *accessLogTracker) {
	tracker.evicting = true
	if accessLogTrackers.CompareAndDelete(key, tracker) {
		decrementAccessLogTrackerCount()
	}
}

func decrementAccessLogTrackerCount() {
	for {
		current := accessLogTrackerCount.Load()
		if current <= 0 {
			return
		}
		if accessLogTrackerCount.CompareAndSwap(current, current-1) {
			return
		}
	}
}

// accessLogIPMethodPath extracts client IP, request method, and request path
// from an Apache/LiteSpeed Combined Log Format line without allocating a
// string slice. Hot path: each domlog line that survives the "POST" prefilter
// hits this. strings.Fields allocates len(fields)+1 strings per call; this
// scanner only returns sub-strings that share the input's backing array.
func accessLogIPMethodPath(line string) (ip, method, path string, ok bool) {
	n := len(line)
	i := 0
	for i < n && isAccessLogSpace(line[i]) {
		i++
	}
	start := i
	for i < n && !isAccessLogSpace(line[i]) {
		i++
	}
	ip = line[start:i]
	if ip == "" {
		return "", "", "", false
	}
	// A remote user may contain spaces and brackets. Its quotes are escaped,
	// so only the timestamp ends with a bracket, blanks and a literal quote.
	for ; i < n; i++ {
		if line[i] != ']' {
			continue
		}
		j := i + 1
		for j < n && isAccessLogSpace(line[j]) {
			j++
		}
		if j > i+1 && j < n && line[j] == '"' {
			i = j
			break
		}
	}
	var fields [2]string
	for f := range fields {
		for i < n && isAccessLogSpace(line[i]) {
			i++
		}
		if i >= n {
			return "", "", "", false
		}
		start = i
		for i < n && !isAccessLogSpace(line[i]) {
			i++
		}
		fields[f] = line[start:i]
	}
	method = fields[0]
	for len(method) > 0 && method[0] == '"' {
		method = method[1:]
	}
	for len(method) > 0 && method[len(method)-1] == '"' {
		method = method[:len(method)-1]
	}
	return ip, method, fields[1], true
}

func isAccessLogSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\v' || b == '\f' || b == '\r'
}

// adminPanelDirs hold high-confidence non-WP admin panels suitable for an
// automatic response. Drupal /user/login, Tomcat /manager/html, generic
// /admin/login.php, /mysql/ are intentionally EXCLUDED because they're either
// too generic (FP risk on shared hosting) or use a different attack shape
// (Basic auth vs. POST forms).
var adminPanelDirs = []string{"/phpmyadmin/", "/pma/", "/phpMyAdmin/", "/administrator/"}

// The index can have trailing path info. A longer filename or a redirect
// parameter containing the script name does not run it.
func isAdminPanelRequest(paths []string) bool {
	for _, dir := range adminPanelDirs {
		index := dir + "index.php"
		for _, p := range paths {
			if strings.HasSuffix(p, dir) || strings.HasSuffix(p, index) || strings.Contains(p, index+"/") {
				return true
			}
		}
	}
	return false
}

func pruneSlice(times []time.Time, cutoff time.Time) []time.Time {
	recent := times[:0]
	for _, t := range times {
		if !t.Before(cutoff) {
			recent = append(recent, t)
		}
	}
	return recent
}
