package checks

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// domlogDiscoveryDropped counts per-vhost log paths the discovery helper
// dropped silently (broken symlink, Stat failure). Same family of
// hidden-input bug as the lex-order issue scanDomlogs already fixed:
// without telemetry, operators have no way to notice when discovery
// loses a sizable fraction of the vhosts they expected to scan.
var (
	domlogDiscoveryDropped     *metrics.CounterVec
	domlogDiscoveryDroppedOnce sync.Once
)

func observeDomlogDrop(reason string) {
	domlogDiscoveryDroppedOnce.Do(func() {
		domlogDiscoveryDropped = metrics.NewCounterVec(
			"csm_checks_domlog_discovery_dropped_total",
			"Per-vhost access-log paths the WP brute-force domlog discovery helper dropped before scanning. Labels: reason (evalsymlinks_error|stat_error). Steady growth means a chunk of vhosts is being silently skipped each cycle -- usually a broken symlink farm or a permissions regression on the log directory. Stale-mtime drops are intentional filtering, not counted here.",
			[]string{"reason"},
		)
		metrics.MustRegister("csm_checks_domlog_discovery_dropped_total", domlogDiscoveryDropped)
	})
	domlogDiscoveryDropped.With(reason).Inc()
}

const (
	wpLoginThreshold = 20 // attempts per IP across all logs
	// xmlrpcThreshold is the fallback used only when emitLegacy is called with a
	// nil config (tests). The live default comes from config
	// (thresholds.xmlrpc_threshold, default DefaultXMLRPCThreshold); keep this in
	// sync with that default.
	xmlrpcThreshold  = 100
	ftpFailThreshold = 10
	webmailThreshold = 10
	apiFailThreshold = 10

	// cpanelFailWindow is how close together the failures above must be.
	cpanelFailWindow = time.Hour

	// One address posting this many comments or reviews within the window,
	// across all sites, is flooding them.
	wpCommentFloodThreshold = 10
	wpCommentFloodWindow    = 30 * time.Minute

	// domlogTailLines is the built-in default for how many trailing lines
	// to read from each domlog. Operators can override via
	// cfg.Thresholds.DomlogTailLines. 500 covers ~10 minutes of traffic
	// on a busy site.
	domlogTailLines = 500

	// domlogMaxAge skips domlogs not modified recently (inactive sites).
	domlogMaxAge = 30 * time.Minute

	// domlogMaxFiles caps the number of domlogs scanned per cycle
	// to prevent unbounded I/O on servers with thousands of domains.
	domlogMaxFiles = 1000
)

// CheckWPBruteForce detects brute force attacks against wp-login.php and
// xmlrpc.php by scanning access logs. Always scans per-domain domlogs
// because on LiteSpeed+cPanel, virtual host traffic only appears there.
// The central access log is scanned as a supplement.
//
// Aggregates per-IP counts across ALL domains -- catches attackers who
// distribute requests across many sites to stay under per-site thresholds.
func CheckWPBruteForce(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	window := cfg.Thresholds.BruteForceWindow
	if window <= 0 {
		window = 5000
	}

	// Direct callers also need to know whether this scan read its inputs.
	if incompleteCollectorFrom(ctx) == nil {
		ctx, _ = withIncompleteCheckCollector(ctx)
	}
	stats := newDomlogStats()
	stats.beginScan(ctx, cfg)
	stats.callers = loadWebshellCallers(ctx, store)
	hostInfo := platform.Detect()
	var centralPath, centralWriter string
	var centralRecords []syslogRecord
	firstUID := firstAccountUID()
	for _, p := range hostInfo.AccessLogPaths {
		records, writer, err := readAccessLog(p, window, firstUID, osFS.Open)
		markScanReadError(ctx, "wp_bruteforce", err)
		if len(records) > 0 {
			centralPath, centralRecords, centralWriter = p, records, writer
			break
		}
	}

	if len(centralRecords) != 0 {
		stats.commentCopies.site = make(map[commentRequest]int)
	}

	// 1. Per-domain domlogs -- primary source on LiteSpeed.
	// Glob both SSL and non-SSL logs: attackers may use HTTP.
	scanned := scanDomlogsStats(ctx, cfg, stats, centralPath, func(err error) {
		markTenantReadError(ctx, "wp_bruteforce", err)
	})

	// 2. Central access log -- supplement for non-vhost traffic.
	// On LiteSpeed this mostly has WHM/server-level requests.
	// Apache can log the same request here and in a site log. The login,
	// XML-RPC, user enumeration and comment counters match those copies
	// after the site logs have been read.
	central := hostInfo.IsCPanelCentralAccessLog(centralPath)
	for _, r := range centralRecords {
		rec, ok := parseDomlogScanRecord(r.text)
		if !ok {
			continue
		}
		rec.ref = r
		rec.Central = central
		rec.commentLog = commentCentral
		rec.writer, rec.path = centralWriter, centralPath
		stats.scan(rec, cfg, currentBotClassifier(cfg))
	}

	findings := stats.finishScan(ctx, cfg)
	// Replace the generic legacy Details with the actual scanned-file count.
	for i := range findings {
		if findings[i].Details == legacyDomlogDetails {
			findings[i].Details = "Aggregated across " + itoa(scanned) + " per-vhost access logs"
		}
	}
	return findings
}

// knownCentralAccessLogPaths lists central web-server log paths that may
// appear in broad per-vhost glob patterns. CheckWPBruteForce tails these on
// its own pass, so per-vhost discovery filters them to avoid counting the
// same lines twice.
var knownCentralAccessLogPaths = []string{
	"/var/log/apache2/access.log",
	"/var/log/apache2/access_log",
	"/var/log/httpd/access.log",
	"/var/log/httpd/access_log",
	"/var/log/nginx/access.log",
	"/usr/local/lsws/logs/access.log",
}

// discoverFreshDomlogs returns per-vhost access-log paths ready to tail.
// It globs platform.DomlogGlobs, dedupes by resolved-symlink real path,
// excludes the well-known central logs (so they are not double-counted),
// drops files untouched in the last maxAge, ranks survivors with
// rankDomlogs, and caps the result at maxFiles.
//
// Mtime-desc + cap is the fairness invariant: lexical glob order plus a
// hard cap would systematically hide brute force on late-alphabet
// domains. maxFiles <= 0 falls back to the built-in domlogMaxFiles
// default; maxAge <= 0 falls back to the built-in domlogMaxAge default.
// A canceled ctx returns nil and stops before any further work.
//
// Shared by scanDomlogs and scanDomlogsStats so the discovery semantics
// stay locked together; each caller layers its own per-line aggregator
// on top.
func discoverFreshDomlogs(ctx context.Context, maxFiles int, maxAge time.Duration) []string {
	return discoverFreshDomlogsWithErrors(ctx, maxFiles, maxAge, nil)
}

// globDomlogs globs one access-log pattern. A pattern below an account root
// also covers registered homes on further partitions (/home2), where those
// accounts keep their logs. A directory that cannot be listed is an error
// next to the logs found elsewhere, never a reason to leave those unread.
func globDomlogs(pattern string) ([]string, error) {
	matches, firstErr := scanGlob(pattern)
	roots := accountHomeRoots()
	for _, root := range roots {
		rel, ok := strings.CutPrefix(pattern, filepath.Clean(root)+"/")
		if !ok {
			continue
		}
		accountPattern, suffix, _ := strings.Cut(rel, "/")
		// Only extend patterns that stay inside the selected account.
		if !filepath.IsLocal(suffix) {
			return matches, firstErr
		}
		homes, err := registeredVolumes.get(roots, time.Now()).presentHomes()
		if firstErr == nil {
			firstErr = err
		}
		for _, home := range homes {
			match, err := filepath.Match(accountPattern, home.Name())
			if err != nil {
				return matches, err
			}
			if !match {
				continue
			}
			extra, err := scanGlob(home.Path() + "/" + suffix)
			if firstErr == nil {
				firstErr = err
			}
			matches = append(matches, extra...)
		}
		return matches, firstErr
	}
	return matches, firstErr
}

// Stateful consumers must preserve findings when discovery could not enumerate
// their logs. Best-effort traffic summaries can leave onError nil.
func discoverFreshDomlogsWithErrors(ctx context.Context, maxFiles int, maxAge time.Duration, onError func(error)) []string {
	return discoverFreshDomlogsExcluding(ctx, maxFiles, maxAge, onError, "")
}

func discoverFreshDomlogsExcluding(ctx context.Context, maxFiles int, maxAge time.Duration, onError func(error), centralPath string) []string {
	if maxFiles <= 0 {
		maxFiles = domlogMaxFiles
	}
	if maxAge <= 0 {
		maxAge = domlogMaxAge
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil
	}

	platformInfo := platform.Detect()
	globs := platformInfo.DomlogGlobs
	centralLogs := centralAccessLogSet(platformInfo.AccessLogPaths)
	// Only the selected candidate is scanned centrally. Exclude its aliases,
	// while keeping unselected candidates eligible for per-vhost discovery.
	addCentralAccessLog(centralLogs, centralPath)
	// The two protocol names can be hard links, including to a central log.
	// An append changes ctime, so identify a stream by device and inode alone.
	seenFiles := make(map[[2]uint64]bool)
	alreadyCounted := func(info os.FileInfo) bool {
		id, ok := selfWriteIdentityFromFileInfo(info)
		if !ok {
			return false
		}
		key := [2]uint64{id.Device, id.Inode}
		seen := seenFiles[key]
		seenFiles[key] = true
		return seen
	}
	for path := range centralLogs {
		if info, err := osFS.Stat(path); err == nil {
			alreadyCounted(info)
		}
	}
	var domlogs []string
	for _, pattern := range globs {
		if err := ctx.Err(); err != nil {
			return nil
		}
		matches, err := globDomlogs(pattern)
		if err != nil && onError != nil {
			onError(err)
		}
		domlogs = append(domlogs, matches...)
	}

	firstUID := firstAccountUID()
	fresh := make([]domlogEntry, 0, len(domlogs))
	seen := make(map[string]bool)
	cutoff := time.Now().Add(-maxAge)

	for _, dl := range domlogs {
		if err := ctx.Err(); err != nil {
			return nil
		}

		if platformInfo.CPanelDomlogNames && !cPanelAccessLogName(filepath.Base(dl)) {
			continue
		}

		// Several globs or a symlinked log
		// directory can name the same file; dedupe on the real path.
		real, err := filepath.EvalSymlinks(dl)
		if err != nil {
			if onError != nil {
				// EvalSymlinks reports a link loop without wrapping ELOOP.
				// Ask the kernel whether the path has a readable target.
				if _, statErr := osFS.Stat(dl); userDirFolderAbsent(statErr) {
					err = statErr
				}
				onError(err)
			}
			observeDomlogDrop("evalsymlinks_error")
			continue
		}
		if InJailMount(real) || seen[real] || centralLogs[real] {
			continue
		}
		seen[real] = true
		// A link an account placed can lead to another service's log.
		if platformInfo.CPanelDomlogNames && !cPanelAccessLogName(filepath.Base(real)) {
			continue
		}

		// Inactive sites add no signal; filter before the cap so they
		// cannot crowd active sites out of the budget.
		info, err := osFS.Stat(real)
		if err != nil {
			if onError != nil {
				onError(err)
			}
			observeDomlogDrop("stat_error")
			continue
		}
		if !info.Mode().IsRegular() || info.ModTime().Before(cutoff) || alreadyCounted(info) {
			continue
		}

		uid, _, _ := sensitiveFileOwnership(info)
		fresh = append(fresh, domlogEntry{path: real, mtime: info.ModTime(), writer: uid, byAccount: accountWritableLog(info, firstUID)})
	}

	if err := ctx.Err(); err != nil {
		return nil
	}

	rankDomlogs(fresh)
	if len(fresh) > maxFiles {
		fresh = fresh[:maxFiles]
	}

	out := make([]string, len(fresh))
	for i, e := range fresh {
		out[i] = e.path
	}
	return out
}

type domlogEntry struct {
	path  string
	mtime time.Time
	// writer owns the file; byAccount is set when a site account can write it.
	writer    uint32
	byAccount bool
	turn      int
}

// rankDomlogs orders logs newest first, the server's own before any an
// account can write. Those take turns by owner, so an account that creates
// many files gives up only its own place under the file cap.
func rankDomlogs(logs []domlogEntry) {
	sort.Slice(logs, func(i, j int) bool {
		if logs[i].mtime.Equal(logs[j].mtime) {
			return logs[i].path < logs[j].path
		}
		return logs[i].mtime.After(logs[j].mtime)
	})
	turns := make(map[uint32]int)
	for i := range logs {
		if logs[i].byAccount {
			turns[logs[i].writer]++
			logs[i].turn = turns[logs[i].writer]
		}
	}
	sort.SliceStable(logs, func(i, j int) bool { return logs[i].turn < logs[j].turn })
}

// firstAccountUID is the lowest UID a site account can have here. A raised
// UID_MIN does not move accounts created before it.
func firstAccountUID() uint32 {
	const usual = 1000
	uid, err := platform.FirstRegularUID()
	if err != nil {
		return usual
	}
	return min(uid, usual)
}

// accountWritableLog reports whether someone other than the server can write
// the log. Such a log names whatever address its writer likes.
func accountWritableLog(info os.FileInfo, firstUID uint32) bool {
	if info.Mode()&0o002 != 0 {
		return true
	}
	uid, gid, ok := sensitiveFileOwnership(info)
	if !ok {
		return false
	}
	return accountID(uid, os.Geteuid(), firstUID) || info.Mode()&0o020 != 0 && accountID(gid, os.Getegid(), firstUID)
}

// accountID reports whether a user or group ID can be a site account's. own
// is CSM's ID, which is root except in tests.
func accountID(id uint32, own int, firstUID uint32) bool {
	const nobody = 65534 // LiteSpeed logs as nobody.
	return id >= firstUID && id != nobody && int64(id) != int64(own)
}

// cPanel keeps separate HTTP and HTTPS files. Older layouts can use _log.
func cPanelAccessLogName(name string) bool {
	if strings.TrimSpace(name) != name || strings.HasSuffix(name, "-bytes_log") {
		return false
	}
	for _, suffix := range []string{"-ssl_log", "_log"} {
		if domain, ok := strings.CutSuffix(name, suffix); ok {
			return cleanDomlogDomain(domain) != ""
		}
	}
	if cleanDomlogDomain(name) == "" {
		return false
	}
	// A recently rotated or compressed log can be newer than the active one.
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".gz", ".bz2", ".xz", ".zst":
		return false
	}
	return strings.Trim(ext, ".0123456789") != ""
}

func centralAccessLogSet(configured []string) map[string]bool {
	out := make(map[string]bool, len(knownCentralAccessLogPaths)+len(configured))
	for _, p := range knownCentralAccessLogPaths {
		addCentralAccessLog(out, p)
	}
	// Multiple AccessLogPaths are fallback candidates; CheckWPBruteForce
	// tails only the first one with data, so excluding every candidate here
	// would drop later logs that were never scanned centrally.
	if len(configured) == 1 {
		addCentralAccessLog(out, configured[0])
	}
	return out
}

func addCentralAccessLog(out map[string]bool, path string) {
	if path == "" {
		return
	}
	out[path] = true
	if real, err := filepath.EvalSymlinks(path); err == nil {
		out[real] = true
	}
}

// effectiveDomlogTailLines returns the operator-configured
// thresholds.domlog_tail_lines value or the built-in default when unset.
func effectiveDomlogTailLines(cfg *config.Config) int {
	if cfg == nil || cfg.Thresholds.DomlogTailLines <= 0 {
		return domlogTailLines
	}
	return cfg.Thresholds.DomlogTailLines
}

// effectiveDomlogMaxAge returns the operator-configured
// thresholds.domlog_max_age_min as a Duration, or the built-in default
// when unset.
func effectiveDomlogMaxAge(cfg *config.Config) time.Duration {
	if cfg == nil || cfg.Thresholds.DomlogMaxAgeMin <= 0 {
		return domlogMaxAge
	}
	return time.Duration(cfg.Thresholds.DomlogMaxAgeMin) * time.Minute
}

// readAccessLog judges the open file because the path can change after discovery.
// Central logs may be symlinks. Site paths have already been resolved.
func readAccessLog(path string, lines int, firstUID uint32, open func(string) (*os.File, error)) ([]syslogRecord, string, error) {
	f, err := open(path)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	writer := ""
	if accountWritableLog(info, firstUID) {
		writer = accountLogWriter(info, path, firstUID)
	}
	records, err := tailOpenFileRecords(f, lines)
	return records, writer, err
}

// tailDomlogsInto tails each discovered path and feeds every parsed
// access-log record into stats. Returns the number of files actually
// tailed (loop exits early if ctx is cancelled mid-pass).
//
// Single tail-and-aggregate loop shared by every domlog scanner so the
// per-file ctx gate, the parse-or-skip behaviour, and the scanned
// counter cannot drift between callers.
func tailDomlogsInto(ctx context.Context, paths []string, cfg *config.Config, stats *domlogStats, classifier botClassifier, tailLines int, onError func(error)) int {
	scanned := 0
	tlsRead := make(map[string]string)
	firstUID := firstAccountUID()
	for _, p := range paths {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				break
			}
		}
		records, writer, err := readAccessLog(p, tailLines, firstUID, openTenantRegularFile)
		if err != nil {
			if onError != nil {
				onError(err)
			}
			if records == nil {
				continue
			}
		}
		domain := domainFromDomlogPath(p)
		account := domainAccountOwner(domain)
		logKind := commentSiteLog(p, domain)
		for _, r := range records {
			rec, ok := parseDomlogScanRecord(r.text)
			if !ok {
				continue
			}
			rec.ref = r
			rec.Domain = domain
			rec.commentLog = logKind
			rec.writer, rec.path = writer, p
			rec.Account = account
			stats.scan(rec, cfg, classifier)
		}
		if logKind == commentSiteTLS || logKind == commentProxyTLS {
			if first, ok := tlsRead[domain]; ok {
				stats.finishSiteCopies(domain, first, writer)
			}
			tlsRead[domain] = writer
		}
		scanned++
	}
	return scanned
}

// domainFromDomlogPath derives the vhost from a per-domain domlog file
// path. Returns "" for paths that do not look like a domain log so the
// central access log and odd filenames do not pollute the per-IP vhost set.
func domainFromDomlogPath(p string) string {
	base := filepath.Base(p)
	if domain, ok := pleskDomlogDomain(p, base); ok {
		return cleanDomlogDomain(domain)
	}
	if domain, ok := trimDomlogSuffix(base); ok {
		return cleanDomlogDomain(domain)
	}
	return cleanDomlogDomain(base)
}

func pleskDomlogDomain(p, base string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(base)) {
	case "access_log", "access_ssl_log", "proxy_access_ssl_log":
		return filepath.Base(filepath.Dir(filepath.Dir(p))), true
	default:
		return "", false
	}
}

func trimDomlogSuffix(base string) (string, bool) {
	trimmed := strings.TrimSpace(base)
	low := strings.ToLower(trimmed)
	for _, suffix := range []string{
		".access.log",
		"-access.log",
		"_access.log",
		"-access_log",
		"_access_log",
		"-ssl_log",
		"_log",
		".log",
	} {
		if strings.HasSuffix(low, suffix) {
			return trimmed[:len(trimmed)-len(suffix)], true
		}
	}
	return trimmed, false
}

func cleanDomlogDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || len(domain) > 253 || !strings.Contains(domain, ".") {
		return ""
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") ||
		strings.Contains(domain, "..") {
		return ""
	}
	if net.ParseIP(domain) != nil {
		return ""
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
		for _, c := range label {
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return ""
		}
	}
	return domain
}

// scanDomlogsStats discovers per-vhost logs honouring the operator's
// thresholds and feeds each parsed record into stats. Returns the number
// of files actually tailed. onError gets every log that could not be found or
// read.
func scanDomlogsStats(ctx context.Context, cfg *config.Config, stats *domlogStats, centralPath string, onError func(error)) int {
	if cfg == nil {
		cfg = &config.Config{}
	}
	paths := discoverFreshDomlogsExcluding(ctx, cfg.Thresholds.DomlogMaxFiles, effectiveDomlogMaxAge(cfg), onError, centralPath)
	return tailDomlogsInto(ctx, paths, cfg, stats, currentBotClassifier(cfg), effectiveDomlogTailLines(cfg), onError)
}

// scanDomlogs is the legacy infra-IPs-only entry kept for test fixtures
// that drive the brute-force counters directly. Production code calls
// scanDomlogsStats. Both share discoverFreshDomlogs + tailDomlogsInto so
// path selection and per-file ctx semantics cannot diverge.
//
// maxFiles <= 0 falls back to the built-in domlogMaxFiles default.
func scanDomlogs(ctx context.Context, infraIPs []string, maxFiles int, wpLogin, xmlrpc, userEnum map[string]int) int {
	cfg := &config.Config{InfraIPs: infraIPs}
	stats := newDomlogStats()
	stats.wpLogin = wpLogin
	stats.xmlrpc = xmlrpc
	stats.userEnum = userEnum
	paths := discoverFreshDomlogs(ctx, maxFiles, 0)
	return tailDomlogsInto(ctx, paths, cfg, stats, nopBotClassifier{}, domlogTailLines, nil)
}

// countBruteForce parses Combined Log Format lines and increments per-IP
// counters via the shared domlogStats aggregator. Kept as a thin shim
// for tests that feed lines directly (no file discovery / tail step).
func countBruteForce(lines []string, infraIPs []string, wpLogin, xmlrpc, userEnum map[string]int) {
	cfg := &config.Config{InfraIPs: infraIPs}
	stats := newDomlogStats()
	stats.wpLogin = wpLogin
	stats.xmlrpc = xmlrpc
	stats.userEnum = userEnum
	for _, line := range lines {
		rec, ok := parseAccessLogRecord(line)
		if !ok {
			continue
		}
		stats.scan(rec, cfg, nopBotClassifier{})
	}
}

// syslogMessagesTailLinesDefault is the built-in fallback for the legacy
// direct CheckFTPLogins path used when no state store is available.
// Operator override: cfg.Thresholds.SyslogMessagesTailLines.
const syslogMessagesTailLinesDefault = 200

// CheckFTPLogins detects pure-ftpd brute force. With a state store it reads
// /var/log/messages forward-only and accumulates per-IP failures over a sliding
// window; without a store it falls back to the legacy per-cycle tail.
func CheckFTPLogins(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	// pure-ftpd's own journal entries already report each failure and login
	// as it happens; a line in the system log file could be anyone's.
	if ftpLoginsFromJournal.Load() {
		return nil
	}
	if cfg == nil {
		cfg = &config.Config{}
	}
	if store == nil {
		return checkFTPLoginsLegacy(ctx, cfg)
	}
	ftpTrackerMu.Lock()
	defer ftpTrackerMu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return nil
	}

	now := time.Now()
	initialRaw, _ := store.GetRaw(ftpTrackerKey)
	tracker := loadFTPFailTracker(store)

	records, next, skipped, err := readNewSyslogRecords(ftpSyslogPath, tracker.Follow)
	if err != nil {
		markScanReadError(ctx, "ftp_logins", err)
		return nil // leave stored state untouched
	}
	if skipped > 0 {
		observeFTPSkippedBytes(skipped)
	}

	windowMin := effectiveFTPFailWindowMin(cfg)
	tracker.evict(now, windowMin)
	cutoff := now.Add(-time.Duration(windowMin) * time.Minute)

	var findings []alert.Finding
	// An address is reported when this pass read a new failure for it. The
	// window still sums earlier failures, but a burst already reported is not
	// reported again on every scan while it ages out: the repeat would count
	// it again in the attack database and re-block an address the operator
	// unblocked.
	freshFailures := make(map[string]alert.Observation)
	for _, rec := range records {
		line := rec.text
		if !isPureFTPDLogFields(strings.Fields(line)) {
			continue
		}
		ip, account := ftpLoginFields(line)
		if account == "" {
			ip = PureFTPDClientIP(line)
		}
		if ignoredFTPClientIP(ip, cfg.InfraIPs) {
			continue
		}
		switch {
		case strings.Contains(line, "Authentication failed"), strings.Contains(line, "auth failed"):
			// Count the failure when the log recorded it, not when it was
			// read: a first run or a large gap catches up on hours or days
			// of history, and stamping that with now would turn scattered
			// failures into one burst and auto-block the address.
			at, ok := syslogLineTime(line, now)
			if !ok || at.After(now) {
				// A missing or future timestamp cannot safely seed a future
				// minute bucket that survives eviction indefinitely. Treat the
				// record as current, matching the timestamp-free fallback.
				at = now
			}
			if at.Before(cutoff) {
				continue
			}
			tracker.record(ip, at)
			// The newest new failure is the observation the report names.
			freshFailures[ip] = rec.observation(checkpolicy.ProducerFTPScan, at)
		case account != "":
			// Any local user can write this log: the login alerts but makes
			// no customer.
			login := ftpLoginFinding(ip, account, line, tracker.count(ip))
			login.Observation = rec.observation(checkpolicy.ProducerFTPScan, login.Timestamp)
			findings = append(findings, login)
		}
	}

	tracker.capIPs(maxTrackedIPs)
	for _, off := range tracker.offenders(ftpFailThreshold) {
		observation, fresh := freshFailures[off.IP]
		if !fresh {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity:    alert.High,
			Check:       "ftp_bruteforce",
			SourceIP:    off.IP,
			Message:     fmt.Sprintf("FTP brute force from %s: %d failed attempts in %dm", off.IP, off.Count, windowMin),
			Observation: observation,
			Attribution: admission.AttributionPeer,
		})
	}

	// Diagnostic scans suppress auto-response, so leave their evidence for
	// the next live scan rather than consuming its only reporting opportunity.
	// The runner also discards results from cancelled checks.
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	dryRun := false
	if ctx != nil {
		dryRun, _ = ctx.Value(scanDryRunKey{}).(bool)
	}
	if !dryRun {
		tracker.Follow = next
		if ctx != nil {
			if observation, _ := ctx.Value(ftpScanObservationKey{}).(*ftpScanObservation); observation != nil {
				observation.prepare(initialRaw, tracker, findings)
				return nil
			}
		}
		tracker.save(store)
	}
	return findings
}

// checkFTPLoginsLegacy is the pre-store tail-based detector, used only when no
// state store is available (direct callers / tests). The daemon always supplies
// a store and uses the forward-only store-backed path above.
func checkFTPLoginsLegacy(ctx context.Context, cfg *config.Config) []alert.Finding {
	var findings []alert.Finding

	tailLines := syslogMessagesTailLinesDefault
	if cfg != nil && cfg.Thresholds.SyslogMessagesTailLines > 0 {
		tailLines = cfg.Thresholds.SyslogMessagesTailLines
	}
	lines := tailCheckedLog(ctx, "ftp_logins", "/var/log/messages", tailLines)
	if len(lines) == 0 {
		return nil
	}

	failedFTP := make(map[string]int)

	for _, line := range lines {
		fields := strings.Fields(line)

		// pure-ftpd logs: "pure-ftpd: ... [WARNING] Authentication failed for user"
		if !isPureFTPDLogFields(fields) {
			continue
		}

		ip, account := ftpLoginFields(line)
		if account == "" {
			ip = PureFTPDClientIP(line)
		}
		if ignoredFTPClientIP(ip, cfg.InfraIPs) {
			continue
		}

		switch {
		case strings.Contains(line, "Authentication failed"), strings.Contains(line, "auth failed"):
			failedFTP[ip]++
		case account != "":
			// failedFTP holds failures seen earlier in this batch; pure-ftpd logs
			// chronologically so a brute-then-success appears as fails before the
			// "logged in" line, letting the shared builder escalate.
			findings = append(findings, ftpLoginFinding(ip, account, line, failedFTP[ip]))
		}
	}

	for ip, count := range failedFTP {
		if count >= ftpFailThreshold {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "ftp_bruteforce",
				SourceIP: ip,
				Message:  fmt.Sprintf("FTP brute force from %s: %d failed attempts", ip, count),
			})
		}
	}

	for i := range findings {
		findings[i].Observation = checkpolicy.UnpositionedObservation(checkpolicy.ProducerFTPScan)
	}
	return findings
}

// CheckWebmailLogins parses cPanel access log for webmail logins from non-infra IPs.
func CheckWebmailLogins(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	if cfg.Suppressions.SuppressWebmail {
		return nil
	}
	// Webmail ports and this log are cPanel-specific; on other panels the
	// path does not exist and the check would silently return nothing.
	if !platform.Detect().IsCPanel() {
		return nil
	}

	var findings []alert.Finding

	records := tailCheckedRecords(ctx, "webmail_logins", "/usr/local/cpanel/logs/access_log", 300)

	failedLogins := make(map[string][]scanRecord)
	newest := make(map[string]scanRecord)
	now := time.Now()

	for _, rec := range records {
		// Count refused logins per IP on the webmail ports.
		access, ok := ParseCpanelAccessRecord(rec.text)
		if !ok || !access.WebmailLogin() || !access.MayHaveStatus("401", "403") {
			continue
		}
		ip := access.IP
		if !access.Proxy && IsLocalOrInfraIP(ip, cfg) {
			continue
		}
		key, failure := cpanelFailure(access, rec)
		failedLogins[key] = append(failedLogins[key], failure)
	}

	for key, failures := range failedLogins {
		count, burst := latestFailures(failures, webmailThreshold)
		if count >= webmailThreshold {
			for _, r := range burst {
				keepNewest(newest, key, r, now)
			}
			ip, proxied := strings.CutPrefix(key, "proxy:")
			sourceIP, source, details, dedup := ip, ip, "", ""
			if proxied {
				sourceIP = ""
				source = "a service subdomain (client address unverified)"
				details = "Unverified logged address: " + ip
				dedup = "proxy:" + ip
			}
			f := alert.Finding{
				Severity: alert.High,
				Check:    "webmail_bruteforce",
				Message:  fmt.Sprintf("Webmail brute force from %s: %d attempts", source, count),
				SourceIP: sourceIP,
				Details:  details,
				DedupKey: dedup,
			}
			stampCpanelScan(&f, newest[key], cfg, proxied)
			findings = append(findings, f)
		}
	}

	return findings
}

// CheckAPIAuthFailures parses cPanel access log for failed API authentication.
func CheckAPIAuthFailures(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	// The cPanel/WHM API access log is cPanel-specific.
	if !platform.Detect().IsCPanel() {
		return nil
	}

	var findings []alert.Finding

	records := tailCheckedRecords(ctx, "api_auth_failures", "/usr/local/cpanel/logs/access_log", 300)
	evidence := StaleSessionEvidence{Denials: recentSessionTokenDenials()}
	if len(evidence.Denials) > 0 {
		for _, rec := range records {
			if r, ok := ParseStaleSessionRequest(rec.text); ok && r.User != "-" {
				evidence.Rejected = append(evidence.Rejected, r)
			}
		}
	}

	failedAPI := make(map[string][]scanRecord)
	newest := make(map[string]scanRecord)
	now := time.Now()

	for _, rec := range records {
		access, ok := ParseCpanelAccessRecord(rec.text)
		if !ok || !access.APIAuthFailure() {
			continue
		}
		ip := access.IP
		if !access.Proxy && IsLocalOrInfraIP(ip, cfg) {
			continue
		}
		if r, ok := ParseStaleSessionRequest(rec.text); ok && evidence.Explains(r) {
			continue
		}

		key, failure := cpanelFailure(access, rec)
		failedAPI[key] = append(failedAPI[key], failure)
	}

	for key, failures := range failedAPI {
		count, burst := latestFailures(failures, apiFailThreshold)
		if count >= apiFailThreshold {
			for _, r := range burst {
				keepNewest(newest, key, r, now)
			}
			ip, proxied := strings.CutPrefix(key, "proxy:")
			sourceIP, source, dedup := ip, ip, ""
			details := "Possible API token brute force or unauthorized API access"
			if proxied {
				sourceIP = ""
				source = "a service subdomain (client address unverified)"
				details = "Unverified logged address: " + ip + "\n" + details
				dedup = "proxy:" + ip
			}
			f := alert.Finding{
				Severity: alert.High,
				Check:    "api_auth_failure",
				Message:  fmt.Sprintf("cPanel API auth failures from %s: %d attempts", source, count),
				SourceIP: sourceIP,
				Details:  details,
				DedupKey: dedup,
			}
			stampCpanelScan(&f, newest[key], cfg, proxied)
			findings = append(findings, f)
		}
	}

	return findings
}

func cpanelFailure(access CpanelAccessRecord, rec syslogRecord) (string, scanRecord) {
	if access.Proxy {
		at, _ := cpanelRequestTime(access.rest)
		return "proxy:" + access.IP, scanRecord{at: at}
	}
	return access.IP, scanned(rec, access.At)
}

// A larger old burst must not hide a new one that also qualifies. Undated
// failures count toward the threshold but never supply a timestamp.
func latestFailures(failures []scanRecord, threshold int) (int, []scanRecord) {
	slices.SortFunc(failures, func(a, b scanRecord) int { return a.at.Compare(b.at) })
	undated := 0
	for undated < len(failures) && failures[undated].at.IsZero() {
		undated++
	}
	dated := failures[undated:]
	var latest []scanRecord
	first := 0
	for i, r := range dated {
		for r.at.Sub(dated[first].at) > cpanelFailWindow {
			first++
		}
		if run := dated[first : i+1]; undated+len(run) >= threshold {
			latest = run
		}
	}
	return undated + len(latest), latest
}

// A service-subdomain address lacks peer provenance even when the scan
// retained an observation timestamp. Its counts stay separate from peers.
func stampCpanelScan(f *alert.Finding, r scanRecord, cfg *config.Config, proxied bool) {
	if !proxied && !IsTrustedProxy(f.SourceIP, cfg) {
		f.Attribution = admission.AttributionPeer
	}
	r.stamp(f, checkpolicy.ProducerCpanelScan)
}

// FTPLoginFinding builds the finding for a successful pure-ftpd login line,
// reporting false when the line is not a login or the client address is
// loopback, infrastructure, or unusable. The daemon's realtime log watcher
// calls it so a login seen live and the same line re-read by CheckFTPLogins
// carry one identity; without that the state store sees two findings and the
// operator gets one login reported twice. It has no brute-force history;
// the scheduled check and FTPFailWindow supply that for escalation.
func FTPLoginFinding(line string, cfg *config.Config) (alert.Finding, bool) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	ip, account := ftpLoginFields(line)
	if account == "" {
		return alert.Finding{}, false
	}
	if ignoredFTPClientIP(ip, cfg.InfraIPs) {
		return alert.Finding{}, false
	}
	return ftpLoginFinding(ip, account, line, 0), true
}

// ftpLoginFinding builds the finding for a successful FTP login from a
// non-infra, non-loopback IP. A login from a source that has already crossed
// the brute-force threshold is a likely cracked credential and pages as
// Critical; any other login is audit-level (Warning), matching the cPanel-login
// detector ("logins are audit trail, not paging-level").
// account is the user token ftpLoginFields validated.
func ftpLoginFinding(ip, account, line string, recentFails int) alert.Finding {
	now := time.Now()
	at, _ := syslogLineTime(line, now)
	if at.After(now) {
		at = now
	}
	owner := ""
	if account != "" {
		owner = ftpAccountOwner(account)
	}
	details := truncate(line, ftpLoginDetailsBytes)
	loginAccount := strings.Clone(truncate(account, ftpLoginDetailsBytes))
	if recentFails >= ftpFailThreshold {
		msg := fmt.Sprintf("FTP login succeeded from brute-force source %s after %d failed attempts", ip, recentFails)
		if account != "" {
			msg = fmt.Sprintf("FTP login succeeded for account %s from brute-force source %s after %d failed attempts", account, ip, recentFails)
		}
		return alert.Finding{
			Severity:     alert.Critical,
			Check:        "ftp_login_after_bruteforce",
			DedupKey:     loginRecordKey(line),
			SourceIP:     ip,
			Message:      msg,
			Details:      details,
			TenantID:     owner,
			LoginAccount: loginAccount,
			Timestamp:    at,
		}
	}
	return alert.Finding{
		Severity:     alert.Warning,
		Check:        "ftp_login",
		DedupKey:     loginRecordKey(line),
		SourceIP:     ip,
		Message:      fmt.Sprintf("FTP login from non-infra IP: %s", ip),
		Details:      details,
		TenantID:     owner,
		LoginAccount: loginAccount,
		Timestamp:    at,
	}
}

// ftpLoginDetailsBytes bounds the displayed record and login name. Customer
// tracking reads the authenticated name separately from the cut record.
const ftpLoginDetailsBytes = 512

// FTPLoginAccount returns the authenticated account only from a complete
// pure-ftpd success record. Findings keep the record, so customer tracking
// can fall back to this login name when no hosting account owns it.
func FTPLoginAccount(line string) string {
	_, account := ftpLoginFields(line)
	return account
}

func ftpLoginFields(line string) (ip, account string) {
	msg := pureFTPDMessageFields(strings.Fields(line))
	// Match server-owned structure before interpreting any client text.
	if len(msg) != 7 || msg[1] != "[INFO]" || msg[3] != "is" || msg[4] != "now" || msg[5] != "logged" || msg[6] != "in" {
		return "", ""
	}
	ip = ftpPeerIP(msg[0])
	if ip == "" {
		return "", ""
	}
	return ip, msg[2]
}

func ignoredFTPClientIP(ip string, infraIPs []string) bool {
	if ip == "" || isInfraIP(ip, infraIPs) {
		return true
	}
	parsed := net.ParseIP(ip)
	return parsed == nil || parsed.IsLoopback()
}

func isPureFTPDLogFields(fields []string) bool {
	return pureFTPDMessageFields(fields) != nil
}

// PureFTPDClientIP returns only the peer immediately after a validated
// pure-ftpd program tag. Missing, malformed and hostname peers must not
// fall through to client-controlled text later in the message.
func PureFTPDClientIP(line string) string {
	msg := pureFTPDMessageFields(strings.Fields(line))
	if len(msg) == 0 {
		return ""
	}
	return ftpPeerIP(msg[0])
}

func ftpPeerIP(peer string) string {
	if ip := ipFromParenPeer(peer); ip != "" {
		return ip
	}
	// Retain the bare-address format only in the same server-owned slot.
	if net.ParseIP(peer) != nil {
		return peer
	}
	return ""
}

func pureFTPDMessageFields(fields []string) []string {
	if len(fields) == 0 {
		return nil
	}
	if isPureFTPDProgramToken(fields[0]) {
		return fields[1:]
	}
	if len(fields) >= 5 && isSyslogTimestampPrefix(fields) && isPureFTPDProgramToken(fields[4]) {
		return fields[5:]
	}
	if _, err := time.Parse(time.RFC3339Nano, fields[0]); err == nil {
		// JournalLine carries the program directly after the timestamp;
		// file syslog includes a hostname between them.
		if len(fields) >= 2 && isPureFTPDProgramToken(fields[1]) {
			return fields[2:]
		}
		if len(fields) >= 3 && isPureFTPDProgramToken(fields[2]) {
			return fields[3:]
		}
	}
	return nil
}

func isPureFTPDProgramToken(field string) bool {
	if field == "pure-ftpd:" {
		return true
	}
	if !strings.HasPrefix(field, "pure-ftpd[") || !strings.HasSuffix(field, "]:") {
		return false
	}
	pid := field[len("pure-ftpd[") : len(field)-len("]:")]
	if pid == "" {
		return false
	}
	for _, r := range pid {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isSyslogTimestampPrefix(fields []string) bool {
	return isSyslogMonth(fields[0]) && isSyslogDay(fields[1]) && isSyslogClock(fields[2])
}

func isSyslogMonth(s string) bool {
	switch s {
	case "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec":
		return true
	default:
		return false
	}
}

func isSyslogDay(s string) bool {
	if len(s) < 1 || len(s) > 2 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isSyslogClock(s string) bool {
	if len(s) != len("00:00:00") || s[2] != ':' || s[5] != ':' {
		return false
	}
	for i, r := range s {
		if i == 2 || i == 5 {
			continue
		}
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ipFromParenPeer extracts an IP from pure-ftpd's "(user@ip)" / "(?@ip)" peer
// token, supporting both IPv4 and IPv6 addresses. Returns "" when f is not
// such a token or the candidate after the last '@' does not parse as an IP.
func ipFromParenPeer(f string) string {
	if len(f) < 4 || f[0] != '(' || f[len(f)-1] != ')' {
		return ""
	}
	inner := f[1 : len(f)-1]
	at := strings.LastIndexByte(inner, '@')
	if at < 0 || at+1 >= len(inner) {
		return ""
	}
	cand := inner[at+1:]
	if net.ParseIP(cand) == nil {
		return ""
	}
	return cand
}
