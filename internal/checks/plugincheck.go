package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// wpCLIFlags are the extra flags and env CSM adds to every wp-cli invocation.
//
// WP_CLI_PHP_ARGS disables PHP's display_errors/error_reporting for the
// bootstrap so stray Notices/Warnings/Deprecated messages from the site
// don't get emitted (they'd only be a problem on stderr, which we already
// discard, but suppressing them also avoids exit-255 on strict hosts that
// promote warnings to errors).
//
// --skip-plugins and --skip-themes make wp-cli enumerate plugins from the
// filesystem without loading them. That removes the biggest source of log
// noise: one broken plugin (e.g. a PHP Parse error in litespeed-cache on a
// site nobody updated for years) would otherwise crash the whole `wp plugin
// list` call with exit 255, or spew backtraces from plugins that call
// wp_redirect() during admin bootstrap. Skipping loads gives us the list
// plus update_version unchanged.
const wpCLIFlags = `WP_CLI_PHP_ARGS='-d display_errors=0 -d error_reporting=0' wp --skip-plugins --skip-themes `

var wpOrgHTTPClient = &http.Client{Timeout: 10 * time.Second}

type wpOrgResponse struct {
	Slug    string `json:"slug"`
	Version string `json:"version"`
	Tested  string `json:"tested"`
	Error   string `json:"error"`
}

// parseWPOrgPluginResponse parses a JSON body from the WordPress.org plugin
// information API into a store.PluginInfo. It returns an error if the response
// contains an error field (e.g. "Plugin not found.") or if the JSON is invalid.
func parseWPOrgPluginResponse(body []byte) (store.PluginInfo, error) {
	var resp wpOrgResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return store.PluginInfo{}, fmt.Errorf("wporg: invalid JSON: %w", err)
	}
	if resp.Error != "" {
		return store.PluginInfo{}, fmt.Errorf("wporg: %s", resp.Error)
	}
	return store.PluginInfo{
		LatestVersion: resp.Version,
		TestedUpTo:    resp.Tested,
		LastChecked:   time.Now().Unix(),
	}, nil
}

// fetchWPOrgPluginInfo queries the WordPress.org plugin information API for the
// given slug and returns the parsed PluginInfo.
func fetchWPOrgPluginInfo(ctx context.Context, slug string) (store.PluginInfo, error) {
	url := "https://api.wordpress.org/plugins/info/1.2/?action=plugin_information" +
		"&request[slug]=" + neturl.QueryEscape(slug) +
		"&request[fields][version]=1&request[fields][tested]=1"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return store.PluginInfo{}, fmt.Errorf("wporg: building request: %w", err)
	}
	resp, err := wpOrgHTTPClient.Do(req)
	if err != nil {
		return store.PluginInfo{}, fmt.Errorf("wporg: HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := readServiceReply(resp.Body)
	if err != nil {
		return store.PluginInfo{}, fmt.Errorf("wporg: reading response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return store.PluginInfo{}, fmt.Errorf("wporg: unexpected status %d", resp.StatusCode)
	}

	return parseWPOrgPluginResponse(body)
}

// parseVersion splits a dotted version string like "6.4.2" into []int{6, 4, 2}.
// Non-numeric segments are treated as 0.
func parseVersion(v string) []int {
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			n = 0
		}
		out[i] = n
	}
	return out
}

// comparableVersions parses both versions with missing parts as zero, so 7
// means 7.0. ok is false when either is a bare word such as "trunk".
func comparableVersions(installed, available string) (iv, av []int, ok bool) {
	for _, v := range []string{installed, available} {
		if _, err := strconv.Atoi(v); err != nil && !strings.Contains(v, ".") {
			return nil, nil, false
		}
	}
	iv, av = parseVersion(installed), parseVersion(available)
	size := max(len(iv), len(av), 2)
	iv = append(iv, make([]int, size-len(iv))...)
	av = append(av, make([]int, size-len(av))...)
	return iv, av, true
}

// compareVersions returns whether there is a major version gap and
// how many minor versions behind the installed version is.
func compareVersions(installed, available string) (majorGap bool, minorBehind int) {
	iv, av, ok := comparableVersions(installed, available)
	if !ok {
		return false, 0
	}

	if av[0] > iv[0] {
		return true, 0
	}

	if av[0] == iv[0] && av[1] > iv[1] {
		return false, av[1] - iv[1]
	}

	return false, 0
}

// pluginAlertSeverity returns "critical", "high", "warning", or "" for a version gap.
func pluginAlertSeverity(installed, available string) string {
	majorGap, minorBehind := compareVersions(installed, available)

	if majorGap {
		return "critical"
	}
	if minorBehind >= 3 {
		return "high"
	}

	// Check if there is any difference at all.
	iv, av, ok := comparableVersions(installed, available)
	if !ok {
		return ""
	}

	// Compare all parsed components to detect if available is actually newer.
	// If installed >= available at every component, the site is up to date
	// (or ahead, e.g. custom/premium builds). Only warn when behind.
	for i := range iv {
		if av[i] > iv[i] {
			return "warning" // available is newer at this component
		}
		if iv[i] > av[i] {
			return "" // installed is ahead - not outdated
		}
	}
	return "" // identical
}

const pluginCheckWorkers = 5

const defaultPluginCheckIntervalMin = 1440

type pluginCacheRefreshCall struct {
	done   chan struct{}
	scope  string
	result pluginRefreshResult
}

var (
	pluginCacheRefreshMu sync.Mutex
	pluginCacheRefreshes = make(map[*store.DB]*pluginCacheRefreshCall)
)

func pluginCacheFresh(db *store.DB, cfg *config.Config) bool {
	lastRefresh := db.GetPluginRefreshTime()
	if lastRefresh.IsZero() {
		return false
	}
	intervalMin := defaultPluginCheckIntervalMin
	if cfg != nil && cfg.Thresholds.PluginCheckIntervalMin > 0 {
		intervalMin = cfg.Thresholds.PluginCheckIntervalMin
	}
	elapsed := time.Since(lastRefresh)
	return elapsed >= 0 && elapsed <= time.Duration(intervalMin)*time.Minute
}

// cachedPluginRefresh stands for the refresh that filled a fresh cache. The
// sites and document roots that it could not read keep their last list, so a
// scan that reuses the cache has not read them either.
func cachedPluginRefresh(db *store.DB) pluginRefreshResult {
	gaps, err := db.PluginDiscoveryGaps()
	return pluginRefreshResult{
		finished: err == nil, fresh: err == nil, historyFailed: err != nil,
		unread: gaps.Unread, skipped: gaps.Skipped, discovered: gaps.Discovered,
	}
}

// ensurePluginCacheFreshShared coalesces refreshes shared by the outdated and
// known-vulnerable detectors. The checks run concurrently, so list order in
// the runner cannot establish the inventory dependency. Waiters reuse the
// leader's failed result as well, avoiding a duplicate walk in the same scan.
func ensurePluginCacheFreshShared(ctx context.Context, cfg *config.Config, db *store.DB) pluginRefreshResult {
	scope := AccountFromContext(ctx)
	for {
		pluginCacheRefreshMu.Lock()
		call := pluginCacheRefreshes[db]
		if call == nil {
			break
		}
		pluginCacheRefreshMu.Unlock()
		select {
		case <-call.done:
			// Different scopes write the same inventory but cannot use
			// each other's coverage. Recheck the stamp after the writer.
			if call.scope == scope {
				return call.result
			}
		case <-ctx.Done():
			return pluginRefreshResult{}
		}
	}
	if pluginCacheFresh(db, cfg) {
		pluginCacheRefreshMu.Unlock()
		return cachedPluginRefresh(db)
	}
	call := &pluginCacheRefreshCall{done: make(chan struct{}), scope: scope}
	pluginCacheRefreshes[db] = call
	pluginCacheRefreshMu.Unlock()

	defer func() {
		pluginCacheRefreshMu.Lock()
		delete(pluginCacheRefreshes, db)
		close(call.done)
		pluginCacheRefreshMu.Unlock()
	}()
	run, whole := withIncompleteCheckCollector(ctx)
	run, paths := withCoveragePathCollector(run)
	refreshPluginCache(run, db)
	call.result = pluginRefreshResult{
		finished:      ctx.Err() == nil && !whole.contains("outdated_plugins") && !whole.contains("vulnerable_plugins"),
		fresh:         pluginCacheFresh(db, cfg),
		historyFailed: whole.contains("wp_plugin_inventory"),
		unread:        paths.unreadSites("outdated_plugins"),
		skipped:       paths.skippedSites("outdated_plugins"),
		discovered:    paths.discoveredSites("outdated_plugins"),
	}
	return call.result
}

// CheckOutdatedPlugins scans all WordPress installations for plugins with
// available updates and emits findings based on severity of the version gap.
// Results are cached in bbolt with a configurable refresh interval (default 24h).
func CheckOutdatedPlugins(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	db := store.Global()
	if db == nil {
		markCheckIncomplete(ctx, "outdated_plugins")
		return nil
	}

	ensurePluginCacheFresh(ctx, cfg, db)

	return evaluatePluginSites(db, pluginSitesForCheck(ctx, db, "outdated_plugins"))
}

// findAllWPInstalls lists the WordPress installs to inventory plugins for.
// Discovery is shared (wpinstalls.go), which adds the panel's document-root
// map: a root outside the home layout used to have no plugin coverage, so its
// vulnerable plugins were never found and never virtually patched.
func findAllWPInstalls(ctx context.Context) (results []string, found wpDiscovery) {
	seen := make(map[string]bool)
	found = lookupWPInstalls(ctx, "")
	// The same inventory backs both checks, regardless of which one won
	// the concurrent refresh. Neither may purge after a partial walk.
	found.apply(ctx, "vulnerable_plugins")
	found.apply(ctx, "outdated_plugins")
	for _, install := range found.installs {
		if seen[install.ConfigPath] {
			continue
		}
		seen[install.ConfigPath] = true
		results = append(results, install.ConfigPath)
	}
	return results, found
}

// markPluginSiteUnread is for a site whose last known plugin list stays.
func markPluginSiteUnread(ctx context.Context, wpPath string) {
	markSiteUnread(ctx, "outdated_plugins", wpPath)
	markSiteUnread(ctx, "vulnerable_plugins", wpPath)
}

// Only an absent directory component qualifies; a failed Readlink can mean
// the account replaced a symlink while discovery was resolving it.
var errWPDocrootMissing = errors.New("WordPress document-root component is missing")

func canonicalWPInstallPath(wpConfig string) (string, error) {
	clean := filepath.Clean(wpConfig)
	dir := filepath.Dir(clean)
	home := wpInstallAccountRoot(clean)
	if home == "" {
		return "", fmt.Errorf("WordPress document root is outside an account home: %s", dir)
	}
	rel, err := filepath.Rel(home, dir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("WordPress document root is outside an account home: %s", dir)
	}
	if _, production := osFS.(realOS); production {
		resolved, _, err := resolveCMSSite(home, rel)
		if err != nil {
			return "", err
		}
		return filepath.Join(resolved, filepath.Base(clean)), nil
	}

	// Virtual providers supply the site components without an openable
	// home directory. Keep their lookups within the supplied namespace.
	parts := strings.Split(rel, string(filepath.Separator))
	resolved := home
	const maxSymlinks = 40
	symlinks := 0
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid WordPress document-root component in %s", dir)
		}
		candidate := filepath.Join(resolved, part)
		info, err := osFS.Lstat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("%w: %s: %w", errWPDocrootMissing, candidate, err)
			}
			return "", fmt.Errorf("inspect WordPress document root %s: %w", candidate, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if !info.IsDir() {
				return "", fmt.Errorf("%s: %w", candidate, errCMSNotDirectory)
			}
			resolved = candidate
			continue
		}

		symlinks++
		if symlinks > maxSymlinks {
			return "", fmt.Errorf("too many symlinks in WordPress document root: %s", dir)
		}
		target, err := osFS.Readlink(candidate)
		if err != nil {
			return "", fmt.Errorf("resolve WordPress document root %s: %w", candidate, err)
		}
		if target == "" {
			return "", fmt.Errorf("resolve WordPress document root %s: empty symlink target", candidate)
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(resolved, target)
		}
		target = filepath.Clean(target)
		if !isPathWithinOrEqual(target, home) {
			return "", fmt.Errorf("%s: %w", candidate, errCMSOutsideHome)
		}
		targetRel, err := filepath.Rel(home, target)
		if err != nil {
			return "", fmt.Errorf("resolve WordPress document root %s: %w", candidate, err)
		}
		var targetParts []string
		if targetRel != "." {
			targetParts = strings.Split(targetRel, string(filepath.Separator))
		}
		parts = append(targetParts, parts...)
		resolved = home
	}
	return filepath.Join(resolved, filepath.Base(clean)), nil
}

func wpInstallAccountRoot(path string) string {
	if InJailMount(path) {
		return ""
	}
	if home := homeAccountRoot(path); home != "" {
		return home
	}
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return ""
	}
	parts := strings.Split(clean, string(filepath.Separator))
	for i, part := range parts {
		if !isCPanelHomeBase(part) || i+2 >= len(parts) || !validAccountName.MatchString(parts[i+1]) {
			continue
		}
		return filepath.Join(string(filepath.Separator), filepath.Join(parts[1:i+2]...))
	}
	return ""
}

// wpCLIPluginEntry mirrors the JSON output of `wp plugin list --format=json`.
type wpCLIPluginEntry struct {
	Name          string `json:"name"`
	Status        string `json:"status"`
	Version       string `json:"version"`
	UpdateVersion string `json:"update_version"`
}

// refreshPluginCache discovers all WP installs, runs wp-cli to inventory
// plugins for each site, enriches free plugins via the WordPress.org API,
// and stores everything in bbolt.
func refreshPluginCache(ctx context.Context, db *store.DB) {
	if incompleteCollectorFrom(ctx) == nil {
		ctx, _ = withIncompleteCheckCollector(ctx)
	}
	// A later scan can reach the serialized inventory first. Its discovery
	// supersedes our memo, even if too few sites answered to set the stamp.
	if cycle := wpInstallCacheFrom(ctx); cycle != nil {
		if superseded, err := db.PluginDiscoverySince(cycle.started); superseded || err != nil {
			ctx = withWPInstallCache(ctx)
		}
	}
	wpConfigs, found := findAllWPInstalls(ctx)
	discoveryIncomplete := checkMarkedIncomplete(ctx, "vulnerable_plugins")
	scope := AccountFromContext(ctx)
	coverage := newWPVerificationBatch(ctx, db, "plugins", "wp_plugin_inventory", found)
	publish := false
	defer func() {
		if err := coverage.finish(ctx, !discoveryIncomplete); err != nil {
			fmt.Fprintln(os.Stderr, "plugincheck: could not save verification history")
			return
		}
		// A reader of the host stamp must also see every failed attempt.
		if publish && ctx.Err() == nil {
			if err := db.SetPluginRefreshTime(time.Now()); err != nil {
				fmt.Fprintf(os.Stderr, "plugincheck: refresh timestamp failed: %v\n", err)
			}
		}
	}()
	if ctx.Err() != nil {
		return
	}
	if len(wpConfigs) == 0 {
		if discoveryIncomplete {
			return
		}
		for path := range db.AllSitePlugins() {
			if scope != "" && wpConfigUser(path) != scope || coverage.holds(path) {
				continue
			}
			if err := db.DeleteSitePlugins(path); err != nil {
				fmt.Fprintf(os.Stderr, "plugincheck: prune failed for %s: %v\n", path, err)
				return
			}
		}
		return
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	successCount := 0
	var timeoutCount, execFailCount, parseFailCount, cleanupFailCount int
	var inventoryLimited bool
	slugsSeen := make(map[string]bool)
	discoveredPaths := make(map[string]bool)

	batch := pluginInventoryBatches.begin(len(wpConfigs), pluginCheckWorkers)
	defer batch.abandon(ctx)
	jobs := make(chan int, len(wpConfigs))
	for i := 0; i < pluginCheckWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				wpConfig, work := wpConfigs[index], batch.tasks[index]
				work.admit()
				stop := false
				// Site URL discovery and plugin enumeration each have a command timeout.
				work.run(ctx, 2*cmdTimeout, func() {
					if err := ctx.Err(); err != nil {
						work.withdraw(err)
						stop = true
						return
					}
					wpPath := filepath.Dir(wpConfig)
					if err := ctx.Err(); err != nil {
						work.withdraw(err)
						stop = true
						return
					}

					mu.Lock()
					discoveredPaths[wpPath] = true
					mu.Unlock()

					keepInventory := func(result store.WPVerificationResult) {
						markPluginSiteUnread(ctx, wpPath)
						mu.Lock()
						for _, alias := range found.aliases[wpPath] {
							discoveredPaths[alias] = true
							result.Aliases = append(result.Aliases, []byte(alias))
						}
						mu.Unlock()
						coverage.record(wpPath, result)
					}
					sitePlugins, err := inventoryWPSite(ctx, wpConfig)
					work.progress()
					if err != nil {
						parentErr := ctx.Err()
						if (!errors.Is(err, context.Canceled) || parentErr == nil) && (!commandRefused(err) || errors.Is(err, errWPInventoryNoOutput)) {
							work.fail()
						}
						if parentErr != nil {
							work.withdraw(parentErr)
							stop = true
							return
						}
						keepInventory(wpVerificationFailure(err, nil))
						mu.Lock()
						switch {
						case errors.Is(err, context.DeadlineExceeded):
							timeoutCount++
						case errors.Is(err, errWPInventoryParse):
							parseFailCount++
						default:
							execFailCount++
						}
						mu.Unlock()
						return
					}

					mu.Lock()
					for _, p := range sitePlugins.Plugins {
						slugsSeen[p.Slug] = true
					}
					mu.Unlock()

					if err := db.SetSitePlugins(wpPath, sitePlugins); err != nil {
						work.fail()
						fmt.Fprintf(os.Stderr, "plugincheck: store failed for %s: %v\n", wpPath, err)
						keepInventory(store.WPVerificationResult{State: "unverified", Reason: "CSM could not save the plugin inventory"})
						mu.Lock()
						cleanupFailCount++
						mu.Unlock()
						return
					}
					coverage.record(wpPath, store.WPVerificationResult{State: "verified"})

					mu.Lock()
					successCount++
					mu.Unlock()
				})
				if stop {
					return
				}
			}
		}()
	}

	for index := range wpConfigs {
		if ctx.Err() != nil {
			break
		}
		jobs <- index
	}
	close(jobs)
	wg.Wait()
	batch.abandon(ctx)
	if ctx.Err() != nil {
		return
	}

	// Enrich free plugins via WordPress.org API (one lookup per unique slug).
	mu.Lock()
	slugList := make([]string, 0, len(slugsSeen))
	for slug := range slugsSeen {
		slugList = append(slugList, slug)
	}
	mu.Unlock()

	for _, slug := range slugList {
		if ctx.Err() != nil {
			return
		}
		// Skip if we have a recent cached entry (< 24h).
		if cached, ok := db.GetPluginInfo(slug); ok {
			if time.Since(time.Unix(cached.LastChecked, 0)) < 24*time.Hour {
				continue
			}
		}
		info, err := fetchWPOrgPluginInfo(ctx, slug)
		if err != nil {
			if errors.Is(err, errServiceReplyTooLarge) {
				inventoryLimited = true
			}
			// Not found on .org = premium/custom plugin, skip silently.
			continue
		}
		_ = db.SetPluginInfo(slug, info)
	}

	// A partial walk cannot prove that an absent path was removed.
	if !discoveryIncomplete {
		allCached := db.AllSitePlugins()
		for path := range allCached {
			if !discoveredPaths[path] && !coverage.holds(path) && (scope == "" || wpConfigUser(path) == scope) {
				if err := db.DeleteSitePlugins(path); err != nil {
					fmt.Fprintf(os.Stderr, "plugincheck: prune failed for %s: %v\n", path, err)
					cleanupFailCount++
				}
			}
		}
	}

	// Both consumers share the refresh stamp. Keep evaluating the sites
	// that did answer, but never publish a limited refresh as complete.
	if inventoryLimited {
		markCheckIncomplete(ctx, "outdated_plugins")
		markCheckIncomplete(ctx, "vulnerable_plugins")
		return
	}

	// Only mark refresh as complete if at least half the sites refreshed
	// successfully. One broken site or document root must not make every scan
	// run WP-CLI for the whole server; cachedPluginRefresh still reports it as
	// unread. But if most sites failed (e.g. transient PHP issue), allow retry
	// next cycle.
	mu.Lock()
	sc := successCount
	to, exf, pf, cf := timeoutCount, execFailCount, parseFailCount, cleanupFailCount
	mu.Unlock()
	failCount := len(wpConfigs) - sc
	ts := time.Now().Format("2006-01-02 15:04:05")
	if sc == 0 {
		fmt.Fprintf(os.Stderr, "[%s] plugincheck: refresh failed, 0/%d sites succeeded%s, not updating timestamp\n",
			ts, len(wpConfigs), failureBreakdown(to, exf, pf))
		return
	}
	if failCount > sc {
		fmt.Fprintf(os.Stderr, "[%s] plugincheck: refresh partial, %d/%d sites failed%s, not updating timestamp\n",
			ts, failCount, len(wpConfigs), failureBreakdown(to, exf, pf))
		return
	}
	if cf > 0 {
		fmt.Fprintf(os.Stderr, "[%s] plugincheck: refresh incomplete, %d stale cache cleanup(s) failed, not updating timestamp\n",
			ts, cf)
		return
	}
	if discoveryIncomplete {
		fmt.Fprintf(os.Stderr, "[%s] plugincheck: discovery incomplete, not updating timestamp\n", ts)
		return
	}
	if failCount > 0 {
		fmt.Fprintf(os.Stderr, "[%s] plugincheck: refreshed %d/%d sites%s\n",
			ts, sc, len(wpConfigs), failureBreakdown(to, exf, pf))
	}
	publish = scope == ""
}

// failureBreakdown formats " (timeout=N exec_fail=N json_fail=N)" when any
// category is non-zero, or "" otherwise. Keeps the refresh log to one line
// instead of one line per broken site.
func failureBreakdown(timeout, execFail, parseFail int) string {
	if timeout == 0 && execFail == 0 && parseFail == 0 {
		return ""
	}
	return fmt.Sprintf(" (timeout=%d exec_fail=%d json_fail=%d)", timeout, execFail, parseFail)
}

func pluginSitesForCheck(ctx context.Context, db *store.DB, owner string) map[string]store.SitePlugins {
	sites, unread, err := db.ReadSitePlugins()
	if err != nil {
		markCheckIncomplete(ctx, owner)
	}
	scope := AccountFromContext(ctx)
	if scope != "" {
		for path := range sites {
			if wpConfigUser(path) != scope {
				delete(sites, path)
			}
		}
	}
	for _, path := range unread {
		if scope == "" || wpConfigUser(path) == scope {
			markSiteUnread(ctx, owner, path)
		}
	}
	return sites
}

// evaluatePluginSites reads the cached plugin inventory and emits one
// aggregated finding per site listing every outdated active plugin. The
// per-site rollup keeps the alert channel under control during a deep
// scan tier on hosts with many sites: the previous one-finding-per-
// outdated-plugin shape produced ~1000 findings on a 200-account host
// and saturated the 500-deep alert channel buffer, dropping real
// signal under "alert channel full, dropping deep finding:
// outdated_plugins".
//
// Aggregation rules:
//   - Severity = max of constituents (critical > high > warning).
//   - Message = "<count> outdated plugins on <domain> (<account>):
//     <severity-label>" - searchable and self-describing.
//   - Details lists each plugin slug, installed version, available
//     version, and per-plugin severity, one per line, so an operator
//     triaging the alert sees the same per-plugin breakdown as before.
func evaluatePluginSites(db *store.DB, allSites map[string]store.SitePlugins) []alert.Finding {
	var findings []alert.Finding

	for wpPath, site := range allSites {
		var (
			detailLines   []string
			worstSeverity alert.Severity
			worstSevLabel string
			outdatedTotal int
		)
		// Track whether worstSeverity has been set at all: alert.Severity's
		// zero value is Warning, so a strict "newer rank > current rank"
		// comparison would never overwrite the initial state on a site
		// whose constituents are all Warning, leaving worstSevLabel empty.
		worstSet := false
		for _, p := range site.Plugins {
			severity, sevLabel, available, ok := pluginOutdatedSeverity(p, db)
			if !ok {
				continue
			}

			outdatedTotal++
			detailLines = append(detailLines, fmt.Sprintf("- %s (%s): %s -> %s [%s]",
				p.Slug, p.Name, p.InstalledVersion, available, sevLabel))

			if !worstSet || severityRank(severity) > severityRank(worstSeverity) {
				worstSeverity = severity
				worstSevLabel = sevLabel
				worstSet = true
			}
		}

		if outdatedTotal == 0 {
			continue
		}

		findings = append(findings, alert.Finding{
			CoverageScope: state.SiteScopes(wpPath),
			Severity:      worstSeverity,
			Check:         "outdated_plugins",
			Message: fmt.Sprintf("%d outdated plugin%s on %s (%s): worst severity %s",
				outdatedTotal, plural(outdatedTotal), site.Domain, site.Account, worstSevLabel),
			Details: fmt.Sprintf("Path: %s\nOutdated plugins (%d):\n%s",
				wpPath, outdatedTotal, strings.Join(detailLines, "\n")),
		})
	}

	return findings
}

// errWPInventoryParse marks a wp-cli plugin-list response that ran but produced
// unparseable JSON, so callers can tell a parse failure from an exec failure.
var errWPInventoryParse = errors.New("wp-cli plugin list: invalid JSON")

// A refusal without command output cannot account for the inventory work.
var errWPInventoryNoOutput = errors.New("wp-cli plugin list: no output")

// inventoryWPSite runs wp-cli for a single site (as the site owner) and returns
// its current plugin inventory. Shared by the periodic cache refresh and the
// per-finding re-check so both see identical results. Read-only: it inventories,
// it does not change anything.
func inventoryWPSite(ctx context.Context, wpConfig string) (store.SitePlugins, error) {
	return inventoryWPSiteWithDomain(ctx, wpConfig, true)
}

func inventoryWPSiteForVerify(ctx context.Context, wpConfig string) (store.SitePlugins, error) {
	return inventoryWPSiteWithDomain(ctx, wpConfig, false)
}

func inventoryWPSiteWithDomain(ctx context.Context, wpConfig string, includeDomain bool) (store.SitePlugins, error) {
	wpPath := filepath.Dir(wpConfig)
	user, err := wpCommandUser(wpConfig)
	if err != nil {
		return store.SitePlugins{}, err
	}
	domain := user
	if includeDomain {
		domain = extractWPDomain(ctx, wpPath, user)
		if err := checkWPCommandOwner(user, wpPath); err != nil {
			return store.SitePlugins{}, err
		}
	}

	// Run wp plugin list as the site owner on stdout-only so PHP
	// notices/warnings on stderr can't corrupt the JSON we parse. Use --path
	// instead of a shell cd to avoid shell injection via crafted directory
	// names on shared hosting.
	list := func(ctx context.Context, user, command string) (store.SitePlugins, error) {
		out, err := runWPCLIStdout(ctx, user, command)
		if out == nil {
			if err == nil {
				return store.SitePlugins{}, errWPInventoryNoOutput
			}
			// Output retains a failed command's stderr on ExitError. A refusal
			// there still answers the check without contaminating the JSON input.
			var exit *exec.ExitError
			if !errors.As(err, &exit) || len(exit.Stderr) == 0 {
				return store.SitePlugins{}, errors.Join(errWPInventoryNoOutput, err)
			}
		}
		if err != nil {
			return store.SitePlugins{}, &wpInventoryError{err: err, result: wpVerificationFailure(err, out)}
		}

		var entries []wpCLIPluginEntry
		if err := json.Unmarshal(out, &entries); err != nil {
			return store.SitePlugins{}, fmt.Errorf("%w: %v", errWPInventoryParse, err)
		}

		// Only an empty array establishes that the site has no plugins.
		if entries == nil {
			return store.SitePlugins{}, errWPInventoryParse
		}
		site := store.SitePlugins{Account: user, Domain: domain}
		for _, e := range entries {
			if strings.TrimSpace(e.Name) == "" || strings.TrimSpace(e.Status) == "" {
				return store.SitePlugins{}, errWPInventoryParse
			}
			site.Plugins = append(site.Plugins, store.SitePluginEntry{
				Slug:             e.Name,
				Name:             e.Name,
				Status:           e.Status,
				InstalledVersion: e.Version,
				UpdateVersion:    e.UpdateVersion,
			})
		}
		return site, nil
	}
	return runWithSitePHP(ctx, user, wpPath, "plugin list --fields=name,status,version,update_version --format=json", list)
}

type wpAccount struct {
	uid  uint32
	home string
}

// A command must not run under a cached name, so this reads the file. Logins
// may share a UID, as Plesk's extra FTP accounts do. The first one names it, as
// in the system's own lookup.
func wpCommandAccounts() (map[string]wpAccount, map[uint32]string, error) {
	data, err := os.ReadFile(defaultUIDCache.path)
	if err != nil {
		return nil, nil, fmt.Errorf("read WordPress accounts: %w", err)
	}
	accounts := make(map[string]wpAccount)
	names := make(map[uint32]string)
	for uid, fields := range passwdEntries(data) {
		if len(fields) < 6 {
			continue
		}
		name := fields[0]
		if _, duplicate := accounts[name]; duplicate {
			accounts[name] = wpAccount{}
		} else {
			accounts[name] = wpAccount{uid, filepath.Clean(fields[5])}
		}
		if _, shared := names[uid]; !shared {
			names[uid] = name
		}
	}
	return accounts, names, nil
}

// A mapped site can be on another volume. Use the outermost registered
// home so directories within it cannot change the account.
func wpMappedHome(wpConfig string, accounts map[string]wpAccount) (string, error) {
	var home string
	for dir := filepath.Dir(wpConfig); dir != "/"; dir = filepath.Dir(dir) {
		if accounts[filepath.Base(dir)].home == dir {
			home = dir
		}
	}
	if home == "" {
		return "", fmt.Errorf("WordPress install is outside an account home: %s", wpConfig)
	}
	return home, nil
}

// Only the account directory itself can belong to a tenant. Check the
// parents of link targets as well, stopping before any site-owned paths.
func wpHomeUID(home string, linkedParents bool) (uint32, error) {
	dir := "/"
	pending := strings.Split(strings.TrimPrefix(home, "/"), "/")
	links := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		if part == ".." {
			dir = filepath.Dir(dir)
			continue
		}
		path := filepath.Join(dir, part)
		if InJailMount(path) {
			return 0, fmt.Errorf("excluded WordPress account directory: %s", path)
		}
		info, err := osFS.Lstat(path)
		if err != nil {
			return 0, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, fmt.Errorf("unknown owner of %s", path)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			links++
			if stat.Uid != 0 || (!linkedParents && len(pending) > 0) || links > 40 {
				return 0, fmt.Errorf("invalid WordPress home link: %s", path)
			}
			target, err := osFS.Readlink(path)
			if err != nil {
				return 0, err
			}
			// Resolve ".." in order, after any earlier links in the target.
			if filepath.IsAbs(target) {
				dir = "/"
			}
			parts := slices.DeleteFunc(strings.Split(target, "/"), func(p string) bool { return p == "" || p == "." })
			pending = append(parts, pending...)
			continue
		}
		if !info.IsDir() {
			return 0, fmt.Errorf("invalid WordPress account directory: %s", path)
		}
		if len(pending) == 0 {
			return stat.Uid, nil
		}
		if stat.Uid != 0 || (info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
			return 0, fmt.Errorf("untrusted WordPress home ancestor: %s", path)
		}
		dir = path
	}
	return 0, fmt.Errorf("invalid WordPress home: %s", home)
}

func wpCommandUser(wpConfig string) (string, error) {
	if !filepath.IsAbs(wpConfig) || InJailMount(wpConfig) {
		return "", fmt.Errorf("WordPress install is outside an account home: %s", wpConfig)
	}
	accounts, names, err := wpCommandAccounts()
	if err != nil {
		return "", err
	}
	root, user, known := accountRootOf(wpConfig)
	home := filepath.Join(root, user)
	if !known {
		home, err = wpMappedHome(wpConfig, accounts)
		if err != nil {
			return "", err
		}
		user = filepath.Base(home)
	}
	// A linked numbered volume may be absent from the scan cache.
	uid, err := wpHomeUID(home, known || siblingHomeVolume(accountHomeRoots(), filepath.Dir(home)))
	if err != nil {
		return "", fmt.Errorf("account of the WordPress install: %w", err)
	}
	// A Plesk subscription is named for its domain, even if a login
	// happens to have the same name and home.
	named := isHomeVolumeName(filepath.Base(root)) || accounts[user].home == home
	if !named || platform.Detect().Panel == platform.PanelPlesk {
		config, err := osFS.Lstat(wpConfig)
		if err != nil {
			return "", fmt.Errorf("owner of the WordPress install: %w", err)
		}
		owner, _ := config.Sys().(*syscall.Stat_t)
		if uid == 0 || !config.Mode().IsRegular() || owner == nil || owner.Uid != uid {
			return "", fmt.Errorf("WordPress install does not belong to the account it is in: %s", wpConfig)
		}
		user = names[uid]
	}
	if user == "root" || !validWPCLIUser(user) {
		return "", fmt.Errorf("invalid WordPress site owner: %q", user)
	}
	account := accounts[user]
	if account.uid == 0 || (uid != 0 && uid != account.uid) {
		return "", fmt.Errorf("inconsistent WordPress site owner: %q", user)
	}
	return user, nil
}

func validWPCLIUser(user string) bool {
	if user == "" || user == "unknown" || strings.HasPrefix(user, "-") {
		return false
	}
	for _, r := range user {
		if r >= 'a' && r <= 'z' {
			continue
		}
		if r >= 'A' && r <= 'Z' {
			continue
		}
		if r >= '0' && r <= '9' {
			continue
		}
		switch r {
		case '_', '-', '.', '@', '$':
			continue
		default:
			return false
		}
	}
	return true
}

func runSiteWPCLI(ctx context.Context, user, wpPath, args string) ([]byte, error) {
	return runWithSitePHP(ctx, user, wpPath, args, runWPCLIStdout)
}

// A site may change hands while WP-CLI runs. Recheck before another command.
func checkWPCommandOwner(user, wpPath string) error {
	current, err := wpCommandUser(filepath.Join(wpPath, "wp-config.php"))
	if err != nil {
		return err
	}
	if current != user {
		return errors.New("WordPress account changed during inventory")
	}
	return nil
}

// Both attempts share one command budget. Some sites exit successfully
// during bootstrap without ever producing a usable plugin list.
func runWithSitePHP[T any](ctx context.Context, user, wpPath, args string, run func(context.Context, string, string) (T, error)) (T, error) {
	command := wpCLIFlags + args + " --path=" + shellQuote(wpPath)
	php := wpCLIPHPBin(user, wpPath)
	if php == "" {
		return run(ctx, user, command)
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	// The released phar finds its PHP through PATH, the shell wrapper from
	// the WP-CLI repository through WP_CLI_PHP.
	out, err := run(ctx, user, "PATH="+filepath.Dir(php)+":$PATH WP_CLI_PHP="+php+" "+command)
	if !commandRefused(err) && !errors.Is(err, errWPInventoryParse) && err != errWPInventoryNoOutput {
		return out, err
	}
	var zero T
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if ownerErr := checkWPCommandOwner(user, wpPath); ownerErr != nil {
		return zero, ownerErr
	}
	answer, defaultErr := run(ctx, user, command)
	// Prefer the site's own diagnostic when both interpreters refused.
	// An interrupted or unreadable retry still counts as lost work.
	if commandRefused(err) && commandRefused(defaultErr) && !errors.Is(defaultErr, errWPInventoryNoOutput) {
		return out, err
	}
	return answer, defaultErr
}

// wpCLIPHPBin returns the interpreter the panel has set for a site, or empty
// when it set none or the version is not installed. Only the root-owned domain
// map decides: a PHP handler in .htaccess is the account's to write.
func wpCLIPHPBin(user, wpPath string) string {
	content, err := osFS.ReadFile(userdataDomainsPath)
	if err != nil {
		return ""
	}
	vhosts, _ := parseUserdataDomainRootsChecked(string(content))
	wildcards, _ := parseWildcardUserdataDomainRootsChecked(string(content))
	vhosts = append(vhosts, wildcards...)
	vhosts = slices.DeleteFunc(vhosts, func(vh vhost) bool { return vh.user != user })
	// Discovery names an install by its resolved directory.
	for i, vh := range vhosts {
		if resolved, err := canonicalWPInstallPath(filepath.Join(vh.docroot, "wp-config.php")); err == nil {
			vhosts[i].docroot = filepath.Dir(resolved)
		}
	}
	version, _ := docrootPHPVersion(vhosts, user, filepath.Clean(wpPath))
	bin := phpBinForVersion(version)
	if bin == "" || !wpCronPHPBinInstalled(bin) {
		return ""
	}
	return bin
}

func runWPCLIStdout(ctx context.Context, user, command string) ([]byte, error) {
	if !validWPCLIUser(user) {
		return nil, fmt.Errorf("invalid WordPress site owner: %q", user)
	}
	// runuser, not su: under the hardened systemd unit /var/log is read-only, and
	// su's PAM stack runs pam_lastlog on every call (floods the journal with
	// "/var/log/lastlog: Read-only file system" and would record CSM's internal
	// scans as user logins). runuser's PAM session has no pam_lastlog. -l gives
	// the account a clean login environment instead of the daemon's own.
	//
	// --noprofile: the account writes its shell startup files, and those could
	// replace wp or its PHP. bash takes the option only ahead of -c, so both
	// follow the user name.
	return cmdExec.RunContextStdout(ctx, "runuser", "-l", "-s", "/bin/bash", "--", user, "--noprofile", "-c", command)
}

// pluginOutdatedSeverity classifies one plugin entry. It returns ok=false for
// inactive plugins, plugins with no known available version (custom/premium),
// and plugins already current. The "available" version prefers wp-cli's
// update_version and falls back to the cached WordPress.org latest version.
func pluginOutdatedSeverity(p store.SitePluginEntry, db *store.DB) (severity alert.Severity, sevLabel, available string, ok bool) {
	if p.Status != "active" && p.Status != "active-network" {
		return 0, "", "", false
	}
	available = p.UpdateVersion
	if available == "" && db != nil {
		if info, found := db.GetPluginInfo(p.Slug); found {
			available = info.LatestVersion
		}
	}
	if available == "" {
		return 0, "", "", false
	}
	sevLabel = pluginAlertSeverity(p.InstalledVersion, available)
	if sevLabel == "" {
		return 0, "", "", false
	}
	switch sevLabel {
	case "critical":
		severity = alert.Critical
	case "high":
		severity = alert.High
	default:
		severity = alert.Warning
	}
	return severity, sevLabel, available, true
}

// countOutdatedActivePlugins reports how many active plugins on a site still
// have an available update, using the same classification as the alert path.
func countOutdatedActivePlugins(site store.SitePlugins, db *store.DB) int {
	n := 0
	for _, p := range site.Plugins {
		if _, _, _, ok := pluginOutdatedSeverity(p, db); ok {
			n++
		}
	}
	return n
}

// severityRank orders severities so an aggregate can pick the worst.
// Higher returned value means more severe.
func severityRank(s alert.Severity) int {
	switch s {
	case alert.Critical:
		return 3
	case alert.High:
		return 2
	case alert.Warning:
		return 1
	default:
		return 0
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// extractWPDomain runs `wp option get siteurl` to discover the site's domain.
// Falls back to directory name heuristics if wp-cli fails.
func extractWPDomain(ctx context.Context, wpPath, user string) string {
	// Stdout-only: some sites print "WARNING: MYSQL_OPT_RECONNECT deprecated"
	// or similar on stderr during wp-cli boot. Mixing that into the value
	// would produce a poisoned domain like "Warning: ... https://site.com".
	out, err := runSiteWPCLI(ctx, user, wpPath, "option get siteurl")
	if err == nil {
		url := strings.TrimSpace(string(out))
		if url != "" {
			// Strip protocol prefix for display.
			url = strings.TrimPrefix(url, "https://")
			url = strings.TrimPrefix(url, "http://")
			return url
		}
	}

	// Fallback: use directory name after public_html (addon domain)
	// or account name (main domain).
	parts := strings.Split(wpPath, "/")
	for i, p := range parts {
		if p == "public_html" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return user
}

// shellQuote wraps a string in single quotes for safe shell argument passing.
// Any embedded single quotes are escaped as '\” (end quote, literal quote, start quote).
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
