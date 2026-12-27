package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

const accountScanMaxFilesDefault = 10000

func effectiveAccountScanMaxFiles(cfg *config.Config) int {
	if cfg == nil || cfg.Thresholds.AccountScanMaxFiles <= 0 {
		return accountScanMaxFilesDefault
	}
	return cfg.Thresholds.AccountScanMaxFiles
}

// rankPathsByMtimeDesc orders paths most-recent-first and optionally caps
// the result at maxFiles. Lexical glob order plus a downstream check timeout
// would otherwise keep cutting iteration off at the same prefix every cycle,
// hiding indicators on late-alphabet accounts.
//
// Stat failures are tolerated: the path is kept with a zero mtime so it
// sorts to the end, letting the cap chop it first when present.
// Best-effort ranking is the goal -- dropping silently here would
// reintroduce the same hidden-input bug class the helper exists to close.
// Downstream readers handle the missing-file case on their own.
//
// A canceled ctx returns nil; nil ctx is treated as Background.
// maxFiles <= 0 disables the cap; the sort still runs.
func rankPathsByMtimeDesc(ctx context.Context, paths []string, maxFiles int) []string {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil
	}
	type entry struct {
		path  string
		mtime time.Time
	}
	ranked := make([]entry, 0, len(paths))
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return nil
		}
		var mt time.Time
		if info, err := osFS.Stat(p); err == nil {
			mt = info.ModTime()
		}
		ranked = append(ranked, entry{path: p, mtime: mt})
	}
	if err := ctx.Err(); err != nil {
		return nil
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].mtime.Equal(ranked[j].mtime) {
			return ranked[i].path < ranked[j].path
		}
		return ranked[i].mtime.After(ranked[j].mtime)
	})
	if err := ctx.Err(); err != nil {
		return nil
	}
	var droppedPaths []string
	if maxFiles > 0 && len(ranked) > maxFiles {
		dropped := len(ranked) - maxFiles
		droppedPaths = make([]string, dropped)
		for i, e := range ranked[maxFiles:] {
			droppedPaths[i] = e.path
		}
		ranked = ranked[:maxFiles]
	}
	if len(droppedPaths) > 0 {
		recordAccountScanTruncatedPaths(ctx, droppedPaths, maxFiles)
	}
	out := make([]string, len(ranked))
	for i, e := range ranked {
		out[i] = e.path
	}
	return out
}

// RunAccountScan runs all applicable checks scoped to a single cPanel account.
// Returns findings for that account only. Does NOT trigger auto-response actions.
//
// This is a thin wrapper around RunAccountScanWithOptions using
// DefaultAccountScanOptions so all existing callers retain their current behaviour.
func RunAccountScan(cfg *config.Config, store *state.Store, account string) []alert.Finding {
	return RunAccountScanWithOptions(context.Background(), cfg, store, account, DefaultAccountScanOptions(cfg))
}

// RunAccountScanWithOptions is the options-aware entry point for per-account scans.
// On a host without a panel it covers the account's home and the sites it owns.
// Scope is propagated through ctx via ContextWithAccountScope, so parallel
// scans of different accounts no longer block on a single process-wide
// mutex and never bleed scope into each other.
func RunAccountScanWithOptions(ctx context.Context, cfg *config.Config, store *state.Store, account string, opts AccountScanOptions) []alert.Finding {
	// A job over all accounts shares one discovery and reports its gap once.
	reportGap := account == "" || ctx.Value(siteRootsRunKey{}) == nil
	ctx, sites := withAccountSites(ctx, cfg, account, opts)

	// Verify account exists
	home := sites == nil || account != ""
	if home {
		_, err := statScanHome(account)
		home = !os.IsNotExist(err)
	}
	if !home && account != "" && (sites == nil || len(sites.own) == 0) {
		message := fmt.Sprintf("Account '%s' not found", account)
		if sites != nil && !sites.snap.Complete {
			if ctx.Err() != nil {
				return nil
			}
			message = fmt.Sprintf("Account '%s' has no home directory. CSM could not resolve every web server site, so it cannot tell whether the account owns one. Run csm doctor for the reasons", account)
		}
		return []alert.Finding{{
			Severity:  alert.Warning,
			Check:     "account_scan",
			Message:   message,
			Timestamp: time.Now(),
		}}
	}

	// Account-scoped checks (filesystem + account-specific)
	accountChecks := []namedCheck{
		{"webshells", CheckWebshells},
		{"htaccess", CheckHtaccess},
		{"wp_core", CheckWPCore},
		{"php_content", CheckPHPContent},
		{"phishing", CheckPhishing},
		{"filesystem", CheckFilesystem},
		{"group_writable_php", CheckGroupWritablePHP},
		{"nulled_plugins", CheckNulledPlugins},
		{"open_basedir", CheckOpenBasedir},
		{"symlink_attacks", CheckSymlinkAttacks},
		{"db_content", CheckDatabaseContent},
		{"php_config_changes", CheckPHPConfigChanges},
	}

	// Account-specific checks that need the account name
	accountChecks = append(accountChecks,
		namedCheck{"ssh_keys_account", makeAccountSSHKeyCheck(account)},
		namedCheck{"crontab_account", makeAccountCrontabCheck(account)},
		namedCheck{"shell_startup", CheckShellStartupFiles},
		namedCheck{"backdoor_binaries", makeAccountBackdoorCheck(account)},
	)

	if !home {
		// Every other check reads a home.
		accountChecks = nil
		if account != "" {
			accountChecks = append(accountChecks, namedCheck{"crontab_account", makeAccountCrontabCheck(account)})
		}
	}

	// File-index audit: only included for full scans (ForceFileIndex=true).
	// In default scans CheckFileIndex writes live state (fileindex.current,
	// fileindex.previous, dircache.json) that the host-wide incremental
	// baseline relies on. Adding it unconditionally would corrupt that state
	// once per triggered account scan. The audit branch (ForceFileIndex=true)
	// is read-only and account-scoped so it is safe to include here.
	if opts.ForceFileIndex && home {
		accountChecks = append(accountChecks, namedCheck{"file_index", CheckFileIndex})
	}
	// The YARA content pass belongs to the explicit full-scan audit only: it
	// reads every file in the account's document roots, and the default scan
	// keeps its existing cost.
	if opts.ForceContent && home {
		accountChecks = append(accountChecks, namedCheck{"yara_deep", checkAccountYARA})
	}

	// Run under the host-wide scan budget - filesystem checks all walk the
	// same directory tree, so too many concurrent checks starve each other on
	// loaded servers with slow I/O, and a periodic tier may be running too.
	scanCtx, truncations := withAccountScanTruncationCollector(ctx)
	// The findings reach only whoever asked for the scan.
	scanCtx = context.WithValue(scanCtx, scanDryRunKey{}, true)
	scanCtx = ContextWithAccountScope(scanCtx, account)
	scanCtx = ContextWithScanOptions(scanCtx, opts)
	scanCtx = withWPInstallCache(scanCtx)
	findings := runAccountChecksBounded(scanCtx, cfg, store, accountChecks)

	now := time.Now()
	findings = append(findings, truncations.findings(now)...)
	for i := range findings {
		if findings[i].Timestamp.IsZero() {
			findings[i].Timestamp = now
		}
	}

	// Filter findings to only include this account's paths
	var filtered []alert.Finding
	for _, f := range findings {
		if accountScanFindingInScope(f, account) {
			filtered = append(filtered, f)
		}
	}
	// The home sweep must see only home detections. A site detection next
	// to one of them would exclude that file from the companion checks.
	filtered = append(filtered, companionSweepFindings(scanCtx, cfg, filtered)...)
	if sites != nil {
		filtered = append(filtered, sites.scan(scanCtx, cfg, store, opts, filtered)...)
	}

	filtered = stampTenantIDIfEmpty(filtered, account)
	annotateModsecDisabledMalware(platform.Detect(), filtered)
	AttributeFileChanges(filtered)
	if sites != nil {
		// Later file actions compare every file in a site with the directory
		// this scan started from, also below the fix roots.
		sites.bind(filtered)
		if reportGap && !sites.snap.Complete && ctx.Err() == nil {
			filtered = append(filtered, siteDiscoveryGap(now))
		}
	}
	return filtered
}

// runAccountChecksBounded runs checks under the host-wide scan budget.
// A check still waiting for a slot when ctx is cancelled never starts: the
// slot wait used to ignore the context, so an operator's cancel left every
// queued check running to its (immediate) end and reporting a timeout.
func runAccountChecksBounded(ctx context.Context, cfg *config.Config, store *state.Store, checks []namedCheck) []alert.Finding {
	scansInFlight.Add(1)
	defer scansInFlight.Add(-1)
	var mu sync.Mutex
	var findings []alert.Finding
	var wg sync.WaitGroup
	budget := scanBudgetFrom(ctx)
	dispatches := checkDispatches.begin(len(checks), budget)
	checkDispatches.observe(ctx, dispatches)

	for i, nc := range checks {
		wg.Add(1)
		c := nc
		task := dispatches[i]
		// Account checks run against user filesystem content (unparsed PHP,
		// crafted archives, foreign encodings) so a panic is plausible.
		// runAccountScanCheck surfaces it as check_panic, keeping the scan and
		// daemon alive.
		obs.SafeGo("account-scan-runner", task.wrap(func() {
			defer wg.Done()
			if !task.admit(ctx) {
				task.withdraw(ctx)
				return
			}
			if ctx.Err() != nil {
				task.withdraw(ctx)
				return
			}

			results := runAccountScanCheck(withCheckDispatch(ctx, task), c, cfg, store, timeoutFor(c.name))
			if len(results) > 0 {
				mu.Lock()
				findings = append(findings, results...)
				mu.Unlock()
			}
		}))
	}

	wg.Wait()
	return dropStockFindings(ctx, findings, stockChecksumWait)
}

// runAccountScanCheck runs one check under a timeout, recovering any panic.
// A check cut short because the scan itself was cancelled reports nothing:
// that is not a timeout, and the warning would be persisted with the partial
// results the cancel keeps.
func runAccountScanCheck(ctx context.Context, c namedCheck, cfg *config.Config, store *state.Store, timeout time.Duration) []alert.Finding {
	if ctx.Err() != nil {
		checkDispatchFrom(ctx).withdraw(ctx)
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	partial := &accountScanPartialResults{}
	cctx = context.WithValue(cctx, accountScanPartialKey{}, partial)
	panicIdentity := alert.Finding{Check: "check_panic", DedupKey: fmt.Sprintf("account-scan:%q:%s", AccountFromContext(ctx), c.name)}

	execution := executeCheckAsync(cctx, "account-scan-exec", func() []alert.Finding {
		return c.fn(cctx, cfg, store)
	})
	defer execution.finishCaller()

	select {
	case outcome := <-execution.done:
		execution.received()
		if outcome.panicErr != "" {
			// Keep stack churn out of identity without merging failures from
			// different accounts or the scheduled runner.
			return []alert.Finding{{
				Severity:  alert.High,
				Check:     "check_panic",
				TenantID:  AccountFromContext(ctx),
				Message:   fmt.Sprintf("Account scan check '%s' stopped after an internal panic", c.name),
				Details:   outcome.panicErr,
				DedupKey:  panicIdentity.DedupKey,
				Timestamp: time.Now(),
			}}
		}
		if store != nil && cctx.Err() == nil {
			store.RearmFindings([]string{panicIdentity.Key()})
		}
		return outcome.findings
	case <-cctx.Done():
		execution.withdraw(cctx.Err())
		if ctx.Err() != nil {
			return nil
		}
		return append(partial.snapshot(), alert.Finding{
			Severity:  alert.Warning,
			Check:     "check_timeout",
			Message:   fmt.Sprintf("Account scan check '%s' timed out", c.name),
			Timestamp: time.Now(),
		})
	}
}

type accountScanPartialKey struct{}

// A blocked filesystem or backend call can outlast the runner. Checkpoints
// retain completed detections while that execution still owns its scan slot.
type accountScanPartialResults struct {
	mu       sync.Mutex
	findings []alert.Finding
}

func publishAccountScanFindings(ctx context.Context, findings []alert.Finding) {
	if partial, ok := ctx.Value(accountScanPartialKey{}).(*accountScanPartialResults); ok {
		partial.mu.Lock()
		partial.findings = append(partial.findings, findings...)
		partial.mu.Unlock()
	}
}

func (p *accountScanPartialResults) snapshot() []alert.Finding {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]alert.Finding(nil), p.findings...)
}

func accountScanFindingInScope(f alert.Finding, account string) bool {
	if account == "" {
		return true
	}
	if f.FilePath != "" {
		fileAccount := accountFromHomePath(f.FilePath)
		if fileAccount != "" {
			return fileAccount == account
		}
		if containsHomeReference(f.FilePath) {
			return false
		}
	}

	hasHomeRef, hasAccountRef := textHomeScope(f.Message, account)
	detailsHasHomeRef, detailsHasAccountRef := textHomeScope(f.Details, account)
	if hasAccountRef || detailsHasAccountRef {
		return true
	}
	if hasHomeRef || detailsHasHomeRef {
		return false
	}
	return true
}

// accountRootPrefixLen reports whether text starts with an account root
// and how long that prefix is. "/home" keeps cPanel's multi-home tolerance
// (/home2, /home3) so findings from those trees still resolve.
func accountRootPrefixLen(text string) (int, bool) {
	for _, root := range AccountHomeRoots() {
		root = filepath.ToSlash(filepath.Clean(root))
		if !strings.HasPrefix(text, root) {
			continue
		}
		i := len(root)
		if root == "/home" {
			for i < len(text) && text[i] >= '0' && text[i] <= '9' {
				i++
			}
		}
		if i == len(text) || text[i] == '/' {
			return i, true
		}
	}
	return 0, false
}

func containsHomeReference(path string) bool {
	_, ok := accountRootPrefixLen(filepath.ToSlash(filepath.Clean(path)))
	return ok
}

func textHomeScope(text, account string) (hasHomeRef, hasAccountRef bool) {
	text, hasHomeRef = omitJailReferences(text)
	for _, root := range AccountHomeRoots() {
		root = filepath.ToSlash(filepath.Clean(root))
		for i := 0; i < len(text); {
			idx := strings.Index(text[i:], root)
			if idx < 0 {
				break
			}
			start := i + idx
			if homeAccount, ok := homeAccountAt(text[start:]); ok {
				hasHomeRef = true
				if homeAccount == account {
					hasAccountRef = true
				}
			}
			i = start + len(root)
		}
	}
	return hasHomeRef, hasAccountRef
}

func homeAccountAt(text string) (string, bool) {
	i, ok := accountRootPrefixLen(text)
	if !ok {
		return "", false
	}
	if i == len(text) {
		return "", true
	}
	i++
	start := i
	for i < len(text) && isHomeAccountByte(text[i]) {
		i++
	}
	if i == start {
		return "", true
	}
	return text[start:i], true
}

func isHomeAccountByte(b byte) bool {
	return b >= 'a' && b <= 'z' ||
		b >= 'A' && b <= 'Z' ||
		b >= '0' && b <= '9' ||
		b == '_' || b == '-' || b == '.'
}

// stampTenantIDIfEmpty fills in Finding.TenantID with account when the
// detector emitted the finding without explicit tenant attribution.
// Account-scope detectors otherwise leave TenantID empty and the
// correlator falls back to weaker identities (UID, PID, file hash),
// fragmenting one account's incidents across multiple keys. Findings
// the detector did stamp keep their value; an empty account is a no-op. An
// object in a database of unknown owner stays without one.
func stampTenantIDIfEmpty(findings []alert.Finding, account string) []alert.Finding {
	if account == "" {
		return findings
	}
	for i := range findings {
		if findings[i].TenantID == "" && !DBObjectOwnerUnknown(findings[i]) {
			findings[i].TenantID = account
		}
	}
	return findings
}

// GetScanHomeDirs returns the list of home directories to scan.
// When ctx carries an account scope (via ContextWithAccountScope), only
// that account is returned. Otherwise every entry under every account root
// is read. Nil ctx is tolerated for legacy callers and treated as host-wide.
// Callers that need the directory path use scanHomeDirPath on each entry.
func GetScanHomeDirs(ctx context.Context) ([]os.DirEntry, error) {
	if account := AccountFromContext(ctx); account != "" {
		info, err := statScanHome(account)
		if err != nil {
			return nil, err
		}
		return []os.DirEntry{fakeDirEntry{info}}, nil
	}
	homes, err := listAccountHomes()
	if err != nil {
		return nil, err
	}
	entries := make([]os.DirEntry, 0, len(homes))
	for _, h := range homes {
		entries = append(entries, rootedDirEntry{DirEntry: h.Entry, root: h.Root})
	}
	return entries, nil
}

func statScanHome(account string) (os.FileInfo, error) {
	home := accountHomeDir(account)
	if home == "" {
		return nil, os.ErrNotExist
	}
	return osFS.Stat(home)
}

// rootedDirEntry remembers which account root an entry came from.
type rootedDirEntry struct {
	os.DirEntry
	root string
}

// scanHomeDirPath returns the home directory for an entry returned by
// GetScanHomeDirs (or any account enumeration): the entry's own root when it
// carries one, otherwise the root that holds the account.
func scanHomeDirPath(entry os.DirEntry) string {
	if r, ok := entry.(rootedDirEntry); ok {
		return filepath.Join(r.root, r.Name())
	}
	return accountHomeDir(entry.Name())
}

// WebRootPatterns returns the configured web-root globs, including the
// platform default when the operator did not set account_roots.
func WebRootPatterns(cfg *config.Config) []string {
	if cfg != nil && len(cfg.AccountRoots) > 0 {
		return slices.Clone(cfg.AccountRoots)
	}
	if !platform.Detect().IsCPanel() {
		return nil
	}
	return primaryWebRootPatterns(AccountHomeRoots())
}

func primaryWebRootPatterns(roots []string) []string {
	patterns := make([]string, 0, len(roots))
	for _, root := range roots {
		patterns = append(patterns, filepath.Join(root, "*", "public_html"))
	}
	return patterns
}

func webRootPatternsChecked(cfg *config.Config) ([]string, bool) {
	if (cfg != nil && len(cfg.AccountRoots) > 0) || !platform.Detect().IsCPanel() {
		return WebRootPatterns(cfg), true
	}
	patterns, err := accountScanPatterns("*/public_html")
	return patterns, err == nil
}

// ResolveWebRoots returns the document roots used to map realtime events.
// Filesystem scans use scanWebRoots.
//
// Resolution order:
//  1. If cfg.AccountRoots is set, expand each glob. On a panel host explicit
//     config always wins.
//  2. On cPanel hosts (detected via platform.Detect), fall back to
//     /home/*/public_html for backward compatibility.
//  3. On a host without a panel, add every site a fresh discovery finds, as
//     a literal path.
//
// Each returned path is an absolute directory.
func ResolveWebRoots(cfg *config.Config) []string {
	roots, _ := realtimeWebRoots(cfg, realtimeSites(cfg))
	return roots
}

// ResolveFixWebRoots returns the configured roots, or the cPanel default,
// with jail mounts pruned. File fixes stay inside them: a discovered site
// carries no fix authority yet.
func ResolveFixWebRoots(cfg *config.Config) []string {
	roots, _, _ := configuredWebRoots(cfg, fileGlob(scanGlob))
	return roots
}

// Stateful scans must distinguish an unreadable root from a removed one.
func resolveWebRootsChecked(ctx context.Context, cfg *config.Config) ([]string, bool) {
	roots, complete := scanWebRoots(ctx, cfg)
	return webRootPaths(roots), complete
}

func fileGlob(glob func(string) ([]string, error)) func(string) ([]string, bool) {
	return func(pattern string) ([]string, bool) {
		matches, err := glob(pattern)
		return matches, err == nil
	}
}

func webRootPaths(roots []docrootScanRoot) []string {
	paths := make([]string, len(roots))
	for i, root := range roots {
		paths[i] = root.path
	}
	return paths
}

// Keep the checked names with the walk. A standalone check has no
// runner snapshot, and a configured alias can differ from the site path.
type webScanSites struct {
	snapshot SiteRoots
	byName   map[string]*SiteRoot
}

type webScanSitesKey struct{}

func withWebScanSites(ctx context.Context, cfg *config.Config) context.Context {
	if platform.Detect().Panel != platform.PanelNone {
		return ctx
	}
	return context.WithValue(ctx, webScanSitesKey{}, webScanSitesFrom(ctx, cfg))
}

func webScanSitesFrom(ctx context.Context, cfg *config.Config) *webScanSites {
	if sites, ok := ctx.Value(webScanSitesKey{}).(*webScanSites); ok {
		return sites
	}
	snap := siteRootsFrom(ctx, cfg)
	byName := make(map[string]*SiteRoot, len(snap.Roots))
	for i := range snap.Roots {
		rec := &snap.Roots[i]
		byName[rec.Path] = rec
		for _, src := range rec.Sources {
			if src.Kind == "account_roots" {
				byName[src.Path] = rec
			}
		}
	}

	return &webScanSites{snapshot: snap, byName: byName}
}

// scanWebRoots returns the roots a scan visits. complete is false when any
// part could not be read, so a stateful caller keeps what it cannot prove
// gone. On a host without a panel the run's discovery adds every site the
// web servers declare. Each root is then attributed to its owner, never to
// a name in its path.
func scanWebRoots(ctx context.Context, cfg *config.Config) ([]docrootScanRoot, bool) {
	glob := checkedWebRootGlob
	plain := platform.Detect().Panel == platform.PanelNone
	if !plain {
		glob = checkedAccountGlob
	}
	if plain && len(jailMountRoots()) > 0 {
		// A lexical glob alone can descend into a jail through an alias.
		glob = func(pattern string) ([]string, bool) {
			fs := &siteGlobFS{pathGlobFS: osFS, ctx: ctx}
			return checkedPathGlob(pattern, 0, pathGlobSyntax{match: filepath.Match, join: filepath.Join, hasMeta: pathGlobHasMeta}, fs)
		}
	}
	paths, infos, complete := configuredWebRoots(cfg, glob)
	if !plain {
		roots := make([]docrootScanRoot, len(paths))
		for i, path := range paths {
			roots[i] = docrootScanRoot{path: path, account: accountFromPath(filepath.Clean(path))}
		}
		return roots, complete
	}

	sites := webScanSitesFrom(ctx, cfg)
	snap, byName := sites.snapshot, sites.byName
	complete = complete && snap.Complete

	// Keep an isolated configured link's spelling. Overlapping sites
	// need a common path namespace so each walker prunes nested roots.
	overlapping := make(map[string]bool)
	for _, rec := range snap.Roots {
		for parent := filepath.Dir(rec.Path); ; parent = filepath.Dir(parent) {
			if ancestor := byName[parent]; ancestor != nil && ancestor.Path == parent {
				overlapping[parent], overlapping[rec.Path] = true, true
				break
			}
			if parent == filepath.Dir(parent) {
				break
			}
		}
	}
	roots := make([]docrootScanRoot, 0, len(paths)+len(snap.Roots))
	seen := make(map[*SiteRoot]bool, len(paths))
	for i, path := range paths {
		path = filepath.Clean(path)
		rec := byName[path]
		if rec == nil {
			// A new glob match is outside this run's discovery snapshot.
			// It has no checked directory identity or owner yet.
			if len(jailMountRoots()) > 0 {
				target, err := filepath.EvalSymlinks(path)
				if err != nil {
					complete = false
					continue
				}
				if InJailMount(target) {
					continue
				}
			}
			complete = false
			continue
		}
		if !siteDirectoryMatches(*rec, infos[i]) {
			complete = false
			continue
		}
		if seen[rec] {
			continue
		}
		if overlapping[rec.Path] {
			path = rec.Path
		}
		if !siteRootUnchanged(*rec) {
			complete = false
			continue
		}
		seen[rec] = true
		roots = append(roots, docrootScanRoot{path: path, canonical: rec.Path, account: siteRootAccount(*rec)})
	}
	for i := range snap.Roots {
		rec := &snap.Roots[i]
		if seen[rec] {
			continue
		}
		// A vanished configured alias must not keep its former target
		// in the scan unless a server independently declared that site.
		if !serverDeclaredSite(*rec) {
			complete = false
			continue
		}
		if !siteRootUnchanged(*rec) {
			complete = false
			continue
		}
		roots = append(roots, docrootScanRoot{path: rec.Path, account: siteRootAccount(*rec)})
	}
	return roots, complete
}

// A site can vanish between discovery and the walk. Its parent
// cannot prove coverage even if the missing name never appeared
// in the directory listing. Match aliases by their snapshot record.
func missingWebScanSites(ctx context.Context, paths []string) []string {
	sites, ok := ctx.Value(webScanSitesKey{}).(*webScanSites)
	if !ok || len(paths) == len(sites.snapshot.Roots) {
		return nil
	}
	present := make(map[*SiteRoot]bool, len(paths))
	for _, path := range paths {
		present[sites.byName[path]] = true
	}
	var missing []string
	for i := range sites.snapshot.Roots {
		rec := &sites.snapshot.Roots[i]
		if !present[rec] {
			missing = append(missing, rec.Path)
		}
	}
	return missing
}

// refusedWebScanSites lists the site directories this run's discovery
// declared but could not accept.
func refusedWebScanSites(ctx context.Context) []string {
	sites, ok := ctx.Value(webScanSitesKey{}).(*webScanSites)
	if !ok {
		return nil
	}
	// A failed glob can name a directory below a configured link.
	// Keep the spelling used by the walk and the one /proc reports.
	// Resolve only from this run's snapshot, never through a new link.
	refused := slices.Clip(sites.snapshot.refused)
	for _, path := range sites.snapshot.refused {
		for dir := path; dir != "/"; dir = filepath.Dir(dir) {
			if root := sites.byName[dir]; root != nil {
				if root.Path != dir {
					refused = append(refused, filepath.Join(root.Path, strings.TrimPrefix(path, dir)))
				}
				break
			}
		}
	}
	return refused
}

// A nested root that changed after discovery drops out of the scan
// list. Its parent must not walk the replacement as an ordinary subtree.
func readWebScanDir(ctx context.Context, dir string) ([]os.DirEntry, error) {
	if !webScanSiteUnchanged(ctx, dir) {
		return nil, errSiteMatchChanged
	}
	entries, err := readScanDir(dir)
	if err == nil && !webScanSiteUnchanged(ctx, dir) {
		return nil, errSiteMatchChanged
	}
	return entries, err
}

func webScanSiteUnchanged(ctx context.Context, path string) bool {
	sites, ok := ctx.Value(webScanSitesKey{}).(*webScanSites)
	if !ok {
		return true
	}
	rec := sites.byName[path]
	if rec == nil {
		return true
	}
	if path != rec.Path {
		info, err := osFS.Stat(path)
		if err != nil || !siteDirectoryMatches(*rec, info) {
			return false
		}
	}
	return siteRootUnchanged(*rec)
}

// siteRootAccount is the tenant a root's findings belong to. An owner
// named only by a source without account authority stays unattributed.
func siteRootAccount(rec SiteRoot) string {
	if rec.Uses()&SiteUseAccountResponse == 0 {
		return ""
	}
	return rec.Account
}

func serverDeclaredSite(rec SiteRoot) bool {
	return slices.ContainsFunc(rec.Sources, func(src SiteSource) bool { return src.Kind != "account_roots" })
}

// Unchanged reports whether the site is still the directory discovery found,
// with the same owner. No component of its path may be a link.
func (r SiteRoot) Unchanged() bool { return siteRootUnchanged(r) }

func siteRootUnchanged(rec SiteRoot) bool {
	if !serverDeclaredSite(rec) {
		dir, info, err := openConfiguredSite(rec.Path)
		if err != nil {
			return false
		}
		_ = dir.Close()
		return siteDirectoryMatches(rec, info)
	}
	info, err := siteRootReopen(rec.Path)
	return err == nil && siteDirectoryMatches(rec, info)
}

func siteDirectoryMatches(rec SiteRoot, info os.FileInfo) bool {
	id, uid, ok := configuredIdentity(info)
	return ok && id == siteDirectoryID{rec.Dev, rec.Ino} && uid == rec.UID
}

// configuredWebRoots expands the configured patterns, or the cPanel
// default, into existing directories and the stat of each.
func configuredWebRoots(cfg *config.Config, glob func(string) ([]string, bool)) ([]string, []os.FileInfo, bool) {
	patterns, complete := webRootPatternsChecked(cfg)
	panel := platform.Detect().Panel != platform.PanelNone

	var roots []string
	var infos []os.FileInfo
	seen := make(map[string]struct{})
	for _, pattern := range patterns {
		matches, patternComplete := glob(pattern)
		if !patternComplete {
			complete = false
		}
		for _, m := range matches {
			info, err := osFS.Stat(m)
			if err != nil {
				// On a panel host the account owns what stands at the root.
				if panel && tenantReadFailed(err) || !panel && !os.IsNotExist(err) {
					complete = false
				}
				continue
			}
			if !info.IsDir() {
				continue
			}
			if _, ok := seen[m]; ok {
				continue
			}
			seen[m] = struct{}{}
			roots = append(roots, m)
			infos = append(infos, info)
		}
	}
	return roots, infos, complete
}

// fakeDirEntry wraps os.FileInfo to implement os.DirEntry.
type fakeDirEntry struct {
	fi os.FileInfo
}

func (f fakeDirEntry) Name() string               { return f.fi.Name() }
func (f fakeDirEntry) IsDir() bool                { return f.fi.IsDir() }
func (f fakeDirEntry) Type() os.FileMode          { return f.fi.Mode().Type() }
func (f fakeDirEntry) Info() (os.FileInfo, error) { return f.fi, nil }

// makeAccountSSHKeyCheck creates a check for SSH keys of a specific account.
func makeAccountSSHKeyCheck(account string) CheckFunc {
	return func(_ context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
		var findings []alert.Finding
		keyFile := filepath.Join(accountHomeDir(account), ".ssh", "authorized_keys")
		hash, err := hashFileContent(keyFile)
		if err != nil {
			return nil
		}
		key := fmt.Sprintf("_ssh_user_keys:%s", keyFile)
		prev, exists := store.GetRaw(key)
		if exists && prev != hash {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "ssh_keys",
				Message:  fmt.Sprintf("User authorized_keys modified: %s", keyFile),
			})
		}
		return findings
	}
}

// makeAccountCrontabCheck creates a check for a specific account's crontab.
func makeAccountCrontabCheck(account string) CheckFunc {
	return func(_ context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		var findings []alert.Finding
		crontabFile := filepath.Join(cronSpoolDir(), account)
		data, err := osFS.ReadFile(crontabFile)
		if err != nil {
			if f, oversized := OversizedFileFinding("suspicious_crontab", crontabFile, err); oversized {
				findings = append(findings, f)
			}
			return findings
		}

		content := string(data)
		patterns := MatchCrontabPatternsDeep(content, cfg)
		digest := ""
		if len(patterns) > 0 {
			digest = hashBytes(data)
		}
		for _, pattern := range patterns {
			findings = append(findings, alert.Finding{
				Severity:      alert.Critical,
				Check:         "suspicious_crontab",
				Message:       fmt.Sprintf("Suspicious pattern in crontab for %s: %s", account, pattern),
				Details:       fmt.Sprintf("File: %s\nContent:\n%s", crontabFile, content),
				FilePath:      crontabFile,
				ContentSHA256: digest,
			})
		}
		return findings
	}
}

// makeAccountBackdoorCheck creates a check for backdoor binaries in account's .config.
func makeAccountBackdoorCheck(account string) CheckFunc {
	return func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		var findings []alert.Finding

		backdoorNames := map[string]bool{
			"defunct": true, "defunct.dat": true, "gs-netcat": true,
			"gs-sftp": true, "gs-mount": true, "gsocket": true,
		}

		patterns := []string{
			filepath.Join(accountHomeDir(account), ".config", "htop", "*"),
			filepath.Join(accountHomeDir(account), ".config", "*", "*"),
		}

		for _, pattern := range patterns {
			matches, _ := osFS.Glob(pattern)
			for _, path := range matches {
				if backdoorNames[filepath.Base(path)] {
					info, _ := osFS.Stat(path)
					var details string
					if info != nil {
						details = fmt.Sprintf("Size: %d bytes, Mtime: %s", info.Size(), info.ModTime().Format("2006-01-02 15:04:05"))
					}
					findings = append(findings, alert.Finding{
						Severity: alert.Critical,
						Check:    "backdoor_binary",
						Message:  fmt.Sprintf("Backdoor binary found: %s", path),
						Details:  details,
						FilePath: path,
					})
				}
			}
		}
		return findings
	}
}

// AccountHomePatterns returns the glob for every account home ("<root>/*") on
// this platform. The realtime scanner needs it to recognise an account tree
// without hardcoding /home.
func AccountHomePatterns() []string {
	return accountHomePatterns()
}
