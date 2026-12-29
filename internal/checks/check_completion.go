package checks

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/cmsconfig"
	"github.com/pidginhost/csm/internal/state"
)

// incompleteCheckCollector records owners whose coverage this run could not
// complete. Known file gaps can be preserved in the eventual store transaction;
// an unknown range prevents the owner from retiring anything.
type incompleteCheckCollector struct {
	mu      sync.Mutex
	names   map[string]struct{}
	failed  map[string]bool
	skipped map[string]bool
}

type incompleteCheckContextKey struct{}

// stuckCheckRuns is how many scans in a row a check fails to complete before
// csm doctor names it. One bad read is usually gone at the next scan.
const stuckCheckRuns = 3

// incompleteRunCounter counts, per check or hosted owner, the scheduled scans
// in a row that could not complete it.
type incompleteRunCounter struct {
	mu   sync.Mutex
	runs map[string]int
}

var incompleteRuns incompleteRunCounter

// record adds one scan. A name in neither list, such as a check whose interval
// has not passed, keeps its count.
func (c *incompleteRunCounter) record(failed, cleared []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runs == nil {
		c.runs = make(map[string]int)
	}
	for _, name := range cleared {
		delete(c.runs, name)
	}
	for _, name := range failed {
		c.runs[name]++
	}
}

func (c *incompleteRunCounter) stuck() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int)
	for name, runs := range c.runs {
		if runs >= stuckCheckRuns {
			out[name] = runs
		}
	}
	return out
}

// ChecksStayingIncomplete returns the checks that the last scheduled scans
// could not complete, with the number of those scans.
func ChecksStayingIncomplete() map[string]int { return incompleteRuns.stuck() }

// unreadSiteCounter counts, per check and site, the scheduled scans in a row
// that could not read the site.
type unreadSiteCounter struct {
	mu   sync.Mutex
	runs map[string]map[string]int
}

var unreadSiteRuns unreadSiteCounter

func (c *unreadSiteCounter) record(check string, sites map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := make(map[string]int, len(sites))
	for site := range sites {
		next[site] = c.runs[check][site] + 1
	}
	if c.runs == nil {
		c.runs = make(map[string]map[string]int)
	}
	c.runs[check] = next
}

// maxUnreadSitesPerAccount keeps one account from filling the report.
const maxUnreadSitesPerAccount = 10

// SitesStayingUnread returns the sites and single paths that the last
// scheduled scans could not read, with the checks that tried. An account with
// many such paths is named by its home.
func SitesStayingUnread() map[string][]string {
	unreadSiteRuns.mu.Lock()
	// record replaces the counts of a check and never changes them in place.
	counts := maps.Clone(unreadSiteRuns.runs)
	unreadSiteRuns.mu.Unlock()
	out := make(map[string][]string)
	for _, check := range slices.Sorted(maps.Keys(counts)) {
		sites := counts[check]
		// Prefer a specific failing root to the enclosing account. Only
		// another persistent gap can replace a directory in the report.
		parents := make(map[string]bool)
		for site, runs := range sites {
			if runs < stuckCheckRuns {
				continue
			}
			for dir := filepath.Dir(site); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
				parents[dir] = true
			}
		}
		for site, runs := range sites {
			if runs >= stuckCheckRuns && !parents[site] {
				out[site] = append(out[site], check)
			}
		}
	}
	// Count a site once even when several checks could not read it.
	for home, named := range crowdedAccountHomes(maps.Keys(out)) {
		checks := make(map[string]bool)
		for _, site := range named {
			for _, check := range out[site] {
				checks[check] = true
			}
			delete(out, site)
		}
		out[home] = slices.Sorted(maps.Keys(checks))
	}
	return out
}

// crowdedAccountHomes returns the homes of the accounts with too many paths
// to name, each with its paths.
func crowdedAccountHomes(paths iter.Seq[string]) map[string][]string {
	byHome := make(map[string][]string)
	for path := range paths {
		if home := wpInstallAccountRoot(filepath.Join(path, "wp-config.php")); home != "" {
			byHome[home] = append(byHome[home], path)
		}
	}
	maps.DeleteFunc(byHome, func(_ string, named []string) bool { return len(named) <= maxUnreadSitesPerAccount })
	return byHome
}

type coverageGapsContextKey struct{}

type coveragePathCollectorContextKey struct{}

type coveragePathCollector struct {
	mu            sync.Mutex
	sitesByOwner  map[string]map[string]bool
	cappedByOwner map[string]map[string]bool
	// skippedByOwner maps what a search limit left out to the large site.
	skippedByOwner    map[string]map[string]string
	discoveredByOwner map[string]map[string]bool
	siteAliases       map[string]map[string][]string
	unitsByOwner      map[string]map[string]string
	pathsByOwner      map[string]map[string]bool
	scopesByOwner     map[string]map[string]bool
}

// CoverageGaps holds file gaps and completed database scopes for a scan.
// The caller passes it to the atomic purge-and-merge operation so a concurrent
// update made after the scanner read LatestFindings cannot be retired by a
// stale carry-forward snapshot.
type CoverageGaps struct {
	mu       sync.Mutex
	coverage state.ScanCoverage
}

// Paths returns an isolated snapshot of the completed run's path gaps. Each
// inner key is a stable lexical or resolved alias captured during the scan.
func (g *CoverageGaps) Paths() map[string]map[string]bool {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return cloneCoverageGapPaths(g.coverage.PreservePaths)
}

// WithCoverageGaps requests an atomic coverage-aware store operation from the
// caller. The runner publishes only its completed snapshot into the handle.
func WithCoverageGaps(ctx context.Context) (context.Context, *CoverageGaps) {
	if ctx == nil {
		ctx = context.Background()
	}
	gaps := &CoverageGaps{}
	return context.WithValue(ctx, coverageGapsContextKey{}, gaps), gaps
}

func withIncompleteCheckCollector(ctx context.Context) (context.Context, *incompleteCheckCollector) {
	if ctx == nil {
		ctx = context.Background()
	}
	collector := &incompleteCheckCollector{names: make(map[string]struct{})}
	return context.WithValue(ctx, incompleteCheckContextKey{}, collector), collector
}

func withCoveragePathCollector(ctx context.Context) (context.Context, *coveragePathCollector) {
	collector := &coveragePathCollector{pathsByOwner: make(map[string]map[string]bool)}
	return context.WithValue(ctx, coveragePathCollectorContextKey{}, collector), collector
}

func coverageGapsFrom(ctx context.Context) *CoverageGaps {
	if ctx == nil {
		return nil
	}
	gaps, _ := ctx.Value(coverageGapsContextKey{}).(*CoverageGaps)
	return gaps
}

// The runner transfers ownership of its maps after all workers join.
func (g *CoverageGaps) replace(coverage state.ScanCoverage) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.coverage = coverage
	g.mu.Unlock()
}

func cloneCoverageGapPaths(pathsByCheck map[string]map[string]bool) map[string]map[string]bool {
	if len(pathsByCheck) == 0 {
		return nil
	}
	out := make(map[string]map[string]bool, len(pathsByCheck))
	for check, paths := range pathsByCheck {
		if len(paths) == 0 {
			continue
		}
		cloned := make(map[string]bool, len(paths))
		for path := range paths {
			cloned[path] = true
		}
		out[check] = cloned
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type scannedSiteKey struct{}

// withScannedSite says that only the site at root is read under this context,
// so what fails there holds back the findings of no other site.
func withScannedSite(ctx context.Context, root string) context.Context {
	return context.WithValue(ctx, scannedSiteKey{}, root)
}

// markSiteUnread keeps the findings that owner has for the sites in and below
// a directory it could not read.
func markSiteUnread(ctx context.Context, owner, root string) {
	recordUnreadSite(ctx, owner, root, "")
}

// A check can use a file as evidence for a finding on its parent. Protect
// that folder only for the corresponding finding, within the same path cap.
func recordUnreadSite(ctx context.Context, owner, root, parentFinding string) {
	if ctx == nil {
		return
	}
	collector, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	if collector == nil || !filepath.IsAbs(root) || ctx.Err() != nil {
		markWholeCheckIncomplete(ctx, owner)
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if collector.sitesByOwner == nil {
		collector.sitesByOwner = make(map[string]map[string]bool)
	}
	if collector.sitesByOwner[owner] == nil {
		collector.sitesByOwner[owner] = make(map[string]bool)
	}
	root = filepath.Clean(root)
	// Several detectors can fail to read the same page. Charge only
	// distinct paths, while holding the same lock as the path set.
	if count, ok := ctx.Value(unreadPathsKey{}).(*int); ok && !collector.sitesByOwner[owner][root] {
		site := ctx.Value(scannedSiteKey{}).(string)
		if *count >= maxUnreadPathsPerRoot {
			root = filepath.Clean(site)
			parentFinding = ""
		} else if root != site {
			*count++
		}
	}
	if parentFinding != "" {
		if collector.sitesByOwner[parentFinding] == nil {
			collector.sitesByOwner[parentFinding] = make(map[string]bool)
		}
		collector.sitesByOwner[parentFinding][filepath.Dir(root)] = true
	}
	collector.sitesByOwner[owner][root] = true
	for _, alias := range collector.siteAliases[owner][root] {
		collector.sitesByOwner[owner][alias] = true
	}
}

// markSiteSkipped keeps the findings below a directory that the search limits
// left out. Neither the site itself nor the check is incomplete for it.
func markSiteSkipped(ctx context.Context, owner string, skipped skippedDir) {
	collector, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	if collector == nil {
		markCheckIncomplete(ctx, owner)
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if collector.skippedByOwner == nil {
		collector.skippedByOwner = make(map[string]map[string]string)
	}
	if collector.skippedByOwner[owner] == nil {
		collector.skippedByOwner[owner] = make(map[string]string)
	}
	collector.skippedByOwner[owner][skipped.dir] = skipped.site
}

func (c *coveragePathCollector) skippedSites(owner string) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.skippedByOwner[owner])
}

// A direct probe or a second document root can reach a site inside a
// skipped subtree. Only that exact site escapes the search limit. A real
// read error still holds it.
func markDiscoveredSite(ctx context.Context, owner, root string) {
	c, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	record := func(path string) {
		if !directoryHolds(c.skippedByOwner[owner], path) {
			return
		}
		if c.discoveredByOwner == nil {
			c.discoveredByOwner = make(map[string]map[string]bool)
		}
		if c.discoveredByOwner[owner] == nil {
			c.discoveredByOwner[owner] = make(map[string]bool)
		}
		c.discoveredByOwner[owner][path] = true
	}
	record(root)
	for _, alias := range c.siteAliases[owner][root] {
		record(alias)
	}
}

func (c *coveragePathCollector) discoveredSites(owner string) map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.discoveredByOwner[owner])
}

func (c *coveragePathCollector) unreadSites(owner string) map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.sitesByOwner[owner])
}

// markSiteCapped reports a site that is too large for one scan. Unlike an
// unread one it holds no findings: the check still judges each it has.
func markSiteCapped(ctx context.Context, owner, root string) {
	collector, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	if collector == nil {
		markCheckIncomplete(ctx, owner)
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if collector.cappedByOwner == nil {
		collector.cappedByOwner = make(map[string]map[string]bool)
	}
	if collector.cappedByOwner[owner] == nil {
		collector.cappedByOwner[owner] = make(map[string]bool)
	}
	collector.cappedByOwner[owner][filepath.Clean(root)] = true
}

// reportedSites are the paths to show the operator: the unread ones and the
// sites that are too large.
func (c *coveragePathCollector) reportedSites(owner string) map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	sites := make(map[string]bool)
	maps.Copy(sites, c.sitesByOwner[owner])
	maps.Copy(sites, c.cappedByOwner[owner])
	for _, root := range c.skippedByOwner[owner] {
		sites[root] = true
	}
	return sites
}

// maxUnreadPathsPerRoot bounds the single paths kept for one account or site.
// Past it the root itself is unread, which holds the findings of all of them.
const maxUnreadPathsPerRoot = state.MaxUnreadPathsPerRoot

type unreadPathsKey struct{}

// withUnreadPaths says that each path that fails under this context holds back
// only its own findings, which name their file, and never those outside root.
func withUnreadPaths(ctx context.Context, root string) context.Context {
	return context.WithValue(withScannedSite(ctx, root), unreadPathsKey{}, new(int))
}

// markUnreadPath keeps the findings of a file, or of what is in a directory.
// A check that did not ask for single paths becomes incomplete.
func markUnreadPath(ctx context.Context, owner, path string) {
	if ctx.Value(unreadPathsKey{}) != nil {
		markSiteUnread(ctx, owner, path)
		return
	}
	markCheckIncomplete(ctx, owner)
}

type siteAliasScopesKey struct{}

// An alias may be the only known route to a site. Keep both names so a
// later scan can preserve the finding even if the alias no longer resolves.
type siteAliasScopes struct {
	mu     sync.Mutex
	byRoot map[string]siteAliasNames
}

type siteAliasNames struct {
	names []string
	home  string
}

func (a siteAliasNames) scope(root string) string {
	if a.home != "" {
		return state.AccountScopes(a.home)
	}
	return state.SiteScopes(append([]string{root}, a.names...)...)
}

func rememberDirectSiteAliases(ctx context.Context, aliases map[string][]string) {
	scopes, _ := ctx.Value(siteAliasScopesKey{}).(*siteAliasScopes)
	if scopes == nil || len(aliases) == 0 {
		return
	}
	scopes.mu.Lock()
	defer scopes.mu.Unlock()
	if scopes.byRoot == nil {
		scopes.byRoot = make(map[string]siteAliasNames)
	}
	for root, names := range aliases {
		known := scopes.byRoot[root]
		if known.home != "" {
			continue
		}
		for _, name := range names {
			if name == root || slices.Contains(known.names, name) {
				continue
			}
			if len(known.names) == maxUnreadPathsPerRoot {
				// Keep the same account boundary that validated the link.
				// A partial list would lose findings on the omitted links.
				known = siteAliasNames{home: wpInstallAccountRoot(name)}
				break
			}
			known.names = append(known.names, name)
		}
		scopes.byRoot[root] = known
	}
}

// scanSite runs scan on one site and gives its findings to that site.
func scanSite(ctx context.Context, root string, scan func(context.Context) []alert.Finding) []alert.Finding {
	findings := scan(withScannedSite(ctx, root))
	if len(findings) == 0 {
		return findings
	}
	var known siteAliasNames
	var homes map[string]string
	if aliases, ok := ctx.Value(siteAliasScopesKey{}).(*siteAliasScopes); ok {
		aliases.mu.Lock()
		known = aliases.byRoot[root]
		aliases.mu.Unlock()
		// Earlier aliases can still be unread even when the only route
		// this scan found was the canonical site.
		home := known.home
		if home == "" {
			home = wpInstallAccountRoot(root)
		}
		if home != "" {
			homes = map[string]string{root: home}
		}
	}
	scope := known.scope(root)
	for i := range findings {
		findings[i].CoverageScope = scope
		findings[i].ScanSiteHomes = homes
	}
	return findings
}

// dirSet holds directories to look paths up in. Accounts decide how many
// there are, so a lookup must not walk through all of them.
// An entry with a final slash holds only what is below the directory.
type dirSet map[string]bool

func newDirSet(dirs []string) dirSet {
	set := make(dirSet, len(dirs))
	for _, dir := range dirs {
		set[filepath.Clean(dir)] = true
	}
	return set
}

// holds reports a path in or below one of the directories.
func (s dirSet) holds(path string) bool {
	return directoryHolds(s, path)
}

func directoryHolds[V any](s map[string]V, path string) bool {
	if len(s) == 0 {
		return false
	}
	path = filepath.Clean(path)
	for dir := path; ; dir = filepath.Dir(dir) {
		if _, ok := s[dir]; ok {
			return true
		}
		if _, ok := s[dir+"/"]; dir != path && ok {
			return true
		}
		// Moving above a leading ".." would give a non-local relative path.
		if filepath.Base(dir) == ".." || dir == filepath.Dir(dir) {
			return false
		}
	}
}

// shareScopes gives a finding that several sites report, as those with one
// database do, to all of them.
func shareScopes(findings []alert.Finding) []alert.Finding {
	groups := make(map[string][]int)
	for i, f := range findings {
		key := f.Key()
		groups[key] = append(groups[key], i)
	}
	for _, indices := range groups {
		if len(indices) < 2 {
			continue
		}
		parts := make([]string, len(indices))
		var homes map[string]string
		for i, index := range indices {
			parts[i] = findings[index].CoverageScope
			if sites := findings[index].ScanSiteHomes; len(sites) > 0 {
				if homes == nil {
					homes = make(map[string]string)
				}
				maps.Copy(homes, sites)
			}
		}
		scope := state.JoinScopes(parts...)
		for _, index := range indices {
			findings[index].CoverageScope = scope
			findings[index].ScanSiteHomes = homes
		}
	}
	return findings
}

// The panel can map a numbered volume before the account registry lists
// it. Prefer the actual homes discovery walked to a guessed default.
func wpAccountHomes(configs []string) map[string][]string {
	homes := make(map[string][]string)
	for _, path := range configs {
		if home := wpInstallAccountRoot(path); home != "" {
			name := filepath.Base(home)
			if !slices.Contains(homes[name], home) {
				homes[name] = append(homes[name], home)
			}
		}
	}
	return homes
}

func accountsScope(accounts []string, discovered map[string][]string) string {
	var homes []string
	for _, account := range accounts {
		if dirs := discovered[account]; len(dirs) > 0 {
			homes = append(homes, dirs...)
		} else {
			homes = append(homes, accountHomeDir(account))
		}
	}
	return state.AccountScopes(homes...)
}

// markCheckIncomplete records a coverage gap that cannot be attributed to
// particular files. The owner keeps every finding it has until it completes,
// or only those of the site that the context names.
func markCheckIncomplete(ctx context.Context, name string) {
	if ctx != nil {
		if root, ok := ctx.Value(scannedSiteKey{}).(string); ok {
			markSiteUnread(ctx, name, root)
			return
		}
	}
	markWholeCheckIncomplete(ctx, name)
}

func markWholeCheckIncomplete(ctx context.Context, name string) {
	collector := incompleteCollectorFrom(ctx)
	if collector == nil {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	collector.names[name] = struct{}{}
	if collector.failed == nil {
		collector.failed = make(map[string]bool)
	}
	collector.failed[name] = true
}

// markCheckPartial keeps the owner's findings like markCheckIncomplete, for a
// run that did all it was meant to: a rolling scan covers a part of the files
// each time, and an inactive feature covers none. An operator has nothing to
// repair, so it does not count as a check that stays incomplete.
func markCheckPartial(ctx context.Context, name string) {
	collector := incompleteCollectorFrom(ctx)
	if collector == nil {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	collector.names[name] = struct{}{}
}

// markCheckSkipped preserves both discovered state and the last run's coverage
// summary when an internal refresh interval prevents any new audit work.
func markCheckSkipped(ctx context.Context, name string) {
	collector := incompleteCollectorFrom(ctx)
	if collector == nil {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	collector.names[name] = struct{}{}
	if collector.skipped == nil {
		collector.skipped = make(map[string]bool)
	}
	collector.skipped[name] = true
}

func (c *incompleteCheckCollector) hasFailed(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failed[name]
}

func (c *incompleteCheckCollector) wasSkipped(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.skipped[name]
}

// A removed path is covered absence; a failed read is not evidence of cleanup.
func markScanReadError(ctx context.Context, owner string, err error) {
	if err != nil && !os.IsNotExist(err) {
		markCheckIncomplete(ctx, owner)
	}
}

// tenantReadFailed reports a failed read of a path an account controls. The
// account chooses what stands there: a link that loops or leads to a kernel
// file, a FIFO, a directory or an oversized file must not let it freeze the
// findings of the whole check.
func tenantReadFailed(err error) bool {
	return err != nil && !userDirFolderAbsent(err) &&
		!errors.Is(err, errNonRegularFile) && !errors.Is(err, errAccountFileTooLarge) &&
		!errors.Is(err, cmsconfig.ErrUndecidable) && !errors.Is(err, syscall.EISDIR) && !errors.Is(err, syscall.ENXIO) &&
		tenantLeasePath(err) == "" && !onKernelFilesystem(err)
}

// A nonblocking open can fail while an account holds a write lease. EAGAIN
// from a later read or directory listing is still a failure of the scan.
func tenantLeasePath(err error) string {
	if !errors.Is(err, syscall.EAGAIN) {
		return ""
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Op == "open" {
		return pathErr.Path
	}
	return ""
}

func markTenantReadError(ctx context.Context, owner string, err error) {
	if path := tenantLeasePath(err); path != "" {
		// The finding names the script we tried to open. Following a link
		// again could preserve another account's findings after a retarget.
		recordCoverageGapPaths(ctx, owner, []string{coverageLexicalPath(path)})
		return
	}
	if tenantReadFailed(err) {
		markCheckIncomplete(ctx, owner)
	}
}

// siteReadGaps are the paths that one check could not read in a found site. A
// nil value, as in the walk of a home, records nothing.
type siteReadGaps struct {
	first string
	paths map[string]bool
	// archives are the ZIP files that the parse worker did not list.
	archives *siteReadGaps
}

type siteReadGapsKey struct{}

func siteReadGapsFrom(ctx context.Context) *siteReadGaps {
	g, _ := ctx.Value(siteReadGapsKey{}).(*siteReadGaps)
	return g
}

func (g *siteReadGaps) add(path string) {
	switch {
	case g == nil:
		return
	case g.paths == nil:
		g.first, g.paths = path, make(map[string]bool)
	}
	g.paths[path] = true
}

// addError is for a path that a listing named as a regular file or directory.
// If it is a link or something else by now, it changed during the scan.
func (g *siteReadGaps) addError(path string, err error) {
	if err != nil && !os.IsNotExist(err) {
		g.add(path)
	}
}

// markPathReadError is markScanReadError for a check that reads homes and
// found sites. In a site the scan report names the path.
func markPathReadError(ctx context.Context, owner, path string, err error) {
	if g := siteReadGapsFrom(ctx); g != nil {
		g.addError(path, err)
		return
	}
	if err != nil && !os.IsNotExist(err) {
		markUnreadPath(ctx, owner, path)
	}
}

// markAccountDirReadError is markPathReadError for a listing. In a home the
// account can put a file or a looping link where the directory belongs, which
// leaves nothing to scan there.
func markAccountDirReadError(ctx context.Context, owner, dir string, err error) {
	if siteReadGapsFrom(ctx) == nil && userDirFolderAbsent(err) {
		return
	}
	markPathReadError(ctx, owner, dir, err)
}

func markPathIncomplete(ctx context.Context, owner, path string) {
	if g := siteReadGapsFrom(ctx); g != nil {
		g.add(path)
		return
	}
	markUnreadPath(ctx, owner, path)
}

// markArchiveUnchecked is for a ZIP that was readable but not checked, which
// permissions on the path do not explain.
func markArchiveUnchecked(ctx context.Context, owner, path string) {
	g := siteReadGapsFrom(ctx)
	if g == nil {
		markUnreadPath(ctx, owner, path)
		return
	}
	if g.archives == nil {
		g.archives = &siteReadGaps{}
	}
	g.archives.add(path)
}

// Unlike the best-effort inventory, partial discovery cannot authorize a
// stateful scanner to retire findings from accounts it never enumerated.
func scanHomeDirsWithCoverage(ctx context.Context, owner string) []os.DirEntry {
	if AccountFromContext(ctx) != "" {
		entries, err := GetScanHomeDirs(ctx)
		markDiscoveryError(ctx, owner, err)
		return entries
	}
	homes, err := readAccountHomes()
	markDiscoveryError(ctx, owner, err)
	entries := make([]os.DirEntry, 0, len(homes))
	for _, home := range homes {
		entries = append(entries, rootedDirEntry{DirEntry: home.Entry, root: home.Root})
	}
	return entries
}

// markDiscoveryError also names the path that keeps the whole check incomplete.
func markDiscoveryError(ctx context.Context, owner string, err error) {
	markScanReadError(ctx, owner, err)
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && !os.IsNotExist(err) {
		markSiteUnread(ctx, owner, pathErr.Path)
	}
}

// recordCoverageGapPaths records the stable aliases captured when a known file
// gap was observed. The store must consume these aliases as identities, without
// resolving them again after a symlink may have changed targets.
func recordCoverageGapPaths(ctx context.Context, owner string, paths []string) {
	if ctx == nil || len(paths) == 0 {
		return
	}
	collector, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	if collector == nil {
		return
	}
	collector.mu.Lock()
	if collector.pathsByOwner[owner] == nil {
		collector.pathsByOwner[owner] = make(map[string]bool)
	}
	for _, path := range paths {
		if path != "" {
			collector.pathsByOwner[owner][path] = true
		}
	}
	collector.mu.Unlock()
}

// coveragePathAliases captures every path spelling a Finding.FilePath emitted
// by this walk can use: its absolute lexical form and, while the observed path
// still resolves, its symlink-resolved form. Callers retain the returned set so
// a later symlink retarget cannot change the preservation identity.
func coveragePathAliases(path string) []string {
	lexical := coverageLexicalPath(path)
	if lexical == "" {
		return nil
	}
	aliases := []string{lexical}
	if real, err := filepath.EvalSymlinks(lexical); err == nil {
		real = filepath.Clean(real)
		if real != lexical {
			aliases = append(aliases, real)
		}
	}
	return aliases
}

func coverageLexicalPath(path string) string {
	if path == "" {
		return ""
	}
	lexical := filepath.Clean(path)
	if absolute, err := filepath.Abs(lexical); err == nil {
		lexical = filepath.Clean(absolute)
	}
	return lexical
}

// stableCoveragePathAliases binds aliases to the file metadata that caused the
// scanner's decision. Re-checking both the lexical and resolved paths prevents
// a symlink retarget during alias construction from preserving a different file
// while retiring the one that actually went unexamined.
func stableCoveragePathAliases(path string, expected os.FileInfo) ([]string, bool) {
	aliases := coveragePathAliases(path)
	if expected == nil || len(aliases) == 0 {
		return aliases, false
	}
	lexicalInfo, err := osFS.Lstat(aliases[0])
	if err != nil || lexicalInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(expected, lexicalInfo) {
		return aliases, false
	}
	for _, alias := range aliases[1:] {
		resolvedInfo, statErr := osFS.Stat(alias)
		if statErr != nil || !os.SameFile(expected, resolvedInfo) {
			return aliases, false
		}
	}
	lexicalInfo, err = osFS.Lstat(aliases[0])
	if err != nil || lexicalInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(expected, lexicalInfo) {
		return aliases, false
	}
	return aliases, true
}

// gapPathSet is the bookkeeping the deep-scan gap collectors share: the exact
// paths a run walked but could not examine, a count and one example per
// status, and the ranges the walk could not enumerate at all. Carry-forward
// needs exact paths, so the set is bounded and reports itself incomplete past
// the bound instead of carrying forward an arbitrary prefix.
type gapPathSet struct {
	paths         map[string]struct{}
	pathAliases   map[string]struct{}
	aliasesByPath map[string][]string
	byStatus      map[string]int
	example       map[string]string
	// resolveAliases captures every spelling a finding for the path can use.
	// It reports false when the path changed while its identity was captured.
	resolveAliases func(string) ([]string, bool)
	// unknown counts walk failures whose affected paths cannot be enumerated
	// (an unreadable directory, a failed Lstat that may hide one). They are
	// kept apart from paths because carry-forward needs exact paths, but they
	// must still reach the operator.
	unknown        int
	unknownExample string
	// pathsTruncated records that the exact-path set hit maxPaths, so the
	// carry-forward can no longer be trusted to cover every gapped path.
	pathsTruncated  bool
	maxPaths        int
	exampleMaxBytes int
}

func newGapPathSet(maxPaths, exampleMaxBytes int, resolveAliases func(string) ([]string, bool)) gapPathSet {
	return gapPathSet{
		paths:           map[string]struct{}{},
		pathAliases:     map[string]struct{}{},
		aliasesByPath:   map[string][]string{},
		byStatus:        map[string]int{},
		example:         map[string]string{},
		resolveAliases:  resolveAliases,
		maxPaths:        maxPaths,
		exampleMaxBytes: exampleMaxBytes,
	}
}

// lexicalGapAliases names a path by its absolute lexical spelling only. It is
// the resolver of a collector whose walk supplies no observed aliases.
func lexicalGapAliases(path string) ([]string, bool) {
	return []string{coverageLexicalPath(path)}, true
}

// retain counts path under status and returns the aliases of an
// authoritatively retained path. It returns nil once the set is full, or when
// the path changed while its identity was captured.
func (g *gapPathSet) retain(path, status string) []string {
	aliases, retained := g.aliasesByPath[path]
	if !retained && len(g.paths) >= g.maxPaths {
		// Stop retaining paths, but never stop counting: the count is what
		// tells an operator how much of the host went unexamined.
		g.pathsTruncated = true
	} else if !retained {
		var stable bool
		aliases, stable = g.resolveAliases(path)
		if stable {
			g.paths[path] = struct{}{}
			g.aliasesByPath[path] = aliases
			for _, alias := range aliases {
				g.pathAliases[alias] = struct{}{}
			}
		} else {
			g.recordUnknownRange(fmt.Sprintf("%s changed while its path identity was captured", path))
			aliases = nil
		}
	}
	g.byStatus[status]++
	if _, ok := g.example[status]; !ok {
		g.example[status] = sanitizeJSTaintDisplay(path, g.exampleMaxBytes)
	}
	return aliases
}

// recordUnknownRange notes coverage lost over a range this walk cannot
// enumerate. It deliberately does not add to paths: claiming specific paths
// would be false, and the unknown range already forces a partial run, which
// suppresses the purge for every prior finding.
func (g *gapPathSet) recordUnknownRange(detail string) {
	g.unknown++
	if g.unknownExample == "" {
		g.unknownExample = sanitizeJSTaintDisplay(detail, g.exampleMaxBytes)
	}
}

// pathsIncomplete reports that this run could not enumerate every gapped path,
// either because retention hit its bound or because the walk lost an unknown
// range. Its carry-forward set is therefore not authoritative and the purge
// must be suppressed for the whole owner.
func (g *gapPathSet) pathsIncomplete() bool { return g.pathsTruncated || g.unknown > 0 }

func (g *gapPathSet) empty() bool { return len(g.byStatus) == 0 && g.unknown == 0 }

func (g *gapPathSet) hasPath(path string) bool {
	if _, ok := g.paths[path]; ok {
		return true
	}
	for _, alias := range coveragePathAliases(path) {
		if _, ok := g.pathAliases[alias]; ok {
			return true
		}
	}
	return false
}

// statusParts renders byStatus as one "status=count (example)" part per
// status, in status order, and returns the summed count.
func (g *gapPathSet) statusParts(byStatus map[string]int) (int, []string) {
	total := 0
	statuses := make([]string, 0, len(byStatus))
	for status, n := range byStatus {
		total += n
		statuses = append(statuses, status)
	}
	sort.Strings(statuses)
	parts := make([]string, 0, len(statuses)+2)
	for _, status := range statuses {
		parts = append(parts, fmt.Sprintf("%s=%d (example: %s)", status, byStatus[status], g.example[status]))
	}
	return total, parts
}

// rangeLossParts renders the facts that make the exact-path set incomplete.
func (g *gapPathSet) rangeLossParts() []string {
	var parts []string
	if g.unknown > 0 {
		parts = append(parts, fmt.Sprintf("unreadable-range=%d (example: %s)", g.unknown, g.unknownExample))
	}
	if g.pathsTruncated {
		parts = append(parts, fmt.Sprintf("exact paths retained for only the first %d", g.maxPaths))
	}
	return parts
}

// incompleteFinding reports every gap in one alert. filesFormat takes the
// file count; rangesFormat takes the lost-range count and is used when no
// file was counted.
func (g *gapPathSet) incompleteFinding(severity alert.Severity, check, filesFormat, rangesFormat string) alert.Finding {
	total, parts := g.statusParts(g.byStatus)
	parts = append(parts, g.rangeLossParts()...)
	message := fmt.Sprintf(filesFormat, total)
	if total == 0 {
		message = fmt.Sprintf(rangesFormat, g.unknown)
	}
	return alert.Finding{
		Severity: severity,
		Check:    check,
		Message:  message,
		Details:  strings.Join(parts, "; "),
		// One host-wide condition: counts and examples vary per cycle and
		// must not re-alert while coverage stays degraded.
		DedupKey: "coverage_gap",
	}
}

// carryForwardLatestPerPath keeps at most one prior finding of check for each
// path the current full cycle could not analyze. Partial rolling windows can
// leave more than one historical variant at a path because their owner is not
// purgeable; the most recently observed variant is the one that represents
// current state when a later full cycle hits a path-specific gap.
func carryForwardLatestPerPath(prior []alert.Finding, check string, gaps *gapPathSet) []alert.Finding {
	byPath := make(map[string]alert.Finding)
	for _, finding := range prior {
		if finding.Check != check || !gaps.hasPath(finding.FilePath) {
			continue
		}
		current, exists := byPath[finding.FilePath]
		if !exists || finding.Timestamp.After(current.Timestamp) ||
			(finding.Timestamp.Equal(current.Timestamp) && finding.Key() < current.Key()) {
			byPath[finding.FilePath] = finding
		}
	}
	paths := make([]string, 0, len(byPath))
	for path := range byPath {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	carried := make([]alert.Finding, 0, len(paths))
	for _, path := range paths {
		finding := byPath[path]
		finding.ScanCarryForward = true
		carried = append(carried, finding)
	}
	return carried
}

func incompleteCollectorFrom(ctx context.Context) *incompleteCheckCollector {
	if ctx == nil {
		return nil
	}
	collector, _ := ctx.Value(incompleteCheckContextKey{}).(*incompleteCheckCollector)
	return collector
}

func checkMarkedIncomplete(ctx context.Context, name string) bool {
	collector := incompleteCollectorFrom(ctx)
	return collector != nil && collector.contains(name)
}

// checkHasGap also counts single sites that the check could not read.
func checkHasGap(ctx context.Context, name string) bool {
	sites, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	return checkMarkedIncomplete(ctx, name) || sites != nil && len(sites.unreadSites(name)) > 0
}

func (c *coveragePathCollector) gapPaths(owner string) map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]bool, len(c.pathsByOwner[owner]))
	for path := range c.pathsByOwner[owner] {
		out[path] = true
	}
	return out
}

func (c *incompleteCheckCollector) contains(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.names[name]
	return ok
}

// Snapshot includes both file gaps and completed database scopes from the same
// runner result. Callers must pass this snapshot to the atomic store operation.
func (g *CoverageGaps) Snapshot() *state.ScanCoverage {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	snapshot := g.coverage
	snapshot.PreservePaths = cloneCoverageGapPaths(snapshot.PreservePaths)
	snapshot.CompletedScopes = cloneCoverageGapPaths(snapshot.CompletedScopes)
	snapshot.IncompleteChecks = maps.Clone(snapshot.IncompleteChecks)
	snapshot.UnreadSites = cloneCoverageGapPaths(snapshot.UnreadSites)
	snapshot.SkippedSites = cloneCoverageGapPaths(snapshot.SkippedSites)
	snapshot.DiscoveredSites = cloneCoverageGapPaths(snapshot.DiscoveredSites)
	snapshot.UnreadUnits = maps.Clone(snapshot.UnreadUnits)
	for check, units := range snapshot.UnreadUnits {
		snapshot.UnreadUnits[check] = maps.Clone(units)
	}
	return &snapshot
}

func recordUnreadUnits(ctx context.Context, owner string, rootsByUnit map[string][]string) {
	collector, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	if collector == nil || len(rootsByUnit) == 0 {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	sites := collector.sitesByOwner[owner]
	if len(sites) == 0 {
		return
	}
	units := make(map[string]string)
	for unit, roots := range rootsByUnit {
		var unread []string
		for _, root := range roots {
			if sites[root] {
				unread = append(unread, root)
			}
		}
		if len(unread) > 0 {
			if owner == dbCatalogCoverage {
				units[unit] = state.PrivateUnitScope(unit, unread...)
			} else {
				units[unit] = state.UnitScope(unit, unread...)
			}
		}
	}
	if collector.unitsByOwner == nil {
		collector.unitsByOwner = make(map[string]map[string]string)
	}
	collector.unitsByOwner[owner] = units
}

func (c *coveragePathCollector) unreadUnits(owner string) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.unitsByOwner[owner])
}

func recordCompletedCoverageScopes(ctx context.Context, owner string, scopes map[string]bool) {
	if ctx == nil {
		return
	}
	collector, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	if collector == nil {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if collector.scopesByOwner == nil {
		collector.scopesByOwner = make(map[string]map[string]bool)
	}
	complete := make(map[string]bool)
	for scope, covered := range scopes {
		if covered {
			complete[scope] = true
		}
	}
	collector.scopesByOwner[owner] = complete
}

func (c *coveragePathCollector) completedScopes(owner string) map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.scopesByOwner[owner])
}
