package state

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/alert"
)

// ScanCoverage describes only units proved by a completed scan. Scope keys
// are scanner-issued identities, never file paths or parsed display text.
// A scanner lists the empty scope only to retire findings stored before its
// findings carried one.
//
// An unread path that ends in a separator stands for everything below that
// directory, without the site in the directory itself.
type ScanCoverage struct {
	PreservePaths   map[string]map[string]bool
	CompletedScopes map[string]map[string]bool
	// IncompleteChecks preserves unexamined findings at the active-set cap,
	// including when the scanner could not complete any database scope.
	IncompleteChecks map[string]bool
	// UnreadSites holds, by check, the paths a scan could not read: sites, or
	// single directories and files. Findings of what is in and below them stay,
	// others are replaced.
	UnreadSites map[string]map[string]bool
	// SkippedSites are those of the unread sites that a search limit left
	// out. They hold their own findings but none about their whole account,
	// which would otherwise stay open for as long as the account is large.
	SkippedSites map[string]map[string]bool
	// DiscoveredSites are exact sites reached by another route inside a
	// skipped subtree. They are still subject to ordinary read errors.
	DiscoveredSites map[string]map[string]bool
	// UnreadUnits maps a known database to its current unread sites. A
	// document root can move without changing the database it uses.
	UnreadUnits map[string]map[string]string
}

// Each merge builds its own index. Callers may share a coverage snapshot
// between stores or replace its unread sites before the next merge.
type mergeCoverage struct {
	*ScanCoverage
	aboveUnread       map[string]map[string]bool
	privateUnread     map[string]map[string]bool
	privateDiscovered map[string]map[string]bool
	fileUnread        map[string]map[string]bool
}

// above returns the directories that hold an unread site of check. Accounts
// decide how many sites and findings there are, so the merge cannot compare
// each with each.
func (c *mergeCoverage) above(check string) map[string]bool {
	if dirs, ok := c.aboveUnread[check]; ok {
		return dirs
	}
	dirs := make(map[string]bool)
	for site := range c.UnreadSites[check] {
		if c.SkippedSites[check][site] {
			continue
		}
		// Match a literal path plus a separator, including for old scopes
		// whose spelling differs from the cleaned path.
		for {
			i := strings.LastIndexByte(site, filepath.Separator)
			if i <= 0 || dirs[site[:i]] {
				break
			}
			site = site[:i]
			dirs[site] = true
		}
	}
	if c.aboveUnread == nil {
		c.aboveUnread = make(map[string]map[string]bool)
	}
	c.aboveUnread[check] = dirs
	return dirs
}

// scopeSeparator cannot be part of a path, so no directory name can hide a
// site from the list.
const scopeSeparator = "\x00"

const belowDirectory = string(filepath.Separator)

// SiteScopes is the coverage scope of a finding about one or more sites.
func SiteScopes(roots ...string) string {
	scopes := make([]string, len(roots))
	for i, root := range roots {
		scopes[i] = WebRootScope(root)
	}
	return strings.Join(scopes, scopeSeparator)
}

// UnitScope is the scope of a finding about a unit, such as a database, that
// the given sites use. The unit alone decides whether a scan completed it.
func UnitScope(unit string, roots ...string) string {
	if len(roots) == 0 {
		return unit
	}
	return unit + scopeSeparator + SiteScopes(roots...)
}

const privateSitePrefix = "private_site:"

func siteDigest(path string) string {
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:16])
}

// PrivateUnitScope tracks a site without publishing its path in a finding.
// Keep each site's ancestors together so an unread parent preserves the
// site, and the next scan can still match a more specific gap.
func PrivateUnitScope(unit string, roots ...string) string {
	parts := []string{unit}
	for _, root := range roots {
		parts = append(parts, privateSiteScope(root))
	}
	return strings.Join(parts, scopeSeparator)
}

func privateSiteScope(root string) string {
	var ancestors []string
	for dir := filepath.Clean(root); ; dir = filepath.Dir(dir) {
		ancestors = append(ancestors, siteDigest(dir))
		if dir == filepath.Dir(dir) {
			break
		}
	}
	return privateSitePrefix + strings.Join(ancestors, ":")
}

func (c *mergeCoverage) privateSiteUnread(check, ancestors string) bool {
	if c.privateUnread == nil {
		c.privateUnread = make(map[string]map[string]bool)
		c.privateDiscovered = make(map[string]map[string]bool)
	}
	gaps, ok := c.privateUnread[check]
	if !ok {
		gaps = make(map[string]bool)
		for root := range c.UnreadSites[check] {
			if dir, below := strings.CutSuffix(root, belowDirectory); below {
				gaps[siteDigest(dir)+belowDirectory] = c.SkippedSites[check][root]
			} else {
				gaps[siteDigest(root)] = c.SkippedSites[check][root]
			}
		}
		c.privateUnread[check] = gaps
		discovered := make(map[string]bool)
		for root := range c.DiscoveredSites[check] {
			discovered[siteDigest(root)] = true
		}
		c.privateDiscovered[check] = discovered
	}
	first, _, _ := strings.Cut(ancestors, ":")
	reached := c.privateDiscovered[check][first]
	for digest := range strings.SplitSeq(ancestors, ":") {
		if skipped, held := gaps[digest]; held && (!skipped || !reached) {
			return true
		}
		if skipped, held := gaps[digest+belowDirectory]; digest != first && held && (!skipped || !reached) {
			return true
		}
	}
	return false
}

// storedPath is how a path reads after a restart: JSON replaces every byte
// that is not valid UTF-8.
func storedPath(path string) string { return string([]rune(filepath.Clean(path))) }

func (c *mergeCoverage) pathUnread(check, path string) bool {
	gaps, ok := c.fileUnread[check]
	if !ok {
		gaps = make(map[string]bool)
		for gap := range c.UnreadSites[check] {
			dir := storedPath(gap)
			if strings.HasSuffix(gap, belowDirectory) {
				dir += belowDirectory
			}
			// Distinct names can survive JSON as the same path. A
			// hard failure in either one wins over a search limit.
			if skipped, exists := gaps[dir]; !exists || skipped {
				gaps[dir] = c.SkippedSites[check][gap]
			}
		}
		if c.fileUnread == nil {
			c.fileUnread = make(map[string]map[string]bool)
		}
		c.fileUnread[check] = gaps
	}
	path = storedPath(path)
	// A replacement character cannot identify which original name was read.
	reached := !strings.ContainsRune(path, utf8.RuneError) && c.DiscoveredSites[check][path]
	held := func(dir string) bool {
		skipped, exists := gaps[dir]
		return exists && (!skipped || !reached)
	}
	for dir := path; ; dir = filepath.Dir(dir) {
		if held(dir) || dir != path && held(dir+belowDirectory) {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

// A fresh private scope can inherit unread sites recorded by an older
// scan. Keep the coverage without publishing those earlier paths.
func joinUnreadScope(fresh, held string, siteHomes map[string]string) string {
	if !strings.Contains(fresh, scopeSeparator+privateSitePrefix) {
		return boundSiteAliases(JoinScopes(fresh, held), siteHomes)
	}
	parts := []string{fresh}
	for part := range strings.SplitSeq(held, scopeSeparator) {
		if path, ok := strings.CutPrefix(part, "web_root:"); ok {
			if strings.HasPrefix(path, `"`) {
				path, _ = strconv.Unquote(path)
			}
			parts = append(parts, privateSiteScope(path))
		} else if strings.HasPrefix(part, privateSitePrefix) {
			parts = append(parts, part)
		}
	}
	return JoinScopes(parts...)
}

// MaxUnreadPathsPerRoot limits distinct paths held for one scanned root.
const MaxUnreadPathsPerRoot = 100

// A partial scan can keep old alias names while reporting new ones. Count
// the union only after deduplication. Shared findings get one allowance per
// fresh site, and an unread account already covers its sites and aliases.
func boundSiteAliases(scope string, siteHomes map[string]string) string {
	if len(siteHomes) == 0 {
		return scope
	}
	if !strings.Contains(scope, accountScopePrefix) && strings.Count(scope, scopeSeparator) <= MaxUnreadPathsPerRoot {
		return scope
	}
	remaining := make(map[string]int)
	for _, home := range siteHomes {
		remaining[home] += MaxUnreadPathsPerRoot
	}
	parts := strings.Split(scope, scopeSeparator)
	homes := make([]string, len(parts))
	compact := false
	for i, part := range parts {
		prefix, path := scopePath(part)
		switch prefix + ":" {
		case accountScopePrefix:
			if _, known := remaining[path]; known {
				remaining[path] = -1
				compact = true
			}
		case "web_root:":
			if home := siteHomes[path]; home != "" {
				homes[i] = home
				continue
			}
			// Direct aliases are immediate children of the verified home.
			home := filepath.Dir(path)
			if _, known := remaining[home]; known {
				homes[i] = home
				remaining[home]--
				if remaining[home] < 0 {
					compact = true
				}
			}
		default:
			return scope
		}
	}
	if !compact {
		return scope
	}
	for i, home := range homes {
		if remaining[home] < 0 {
			parts[i] = AccountScopes(home)
		}
	}
	return JoinScopes(parts...)
}

func scopePath(part string) (string, string) {
	prefix, path, _ := strings.Cut(part, ":")
	if strings.HasPrefix(path, `"`) {
		path, _ = strconv.Unquote(path)
	}
	return prefix, path
}

// JoinScopes gives a finding to the sites of both scopes. The unit stays that
// of the first.
func JoinScopes(scopes ...string) string {
	if len(scopes) == 1 {
		return scopes[0]
	}
	seen := make(map[string]bool)
	var parts []string
	for _, scope := range scopes {
		if scope == "" {
			return ""
		}
		for part := range strings.SplitSeq(scope, scopeSeparator) {
			if !seen[part] {
				parts = append(parts, part)
				seen[part] = true
			}
		}
	}
	return strings.Join(parts, scopeSeparator)
}

// JSON replaces invalid UTF-8 bytes. Preserve the exact filesystem name
// across a restart, without changing ordinary scope keys.
func pathScope(prefix, path string) string {
	path = filepath.Clean(path)
	if !utf8.ValidString(path) || strings.Contains(path, scopeSeparator) {
		path = strconv.Quote(path)
	}
	return prefix + path
}

const accountScopePrefix = "account_home:"

func isSiteScope(scope string) bool {
	return strings.HasPrefix(scope, "web_root:") || strings.HasPrefix(scope, accountScopePrefix) ||
		strings.Contains(scope, scopeSeparator+"web_root:") || strings.Contains(scope, scopeSeparator+privateSitePrefix) || strings.HasPrefix(scope, "error_log:")
}

// AccountScopes is the scope of a finding about whole accounts, by home. It
// belongs to every site in them. Without a known home it can be anyone's.
func AccountScopes(homes ...string) string {
	scopes := make([]string, len(homes))
	for i, home := range homes {
		if !filepath.IsAbs(home) {
			return ""
		}
		scopes[i] = pathScope(accountScopePrefix, home)
	}
	return strings.Join(scopes, scopeSeparator)
}

func pluginCheck(check string) bool {
	return check == "outdated_plugins" || check == "vulnerable_plugins"
}

// Older plugin reports named one installation. Both directory names and
// plugin versions can contain line breaks, so a repeated field leaves the
// boundary of the path unknown.
func (c *mergeCoverage) legacyPluginPath(f alert.Finding) string {
	var path string
	switch f.Check {
	case "outdated_plugins":
		const listHeader = "\nOutdated plugins ("
		const installed = "\nInstalled: "
		details, ok := strings.CutPrefix(f.Details, "Path: ")
		if !ok {
			return ""
		}
		i := max(strings.LastIndex(details, listHeader), strings.LastIndex(details, installed))
		if i < 0 {
			return ""
		}
		path = details[:i]
		if strings.Contains(path, listHeader) || strings.Contains(path, installed) {
			return ""
		}
		if list, ok := strings.CutPrefix(details[i:], listHeader); ok {
			count, _, found := strings.Cut(list, "):\n- ")
			if n, err := strconv.Atoi(count); !found || err != nil || n < 1 {
				return ""
			}
		} else if !strings.Contains(details[i:], "\nAvailable: ") || !strings.Contains(details[i:], "\nSeverity: ") {
			return ""
		}
	default:
		const label = "\nPath: "
		const note = "\n\nUnprotected: "
		_, path, _ = strings.Cut(f.Details, label)
		if strings.Contains(path, label) {
			return ""
		}
		if root, suffix, ok := strings.Cut(path, note); ok {
			if strings.Contains(suffix, note) || !strings.Contains(f.Message, " -- unprotected: ") ||
				!strings.HasSuffix(suffix, "Patch the plugin now, or restore filtering for this scope first.") {
				return ""
			}
			// The whole ModSecurity note could be part of an unread
			// directory name. An interrupted scan cannot rule that out.
			if c.IncompleteChecks[f.Check] || c.pathUnread(f.Check, path) {
				return ""
			}
			path = root
		}
	}
	if !filepath.IsAbs(path) || strings.Contains(path, scopeSeparator) || filepath.Clean(path) != path {
		return ""
	}
	return path
}

// legacyPluginScope lets a new report of the same finding keep its scope. A
// name that lost bytes on disk may belong to another site, so it has none.
func (c *mergeCoverage) legacyPluginScope(f alert.Finding) string {
	path := c.legacyPluginPath(f)
	if path == "" || strings.ContainsRune(path, utf8.RuneError) {
		return ""
	}
	return WebRootScope(path)
}

// unreadScope returns only the owners still unexamined. Otherwise an
// alternating failure can keep a shared finding forever, even after each
// owner has been read clean. A finding about an account group is indivisible.
func (c *mergeCoverage) unreadScope(f alert.Finding) (string, bool) {
	if len(c.UnreadSites[f.Check]) == 0 {
		return "", false
	}
	if f.CoverageScope == "" {
		path := f.FilePath
		switch {
		case pluginCheck(f.Check):
			// An interrupted scan cannot vouch for sites missing from its list.
			if c.IncompleteChecks[f.Check] {
				return "", true
			}
			path = c.legacyPluginPath(f)
			if path == "" || strings.ContainsAny(path, "\n\r") {
				return "", true
			}
		case f.Check == "wp_core_integrity":
			// Before scopes the aggregate named the installation in
			// its key. A modified file can belong to its own directory
			// or an ancestor, never a site below that directory.
			if root, ok := strings.CutPrefix(f.DedupKey, "extraneous:"); ok {
				path = root
			} else {
				path = filepath.Dir(path)
			}
		}
		if filepath.IsAbs(path) {
			return "", c.pathUnread(f.Check, path)
		}
	}
	unread := c.UnreadSites[f.Check]
	unit, _, _ := strings.Cut(f.CoverageScope, scopeSeparator)
	var retained []string
	named, matched := false, false
	for part := range strings.SplitSeq(f.CoverageScope, scopeSeparator) {
		if ancestors, ok := strings.CutPrefix(part, privateSitePrefix); ok {
			named = true
			if c.privateSiteUnread(f.Check, ancestors) {
				matched = true
				retained = append(retained, part)
			}
			continue
		}
		prefix, path := scopePath(part)
		if !filepath.IsAbs(path) {
			retained = append(retained, part)
			continue
		}
		named = true
		if prefix+":" == accountScopePrefix || f.Check == "perf_wp_cron" {
			// A nested vhost may have belonged to a parent root last time.
			if c.above(f.Check)[path] {
				return f.CoverageScope, true
			}
		}
		path = filepath.Clean(path)
		reached := c.DiscoveredSites[f.Check][path]
		held := func(dir string) bool { return unread[dir] && (!reached || !c.SkippedSites[f.Check][dir]) }
		for dir := path; ; dir = filepath.Dir(dir) {
			if held(dir) || dir != path && held(dir+belowDirectory) {
				if prefix+":" == accountScopePrefix {
					return f.CoverageScope, true
				}
				matched = true
				retained = append(retained, part)
				break
			}
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	if !named {
		return f.CoverageScope, true
	}
	if moved := c.UnreadUnits[f.Check][unit]; moved != "" {
		return JoinScopes(strings.Join(retained, scopeSeparator), moved), true
	}
	if !matched {
		return "", false
	}
	return strings.Join(retained, scopeSeparator), true
}

const webRootFiles = "web_root_files"

// WebFileScopes lists the finished and unfinished roots. Match paths as they
// survive JSON, favoring the unfinished site on an ambiguous name.
func WebFileScopes(owners map[string]string, done map[string]bool) map[string]bool {
	scopes := make(map[string]bool, len(owners)+1)
	scopes[webRootFiles] = true
	for root, account := range owners {
		path := storedPath(root)
		if done[account] {
			scopes[WebRootScope(path)] = true
		} else {
			scopes[UnreadWebRootScope(path)] = true
		}
	}
	return scopes
}

func (c *ScanCoverage) completed(f alert.Finding, unread bool) bool {
	scopes := c.CompletedScopes[f.Check]
	if scopes[webRootFiles] {
		return !unread && completedWebFile(scopes, storedPath(f.FilePath))
	}
	if f.Check == "wp_core_integrity" && len(scopes) != 0 {
		return !unread && completedWPCore(scopes, f)
	}
	if f.CoverageScope == "" && len(c.UnreadSites[f.Check]) > 0 {
		return false
	}
	if f.Check == "perf_memory" && f.CoverageScope == "" {
		// Older rows already distinguish the two inputs by stable key.
		if f.DedupKey == "swap_high" {
			return scopes["swap"]
		}
		if strings.HasPrefix(f.DedupKey, "oom:") {
			return scopes["kernel_log"]
		}
	}
	if f.Check == "docroot_binary_exec" {
		// A real-time index may still assign a program in a refused
		// nested site to its enclosing root. Check both identities.
		if f.CoverageScope != "" && !scopes[f.CoverageScope] {
			return false
		}
		if f.FilePath != "" || f.CoverageScope == "" {
			return completedRootHolds(scopes, f.FilePath, WebRootScope, false)
		}
	}
	unit, _, _ := strings.Cut(f.CoverageScope, scopeSeparator)
	return scopes[unit]
}

// WPCoreInventory marks a complete list of installs. Only then can a
// missing install retire its findings while another could not be verified.
const WPCoreInventory = "wp_core_inventory"

// WPCoreScope identifies one install by its directory.
func WPCoreScope(root string) string { return pathScope("wp_core:", root) }

// UnreadWPCoreScope distinguishes an unverified install from a removed one.
func UnreadWPCoreScope(root string) string { return "unread_" + WPCoreScope(root) }

func completedWPCore(scopes map[string]bool, f alert.Finding) bool {
	prefix, root := scopePath(f.CoverageScope)
	scoped := prefix == "wp_core"
	if !scoped && f.CoverageScope == "" {
		// Before scopes the aggregate used the install as its dedup key.
		// Match individual files to the deepest known install.
		root, scoped = strings.CutPrefix(f.DedupKey, "extraneous:")
		if !scoped {
			return completedRootHolds(scopes, f.FilePath, WPCoreScope, scopes[WPCoreInventory])
		}
	}
	return scoped && filepath.IsAbs(root) && !scopes[UnreadWPCoreScope(root)] &&
		(scopes[WPCoreScope(root)] || scopes[WPCoreInventory])
}

// ErrorLogScope identifies one log, even when its site has several.
func ErrorLogScope(path string) string {
	return pathScope("error_log:", path)
}

// WebRootScope names one scanned site directory as a unit.
func WebRootScope(root string) string {
	return pathScope("web_root:", root)
}

// UnreadWebRootScope marks a site directory the scan could not accept. No
// finding carries it.
func UnreadWebRootScope(root string) string {
	return "unread_" + WebRootScope(root)
}

// completedWebFile needs every root above the file finished. Nested sites of
// different accounts can each serve it, and only one may still expose it.
func completedWebFile(scopes map[string]bool, path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	finished := false
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if scopes[UnreadWebRootScope(dir)] {
			return false
		}
		finished = finished || scopes[WebRootScope(dir)]
		if dir == filepath.Dir(dir) {
			return finished
		}
	}
}

// completedRootHolds matches a file to its deepest known site. An unknown
// parent means removal only when every site was listed.
func completedRootHolds(scopes map[string]bool, path string, scope func(string) string, listed bool) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		key := scope(dir)
		if scopes["unread_"+key] {
			return false
		}
		if scopes[key] {
			return true
		}
		if dir == filepath.Dir(dir) {
			return listed
		}
	}
}
