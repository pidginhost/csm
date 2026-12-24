package state

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
)

// ScanCoverage describes only units proved by a completed scan. Scope keys
// are scanner-issued identities, never file paths or parsed display text.
// A scanner lists the empty scope only to retire findings stored before its
// findings carried one.
type ScanCoverage struct {
	PreservePaths   map[string]map[string]bool
	CompletedScopes map[string]map[string]bool
	// IncompleteChecks preserves unexamined findings at the active-set cap,
	// including when the scanner could not complete any database scope.
	IncompleteChecks map[string]bool
	// UnreadSites holds, by check, the directories a scan could not read as
	// sites. Findings of the sites in and below them stay, others are replaced.
	UnreadSites map[string]map[string]bool
}

// scopeSeparator cannot be part of a path, so no directory name can hide a
// site from the list.
const scopeSeparator = "\x00"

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

// JoinScopes gives a finding to the sites of both scopes. The unit stays that
// of the first.
func JoinScopes(scope, other string) string {
	if scope == "" || other == "" {
		return ""
	}
	parts := strings.Split(scope, scopeSeparator)
	for part := range strings.SplitSeq(other, scopeSeparator) {
		if !slices.Contains(parts, part) {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, scopeSeparator)
}

const accountScopePrefix = "account_home:"

// AccountScopes is the scope of a finding about whole accounts, by home. It
// belongs to every site in them. Without a known home it can be anyone's.
func AccountScopes(homes ...string) string {
	scopes := make([]string, len(homes))
	for i, home := range homes {
		if !filepath.IsAbs(home) {
			return ""
		}
		scopes[i] = accountScopePrefix + filepath.Clean(home)
	}
	return strings.Join(scopes, scopeSeparator)
}

// unread reports a finding that a site the scan could not read may still
// have. One whose scope names no path can belong to any site.
func (c *ScanCoverage) unread(f alert.Finding) bool {
	if c == nil || len(c.UnreadSites[f.Check]) == 0 {
		return false
	}
	unread, named := c.UnreadSites[f.Check], false
	for scope := range strings.SplitSeq(f.CoverageScope, scopeSeparator) {
		_, path, _ := strings.Cut(scope, ":")
		if !filepath.IsAbs(path) {
			continue
		}
		named = true
		if home, ok := strings.CutPrefix(scope, accountScopePrefix); ok {
			for dir := range unread {
				if strings.HasPrefix(dir, home+string(filepath.Separator)) {
					return true
				}
			}
		}
		for dir := filepath.Clean(path); ; dir = filepath.Dir(dir) {
			if unread[dir] {
				return true
			}
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	return !named
}

func (c *ScanCoverage) completed(f alert.Finding) bool {
	if c == nil {
		return false
	}
	scopes := c.CompletedScopes[f.Check]
	if f.Check == "perf_memory" && f.CoverageScope == "" {
		// Older rows already distinguish the two inputs by stable key.
		if f.DedupKey == "swap_high" {
			return scopes["swap"]
		}
		if strings.HasPrefix(f.DedupKey, "oom:") {
			return scopes["kernel_log"]
		}
	}
	if f.Check == "wp_core_integrity" && len(scopes) != 0 {
		return completedWPCore(scopes, f)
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
func WPCoreScope(root string) string { return "wp_core:" + root }

// UnreadWPCoreScope distinguishes an unverified install from a removed one.
func UnreadWPCoreScope(root string) string { return "unread_" + WPCoreScope(root) }

func completedWPCore(scopes map[string]bool, f alert.Finding) bool {
	root, scoped := strings.CutPrefix(f.CoverageScope, "wp_core:")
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

// WebRootScope names one scanned site directory as a unit.
func WebRootScope(root string) string {
	return "web_root:" + filepath.Clean(root)
}

// UnreadWebRootScope marks a site directory the scan could not accept. No
// finding carries it.
func UnreadWebRootScope(root string) string {
	return "unread_" + WebRootScope(root)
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

// unexamined identifies retained state that must not be evicted to make room
// for new findings from a completed scope in the same scanner.
func (c *ScanCoverage) unexamined(f alert.Finding) bool {
	return c.unread(f) || c != nil && (c.IncompleteChecks[f.Check] || c.CompletedScopes[f.Check] != nil) && !c.completed(f)
}
