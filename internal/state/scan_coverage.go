package state

import (
	"path/filepath"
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
	return scopes[f.CoverageScope]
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
	return c != nil && (c.IncompleteChecks[f.Check] || c.CompletedScopes[f.Check] != nil) && !c.completed(f)
}
