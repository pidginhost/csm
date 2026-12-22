package state

import (
	"path/filepath"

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
	if f.Check == "docroot_binary_exec" {
		// A real-time index may still assign a program in a refused
		// nested site to its enclosing root. Check both identities.
		if f.CoverageScope != "" && !scopes[f.CoverageScope] {
			return false
		}
		if f.FilePath != "" || f.CoverageScope == "" {
			return completedRootHolds(scopes, f.FilePath)
		}
	}
	return scopes[f.CoverageScope]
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

// completedRootHolds matches a document-root program stored without a scope
// to the deepest site holding its file. The kernel's " (deleted)" mark sits
// on the file name, which is dropped here.
func completedRootHolds(scopes map[string]bool, path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if scopes[UnreadWebRootScope(dir)] {
			return false
		}
		if scopes[WebRootScope(dir)] {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

// unexamined identifies retained state that must not be evicted to make room
// for new findings from a completed scope in the same scanner.
func (c *ScanCoverage) unexamined(f alert.Finding) bool {
	return c != nil && (c.IncompleteChecks[f.Check] || c.CompletedScopes[f.Check] != nil) && !c.completed(f)
}
