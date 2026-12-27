package webui

import (
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

// accountHomeVolumes names the sibling home volumes (/home2, ...) that
// registered cPanel accounts live on, beside the account roots.
var accountHomeVolumes = checks.AccountHomeVolumes

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if err := validateAccountName(name); err != nil {
		http.Redirect(w, r, "/findings", http.StatusFound)
		return
	}
	s.renderTemplate(w, r, "account.html", map[string]string{
		"Hostname":    s.cfg.Hostname,
		"AccountName": name,
		"HomeDir":     checks.AccountHomeDirIn(s.accountRootDirs(), name),
	})
}

// accountRootDirs returns every account root and sibling home volume, each
// followed by its resolved form when it is a symlink.
func (s *Server) accountRootDirs() []string {
	roots := slices.Concat(s.accountRoots(), accountHomeVolumes())
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		if slices.Contains(out, filepath.Clean(root)) {
			continue
		}
		out = append(out, filepath.Clean(root))
		// Findings and quarantine metadata can carry the resolved path even
		// after the file has been moved away. Resolve the root, not the file.
		if resolved, err := filepath.EvalSymlinks(root); err == nil && resolved != filepath.Clean(root) {
			out = append(out, resolved)
		}
	}
	return out
}

// accountPathPrefixes returns "<root>/<name>/" for every root, the prefixes
// a path inside the account's home starts with.
func accountPathPrefixes(roots []string, name string) []string {
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		out = append(out, filepath.Join(root, name)+"/")
	}
	return out
}

// accountForPath returns the account whose home under one of roots holds
// path, or "" when the path is in no account home.
func accountForPath(path string, roots []string) string {
	if checks.InJailMount(path) {
		return ""
	}
	return checks.AccountFromFindingPaths(alert.Finding{FilePath: path}, roots)
}

func pathHasAnyPrefix(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func accountFindingMatches(f alert.Finding, name string, prefixes []string) bool {
	if checks.InJailMount(f.FilePath) {
		return false
	}
	if f.Check == checks.JavaSpawnedShellCheck || alert.IsModSecLogFinding(f.Check) {
		return f.TenantID == name
	}
	for _, owner := range []string{f.TenantID, f.CPUser} {
		if owner = strings.TrimSpace(owner); owner != "" {
			return owner == name
		}
	}
	return checks.MentionsAccountPath(f.Message, prefixes) || checks.MentionsAccountPath(f.Details, prefixes) || pathHasAnyPrefix(f.FilePath, prefixes)
}

// newestHistory returns the newest limit history rows match accepts, however
// many other rows came after them, and whether older ones exist. The store caps
// how much history it keeps, so the whole of it is searched.
func (s *Server) newestHistory(limit int, match func(alert.Finding) bool) ([]alert.Finding, bool) {
	rows := s.store.SearchHistorySince(time.Time{}, limit+1, match)
	if len(rows) > limit {
		return rows[:limit], true
	}
	return rows, false
}

func (s *Server) apiAccountDetail(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if err := validateAccountName(name); err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}

	roots := s.accountRootDirs()
	homePrefixes := accountPathPrefixes(roots, name)

	// Current findings for this account
	type findingView struct {
		Severity string `json:"severity"`
		Check    string `json:"check"`
		Message  string `json:"message"`
		HasFix   bool   `json:"has_fix"`
	}
	var accountFindings []findingView
	latest := s.store.LatestFindings()
	for _, f := range latest {
		if !operatorFacingCheck(f.Check) {
			continue
		}
		if accountFindingMatches(f, name, homePrefixes) {
			accountFindings = append(accountFindings, findingView{
				Severity: f.Severity.String(),
				Check:    f.Check,
				Message:  f.Message,
				HasFix:   checks.HasFix(f.Check),
			})
		}
	}

	// Quarantined files for this account
	type qEntry struct {
		ID           string `json:"id"`
		OriginalPath string `json:"original_path"`
		Size         int64  `json:"size"`
		Reason       string `json:"reason"`
	}
	var quarantined []qEntry
	rootMetas := listMetaFiles(quarantineDir)
	preCleanMetas := listMetaFiles(filepath.Join(quarantineDir, "pre_clean"))
	metas := rootMetas
	metas = append(metas, preCleanMetas...)
	for _, metaPath := range metas {
		meta, err := readQuarantineMeta(metaPath)
		if err != nil {
			continue
		}
		if accountForPath(meta.OriginalPath, roots) != name {
			continue
		}
		// The Quarantine page hides these too; the archive is redundant.
		if quarantineLiveState(strings.TrimSuffix(metaPath, ".meta"), meta.OriginalPath) == "restored_identical" {
			continue
		}
		id := strings.TrimSuffix(filepath.Base(metaPath), ".meta")
		quarantined = append(quarantined, qEntry{
			ID: id, OriginalPath: meta.OriginalPath, Size: meta.Size, Reason: meta.Reason,
		})
	}

	// Recent history for this account (last 100 matching entries)
	matching, historyTruncated := s.newestHistory(100, func(f alert.Finding) bool {
		return accountFindingMatches(f, name, homePrefixes)
	})
	type histEntry struct {
		Severity  string    `json:"severity"`
		Check     string    `json:"check"`
		Message   string    `json:"message"`
		Timestamp time.Time `json:"timestamp"`
	}
	var history []histEntry
	for _, f := range matching {
		history = append(history, histEntry{
			Severity: f.Severity.String(), Check: f.Check, Message: f.Message,
			Timestamp: f.Timestamp.UTC(),
		})
	}

	writeJSON(w, map[string]interface{}{
		"account":           name,
		"findings":          accountFindings,
		"quarantined":       quarantined,
		"history":           history,
		"history_truncated": historyTruncated,
		"whm_url":           "https://" + s.cfg.Hostname + ":2087/scripts/domainsdata?user=" + name,
	})
}
