package webui

import (
	"fmt"
	"path/filepath"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

// fixTargetFromStore pins a fix request to the stored finding it names. The
// returned snapshot is the evidence a successful fix may resolve.
// Only when the finding is no longer in the latest set does the client input
// stand on its own, bounded by the remediation roots as before. found is
// false then: a path the client chose must never select a discovered site.
func (s *Server) fixTargetFromStore(key, check, message, details, filePath string) (fixMessage, fixDetails, fixPath string, stored alert.Finding, found bool, err error) {
	latest := s.store.LatestFindings()
	if key != "" {
		for _, f := range latest {
			if f.Key() != key {
				continue
			}
			if f.Check != check {
				return "", "", "", alert.Finding{}, false, fmt.Errorf("check does not match the stored finding")
			}
			return storedFixTarget(f, filePath)
		}
	}

	var matched alert.Finding
	for _, f := range latest {
		if f.Check != check || f.Message != message {
			continue
		}
		if found {
			return "", "", "", alert.Finding{}, false, fmt.Errorf("finding key is required for an ambiguous fix target")
		}
		matched = f
		found = true
	}
	if !found {
		return message, details, filePath, alert.Finding{}, false, nil
	}
	return storedFixTarget(matched, filePath)
}

func storedFixTarget(f alert.Finding, requestedPath string) (message, details, path string, stored alert.Finding, found bool, err error) {
	// Older findings have no FilePath. Their stored message remains the
	// authority; a caller-supplied path must not replace it.
	if f.FilePath != "" && requestedPath != "" && filepath.Clean(requestedPath) != filepath.Clean(f.FilePath) {
		return "", "", "", alert.Finding{}, false, fmt.Errorf("file_path does not match the stored finding")
	}
	return f.Message, f.Details, f.FilePath, f, true, nil
}

// storedSiteTarget lets a fix or a re-check of a stored finding reach the
// discovered site its file is in. Without a stored finding there is no site
// authority.
func storedSiteTarget(sites *checks.SiteActions, stored alert.Finding, found bool) checks.SiteTarget {
	if !found {
		return checks.SiteTarget{}
	}
	return checks.SiteTarget{Actions: sites, Binding: stored.Site}
}
