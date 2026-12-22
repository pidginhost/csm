//go:build !linux

package checks

import (
	"errors"
	"os"
)

// Site discovery runs only on Linux; elsewhere every root is a gap.
func resolveSiteRootPath(c siteRootCandidate) (root SiteRoot, issues []SiteIssue, ok bool) {
	return SiteRoot{}, []SiteIssue{newSiteIssue(c.Source, c.Path, "site root validation needs Linux", "Run discovery on Linux.", SiteIssueGap)}, false
}

func followSiteLinks(string, siteAccountRecords) (siteBoundary, bool) { return siteBoundary{}, false }

func siteLinkChooser(string, string, siteAccountRecords) uint32 { return noSiteUID }

// No discovered root exists to reopen.
func siteRootReopen(string) (os.FileInfo, error) {
	return nil, errors.New("site root validation needs Linux")
}
