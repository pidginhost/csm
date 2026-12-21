//go:build !linux

package checks

// Site discovery runs only on Linux; elsewhere every root is a gap.
func resolveSiteRootPath(c siteRootCandidate) (root SiteRoot, issues []SiteIssue, ok bool) {
	return SiteRoot{}, []SiteIssue{newSiteIssue(c.Source, c.Path, "site root validation needs Linux", "Run discovery on Linux.", SiteIssueGap)}, false
}
