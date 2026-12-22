package checks

import (
	"context"
	"path/filepath"

	"github.com/pidginhost/csm/internal/alert"
)

// siteBinding is the part of a root a later action must find unchanged.
func siteBinding(root SiteRoot) *alert.SiteBinding {
	return &alert.SiteBinding{Root: root.Path, Dev: root.Dev, Ino: root.Ino, UID: root.UID}
}

// bindFindingSites records which discovered site each finding's file was in.
// It reads the run's finished discovery and never starts one: without it the
// operator's action selects the site. Files every fix may already reach need
// no binding. A temp tree admits only quarantine, so files there get one.
func bindFindingSites(ctx context.Context, findings []alert.Finding) {
	run, ok := ctx.Value(siteRootsRunKey{}).(*siteRootsRun)
	if !ok {
		return
	}
	select {
	case <-run.done:
	default:
		return
	}
	if len(run.snap.Roots) == 0 {
		return
	}
	covered := effectiveFixRoots(fixQuarantineAllowedRoots)
	sites := run.snap.forActions()
	for i := range findings {
		f := &findings[i]
		// A finding carried over from an earlier scan keeps what that scan saw.
		if f.Site != nil || !filepath.IsAbs(f.FilePath) {
			continue
		}
		root, found := sites.Deepest(f.FilePath)
		if !found || root.Path == filepath.Clean(f.FilePath) || !serverDeclaredSite(root) {
			continue
		}
		if _, err := sanitizeFixPath(f.FilePath, covered); err != nil {
			f.Site = siteBinding(root)
		}
	}
}
