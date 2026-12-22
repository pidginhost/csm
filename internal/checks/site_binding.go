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
		if root, ok := sites.siteToBind(&findings[i], covered); ok {
			findings[i].Site = siteBinding(root)
		}
	}
}

func (s SiteRoots) siteToBind(f *alert.Finding, covered []string) (SiteRoot, bool) {
	// A finding carried over from an earlier scan keeps what that scan saw.
	if f.Site != nil || !filepath.IsAbs(f.FilePath) {
		return SiteRoot{}, false
	}
	root, found := s.Deepest(f.FilePath)
	if !found || root.Path == filepath.Clean(f.FilePath) || !serverDeclaredSite(root) {
		return SiteRoot{}, false
	}
	_, err := sanitizeFixPath(f.FilePath, covered)
	return root, err != nil
}

// BindFinding does the same for a finding of the real-time monitor, from the
// sites it watches. They were found when the monitor started, so a directory
// replaced since then gets no binding, and an operator's action selects the
// site itself.
func (r MonitorRoots) BindFinding(f *alert.Finding) {
	root, ok := r.bindable.siteToBind(f, effectiveFixRoots(fixQuarantineAllowedRoots))
	if !ok {
		return
	}
	dir, info, err := openConfiguredSite(root.Path)
	if err != nil {
		return
	}
	_ = dir.Close()
	if siteDirectoryMatches(root, info) {
		f.Site = siteBinding(root)
	}
}
