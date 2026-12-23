package checks

import (
	"context"
	"path/filepath"
	"strings"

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
// Without covered every file in a found site gets one.
func bindFindingSites(ctx context.Context, findings []alert.Finding, covered func() []string) {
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
	sites := run.actions()
	for i := range findings {
		if root, ok := sites.siteToBind(&findings[i], covered); ok {
			findings[i].Site = siteBinding(root)
		}
	}
}

// PerformanceFixPath returns the complete target from a stored performance
// finding. These checks report the path in text and leave FilePath empty.
// Use the same fields when recording the site and matching a fix request.
func PerformanceFixPath(f *alert.Finding) string {
	switch f.Check {
	case "perf_error_logs":
		if path, ok := strings.CutPrefix(f.Message, "Bloated error_log: "); ok {
			return path
		}
	case "perf_wp_config":
		if !strings.HasPrefix(f.Message, "display_errors enabled in production for ") {
			return ""
		}
		path, prefix := strings.CutPrefix(f.Details, "File: ")
		path, suffix := strings.CutSuffix(path, ", Value: On")
		if prefix && suffix {
			return path
		}
	}
	return ""
}

// Expanding configured roots can open every account directory. Defer that
// work until the finding actually belongs to a discovered site.
func bindingFixRoots() []string {
	return effectiveFixRoots(fixQuarantineAllowedRoots)
}

func (s SiteRoots) siteToBind(f *alert.Finding, covered func() []string) (SiteRoot, bool) {
	// A finding carried over from an earlier scan keeps what that scan saw.
	if f.Site != nil {
		return SiteRoot{}, false
	}
	path := f.FilePath
	if path == "" {
		path = PerformanceFixPath(f)
	}
	if !filepath.IsAbs(path) {
		return SiteRoot{}, false
	}
	root, found := s.Deepest(path)
	if !found {
		return SiteRoot{}, false
	}
	if covered == nil {
		// An account scan can flag the site directory itself. A later
		// regular file at that name must never inherit the finding.
		return root, true
	}
	if root.Path == filepath.Clean(path) || !serverDeclaredSite(root) {
		return SiteRoot{}, false
	}
	// Performance fixes use narrower web roots. Even a site below an
	// account home can need the binding. Configured web roots still take
	// precedence at action time.
	if f.FilePath == "" {
		return root, true
	}
	_, err := sanitizeFixPath(path, covered())
	return root, err != nil
}

// BindFinding does the same for a finding of the real-time monitor, from the
// sites it watches. They were found when the monitor started, so a directory
// replaced since then gets no binding, and an operator's action selects the
// site itself.
func (r MonitorRoots) BindFinding(f *alert.Finding) {
	root, ok := r.bindable.siteToBind(f, bindingFixRoots)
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
