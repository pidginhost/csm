package checks

import (
	"context"
	"slices"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// A nil snapshot means panel rules apply. Even an empty snapshot on a
// plain host carries a completeness decision.
func realtimeSites(cfg *config.Config) *SiteRoots {
	if platform.Detect().Panel != platform.PanelNone {
		return nil
	}
	sites := siteRootsFrom(context.Background(), cfg)
	return &sites
}

// Keep configured names first, including aliases. Discovery also supplies
// the canonical names reported by the kernel.
func appendRealtimeSites(names []string, sites *SiteRoots, patterns bool) []string {
	seen := make(map[string]struct{}, len(names)+len(sites.Roots))
	for _, name := range names {
		seen[name] = struct{}{}
	}
	for _, site := range sites.Roots {
		name := site.Path
		if patterns {
			name = quoteGlobPath.Replace(name)
		}
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	return names
}

func realtimeWebRoots(cfg *config.Config, sites *SiteRoots) ([]string, bool) {
	roots, _, complete := configuredWebRoots(cfg, fileGlob(osFS.Glob))
	if sites == nil {
		// Panel monitors have always replaced their configured expansion.
		return roots, true
	}
	return appendRealtimeSites(roots, sites, false), complete && sites.Complete
}

// RefreshDocrootIndex builds a new index without mutating readers' snapshots.
// Only a complete discovery can establish that a site is no longer served.
func RefreshDocrootIndex(cfg *config.Config, prev *DocrootIndex) *DocrootIndex {
	roots, complete := realtimeWebRoots(cfg, realtimeSites(cfg))
	next := NewDocrootIndex(roots)
	if !complete && prev != nil {
		for root := range prev.roots {
			next.roots[root] = struct{}{}
		}
	}
	return next
}

func plainRealtimeRootPatterns(cfg *config.Config, sites *SiteRoots) []string {
	return appendRealtimeSites(append([]string{}, WebRootPatterns(cfg)...), sites, true)
}

// RealtimeRootPatterns captures the PHP and content patterns together.
func RealtimeRootPatterns(cfg *config.Config) (phpConfig, docRoots []string) {
	return realtimePatterns(cfg, realtimeSites(cfg))
}

func realtimePatterns(cfg *config.Config, sites *SiteRoots) ([]string, []string) {
	if sites == nil {
		return PHPConfigRealtimeRootPatterns(cfg), RealtimeDocumentRootPatterns(cfg)
	}
	patterns := plainRealtimeRootPatterns(cfg, sites)
	return patterns, slices.Clone(patterns)
}

// MonitorRoots supplies one startup snapshot for marks and all file detectors.
type MonitorRoots struct {
	PHP, Documents   []string
	Dropper          *DocrootIndex
	LegacyPublicHTML bool
	Sites            map[string]SiteRoot
	// bindable holds the sites BindFinding may name.
	bindable SiteRoots
}

func CaptureMonitorRoots(cfg *config.Config) MonitorRoots {
	sites := realtimeSites(cfg)
	var roots MonitorRoots
	roots.PHP, roots.Documents = realtimePatterns(cfg, sites)
	// Discovery adds sites to the conventional layout that unconfigured
	// hosts have always been monitored by. It never replaces it.
	roots.LegacyPublicHTML = sites != nil && (cfg == nil || len(cfg.AccountRoots) == 0)
	if sites != nil {
		roots.bindable = sites.forActions()
		roots.Sites = make(map[string]SiteRoot, len(sites.Roots))
		for _, site := range sites.Roots {
			roots.Sites[site.Path] = site
		}
	}
	if cfg != nil && cfg.Thresholds.DropperDetection {
		paths, _ := realtimeWebRoots(cfg, sites)
		roots.Dropper = NewDocrootIndex(paths)
	}
	return roots
}
