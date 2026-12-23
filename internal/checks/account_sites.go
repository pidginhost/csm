package checks

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

type accountSitesKey struct{}

// accountSites are the found sites one account scan walks besides the home.
// Without an account it is the scan of the sites that have no owner.
type accountSites struct {
	account string
	home    string
	snap    SiteRoots
	// owner is the account of every found site, "" when none is known.
	owner map[string]string
	own   []SiteRoot

	mu      sync.Mutex
	changed map[string]bool
}

// withAccountSites selects the sites of account from the run's discovery, or
// from a new one. It returns nil on a panel host and for a scan limited to
// homes.
func withAccountSites(ctx context.Context, cfg *config.Config, account string, opts AccountScanOptions) (context.Context, *accountSites) {
	if opts.HomesOnly || platform.Detect().Panel != platform.PanelNone {
		return ctx, nil
	}
	if ctx.Value(siteRootsRunKey{}) == nil {
		ctx = WithSiteRoots(ctx, cfg)
	}
	s := &accountSites{account: account, snap: siteRootsFrom(ctx, cfg),
		owner: make(map[string]string), changed: make(map[string]bool)}
	realHome := ""
	if account != "" {
		s.home = accountHomeDir(account)
		realHome, _ = filepath.EvalSymlinks(s.home)
	}
	// Scanning needs only a known owner. What may be changed in a site is up
	// to the file actions.
	for _, rec := range s.snap.Roots {
		s.owner[rec.Path] = rec.Account
	}
	for _, rec := range s.snap.Roots {
		owner := s.ownerAround(rec.Path)
		if owner == account || owner == "" && realHome != "" && isPathWithinOrEqual(rec.Path, realHome) {
			s.own = append(s.own, rec)
		}
	}
	return ctx, s
}

// ownerAround is the owner of the nearest site that has one. A site without
// an owner is scanned with the site around it.
func (s *accountSites) ownerAround(site string) string {
	for dir := site; ; dir = filepath.Dir(dir) {
		if owner := s.owner[dir]; owner != "" || dir == filepath.Dir(dir) {
			return owner
		}
	}
}

// RunUnownedSiteScan scans the sites of a host without a panel that have no
// owner.
func RunUnownedSiteScan(ctx context.Context, cfg *config.Config, store *state.Store, opts AccountScanOptions) []alert.Finding {
	if platform.Detect().Panel != platform.PanelNone {
		return nil
	}
	return RunAccountScanWithOptions(ctx, cfg, store, "", opts)
}

// accountSitesFrom is nil in every walk of a home.
func accountSitesFrom(ctx context.Context) *accountSites {
	s, _ := ctx.Value(accountSitesKey{}).(*accountSites)
	return s
}

// nestedSite reports whether the walk of a site has reached another site. That
// one has a walk of its own. The walk of a home never stops.
func nestedSite(ctx context.Context, dir string) bool {
	s := accountSitesFrom(ctx)
	if s == nil {
		return false
	}
	_, site := s.owner[dir]
	return site
}

// inNestedSite reports whether dir, at or below site, lies in another site.
func inNestedSite(ctx context.Context, site, dir string) bool {
	for ; dir != site; dir = filepath.Dir(dir) {
		if nestedSite(ctx, dir) {
			return true
		}
	}
	return false
}

// eachAccountSite calls walk for every site of this scan that is still the
// discovered directory, and remembers a site that changed. A document root
// right below the home is left out: the home walk reads the same directory to
// the same depth. It looks for WordPress directories only below wp-content, so
// a site with that name keeps its walk.
func eachAccountSite(ctx context.Context, walk func(path string)) {
	s := accountSitesFrom(ctx)
	if s == nil {
		return
	}
	for _, rec := range s.own {
		if ctx.Err() != nil {
			return
		}
		base := filepath.Base(rec.Path)
		if filepath.Dir(rec.Path) == s.home && accountContentDir(base) && base != "wp-content" {
			continue
		}
		if s.unchanged(rec) {
			walk(rec.Path)
			s.unchanged(rec)
		}
	}
}

// unchanged remembers a change: a directory that is put back was still not
// what every walk read.
func (s *accountSites) unchanged(rec SiteRoot) bool {
	same := siteRootUnchanged(rec)
	if !same {
		s.mu.Lock()
		s.changed[rec.Path] = true
		s.mu.Unlock()
	}
	return same
}

// scan walks the sites and returns what the scan of the home has not found
// already. A site that changed keeps its findings, or a tenant could hide them
// by renaming a directory.
func (s *accountSites) scan(ctx context.Context, cfg *config.Config, store *state.Store, opts AccountScanOptions, home []alert.Finding) []alert.Finding {
	if len(s.own) == 0 {
		return nil
	}
	checks := siteContentChecks
	if opts.ForceContent {
		checks = append(slices.Clip(checks), namedCheck{"site_yara", checkAccountYARA})
	}
	type row struct{ check, path, message, details string }
	seen := make(map[row]bool)
	isNew := func(f alert.Finding) bool {
		r := row{f.Check, f.FilePath, f.Message, f.Details}
		known := seen[r]
		seen[r] = true
		return !known
	}
	for _, f := range home {
		isNew(f)
	}
	now := time.Now()
	var out []alert.Finding
	for _, f := range runAccountChecksBounded(context.WithValue(ctx, accountSitesKey{}, s), cfg, store, checks) {
		if f.Timestamp.IsZero() {
			f.Timestamp = now
		}
		if isNew(f) {
			out = append(out, f)
		}
	}
	for _, rec := range s.own {
		s.unchanged(rec)
	}
	// A check that ran out of time can still be at work.
	s.mu.Lock()
	changed := slices.Sorted(maps.Keys(s.changed))
	s.mu.Unlock()
	for _, path := range changed {
		out = append(out, alert.Finding{
			Severity:  alert.Warning,
			Check:     "account_scan",
			Message:   fmt.Sprintf("The site directory %s changed during the scan, so findings may be missing or name other files. Check the directory, then scan again", EscapeSiteText(path)),
			Timestamp: now,
		})
	}
	return out
}

// siteDiscoveryGap tells the operator that sites may be missing. It does not
// make the scan of an account incomplete: some hosts always have a gap.
func siteDiscoveryGap(now time.Time) alert.Finding {
	return alert.Finding{
		Severity:  alert.Warning,
		Check:     "site_discovery_gap",
		Message:   "CSM could not resolve every web server site, so this scan may not cover all of them. Run csm doctor for the reasons",
		Timestamp: now,
	}
}

// siteContentChecks walk the sites of an account scan. Homes have checks and
// time budgets of their own.
var siteContentChecks = []namedCheck{
	{"site_webshells", siteContentCheck(func(ctx context.Context, cfg *config.Config, site string, findings *[]alert.Finding) {
		scanForWebshells(ctx, site, webshellScanMaxDepth, webshellNames, webshellDirs, cfg, findings)
	})},
	{"site_php_content", siteContentCheck(func(ctx context.Context, cfg *config.Config, site string, findings *[]alert.Finding) {
		dirs := suspiciousPHPDirs(site)
		// The scan of the site around it stops here.
		if filepath.Base(site) == "wp-content" {
			dirs = append(dirs, suspiciousPHPDirs(filepath.Dir(site))...)
		}
		if inSuspiciousPHPDir(site) {
			dirs = append(dirs, site)
		}
		for _, dir := range dirs {
			if !inNestedSite(ctx, site, dir) {
				scanDirForObfuscatedPHP(ctx, dir, suspiciousPHPMaxDepth, cfg, findings)
			}
		}
	})},
	{"site_phishing", siteContentCheck(func(ctx context.Context, cfg *config.Config, site string, findings *[]alert.Finding) {
		scanForPhishing(ctx, site, phishingScanMaxDepth, AccountFromContext(ctx), cfg, findings)
	})},
}

func inSuspiciousPHPDir(site string) bool {
	for dir := site; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if slices.Contains(suspiciousPHPDirs(filepath.Dir(filepath.Dir(dir))), dir) {
			return true
		}
	}
	return false
}

func siteContentCheck(walk func(ctx context.Context, cfg *config.Config, site string, findings *[]alert.Finding)) CheckFunc {
	return func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		var findings []alert.Finding
		eachAccountSite(ctx, func(site string) {
			first := len(findings)
			walk(ctx, cfg, site, &findings)
			// Keep finished sites when a later one runs out of time.
			publishAccountScanFindings(ctx, findings[first:])
		})
		return findings
	}
}
