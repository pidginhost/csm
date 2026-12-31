package checks

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// wpInstall is one discovered WordPress installation.
type wpInstall struct {
	// ConfigPath is the wp-config.php file; DocRoot is the directory holding it.
	ConfigPath string
	DocRoot    string
	// Account owns the install, empty when the path is not attributable.
	Account string
	Served  servedState
}

// wpSkipDirNames keep copies of a site out of discovery. A staging or backup
// tree holds a complete WordPress install, but scanning it means querying a
// database the site does not serve and fixing files nobody reaches.
var wpSkipDirNames = map[string]bool{
	"cache": true, "backup": true, "backups": true, "staging": true, ".trash": true,
}

// wpDiscovery is one discovery result together with the coverage gap it
// produced. The gap travels with the result so a cached discovery can credit
// every later caller, not only the one that paid for the walk.
type wpDiscovery struct {
	installs     []wpInstall
	panelDomains map[string][]string
	// incomplete records that discovery could not see the whole host. Findings
	// from an incomplete scan must survive the cycle's purge.
	incomplete bool
	// unread are directories that may hold an install discovery could not
	// see. Only the findings of the sites in and below them must survive.
	unread []string
	// skipped are directories that a search limit left out. A known site
	// above them is read all the same.
	skipped []skippedDir
	// An install may have been stored under the original name before
	// its document root became a symlink.
	aliases map[string][]string
}

// skippedDir names a directory the search did not enter and the large site it
// belongs to. With a final slash dir stands for what is below it.
type skippedDir struct{ dir, site string }

// addUnread takes a directory that holds or may hold an install.
func (d *wpDiscovery) addUnread(dir string) { d.unread = append(d.unread, dir) }

// A check can see different names through direct probes, the panel and
// several markers. Keep the shared inventory's slices immutable.
func mergeSiteAliases(known, more map[string][]string) map[string][]string {
	if known == nil {
		return maps.Clone(more)
	}
	for root, aliases := range more {
		known[root] = uniqueStrings(slices.Concat(known[root], aliases))
	}
	return known
}

// addUnresolved takes a document root whose links could not be followed.
// Findings name an install by its resolved directory: the place that could
// not be read, or for a bad link any that it led to before in the account.
func (d *wpDiscovery) addUnresolved(dir string) {
	d.addUnread(dir)
	// A PathError names the component that failed now, not necessarily
	// the directory reached on the last successful scan.
	if home := wpInstallAccountRoot(filepath.Join(dir, "wp-config.php")); home != "" {
		d.addUnread(home)
	} else {
		d.incomplete = true
	}
}

// apply credits the coverage gap to the check that asked for the installs.
// Discovery is shared; completeness is not -- every consumer needs the gap
// recorded under its own name or its findings are purged as if the scan had
// been complete.
func (d wpDiscovery) apply(ctx context.Context, gapCheck string) {
	if gapCheck == "" {
		return
	}
	if len(d.aliases) > 0 {
		if paths, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector); paths != nil {
			paths.mu.Lock()
			if paths.siteAliases == nil {
				paths.siteAliases = make(map[string]map[string][]string)
			}
			paths.siteAliases[gapCheck] = mergeSiteAliases(paths.siteAliases[gapCheck], d.aliases)
			unread := paths.sitesByOwner[gapCheck]
			for root, aliases := range d.aliases {
				if unread[root] {
					for _, alias := range aliases {
						unread[alias] = true
					}
				}
			}
			paths.mu.Unlock()
		}
	}
	if d.incomplete {
		markCheckIncomplete(ctx, gapCheck)
	}
	for _, dir := range d.unread {
		markSiteUnread(ctx, gapCheck, dir)
	}
	d.applySkipped(ctx, gapCheck)
}

// A site can become a link between scans. Its old findings still name
// the omitted children under the original root. Direct aliases are known
// only after the walk. Bound the combination of aliases and child names.
func (d wpDiscovery) eachSkipped(visit func(skippedDir)) {
	counts := make(map[string]int)
	for _, gap := range d.skipped {
		visit(gap)
		aliases := d.aliases[gap.site]
		if len(aliases) == 0 {
			continue
		}
		home := wpInstallAccountRoot(filepath.Join(gap.site, "x"))
		n := counts[home]
		if n > cmsAccountDirLimit {
			continue
		}
		counts[home] = n + len(aliases)
		if counts[home] > cmsAccountDirLimit {
			visit(skippedDir{home + "/", home})
			for _, alias := range d.aliases[home] {
				visit(skippedDir{alias + "/", alias})
			}
			continue
		}
		suffix := strings.TrimPrefix(gap.dir, gap.site)
		for _, alias := range aliases {
			visit(skippedDir{alias + suffix, gap.site})
		}
	}
}

func (d wpDiscovery) applySkipped(ctx context.Context, gapCheck string) {
	if len(d.skipped) == 0 {
		return
	}
	d.eachSkipped(func(skipped skippedDir) {
		markSiteSkipped(ctx, gapCheck, skipped)
	})
	for _, install := range d.installs {
		markDiscoveredSite(ctx, gapCheck, filepath.Dir(install.ConfigPath))
	}
}

// wpInstalls returns every WordPress installation visible to CSM, honouring the
// account scope carried by ctx. gapCheck names the check credited with any
// coverage gap discovery hits.
func wpInstalls(ctx context.Context, gapCheck string) []wpInstall {
	installs, _ := wpInstallsWithDomains(ctx, gapCheck)
	return installs
}

// wpInstallsWithDomains additionally returns the panel's account-to-domain map,
// which the database scan needs for its tenant-boundary checks. The map is nil
// when the panel's own map could not be parsed completely: a partial ownership
// map turns a legitimate domain into a foreign-host finding. Preserve the
// panel spelling so mapped characters cannot introduce wildcard syntax.
func wpInstallsWithDomains(ctx context.Context, gapCheck string) ([]wpInstall, map[string][]string) {
	d := lookupWPInstalls(ctx, "")
	d.apply(ctx, gapCheck)
	return d.installs, d.panelDomains
}

// wpInstallsForAccount restricts discovery to one account. Fix, drop and
// re-check paths use it: they run outside a scan context but act on the
// account named by the finding they are resolving.
func wpInstallsForAccount(ctx context.Context, gapCheck, account string) []wpInstall {
	if !validAccountName.MatchString(account) {
		return nil
	}
	d := lookupWPInstalls(ctx, account)
	d.apply(ctx, gapCheck)
	return d.installs
}

type wpInstallCacheKey struct{}

// wpInstallCache memoises discovery for the length of one scan cycle. Nine
// WordPress consumers run per cycle and each used to walk every account home
// for itself.
type wpInstallCache struct {
	inventory wpInventoryCycle
	started   time.Time
	mu        sync.Mutex
	byAccount map[string]wpDiscovery
	cmsMu     sync.Mutex
	cms       map[string]*cmsInventory
}

// withWPInstallCache attaches the memo to a scan context. Only the runner does
// this: fix, drop and re-check paths build their own context, so they always
// re-discover, which is what a caller that mutates the tree it just walked
// needs. Invalidation is structural -- no cycle context, no cache.
func withWPInstallCache(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, wpInstallCacheKey{}, &wpInstallCache{
		byAccount: make(map[string]wpDiscovery),
		cms:       make(map[string]*cmsInventory),
		started:   time.Now(),
	})
}

func wpInstallCacheFrom(ctx context.Context) *wpInstallCache {
	if ctx == nil {
		return nil
	}
	cache, _ := ctx.Value(wpInstallCacheKey{}).(*wpInstallCache)
	return cache
}

// lookupWPInstalls answers from the cycle memo when there is one. The cached
// value carries its coverage gap, which every caller re-applies under its own
// check name.
func lookupWPInstalls(ctx context.Context, account string) wpDiscovery {
	cache := wpInstallCacheFrom(ctx)
	if cache == nil {
		return discoverWPInstalls(ctx, account)
	}
	key := account
	if key == "" {
		key = AccountFromContext(ctx)
	}
	// The lock is held across discovery on purpose: two consumers starting at
	// once should cost one walk, not two.
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if ctx.Err() != nil {
		return wpDiscovery{incomplete: true}
	}
	if cached, ok := cache.byAccount[key]; ok {
		return cached
	}
	d := discoverWPInstalls(ctx, account)
	// A cancelled consumer must not leave a partial walk for the next check.
	if ctx.Err() != nil {
		return wpDiscovery{incomplete: true}
	}
	cache.byAccount[key] = d
	return d
}

func (d *wpDiscovery) resolve(path string) (string, error) {
	resolved, err := canonicalWPInstallPath(path)
	if err == nil && resolved != path {
		d.addAlias(filepath.Dir(resolved), filepath.Dir(path))
	}
	return resolved, err
}

func (d *wpDiscovery) addAlias(root, alias string) {
	if d.aliases == nil {
		d.aliases = make(map[string][]string)
	}
	d.aliases[root] = append(d.aliases[root], alias)
}

// A previous scan can have named a nested site through another home
// or a directory that is now a link. The parent need not have its own
// marker. Extend just the original aliases, once per site.
func (d *wpDiscovery) coverDirectoryAliases(marker string, files []string) {
	// Each unresolved link can report the same home. Verification keeps
	// a record for each name, so expand a given gap only once.
	d.unread = uniqueStrings(d.unread)
	if len(d.aliases) == 0 {
		return
	}
	for root, names := range d.aliases {
		if len(names) > 1 {
			d.aliases[root] = uniqueStrings(names)
		}
	}
	dirs := maps.Clone(d.aliases)
	counts := make(map[string]int)
	seen := make(map[string]bool)
	cover := func(root string) {
		if seen[root] {
			return
		}
		seen[root] = true
		home := wpInstallAccountRoot(filepath.Join(root, "x"))
		if home == "" || home == root || counts[home] > cmsAccountDirLimit {
			return
		}
		extend := func(path, dir, stop string) bool {
			for ; dir != stop; dir = filepath.Dir(dir) {
				names := dirs[dir]
				counts[home] += len(names)
				if counts[home] > cmsAccountDirLimit {
					// Bound aliases times sites. Hold omitted paths under
					// each name of this account, never the whole volume.
					d.skipped = append(d.skipped, skippedDir{home + "/", home})
					return false
				}
				for _, name := range names {
					d.addAlias(root, name+strings.TrimPrefix(path, dir))
				}
			}
			return true
		}
		if !extend(root, filepath.Dir(root), filepath.Dir(home)) {
			return
		}
		// Direct probes saw the site aliases under each home name,
		// even when the nested walk visited only one of those homes.
		for _, other := range dirs[home] {
			path := other + strings.TrimPrefix(root, home)
			if !extend(path, path, other) {
				return
			}
		}
	}
	for _, file := range files {
		cover(strings.TrimSuffix(file, "/"+marker))
	}
	for _, dir := range d.unread {
		cover(dir)
	}
	for _, gap := range d.skipped {
		cover(gap.site)
	}
}

// A different adapter can have completed the shared inventory before the
// WordPress worker starts. An account may have replaced a directory since.
func (d *wpDiscovery) unchangedRoot(path string) bool {
	current, err := canonicalWPInstallPath(path)
	if err != nil || current != path {
		d.addUnresolved(filepath.Dir(path))
		return false
	}
	return true
}

func (index *cmsInventory) readPanel(ctx context.Context, scope string) {
	d := &index.base
	panelDomains := make(map[string][]string)
	// cPanel publishes its actual domain-to-document-root map. It is
	// authoritative for served roots and reaches layouts the home walk below
	// cannot see, so it is consulted first.
	vhostData, vhostErr := osFS.ReadFile(userdataDomainsPath)
	if ctx.Err() != nil {
		d.incomplete = true
		return
	}
	domainMapComplete := false
	switch {
	case vhostErr == nil:
		vhosts, complete := parseUserdataDomainRootsChecked(string(vhostData))
		wildcardVhosts, wildcardComplete := parseWildcardUserdataDomainRootsChecked(string(vhostData))
		vhosts = append(vhosts, wildcardVhosts...)
		domainMapComplete = complete && wildcardComplete && len(vhosts) > 0
		if !domainMapComplete {
			d.incomplete = true
		}
		domainOwners := make(map[panelDomainKey]string, len(vhosts))
		for _, vh := range vhosts {
			if ctx.Err() != nil {
				d.incomplete = true
				return
			}
			root := filepath.Clean(vh.docroot)
			home := homeAccountRoot(root)
			if home == "" && docrootBelongsToCPanelUser(root, vh.user) {
				home = wpInstallAccountRoot(filepath.Join(root, "wp-config.php"))
			}
			if home == "" || home == root || filepath.Base(home) != vh.user {
				d.incomplete = true
				domainMapComplete = false
				continue
			}
			domainKey := panelDomainIdentity(vh.rawDomain)
			if domainKey.name == "" {
				// The row still maps its document root, so no site is
				// missing. Keep the name as written, so the ownership index
				// knows whose list is short.
				panelDomains[vh.user] = append(panelDomains[vh.user], vh.rawDomain)
			} else {
				owner, exists := domainOwners[domainKey]
				if exists && owner != vh.user {
					// The map is meant to have one authoritative owner per
					// domain. An ambiguous owner cannot safely support a
					// tenant-boundary check.
					d.incomplete = true
					domainMapComplete = false
				} else if !exists {
					domainOwners[domainKey] = vh.user
					panelDomains[vh.user] = append(panelDomains[vh.user], vh.rawDomain)
				}
			}

			if scope != "" && vh.user != scope {
				continue
			}
			mappedConfig := filepath.Join(root, "wp-config.php")
			wpConfig, err := d.resolve(mappedConfig)
			if err != nil {
				if panelRootMissing(root, err) {
					index.missing = append(index.missing, root)
					continue
				}
				d.addUnresolved(root)
				continue
			}
			resolved := filepath.Dir(wpConfig)
			if resolved == home || InJailMount(resolved) {
				d.addUnresolved(root)
				continue
			}
			if index.mapped[resolved] == "" {
				index.mapped[resolved] = home
				index.roots = append(index.roots, cmsDocroot{path: resolved, home: home})
			}
		}
	case vhostMapFailureIsIncomplete(vhostErr):
		d.incomplete = true
	}
	if ctx.Err() != nil {
		d.incomplete = true
		return
	}
	if domainMapComplete {
		d.panelDomains = panelDomains
	}
}

func panelRootMissing(root string, err error) bool {
	if !errors.Is(err, errWPDocrootMissing) {
		return false
	}
	if _, production := osFS.(realOS); production {
		// The pinned walk already checked the original components in order.
		return true
	}
	// A virtual provider can resolve ".." differently from its cleaned path.
	_, err = osFS.Stat(root)
	return errors.Is(err, fs.ErrNotExist)
}

// The shared directory walk may predate this check. Confirm absence
// without following a link installed in the meantime.
func missingWPConfig(root string) bool {
	if _, production := osFS.(realOS); production {
		config, err := canonicalWPInstallPath(filepath.Join(root, "wp-config.php"))
		if err != nil {
			return errors.Is(err, errWPDocrootMissing)
		}
		root = filepath.Dir(config)
	}
	_, err := cmsMarkerInfo(root, "wp-config.php")
	return errors.Is(err, fs.ErrNotExist)
}

// discoverWPInstalls merges cPanel's document-root map with a walk of the
// account home layout. Neither source is sufficient alone: the map reaches
// roots no walk can predict, and the walk reaches roots the panel has stopped
// serving but whose database is still live.
func discoverWPInstalls(ctx context.Context, account string) wpDiscovery {
	if ctx == nil {
		ctx = context.Background()
	}
	scope := account
	if scope == "" {
		scope = AccountFromContext(ctx)
	}

	if ctx.Err() != nil || (scope != "" && (!validAccountName.MatchString(scope) || cmsAccountHome(scope) == "")) {
		return wpDiscovery{incomplete: true}
	}
	index := lookupCMSInventory(ctx, scope)
	d, nested := index.discovery(ctx, "wp-config.php")
	for _, root := range index.missing {
		if ctx.Err() != nil {
			return wpDiscovery{incomplete: true}
		}
		if !missingWPConfig(root) {
			d.addUnresolved(root)
		}
	}
	seen := make(map[string]bool)
	add := func(path, owner string, state servedState, missingIsIncomplete bool) {
		if seen[path] {
			return
		}
		info, err := cmsMarkerInfo(filepath.Dir(path), "wp-config.php")
		if err != nil {
			if missingIsIncomplete || !errors.Is(err, fs.ErrNotExist) {
				d.addUnread(filepath.Dir(path))
			}
			return
		}
		if !info.Mode().IsRegular() {
			// A symlinked wp-config.php is not scannable here. wp-cli runs as
			// root and follows it, so an account pointing its config at another
			// account's would have that tenant's database inventoried and
			// attributed to this one. The install is dropped and the gap
			// recorded instead.
			d.addUnread(filepath.Dir(path))
			return
		}
		seen[path] = true
		if owner == "" {
			_, owner, _ = accountRootOf(path)
			if owner == "" {
				owner = index.homeOwner(path)
			}
		}
		d.installs = append(d.installs, wpInstall{
			ConfigPath: path,
			DocRoot:    filepath.Dir(path),
			Account:    owner,
			Served:     state,
		})
	}

	for _, root := range index.roots {
		if ctx.Err() != nil {
			return wpDiscovery{incomplete: true}
		}
		path := filepath.Join(root.path, "wp-config.php")
		if d.unchangedRoot(path) {
			add(path, filepath.Base(root.home), servedByPanel, false)
		}
	}

	// The served map is not sufficient on its own. A document root the panel
	// has stopped serving still holds a live database, and the compromise this
	// scan was widened for sat in exactly such a root -- absent from the domain
	// map, from /etc/userdomains, and from vhost userdata alike. Re-pointing the
	// domain publishes it again, so the home layout is walked whatever the panel
	// says. Anything the map did not name is not served today, but only when the
	// map could be read at all.
	homeState := notServed
	if d.panelDomains == nil {
		homeState = servedUnknown
	}
	globScope := scope
	if globScope == "" {
		globScope = "*"
	}
	if scope != "" {
		// The primary document root is checked by name, not by glob. A fixer
		// asked about one account must not lose that account's main install
		// because the glob returned nothing, and a missing file here is an
		// account without WordPress, not a coverage gap.
		primary := filepath.Join(cmsAccountHome(scope), "public_html", "wp-config.php")
		if canonical, err := d.resolve(primary); err == nil {
			state := homeState
			if index.mappedRoot(filepath.Dir(canonical)) != "" {
				state = servedByPanel
			}
			add(canonical, scope, state, false)
		} else if !errors.Is(err, errWPDocrootMissing) {
			d.addUnresolved(filepath.Dir(primary))
		}
	}
	for _, pattern := range []string{
		filepath.Join(globScope, "public_html", "wp-config.php"),
		filepath.Join(globScope, "public_html", "*", "wp-config.php"),
		filepath.Join(globScope, "*", "wp-config.php"),
	} {
		if ctx.Err() != nil {
			return wpDiscovery{incomplete: true}
		}
		matches, err := index.directMatches(ctx, &d, pattern, "wp-config.php")
		if err != nil {
			d.incomplete = true
		}
		for _, match := range matches {
			if ctx.Err() != nil {
				return wpDiscovery{incomplete: true}
			}
			// A symlinked document root (cPanel's www -> public_html) resolves
			// to its target first, so one install is not discovered twice and
			// an alias is not mistaken for a directory that is never a root.
			path, err := d.resolve(match)
			if err != nil {
				d.addUnresolved(filepath.Dir(match))
				continue
			}
			mapped := index.mappedRoot(filepath.Dir(path))
			if seen[path] || skipWPDiscoveryPath(path, mapped) {
				continue
			}
			state := homeState
			if mapped != "" {
				// Preserve the panel's declaration even if the first Lstat
				// failed and the file appeared before the home walk.
				state = servedByPanel
			}
			add(path, "", state, true)
		}
	}
	if ctx.Err() != nil {
		return wpDiscovery{incomplete: true}
	}
	for _, path := range nested {
		if ctx.Err() != nil {
			return wpDiscovery{incomplete: true}
		}
		mapped := index.mappedRoot(filepath.Dir(path))
		if seen[path] || skipWPDiscoveryPath(path, mapped) || !d.unchangedRoot(path) {
			continue
		}
		state := homeState
		if mapped != "" {
			state = servedByPanel
		}
		add(path, wpConfigUser(filepath.Dir(path)), state, true)
	}
	d.coverDirectoryAliases("wp-config.php", nested)
	return d
}

// skipWPDiscoveryPath rejects candidates that are not document roots: account
// data directories, dot-directories, and backup, cache or staging copies.
func skipWPDiscoveryPath(path, mapped string) bool {
	dir := filepath.Base(filepath.Dir(path))
	if nonDocRootDirs[dir] || strings.HasPrefix(dir, ".") {
		return true
	}
	// A live document root can itself be below a staging folder.
	base := mapped
	if base == "" {
		base = wpInstallAccountRoot(path)
		if base == "" {
			return true
		}
	}
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return true
	}
	// Skip names apply inside the account, not to the account name itself.
	// cPanel permits accounts named backup, backups, cache, and staging.
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if wpSkipDirNames[strings.ToLower(part)] {
			return true
		}
	}
	return false
}

// wpInstallConfigPaths projects installs to their wp-config.php paths for
// callers that work in paths rather than installs.
func wpInstallConfigPaths(installs []wpInstall) []string {
	out := make([]string, 0, len(installs))
	for _, in := range installs {
		out = append(out, in.ConfigPath)
	}
	return out
}
