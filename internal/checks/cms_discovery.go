package checks

import (
	"context"
	"errors"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// All adapters use the same two levels below a site root. The fixed path
// inside a CMS (such as sites/default/settings.php) costs no extra levels.
// One large site should leave room for other sites in the same home.
const (
	cmsNestedDepth       = 2
	cmsRootDirLimit      = 512
	cmsRootEntryLimit    = 16_384
	cmsAccountDirLimit   = 4 * cmsRootDirLimit
	cmsAccountEntryLimit = 4 * cmsRootEntryLimit
)

// cmsWalkTime bounds the nested search of the whole server. The database
// checks wait for it and have to read the sites it found afterwards.
var cmsWalkTime = time.Minute

var cmsMarkers = map[string][]string{
	"wp-config.php":     {"wp-config.php"},
	"configuration.php": {"configuration.php"},
	"config.php":        {"config.php"},
	"sites":             {"sites/default/settings.php"},
	"config":            {"config/defines.inc.php"},
	"app":               {"app/etc/env.php", "app/etc/local.xml"},
}

type cmsDocroot struct {
	path, home string
}

type cmsInventory struct {
	base    wpDiscovery
	homes   []string // logical names for direct site probes, including home aliases
	roots   []cmsDocroot
	mapped  map[string]string // canonical document root to validated account home
	missing []string          // absent panel roots to confirm before clearing WordPress history
	groups  map[string]*cmsMarkerGroup
}

type cmsCandidate struct {
	root  string
	entry os.DirEntry // nil for a panel root without a full listing
}

type cmsMarkerGroup struct {
	markers    []string
	candidates []cmsCandidate
	mu         sync.Mutex
	results    map[string]*cmsMarkerResult
}

type cmsMarkerResult struct {
	files, unread []string
}

// Keep the directory walk shared, but inspect a CMS's files only when
// its check runs. Magento's two markers share one decision about fallback.
func (g *cmsMarkerGroup) lookup(ctx context.Context, marker string) cmsMarkerResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.results == nil {
		results := make(map[string]*cmsMarkerResult, len(g.markers))
		for _, path := range g.markers {
			results[path] = new(cmsMarkerResult)
		}
		for _, candidate := range g.candidates {
			for _, path := range g.markers {
				if ctx.Err() != nil {
					return cmsMarkerResult{}
				}
				if !results[path].checkMarker(candidate.root, candidate.entry, path) {
					break
				}
			}
		}
		// A canceled worker must leave the candidates for the next one.
		if ctx.Err() != nil {
			return cmsMarkerResult{}
		}
		g.results = results
		g.candidates = nil
	}
	return *g.results[marker]
}

// The WordPress pass may add aliases and unread paths to its copy while
// another worker reads the shared inventory.
func (index *cmsInventory) discovery(ctx context.Context, marker string) (wpDiscovery, []string) {
	var found cmsMarkerResult
	name, _, _ := strings.Cut(marker, "/")
	if group := index.groups[name]; group != nil && slices.Contains(group.markers, marker) {
		found = group.lookup(ctx, marker)
	}
	d := index.base
	d.unread = slices.Concat(d.unread, found.unread)
	d.skipped = slices.Clip(d.skipped)
	d.aliases = maps.Clone(d.aliases)
	for root, aliases := range d.aliases {
		d.aliases[root] = slices.Clip(aliases)
	}
	return d, found.files
}

// A registered home on a linked partition belongs to this inventory,
// without admitting the rest of the partition to unrelated scans.
func (index *cmsInventory) homeOwner(path string) string {
	home := wpInstallAccountRoot(path)
	if _, ok := slices.BinarySearch(index.homes, home); ok {
		return filepath.Base(home)
	}
	return ""
}

func (index *cmsInventory) mappedRoot(path string) string {
	for depth := 0; depth <= cmsNestedDepth; depth++ {
		if index.mapped[path] != "" {
			return path
		}
		path = filepath.Dir(path)
	}
	return ""
}

func lookupCMSInventory(ctx context.Context, scope string) *cmsInventory {
	if ctx.Err() != nil || (scope != "" && (!validAccountName.MatchString(scope) || cmsAccountHome(scope) == "")) {
		return &cmsInventory{base: wpDiscovery{incomplete: true}}
	}
	cache := wpInstallCacheFrom(ctx)
	if cache != nil {
		cache.cmsMu.Lock()
		defer cache.cmsMu.Unlock()
		if ctx.Err() != nil {
			return &cmsInventory{base: wpDiscovery{incomplete: true}}
		}
		if index := cache.cms[scope]; index != nil {
			return index
		}
	}
	index := &cmsInventory{
		mapped: make(map[string]string),
		groups: make(map[string]*cmsMarkerGroup),
	}
	for name, markers := range cmsMarkers {
		index.groups[name] = &cmsMarkerGroup{markers: markers}
	}
	index.readPanel(ctx, scope)
	index.walk(ctx, scope)
	slices.Sort(index.homes)
	if ctx.Err() != nil {
		return &cmsInventory{base: wpDiscovery{incomplete: true}}
	}
	if cache != nil {
		cache.cms[scope] = index
	}
	return index
}

type cmsBudget struct {
	dirs, entries, skipped int
	home                   string
	// until ends the search in every account.
	until time.Time
}

func (b *cmsBudget) spent() bool {
	return b.dirs >= cmsAccountDirLimit || b.entries >= cmsAccountEntryLimit || !time.Now().Before(b.until)
}

// skip records a directory below site that the limits left out. One account
// must not fill memory with names. Group omitted children by site and
// omitted sites by home, never by the volume containing other accounts.
func (index *cmsInventory) skip(budget *cmsBudget, site, dir string) {
	if budget.skipped >= cmsAccountDirLimit {
		if dir == site+"/" {
			site = budget.home
		}
		dir = site + "/"
	}
	next := skippedDir{dir, site}
	if known := index.base.skipped; len(known) != 0 && known[len(known)-1] == next {
		return
	}
	budget.skipped++
	index.base.skipped = append(index.base.skipped, next)
}

func (index *cmsInventory) walk(ctx context.Context, scope string) {
	budgets := make(map[string]*cmsBudget)
	until := time.Now().Add(cmsWalkTime)
	for _, root := range index.roots {
		if ctx.Err() != nil {
			return
		}
		budget := budgets[root.home]
		if budget == nil {
			budget = &cmsBudget{home: root.home, until: until}
			budgets[root.home] = budget
		}
		index.walkRoot(ctx, root.path, budget)
	}
	walkHome := func(home string) {
		if ctx.Err() != nil || InJailMount(home) {
			return
		}
		budget := budgets[home]
		if budget == nil {
			budget = &cmsBudget{home: home, until: until}
		}
		entries, err := cmsReadDir(ctx, home, cmsAccountEntryLimit-budget.entries)
		if errors.Is(err, io.ErrShortBuffer) {
			index.skip(budget, home, home+"/")
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			index.base.addUnread(home)
		}
		budget.entries += len(entries)
		for _, entry := range entries {
			if ctx.Err() != nil {
				return
			}
			if !cmsSiteDirectory(entry) || nonDocRootDirs[entry.Name()] {
				continue
			}
			path := filepath.Join(home, entry.Name())
			if index.mapped[path] == "" && !InJailMount(path) {
				index.walkRoot(ctx, path, budget)
			}
		}
	}
	if scope != "" {
		home := cmsAccountHome(scope)
		index.homes = append(index.homes, home)
		walkHome(home)
		return
	}
	roots := accountHomeRoots()
	var all []string
	for _, root := range roots {
		if ctx.Err() != nil || InJailMount(root) {
			continue
		}
		homes, err := cmsReadDir(ctx, root, cmsAccountEntryLimit)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			index.base.incomplete = true
		}
		for _, entry := range homes {
			if ctx.Err() != nil {
				return
			}
			home := filepath.Join(root, entry.Name())
			if strings.HasPrefix(entry.Name(), ".") || InJailMount(home) {
				continue
			}
			switch {
			case entry.Type()&os.ModeSymlink != 0:
				resolved, err := resolveAccountHome(home)
				if webRootAbsent(err) {
					continue
				}
				if err != nil {
					index.base.addUnread(home)
					continue
				}
				// The walk visits a visible sibling under its own name.
				// Direct sites still belong to both account names.
				index.homes = append(index.homes, home)
				if volume, err := resolveAccountHome(root); err == nil && filepath.Dir(resolved) == volume && !strings.HasPrefix(filepath.Base(resolved), ".") {
					index.base.addAlias(filepath.Join(root, filepath.Base(resolved)), home)
					continue
				}
			case entry.IsDir():
				index.homes = append(index.homes, home)
			default:
				continue
			}
			all = append(all, home)
		}
	}
	if ctx.Err() != nil {
		return
	}
	extra := registeredVolumes.get(roots, time.Now())
	if extra.err != nil {
		index.base.incomplete = true
	}
	for _, home := range extra.candidates {
		if ctx.Err() != nil {
			return
		}
		if _, err := resolveAccountHome(home); err != nil {
			if !webRootAbsent(err) {
				index.base.addUnread(home)
			}
			continue
		}
		all = append(all, home)
		index.homes = append(index.homes, home)
	}
	// When the time does not suffice, other accounts miss out the next time.
	if len(all) != 0 {
		start := rand.IntN(len(all)) // #nosec G404 -- spreads work, decides no access.
		all = slices.Concat(all[start:], all[:start])
	}
	for _, home := range all {
		walkHome(home)
	}
}

func cmsSiteDirectory(entry os.DirEntry) bool {
	return entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") && !wpSkipDirNames[strings.ToLower(entry.Name())]
}

// Queue shallow sites first. Charge a directory before queueing it so a
// single level of large fan-out cannot build an unbounded list of paths.
func (index *cmsInventory) walkRoot(ctx context.Context, root string, budget *cmsBudget) {
	dirLimit := min(cmsRootDirLimit, cmsAccountDirLimit-budget.dirs)
	remaining := min(cmsRootEntryLimit, cmsAccountEntryLimit-budget.entries)
	if budget.spent() {
		if index.mapped[root] != "" {
			index.recordMapped(root)
		} else if budget.skipped < cmsAccountDirLimit {
			// A glob can silently miss a marker. Only credit the root
			// itself if we probe it. Beyond the limit the gap covers
			// the entire home, including roots we did not probe.
			index.probe(root)
		}
		index.skip(budget, root, root+"/")
		return
	}
	type candidate struct {
		dir   string
		depth int
	}
	queue := []candidate{{root, 0}}
	for i := 0; i < len(queue); i++ {
		if ctx.Err() != nil {
			return
		}
		current := queue[i]
		if i > 0 && (remaining == 0 || budget.spent()) {
			for _, left := range queue[i:] {
				index.skip(budget, root, left.dir)
			}
			break
		}
		entries, err := cmsReadDir(ctx, current.dir, remaining)
		// The part of a long listing that was read may lack the site's own
		// files. Look for those by name.
		remaining -= len(entries)
		budget.entries += len(entries)
		budget.dirs++
		if errors.Is(err, io.ErrShortBuffer) {
			index.skip(budget, root, current.dir+"/")
			if current.depth == 0 && index.mapped[root] != "" {
				index.recordMapped(root)
			} else {
				index.probe(current.dir)
			}
			// The listing exhausted the entry budget. The subtree gap
			// already covers every child we could have queued here.
			continue
		}
		if err != nil && (current.depth > 0 || !errors.Is(err, os.ErrNotExist)) {
			index.base.addUnread(current.dir)
			if current.depth == 0 && index.mapped[root] != "" {
				index.recordMapped(root)
			}
		}
		for _, entry := range entries {
			if ctx.Err() != nil {
				return
			}
			if err == nil || current.depth > 0 || index.mapped[root] == "" {
				if group := index.groups[entry.Name()]; group != nil {
					group.candidates = append(group.candidates, cmsCandidate{current.dir, entry})
				}
			}
			if current.depth == cmsNestedDepth || !cmsSiteDirectory(entry) {
				continue
			}
			child := filepath.Join(current.dir, entry.Name())
			if index.mapped[child] != "" || InJailMount(child) {
				continue
			}
			if len(queue) == dirLimit {
				index.skip(budget, root, child)
				continue
			}
			queue = append(queue, candidate{child, current.depth + 1})
		}
	}
}

// A direct panel root is still known when its directory cannot be listed.
// WordPress has its own direct lookup and retries.
func (index *cmsInventory) recordMapped(root string) {
	for name, group := range index.groups {
		if name != "wp-config.php" {
			group.candidates = append(group.candidates, cmsCandidate{root: root})
		}
	}
}

func (index *cmsInventory) probe(root string) {
	for _, group := range index.groups {
		group.candidates = append(group.candidates, cmsCandidate{root: root})
	}
}

// An unreadable Magento 2 marker rules out trying the legacy marker.
func (result *cmsMarkerResult) checkMarker(root string, entry os.DirEntry, marker string) bool {
	path := filepath.Join(root, marker)
	if InJailMount(path) {
		return false
	}
	var regular bool
	if entry != nil && marker == entry.Name() {
		regular = entry.Type().IsRegular()
	} else {
		if entry != nil && !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			return false
		}
		info, err := cmsMarkerInfo(root, marker)
		if errors.Is(err, os.ErrNotExist) {
			return true
		}
		regular = err == nil && info.Mode().IsRegular()
	}
	// The admin copy of an OpenCart config can outrank the storefront
	// under a file limit. Only a paired config is a nested candidate.
	if marker == "config.php" && regular {
		info, err := cmsMarkerInfo(root, "admin/config.php")
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		regular = err == nil && info.Mode().IsRegular()
	}
	if !regular {
		result.unread = append(result.unread, root)
		return false
	}
	result.files = append(result.files, path)
	return true
}

// A fixed suffix may contain links even if the site directory itself was
// pinned successfully. Never cross one to look up a marker.
func cmsMarkerInfo(root, marker string) (os.FileInfo, error) {
	path := filepath.Join(root, marker)
	if InJailMount(path) {
		return nil, os.ErrNotExist
	}
	if _, production := osFS.(realOS); production {
		dir, err := openAccountDirectory(root)
		if err != nil {
			return nil, err
		}
		defer func() { _ = dir.Close() }()
		for {
			part, rest, more := strings.Cut(marker, "/")
			if !more {
				return dir.pinned.Stat(part)
			}
			next, err := dir.pinned.Walk(part)
			if err != nil {
				// O_DIRECTORY with O_NOFOLLOW reports ENOTDIR for
				// both links and files. Only a file proves absence.
				if errors.Is(err, syscall.ENOTDIR) {
					if info, e := dir.pinned.Stat(part); e == nil && info.Mode().IsRegular() {
						return nil, os.ErrNotExist
					}
				}
				return nil, err
			}
			_ = dir.pinned.Close()
			dir.pinned = next
			marker = rest
		}
	}
	for _, part := range strings.Split(filepath.Dir(marker), "/") {
		if part == "." {
			break
		}
		root = filepath.Join(root, part)
		info, err := osFS.Lstat(root)
		if err != nil {
			return nil, err
		}
		if info.Mode().IsRegular() {
			return nil, os.ErrNotExist
		}
		if !info.IsDir() {
			return nil, os.ErrInvalid
		}
	}
	return osFS.Lstat(path)
}

// One lookahead entry distinguishes an exact fit from a partial inventory.
func cmsReadDir(ctx context.Context, path string, limit int) ([]os.DirEntry, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// A partial read with an I/O error cannot vouch for the directory
	// itself, even when it also returned the lookahead entry.
	finish := func(entries []os.DirEntry, err error) ([]os.DirEntry, error) {
		if errors.Is(err, io.EOF) {
			err = nil
		}
		if len(entries) > limit {
			entries = entries[:limit]
			if err == nil {
				err = io.ErrShortBuffer
			}
		}
		return entries, err
	}
	if _, production := osFS.(realOS); !production {
		return finish(osFS.ReadDir(path))
	}
	dir, err := openAccountDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	var entries []os.DirEntry
	for ctx.Err() == nil {
		batch, err := dir.ReadDir(min(128, limit-len(entries)+1))
		entries = append(entries, batch...)
		if len(entries) > limit || err != nil {
			return finish(entries, err)
		}
	}
	return nil, ctx.Err()
}
