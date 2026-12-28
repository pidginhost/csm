package checks

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
	"golang.org/x/sys/unix"
)

// userdataDomainsPath is cPanel's authoritative domain->docroot map. It covers
// addon and subdomain docroots that /home/*/public_html misses.
var userdataDomainsPath = "/etc/userdatadomains"

const cpanelInstallPath = "/usr/local/cpanel"

// Keep the wildcard label the same length so a full-length name still fits.
const wildcardProbeLabel = "_."

func exposureVhosts(content string) ([]vhost, bool) {
	hosts, complete := parseUserdataDomainRootsChecked(content)
	wild, wildComplete := parseWildcardUserdataDomainRootsChecked(content)
	if len(wild) == 0 {
		return hosts, complete && wildComplete
	}

	// An explicit host answers before a wildcard, even on the same IP.
	explicit := make(map[string]bool, len(hosts))
	for _, vh := range hosts {
		explicit[vh.domain] = true
	}
	for i := range wild {
		vh := &wild[i]
		vh.wildcard = true
		vh.domain = wildcardProbeLabel + strings.TrimPrefix(vh.domain, "*.")
		if explicit[vh.domain] || !validProbeDomain(vh.domain) {
			vh.ip = ""
		}
	}
	return append(hosts, wild...), complete && wildComplete
}

// Bounds so the deep scan stays cheap on a host with hundreds of docroots.
const (
	exposureMaxFilesPerRoot   = 4000
	exposureMaxDirsPerRoot    = 4000
	exposureProbeConnTimeout  = 4 * time.Second
	exposureProbeTotalTimeout = 6 * time.Second
)

// walkSkipDirs are directory names never worth descending for a leaked dump or
// backup and expensive to traverse.
var walkSkipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".svn": true,
}

// CheckExposedFiles scans every cPanel docroot for sensitive files (database
// dumps, backup archives, config/source backups, phpinfo) that the web server
// actually serves, and reports each confirmed exposure. It reads only response
// headers except for a bounded phpinfo body used to reject empty stubs.
func CheckExposedFiles(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
	var earlier []string
	requireSites := st == nil
	if st != nil {
		for _, f := range st.LatestFindings() {
			if isExposedVerifiable(f.Check) {
				path, exact := earlierExposurePath(f)
				requireSites = requireSites || !exact
				earlier = append(earlier, path)
			}
		}
	}
	vhosts, err := loadExposureSites(ctx, requireSites, earlier)
	if err != nil || len(vhosts) == 0 {
		return nil
	}
	if st == nil {
		return scanEveryVhostForExposure(ctx, vhosts, cfg)
	}
	next := loadExposureCursor(st)
	findings := scanVhostsForExposure(ctx, vhosts, cfg, next, earlier...)
	// The findings of a preview or of a scan that the daemon cancels are not
	// stored, so the next scan has to look at the same files again. After its
	// timeout a check keeps what it found.
	if progress := webScanFrom(ctx); progress != nil {
		// Only the runner knows whether it accepted this result.
		progress.mu.Lock()
		progress.exposure = next
		progress.mu.Unlock()
	} else if !errors.Is(ctx.Err(), context.Canceled) && !previewScan(ctx, st) {
		storeExposureCursor(st, next)
	}
	return findings
}

// A missing map is normal off cPanel for scheduled scans. The manual
// command needs the actual read result even if the panel replaces the map.
func loadExposureSites(ctx context.Context, requireSites bool, earlier []string) ([]vhost, error) {
	content, err := osFS.ReadFile(userdataDomainsPath)
	if err != nil {
		if vhostMapFailureIsIncomplete(err) {
			markCheckIncomplete(ctx, "exposed_files")
			markSiteUnread(ctx, "exposed_files", userdataDomainsPath)
		}
		return nil, err
	}
	vhosts, complete := exposureVhosts(string(content))
	// Only an empty map needs evidence that the last site's files are
	// gone. A nonempty map decides which sites are still served.
	mayStillExist := func(path string) bool {
		return !exposurePathAbsent(ctx, path, true)
	}
	if !complete || len(vhosts) == 0 && (requireSites || slices.ContainsFunc(earlier, mayStillExist)) {
		markCheckIncomplete(ctx, "exposed_files")
		markSiteUnread(ctx, "exposed_files", userdataDomainsPath)
	}
	return dedupVhostsByDocroot(vhosts), nil
}

// ScanExposedFiles is one complete scan for an operator who runs it by hand. No
// later scan takes over from it, so it also returns the paths it left out.
func ScanExposedFiles(ctx context.Context, cfg *config.Config) ([]alert.Finding, []string) {
	ctx, gaps := withCoveragePathCollector(ctx)
	vhosts, err := loadExposureSites(ctx, true, nil)
	findings := scanEveryVhostForExposure(ctx, vhosts, cfg)
	left := gaps.reportedSites("exposed_files")
	// Without a panel the check has nothing to do. The operator still has to
	// learn that no site was looked at.
	if err != nil {
		left[userdataDomainsPath] = true
	}
	for home, named := range crowdedAccountHomes(maps.Keys(left)) {
		for _, path := range named {
			delete(left, path)
		}
		left[home] = true
	}
	return findings, slices.Sorted(maps.Keys(left))
}

const exposureCursorKey = "_exposed_files_cursor"

// exposureCursor says where the next scan starts with what this one had no
// time for.
type exposureCursor struct {
	// Account is the first account left out. A name, unlike an index, still
	// fits after accounts are added or removed.
	Account string `json:"account,omitempty"`
	// At holds by account the index of the document root, and by document
	// root the index of the file.
	At map[string]int `json:"at,omitempty"`

	// round and asked are for a scan without a store: how often the time of
	// an account was doubled, and the URLs that are done, with whether the
	// server answered.
	round uint
	asked map[string]bool
}

func (c *exposureCursor) accountTime() time.Duration { return exposureAccountTime << c.round }

func (c *exposureCursor) start(key string, count int) int {
	if at := c.At[key]; at >= 0 && at < count {
		return at
	}
	return 0
}

func loadExposureCursor(st *state.Store) *exposureCursor {
	next := &exposureCursor{}
	if raw, ok := st.GetRaw(exposureCursorKey); ok {
		if err := json.Unmarshal([]byte(raw), next); err != nil {
			return &exposureCursor{}
		}
	}
	return next
}

func storeExposureCursor(st *state.Store, next *exposureCursor) {
	var err error
	if next.Account == "" && len(next.At) == 0 {
		err = st.DeleteRawAndSave(exposureCursorKey)
	} else {
		var raw []byte
		if raw, err = json.Marshal(next); err == nil {
			err = st.SetRawAndSave(exposureCursorKey, string(raw))
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "exposed_files: cursor write: %v\n", err)
	}
}

func vhostMapFailureIsIncomplete(readErr error) bool {
	if !errors.Is(readErr, fs.ErrNotExist) {
		return true
	}
	_, statErr := osFS.Stat(cpanelInstallPath)
	// A missing map is an expected no-op only when cPanel itself is absent.
	// If the install path exists (or cannot be checked), preserve prior
	// findings until the authoritative map is readable again.
	return statErr == nil || !errors.Is(statErr, fs.ErrNotExist)
}

// dedupVhostsByDocroot keeps one vhost per docroot (multiple domains -- www,
// parked -- can share a docroot; one probe host is enough). Prefer a vhost with
// a usable serving IP, then a real main/addon/subdomain over a parked alias
// or a wildcard, since parked domains commonly redirect and cannot confirm an
// exposure.
func dedupVhostsByDocroot(vhosts []vhost) []vhost {
	chosen := make(map[string]int, len(vhosts))
	out := vhosts[:0:0]
	for _, vh := range vhosts {
		key := filepath.Clean(vh.docroot)
		if i, ok := chosen[key]; ok {
			if betterProbeVhost(vh, out[i]) {
				out[i] = vh
			}
			continue
		}
		chosen[key] = len(out)
		out = append(out, vh)
	}
	return out
}

func betterProbeVhost(candidate, current vhost) bool {
	candidateUsable := probeHost(candidate) != ""
	currentUsable := probeHost(current) != ""
	if candidateUsable != currentUsable {
		return candidateUsable
	}
	return preferredProbeVhost(candidate) && !preferredProbeVhost(current)
}

func preferredProbeVhost(vh vhost) bool {
	if vh.wildcard {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(vh.typ)) {
	case "main", "addon", "sub":
		return true
	default:
		return false
	}
}

// exposureAccountTime is how long one scan works on the sites of one account.
// The account decides how slowly its server answers and how many files and
// archives there are, and must not use up the time of the check.
var exposureAccountTime = 2 * time.Minute

// exposureScanTime is how long one scan starts with further accounts. The one
// it is at when the time is up still gets its share, so the rest of the
// timeout has to cover that.
var exposureScanTime = 10 * time.Minute

// exposureAccounts returns the sites by account and the accounts by name. The
// order of the domain map depends on the domains an account adds. By name,
// every account gets its turn.
func exposureAccounts(vhosts []vhost) (map[string][]vhost, []string) {
	sites := make(map[string][]vhost)
	for _, vh := range vhosts {
		sites[vh.user] = append(sites[vh.user], vh)
	}
	// The panel can reorder rows between scans. The per-account cursor
	// indexes this list, so its order must also be stable.
	for _, roots := range sites {
		slices.SortFunc(roots, func(a, b vhost) int { return strings.Compare(a.docroot, b.docroot) })
	}
	return sites, slices.Sorted(maps.Keys(sites))
}

// scanEveryVhostForExposure is for a caller without a store. No later scan
// takes over from this one, so only ctx may end it early. Accounts that need
// more time get it after all the others had their turn.
func scanEveryVhostForExposure(ctx context.Context, vhosts []vhost, cfg *config.Config) []alert.Finding {
	depth := exposureScanDepth(cfg)
	next := &exposureCursor{At: make(map[string]int), asked: make(map[string]bool)}
	var findings []alert.Finding
	for sites, users := exposureAccounts(vhosts); len(users) > 0; next.round++ {
		var slow []string
		for i, user := range users {
			started := time.Now()
			// Only the last turn of an account knows what was left out.
			turn, gaps := withCoveragePathCollector(ctx)
			findings = append(findings, scanAccountForExposure(turn, sites[user], depth, next, nil)...)
			if ctx.Err() != nil {
				for _, unfinished := range slices.Concat(slow, users[i:]) {
					for _, vh := range sites[unfinished] {
						markSiteUnread(context.WithoutCancel(ctx), "exposed_files", vh.docroot)
					}
				}
				return findings
			}
			if time.Since(started) >= next.accountTime() {
				slow = append(slow, user)
				continue
			}
			for path := range gaps.reportedSites("exposed_files") {
				markSiteUnread(ctx, "exposed_files", path)
			}
		}
		users = slow
	}
	return findings
}

// scanVhostsForExposure walks each vhost's docroot, classifies candidate files,
// confirms the server serves them, and emits a finding per confirmed exposure.
// It starts where next says and leaves there where the next scan has to start.
// earlier names the files that already have a finding.
func scanVhostsForExposure(ctx context.Context, vhosts []vhost, cfg *config.Config, next *exposureCursor, earlier ...string) []alert.Finding {
	depth := exposureScanDepth(cfg)
	sites, users := exposureAccounts(vhosts)
	known := make(map[string]bool)
	for _, vh := range vhosts {
		known[vh.user], known[vh.docroot] = true, true
	}
	maps.DeleteFunc(next.At, func(key string, _ int) bool { return !known[key] })
	if next.At == nil {
		next.At = make(map[string]int)
	}
	progress := webScanFrom(ctx)
	if progress != nil && !checkMarkedIncomplete(ctx, "exposed_files") {
		roots := make(map[string]string, len(vhosts))
		for _, vh := range vhosts {
			roots[vh.docroot] = vh.user
		}
		progress.inventory(roots)
	}
	first, _ := slices.BinarySearch(users, next.Account)
	next.Account = ""
	var findings []alert.Finding
	started := time.Now()
	for i := range users {
		user := users[(first+i)%len(users)]
		if time.Since(started) < exposureScanTime {
			progress.start(users[(first+i+1)%len(users)])
			findings = append(findings, scanAccountForExposure(ctx, sites[user], depth, next, earlier)...)
			if ctx.Err() != nil {
				// The account that used up the timeout must not do so first again.
				next.Account = users[(first+i+1)%len(users)]
				return findings
			}
			progress.finish(user, findings)
			progress.keepPositions(next.At)
			continue
		}
		for _, vh := range sites[user] {
			markCheckIncomplete(withScannedSite(ctx, vh.docroot), "exposed_files")
		}
		if next.Account == "" {
			next.Account = user
		}
	}
	return findings
}

// scanAccountForExposure scans the sites of one account for as long as an
// account may take. When it cannot get to all of them, the next scan starts
// with the first one left out, so one slow site never hides the others.
func scanAccountForExposure(ctx context.Context, vhosts []vhost, depth int, next *exposureCursor, earlier []string) []alert.Finding {
	var findings []alert.Finding
	var spent time.Duration
	user, leftOut := vhosts[0].user, false
	first := next.start(user, len(vhosts))
	delete(next.At, user)
	for i := range vhosts {
		if ctx.Err() != nil {
			return findings
		}
		at := (first + i) % len(vhosts)
		vh := vhosts[at]
		siteCtx := withUnreadPaths(ctx, vh.docroot)
		if spent < next.accountTime() {
			findings = append(findings, scanVhostForExposure(siteCtx, vh, depth, &spent, next, earlier)...)
			continue
		}
		markCheckIncomplete(siteCtx, "exposed_files")
		if !leftOut {
			next.At[user], leftOut = at, true
		}
	}
	return findings
}

func scanVhostForExposure(ctx context.Context, vh vhost, depth int, spent *time.Duration, next *exposureCursor, earlier []string) []alert.Finding {
	host := probeHost(vh)
	if host == "" {
		// A loopback fallback is not a meaningful reachability check:
		// LiteSpeed rejects loopback-originated requests even when the same
		// vhost serves the file on its configured address. Skip this vhost
		// and preserve its findings from the last complete scan instead.
		markCheckIncomplete(ctx, "exposed_files")
		return nil
	}
	walkStart := time.Now()
	paths, complete := walkExposureCandidates(ctx, vh.docroot, depth, next.accountTime())
	if !complete {
		paths = append(paths, unlistedExposures(ctx, vh.docroot, depth, paths, earlier)...)
	}
	// The listing counts for the sites that follow. A site that takes long to
	// list would otherwise never get to its first file.
	listed := time.Since(walkStart)
	defer func() { *spent += listed }()
	var findings []alert.Finding
	first, leftOut := next.start(vh.docroot, len(paths)), false
	delete(next.At, vh.docroot)
	for i := range paths {
		if ctx.Err() != nil {
			return findings
		}
		at := (first + i) % len(paths)
		path := paths[at]
		class := classifyExposedPath(path)
		if class == classNone && !isZipName(path) {
			continue
		}
		rel := relURLPath(vh.docroot, path)
		if rel == "" {
			continue
		}
		if answered, asked := next.asked[vh.domain+rel]; asked {
			if !answered {
				markUnreadPath(ctx, "exposed_files", path)
			}
			continue
		}
		if *spent >= next.accountTime() {
			markUnreadPath(ctx, "exposed_files", path)
			if !leftOut {
				next.At[vh.docroot], leftOut = at, true
			}
			continue
		}
		start := time.Now()
		finding, exposed, answered := probeExposure(ctx, vh, host, path, rel, demoteSampleSQL(class, rel))
		*spent += time.Since(start)
		if next.asked != nil {
			next.asked[vh.domain+rel] = exposed || answered
		}
		if exposed {
			findings = append(findings, finding)
		} else if !answered {
			// A failed read or request cannot prove that a previous exposure
			// was fixed. Keep it until a later scan gets an answer.
			markUnreadPath(ctx, "exposed_files", path)
		}
	}
	return findings
}

// probeExposure asks the server for one candidate. Without an exposure,
// answered says whether it could read the archive and got every reply it needed.
func probeExposure(ctx context.Context, vh vhost, host, path, rel string, class exposedClass) (finding alert.Finding, exposed, answered bool) {
	if class == classNone {
		// An archive named after the site it holds carries no backup
		// token, so the name tells us nothing. Its entry list does.
		holdsSite, complete := archiveSiteBackupStatus(ctx, path)
		if !holdsSite {
			return finding, false, complete
		}
		class = classBackupArchive
	}
	pr := webProber.probe(ctx, vh.domain, host, rel)
	if !confirmExposure(class, pr) {
		return finding, false, pr.reachable && !pr.partial
	}
	if class == classPHPInfo {
		// Headers cannot distinguish a real dump from a stub whose
		// phpinfo() call is commented out or guarded: both answer 200
		// text/html. Only a body carrying actual phpinfo output is an
		// information disclosure.
		scheme, dumped, complete := confirmPHPInfoBody(ctx, pr.scheme, vh.domain, host, rel)
		if !dumped {
			return finding, false, complete
		}
		pr.scheme = scheme
	}
	return buildExposedFinding(vh, path, rel, class, pr), true, true
}

// JSON replaces invalid filename bytes on restart. The escaped URL keeps
// them intact. Recover only the suffix that round-trips to the stored path.
// Only an exact name can establish absence when the domain map is empty.
func earlierExposurePath(f alert.Finding) (path string, exact bool) {
	if !strings.Contains(f.FilePath, "\ufffd") {
		return f.FilePath, f.FilePath != ""
	}
	u, err := url.Parse(exposureURLFromMessage(f.Message))
	if err != nil || !filepath.IsAbs(u.Path) || filepath.Clean(u.Path) != u.Path {
		return f.FilePath, false
	}
	root, ok := strings.CutSuffix(f.FilePath, string([]rune(u.Path)))
	if !ok {
		return f.FilePath, false
	}
	return root + u.Path, !strings.Contains(root, "\ufffd")
}

// unlistedExposures returns the earlier findings' files that an unfinished
// walk of docroot did not get to. Like the walk it follows no directory link.
func unlistedExposures(ctx context.Context, docroot string, depth int, listed, earlier []string) []string {
	seen := make(map[string]bool, len(listed))
	for _, path := range listed {
		seen[path] = true
	}
	docroot = filepath.Clean(docroot)
	var out []string
	for _, path := range earlier {
		if ctx.Err() != nil {
			break
		}
		rel, inside := strings.CutPrefix(path, docroot+string(filepath.Separator))
		if !inside || seen[path] || filepath.Clean(path) != path || InJailMount(path) {
			continue
		}
		seen[path] = true
		if !exposureWalkIncludes(rel, depth) {
			continue
		}
		info, err := exposureCandidateInfo(docroot, rel)
		if err != nil {
			if !userDirFolderAbsent(err) {
				markUnreadPath(ctx, "exposed_files", path)
			}
			continue
		}
		if !info.IsDir() {
			out = append(out, path)
		}
	}
	// Latest findings are ordered by observation time, which changes
	// after each probe. Keep the file cursor independent of that order.
	slices.Sort(out)
	return out
}

// Repository markers are checked from the containing directory, even at
// the depth limit. Other files must be reachable by the ordinary walk.
func exposureWalkIncludes(rel string, depth int) bool {
	dir, name := filepath.Dir(rel), filepath.Base(rel)
	if slices.Contains(repoMetadataMarkers(filepath.Base(dir)), name) {
		dir = filepath.Dir(dir)
	}
	for ; dir != "."; dir = filepath.Dir(dir) {
		if depth == 0 || walkSkipDirs[filepath.Base(dir)] {
			return false
		}
		depth--
	}
	return true
}

// Like the listing, accept a linked document root and final file, but
// never look up a descendant through an intervening directory link.
func exposureCandidateInfo(root, rel string) (os.FileInfo, error) {
	if _, production := osFS.(realOS); !production {
		for part := range strings.SplitSeq(filepath.Dir(rel), string(filepath.Separator)) {
			if part == "." {
				break
			}
			root = filepath.Join(root, part)
			info, err := osFS.Lstat(root)
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				return nil, unix.ENOTDIR
			}
		}
		return osFS.Lstat(filepath.Join(root, filepath.Base(rel)))
	}
	dir, err := safepath.OpenDir(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	parent, err := dir.Walk(filepath.Dir(rel))
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	return parent.Lstat(filepath.Base(rel))
}

func exposureScanDepth(cfg *config.Config) int {
	depth := config.DefaultExposedFileScanDepth
	if cfg != nil && cfg.Thresholds.ExposedFileScanDepth > 0 {
		depth = cfg.Thresholds.ExposedFileScanDepth
	}
	if depth > config.MaxExposedFileScanDepth {
		return config.MaxExposedFileScanDepth
	}
	return depth
}

// walkExposureCandidates returns files under docroot down to maxDepth directory
// levels, capped at exposureMaxFilesPerRoot and the time limit to bound
// I/O on large trees, and reports whether that was all of them. It marks what
// it could not read. It visits shallower directories first so a large cache
// subtree cannot consume the cap before root-level leaks are considered.
func walkExposureCandidates(ctx context.Context, docroot string, maxDepth int, limit time.Duration) ([]string, bool) {
	return walkExposureCandidatesLimit(ctx, docroot, maxDepth, exposureMaxFilesPerRoot, limit)
}

func walkExposureCandidatesLimit(ctx context.Context, docroot string, maxDepth, maxFiles int, limit time.Duration) ([]string, bool) {
	if maxFiles <= 0 {
		return nil, false
	}
	type pendingDir struct {
		path  string
		depth int
	}
	queue := []pendingDir{{path: docroot}}
	queuedDirs := 1
	var out []string
	complete, capped := true, false
	started := time.Now()
	for len(queue) > 0 && len(out) < maxFiles && time.Since(started) < limit {
		if ctx.Err() != nil {
			return out, false
		}
		dir := queue[0]
		queue = queue[1:]
		entries, err := readScanDir(dir.path)
		if err != nil {
			// Only a proven absent root is a complete negative. A subdirectory
			// that vanished after its listing may have moved, so it stays a gap.
			if dir.depth == 0 && errors.Is(err, fs.ErrNotExist) {
				absent := exposurePathAbsent(ctx, docroot, false)
				if !absent {
					markCheckIncomplete(ctx, "exposed_files")
				}
				return nil, absent
			}
			markUnreadPath(ctx, "exposed_files", dir.path)
			complete = false
			continue
		}
		for _, e := range entries {
			if ctx.Err() != nil {
				return out, false
			}
			if len(out) >= maxFiles {
				capped = true
				break
			}
			if e.IsDir() {
				// A checked-out repository is never descended (thousands of
				// objects), but its marker file is a candidate in its own
				// right: a web-served .git/ or .svn/ hands out the site's
				// source and, routinely, its credentials.
				for _, marker := range repoMetadataMarkers(e.Name()) {
					markerPath := filepath.Join(dir.path, e.Name(), marker)
					info, statErr := osFS.Stat(markerPath)
					if statErr == nil && info.Mode().IsRegular() {
						out = append(out, markerPath)
					} else if statErr != nil && !userDirFolderAbsent(statErr) {
						markUnreadPath(ctx, "exposed_files", markerPath)
						complete = false
					}
				}
				if dir.depth < maxDepth && !walkSkipDirs[e.Name()] {
					if queuedDirs >= exposureMaxDirsPerRoot {
						capped = true
						continue
					}
					queue = append(queue, pendingDir{
						path:  filepath.Join(dir.path, e.Name()),
						depth: dir.depth + 1,
					})
					queuedDirs++
				}
				continue
			}
			out = append(out, filepath.Join(dir.path, e.Name()))
		}
	}
	if capped || len(queue) > 0 {
		markSiteCapped(ctx, "exposed_files", docroot)
		complete = false
	}
	return out, complete
}

// ENOENT through a symlink is not proof of absence: process-relative links can
// resolve differently for the web server. Walk from / with pinned directories
// and no-follow opens so a swapped ancestor cannot redirect the absence check.
// Readable symlinked roots still take the normal exposure walk above.
func exposurePathAbsent(ctx context.Context, path string, file bool) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return false
	}
	dir, err := osFS.Open(string(filepath.Separator))
	if err != nil {
		return false
	}
	defer func() { _ = dir.Close() }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		if ctx.Err() != nil {
			return false
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(int(dir.Fd()), part, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return errors.Is(err, fs.ErrNotExist) && ctx.Err() == nil
		}
		kind := stat.Mode & unix.S_IFMT
		if i == len(parts)-1 {
			return file && kind == unix.S_IFDIR && ctx.Err() == nil
		}
		if kind != unix.S_IFDIR {
			return file && kind != unix.S_IFLNK && ctx.Err() == nil
		}
		fd, err := unix.Openat(int(dir.Fd()), part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			return errors.Is(err, fs.ErrNotExist) && ctx.Err() == nil
		}
		_ = dir.Close()
		// #nosec G115 -- Openat returned a non-negative descriptor because err is nil.
		dir = os.NewFile(uintptr(fd), part)
	}
	return false
}

func relURLPath(docroot, path string) string {
	r, err := filepath.Rel(docroot, path)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return ""
	}
	return "/" + filepath.ToSlash(r)
}

func buildExposedFinding(vh vhost, path, rel string, class exposedClass, pr probeResult) alert.Finding {
	size := int64(-1)
	if fi, err := osFS.Stat(path); err == nil {
		size = fi.Size()
	}
	scheme := pr.scheme
	if scheme == "" {
		scheme = "https"
	}
	exposureURL := (&url.URL{Scheme: scheme, Host: vh.domain, Path: rel}).String()
	return alert.Finding{
		Severity: class.severity(),
		Check:    class.findingName(),
		Message:  fmt.Sprintf("Web-exposed %s reachable at %s", exposureLabel(class), exposureURL),
		Details: fmt.Sprintf("File: %s (%d bytes), served as %q. Remove it from the web root or deny HTTP access.",
			path, size, pr.contentType),
		FilePath:  path,
		Domain:    vh.domain,
		TenantID:  vh.user,
		Timestamp: time.Now(),
	}
}

func exposureLabel(class exposedClass) string {
	switch class {
	case classRepoMetadata:
		return "version-control repository (source and history)"
	case classConfigLeak:
		return "configuration/credentials file"
	case classDBDump:
		return "database dump"
	case classBackupArchive:
		return "site backup archive"
	case classSourceBackup:
		return "source-code backup"
	case classPHPInfo:
		return "phpinfo diagnostic"
	case classSampleSQL:
		return "framework/sample SQL file"
	default:
		return "sensitive file"
	}
}

// ---------------------------------------------------------------------------
// Reachability probe seam
// ---------------------------------------------------------------------------

// webProbe abstracts a headers-only reachability check against the local web
// server. Tests inject a fake; production pins the connection to the vhost's
// serving IP while using its domain as SNI/Host, and reads only the status line
// and Content-Type.
type webProbe interface {
	probe(ctx context.Context, domain, host, urlPath string) probeResult
	probeComplete(ctx context.Context, domain, host, urlPath string) probeResult
}

var webProber webProbe = realWebProbe{}

// SetWebProbe replaces the reachability prober. Test-only seam.
func SetWebProbe(p webProbe) { webProber = p }

type realWebProbe struct{}

func (realWebProbe) probe(ctx context.Context, domain, host, urlPath string) probeResult {
	return probeLocalSchemes(ctx, domain, host, urlPath, true, doLocalProbe)
}

// probeComplete always attempts both origin protocols. Detection may stop once
// one protocol proves a raw exposure, but verification needs every protocol to
// answer before a negative result can safely clear an earlier finding.
func (realWebProbe) probeComplete(ctx context.Context, domain, host, urlPath string) probeResult {
	return probeLocalSchemes(ctx, domain, host, urlPath, false, doLocalProbe)
}

type localProbeFunc func(context.Context, string, string, string, string) (probeResult, bool)

func probeLocalSchemes(
	ctx context.Context,
	domain, host, urlPath string,
	stopOnRawExposure bool,
	probeOne localProbeFunc,
) probeResult {
	results := make([]probeResult, 0, 2)
	partial := false
	for _, scheme := range []string{"https", "http"} {
		if pr, ok := probeOne(ctx, scheme, domain, host, urlPath); ok {
			results = append(results, pr)
			// A successful non-HTML response is sufficient for every raw
			// leak class; avoid an unnecessary second request.
			if stopOnRawExposure && successfulProbe(pr) && !isHTMLContentType(pr.contentType) {
				return pr
			}
		} else {
			partial = true
		}
	}
	pr := bestProbeResult(results)
	pr.partial = partial
	return pr
}

func successfulProbe(pr probeResult) bool {
	return pr.status == http.StatusOK || pr.status == http.StatusPartialContent
}

// bestProbeResult prefers a successful response over an HTTP error and a raw
// response over HTML. This lets an HTTP-only exposure win when HTTPS redirects,
// blocks the path, or executes a different handler.
func bestProbeResult(results []probeResult) probeResult {
	var firstReachable probeResult
	var firstSuccess probeResult
	for _, pr := range results {
		if !pr.reachable {
			continue
		}
		if !firstReachable.reachable {
			firstReachable = pr
		}
		if !successfulProbe(pr) {
			continue
		}
		if !isHTMLContentType(pr.contentType) {
			return pr
		}
		if !firstSuccess.reachable {
			firstSuccess = pr
		}
	}
	if firstSuccess.reachable {
		return firstSuccess
	}
	return firstReachable
}

// doLocalProbe issues one HEAD (falling back to a ranged GET when HEAD is
// disallowed) to the vhost's own serving IP, presenting domain as the vhost. It
// never reads the response body. The dial is pinned to the host's configured
// serving address (never DNS-resolved) so the request reaches this origin, not
// a CDN, and stays on-box. Loopback is not used: LiteSpeed answers 403 to
// loopback-originated requests even for files it serves on the public IP.
func doLocalProbe(ctx context.Context, scheme, domain, host, urlPath string) (probeResult, bool) {
	host = normalizeServingIP(host)
	if host == "" {
		return probeResult{}, false
	}
	probeCtx, cancel := context.WithTimeout(ctx, exposureProbeTotalTimeout)
	defer cancel()
	client, closeIdle := exposureProbeHTTPClient(domain, host)
	defer closeIdle()
	return doLocalProbeWithClient(probeCtx, client, scheme, domain, urlPath)
}

func doLocalProbeWithClient(ctx context.Context, client *http.Client, scheme, domain, urlPath string) (probeResult, bool) {
	u := url.URL{Scheme: scheme, Host: domain, Path: urlPath}

	resp, err := doProbeRequest(ctx, client, http.MethodHead, u.String(), "")
	if err != nil {
		return probeResult{}, false
	}
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		_ = resp.Body.Close()
		resp, err = doProbeRequest(ctx, client, http.MethodGet, u.String(), "bytes=0-0")
		if err != nil {
			return probeResult{}, false
		}
	}
	pr := probeResult{scheme: scheme, status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"), reachable: true}
	_ = resp.Body.Close()
	return pr, true
}

// exposureProbeHTTPClient builds the pinned-dial client shared by the
// headers-only probe and the phpinfo body confirmation: connections dial the
// vhost's configured serving address (never DNS), SNI/Host carry the domain,
// and redirects are never followed. The returned func releases idle
// connections; a fresh transport per probe is needed because SNI
// (ServerName) is per-domain.
func exposureProbeHTTPClient(domain, host string) (*http.Client, func()) {
	transport := &http.Transport{
		MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			d := &net.Dialer{Timeout: exposureProbeConnTimeout}
			return d.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
		// #nosec G402 -- reachability probe to this host's own serving IP (never
		// an external endpoint); no trust decision rides on the certificate, and
		// SNI must match the requested domain to select the right vhost.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: domain},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   exposureProbeTotalTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, transport.CloseIdleConnections
}

// phpinfoBodyReadMax bounds how much of the phpinfo.php response body the
// confirmation stage reads. Real dumps put "PHP Version" in the first couple
// of KB; 64 KiB leaves generous room for custom headers while keeping the
// probe cheap.
const phpinfoBodyReadMax = 64 << 10

// phpinfoMinBodyBytes is the minimum confirmed-dump size. Even a minimal PHP
// build renders tens of KB of phpinfo output; the observed false-positive
// stubs answer with empty or sub-100-byte bodies.
const phpinfoMinBodyBytes = 4096

// phpinfoBodyFetcher retrieves up to phpinfoBodyReadMax bytes of the response
// body for a phpinfo candidate. The bool reports whether the result can clear
// an earlier finding: non-success HTTP statuses are complete negatives, while
// transport, body-read, and inconclusive partial-response failures are not.
// This separate seam keeps every other exposure class on its headers-only
// contract.
type phpinfoBodyFetcher func(ctx context.Context, scheme, domain, host, urlPath string) ([]byte, bool)

var fetchPHPInfoBody phpinfoBodyFetcher = realFetchPHPInfoBody

func realFetchPHPInfoBody(ctx context.Context, scheme, domain, host, urlPath string) ([]byte, bool) {
	host = normalizeServingIP(host)
	if host == "" {
		return nil, false
	}
	fetchCtx, cancel := context.WithTimeout(ctx, exposureProbeTotalTimeout)
	defer cancel()
	client, closeIdle := exposureProbeHTTPClient(domain, host)
	defer closeIdle()
	u := url.URL{Scheme: scheme, Host: domain, Path: urlPath}
	return fetchPHPInfoBodyWithClient(fetchCtx, client, u.String())
}

func fetchPHPInfoBodyWithClient(ctx context.Context, client *http.Client, u string) ([]byte, bool) {
	resp, err := doProbeRequest(ctx, client, http.MethodGet, u, "")
	if err != nil {
		return nil, false
	}
	defer func() { _ = resp.Body.Close() }()
	partial := resp.StatusCode == http.StatusPartialContent
	if resp.StatusCode != http.StatusOK && !partial {
		return nil, true
	}
	reader := io.Reader(resp.Body)
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "":
	case "gzip":
		compressed, gzErr := gzip.NewReader(resp.Body)
		if gzErr != nil {
			return nil, false
		}
		defer func() { _ = compressed.Close() }()
		reader = compressed
	default:
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(reader, phpinfoBodyReadMax))
	if err != nil {
		return nil, false
	}
	if partial && !isRealPHPInfoBody(body) {
		return nil, false
	}
	return body, true
}

// confirmPHPInfoBody checks both origin protocols because HEAD and GET can be
// routed differently, and HTTPS and HTTP can execute different handlers. A
// dump observed on either protocol is conclusive; if neither exposes a dump,
// every GET must complete before an earlier finding can be cleared.
func confirmPHPInfoBody(ctx context.Context, preferredScheme, domain, host, urlPath string) (string, bool, bool) {
	schemes := []string{"https", "http"}
	if preferredScheme == "http" {
		schemes[0], schemes[1] = schemes[1], schemes[0]
	}
	complete := true
	for _, scheme := range schemes {
		body, ok := fetchPHPInfoBody(ctx, scheme, domain, host, urlPath)
		if !ok {
			complete = false
			continue
		}
		if isRealPHPInfoBody(body) {
			return scheme, true, true
		}
	}
	return "", false, complete
}

// isRealPHPInfoBody reports whether a response body is genuine phpinfo()
// output: the version banner every phpinfo variant emits (HTML "PHP Version
// x.y" heading or CLI "PHP Version => x.y") plus a dump-sized body. UTF-16
// variants cover output handlers that transcode the otherwise ASCII banner.
func isRealPHPInfoBody(body []byte) bool {
	if len(body) < phpinfoMinBodyBytes {
		return false
	}
	marker := []byte("PHP Version")
	if bytes.Contains(body, marker) {
		return true
	}
	le := make([]byte, len(marker)*2)
	be := make([]byte, len(marker)*2)
	for i, b := range marker {
		le[i*2] = b
		be[i*2+1] = b
	}
	return bytes.Contains(body, le) || bytes.Contains(body, be)
}

func doProbeRequest(ctx context.Context, client *http.Client, method, u, rangeHdr string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}
	req.Header.Set("User-Agent", "csm-exposure-probe")
	return client.Do(req)
}

// exposedClass labels a docroot file by the kind of exposure it represents
// when the web server serves it as a raw download. The zero value classNone
// means "not a sensitive file" and is never emitted.
type exposedClass int

const (
	classNone exposedClass = iota
	// classRepoMetadata is a web-served version-control directory (.git,
	// .svn): the site's source, its history and, routinely, credentials.
	classRepoMetadata
	classConfigLeak
	classDBDump
	classBackupArchive
	classSourceBackup
	classPHPInfo
	// classSampleSQL is a plain SQL file with a sample-specific name under a
	// framework/vendor/downloaded-project directory. It is still served, but is
	// a Warning rather than a Critical database dump.
	classSampleSQL
)

// severity maps a class to its finding severity. Credential- and
// database-bearing exposures are Critical; a leaked source backup is High;
// a phpinfo dump is Warning (information disclosure only).
func (c exposedClass) severity() alert.Severity {
	switch c {
	case classConfigLeak, classDBDump, classBackupArchive, classRepoMetadata:
		return alert.Critical
	case classSourceBackup:
		return alert.High
	default:
		return alert.Warning
	}
}

// findingName is the stable registry key / audit-log check name per class.
func (c exposedClass) findingName() string {
	switch c {
	case classRepoMetadata:
		return "web_exposed_repo_metadata"
	case classConfigLeak:
		return "web_exposed_config_leak"
	case classDBDump:
		return "web_exposed_db_dump"
	case classBackupArchive:
		return "web_exposed_backup_archive"
	case classSourceBackup:
		return "web_exposed_source_backup"
	case classPHPInfo:
		return "web_exposed_phpinfo"
	case classSampleSQL:
		return "web_exposed_sample_sql"
	default:
		return ""
	}
}

// vhost is one cPanel virtual host: the domain the web server answers for and
// the docroot it serves. Parsed from /etc/userdatadomains, which -- unlike the
// /home/*/public_html glob -- covers addon and subdomain docroots too.
type vhost struct {
	wildcard bool
	// IDNA needs the original spelling, before case folding for probes.
	rawDomain  string
	domain     string
	user       string
	typ        string
	mainDomain string
	docroot    string
	// ip is the vhost's serving address (from the ip:443/ip:80 columns). The
	// reachability probe dials this rather than 127.0.0.1: LiteSpeed returns
	// 403 to loopback-originated requests even for files it serves (HTTP 200)
	// to a real request on the public IP, so a loopback probe confirms nothing.
	ip string
	// phpVersion is the vhost's MultiPHP selection ("ea-php83", "alt-php81")
	// from the PHP-version column, empty when the row omits it. Callers that run
	// code against a docroot need this: the system default interpreter is not
	// necessarily the one the site is pinned to.
	phpVersion string
	// phpInherit marks a well-formed row whose vhost has no MultiPHP selection
	// of its own ("inherit" or an empty column).
	phpInherit bool
}

// parseUserdataDomains parses the /etc/userdatadomains map. Each line is
// "<domain>: <user>==<reseller>==<type>==<maindomain>==<docroot>==...".
// Wildcard, comment, and short/malformed lines are skipped.
func parseUserdataDomains(content string) []vhost {
	vhosts, _ := parseUserdataDomainsChecked(content)
	return vhosts
}

func parseUserdataDomainsChecked(content string) ([]vhost, bool) {
	return scanVhosts(content, true)
}

// parseUserdataDomainRootsChecked validates the fields needed by filesystem
// scanners. Unlike exposure probing, a local docroot walk does not need a
// serving IP, so a row without one is still complete for this use.
func parseUserdataDomainRootsChecked(content string) ([]vhost, bool) {
	return scanVhosts(content, false)
}

func scanVhosts(content string, requireServingIP bool) ([]vhost, bool) {
	vhosts, complete := parseUserdataDomainsForUse(content, requireServingIP)
	return slices.DeleteFunc(vhosts, func(v vhost) bool { return InJailMount(v.docroot) }), complete
}

func parseUserdataDomainsForUse(content string, requireServingIP bool) ([]vhost, bool) {
	var out []vhost
	complete := true
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "*:") || strings.HasPrefix(line, "*.") {
			continue
		}
		colon := strings.Index(line, ": ")
		if colon <= 0 {
			complete = false
			continue
		}
		domain := strings.ToLower(strings.TrimSpace(line[:colon]))
		fields := strings.Split(line[colon+2:], "==")
		if !validProbeDomain(domain) || len(fields) < 5 {
			complete = false
			continue
		}
		docroot := filepath.Clean(strings.TrimSpace(fields[4]))
		user := strings.TrimSpace(fields[0])
		if !filepath.IsAbs(docroot) || docroot == string(filepath.Separator) ||
			!validAccountName.MatchString(user) {
			complete = false
			continue
		}
		servingIP := parseServingIP(fields)
		if requireServingIP && servingIP == "" {
			// Without a literal serving address the vhost cannot be probed
			// reliably. Keep the row so callers can preserve partial-scan state,
			// but do not treat this map as a complete scan input.
			complete = false
		}
		out = append(out, vhost{
			rawDomain:  rawPanelDomain(rawLine),
			domain:     domain,
			user:       user,
			typ:        strings.TrimSpace(fields[2]),
			mainDomain: strings.ToLower(strings.TrimSpace(fields[3])),
			docroot:    docroot,
			ip:         servingIP,
			phpVersion: parseVhostPHPVersion(fields),
			phpInherit: vhostPHPInherits(fields),
		})
	}
	return out, complete
}

// Only trim field padding. Unicode spaces and whitespace inside a wildcard
// must reach the same host validation as the rest of the name.
func rawPanelDomain(line string) string {
	domain, _, _ := strings.Cut(line, ": ")
	return strings.Trim(domain, " \t")
}

// parseServingIP extracts the vhost's serving address from the ip:443 column
// (preferred) or the ip:80 column. Only literal unicast IP addresses are
// accepted so a malformed map can never turn the pinned origin probe into a
// DNS lookup or a connection to a non-serving address.
func parseServingIP(fields []string) string {
	bindings := []struct {
		field int
		port  string
	}{
		{field: 6, port: "443"},
		{field: 5, port: "80"},
	}
	for _, binding := range bindings {
		if binding.field >= len(fields) {
			continue
		}
		hp := strings.TrimSpace(fields[binding.field])
		if hp == "" {
			continue
		}
		if host, port, err := net.SplitHostPort(hp); err == nil {
			if port == binding.port {
				if ip := normalizeServingIP(host); ip != "" {
					return ip
				}
			}
			continue
		}
		// cPanel may render IPv6 bindings without brackets. SplitHostPort
		// rejects those, so split at the last colon and validate both parts.
		if idx := strings.LastIndexByte(hp, ':'); idx > 0 {
			if strings.TrimSpace(hp[idx+1:]) == binding.port {
				if ip := normalizeServingIP(hp[:idx]); ip != "" {
					return ip
				}
			}
		}
	}
	return ""
}

// normalizeServingIP returns a canonical literal unicast address. In
// particular, it rejects hostnames, unspecified/listener addresses, loopback,
// multicast, and link-local addresses, none of which identify the vhost's
// externally serving origin.
func normalizeServingIP(host string) string {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil || !ip.IsGlobalUnicast() {
		return ""
	}
	return ip.String()
}

// probeHost is the literal serving address the reachability probe dials. An
// empty result means the vhost must be skipped and the scan marked incomplete;
// loopback is deliberately not a fallback because it produces false 403s on
// LiteSpeed.
func probeHost(vh vhost) string {
	return normalizeServingIP(vh.ip)
}

// validProbeDomain rejects URL authority syntax. Without this guard a corrupt
// map entry containing a port could make the privileged daemon probe an
// arbitrary service on the serving IP instead of the vhost's port 80/443.
func validProbeDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, ":/\\?#@[]%") {
		return false
	}
	for _, r := range domain {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// probeResult is the local reachability check outcome for one candidate file.
// It carries the requested scheme and only headers-level response facts
// (status, Content-Type); the body is never read, so a leaked file's secret
// contents never enter CSM.
type probeResult struct {
	scheme      string
	status      int
	contentType string
	reachable   bool
	// partial is true when one protocol could not be reached. Unless the other
	// protocol confirms an exposure, that uncertainty must prevent purging a
	// finding observed during an earlier complete scan.
	partial bool
}

// confirmExposure reports whether a classified candidate is a confirmed,
// downloadable exposure. It fails closed: anything the server blocks
// (403/404), redirects (3xx), or that comes back as executed HTML on a
// non-executing class is not a finding.
func confirmExposure(class exposedClass, pr probeResult) bool {
	if !pr.reachable {
		return false
	}
	if pr.status != 200 && pr.status != 206 {
		return false
	}
	if class == classPHPInfo {
		return true
	}
	// Non-executing sensitive files: a raw (non-HTML) body means the server
	// served the file itself. An HTML body means it executed or returned an
	// error/challenge page -- not a confirmed source leak.
	return !isHTMLContentType(pr.contentType)
}

func isHTMLContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	return strings.HasPrefix(ct, "text/html") || strings.HasPrefix(ct, "application/xhtml")
}

// phpExecExts are the extensions a cPanel PHP handler executes rather than
// serving as text. A backup whose FINAL extension is one of these is run by
// the interpreter, emits no source, and is therefore not a leak.
var phpExecExts = map[string]bool{
	"php": true, "php3": true, "php4": true, "php5": true, "php7": true,
	"php8": true, "phtml": true, "pht": true, "phar": true,
}

// backupSuffixSet are terminal dot-segments that mark a renamed backup a web
// server serves as text (not executed). "bak-<timestamp>" style segments are
// matched by prefix in isBackupSuffix.
var backupSuffixSet = map[string]bool{
	"old": true, "bak": true, "save": true, "orig": true, "broken": true,
	"swp": true, "swo": true, "tmp": true, "copy": true, "backup": true,
}

// dbDumpSuffixes are raw database-dump endings. Each may optionally be wrapped
// in one of dbDumpArchiveSuffixes.
var dbDumpSuffixes = []string{
	".sql", ".dump", ".mysql",
}

var dbDumpArchiveSuffixes = []string{
	"", ".gz", ".zip", ".bz2", ".xz", ".zst", ".7z", ".rar",
	".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz",
}

// archiveExts are archive endings that, combined with a backup token, denote a
// full-site backup a visitor could download whole.
var archiveExts = []string{
	".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tar.xz", ".tar.zst", ".tar",
	".zip", ".rar", ".7z", ".gz", ".bz2", ".xz", ".zst",
}

// backupTokens are name fragments that mark an archive as a site/db backup
// rather than a legitimately-offered download. Kept strong to avoid flagging
// ordinary user zips.
var backupTokens = []string{
	"public_html", "wp-content",
}

// These generic words are backup signals only as complete filename tokens;
// substring matching would turn names such as dumpster.zip or immigration.zip
// into Critical false positives.
var delimitedBackupTokens = []string{
	"backup", "dump", "full",
}

// sampleSQLDirMarkers are directory-name segments that provide supporting
// context for a sample-specific SQL file name. Directory context alone is not
// enough to demote a dump because these paths are customer-controlled.
var sampleSQLDirMarkers = map[string]bool{
	"example": true, "examples": true,
	"sample": true, "samples": true,
	"demo": true, "demos": true,
	"doc": true, "docs": true,
	"fixture": true, "fixtures": true, "testdata": true,
	"vendor": true, "node_modules": true, "bower_components": true,
}

var sampleSQLNameTokens = map[string]bool{
	"demo": true, "example": true, "fixture": true, "install": true,
	"migration": true, "sample": true, "schema": true, "seed": true,
	"setup": true, "structure": true, "update": true, "upgrade": true,
}

// isSampleSQLPath reports whether rel (a leading-slash URL path) names a plain
// SQL file with a sample/schema-specific name under framework scaffolding.
// Both the file name and directory context must support that classification.
// Archived, renamed, and customer-named dumps remain Critical even under a
// generic docs/vendor path.
func isSampleSQLPath(rel string) bool {
	segs := strings.Split(rel, "/")
	if len(segs) < 2 {
		return false
	}
	name := strings.ToLower(segs[len(segs)-1])
	if !strings.HasSuffix(name, ".sql") {
		return false
	}
	stem := strings.TrimSuffix(name, ".sql")
	sampleName := false
	for _, token := range strings.FieldsFunc(stem, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	}) {
		if sampleSQLNameTokens[token] {
			sampleName = true
			break
		}
	}

	archiveProject := false
	for _, seg := range segs[:len(segs)-1] { // dir segments only, skip file name
		s := strings.ToLower(seg)
		if s == "" {
			continue
		}
		if sampleName && sampleSQLDirMarkers[s] {
			return true
		}
		// Directories unpacked from a GitHub archive keep a "-master"/"-main"
		// suffix, a strong signal the tree is a downloaded sample project.
		if (strings.HasSuffix(s, "-master") && len(s) > len("-master")) ||
			(strings.HasSuffix(s, "-main") && len(s) > len("-main")) {
			archiveProject = true
		}
	}
	return archiveProject && (sampleName || stem == "database")
}

// demoteSampleSQL lowers a database-dump candidate to classSampleSQL when its
// path has specific sample-file and framework-scaffolding signals. Only
// classDBDump is eligible; credential, archive, and source classes are never
// demoted.
func demoteSampleSQL(class exposedClass, rel string) exposedClass {
	if class == classDBDump && isSampleSQLPath(rel) {
		return classSampleSQL
	}
	return class
}

// classifyExposedFile classifies a base file name. It is deliberately
// conservative: the benign long tail (samples, examples, live scripts, and
// backups that still execute) returns classNone so the detector does not
// drown operators in false positives.
func classifyExposedFile(name string) exposedClass {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return classNone
	}

	// Diagnostic by its unambiguous conventional name. A generic info.php can
	// be any application endpoint, and headers alone cannot prove it calls
	// phpinfo(), so classifying that name would create false positives.
	if lower == "phpinfo.php" {
		return classPHPInfo
	}

	// Benign long tail excluded before any leak matching.
	if isBenignExposedName(lower) {
		return classNone
	}

	// Live scripts are executed by the PHP handler rather than served as
	// source. Keep the phpinfo diagnostic exceptions above, but reject every
	// other candidate whose final extension still executes -- including names
	// such as .env.php that would otherwise match the dotenv family.
	if hasPHPExecExtension(lower) {
		return classNone
	}

	// Dotenv family (secrets), including editor backups such as .env~.
	if isDotenvName(lower) || isRenamedWPConfig(lower) {
		return classConfigLeak
	}

	if hasDBDumpSuffix(lower) {
		return classDBDump
	}

	if isBackupArchive(lower) {
		return classBackupArchive
	}

	// A sensitive file can itself have been renamed with one or more backup
	// suffixes (for example wp-config.php.bak.old).
	if stripped, ok := stripBackupSuffixes(lower); ok {
		switch {
		case isDotenvName(stripped):
			return classConfigLeak
		case hasDBDumpSuffix(stripped):
			return classDBDump
		case isBackupArchive(stripped):
			return classBackupArchive
		case looksLikePHPSource(stripped):
			if looksLikeConfig(stripped) {
				return classConfigLeak
			}
			return classSourceBackup
		}
	}

	return classNone
}

// isRenamedWPConfig matches wp-config.php saved under a name that a web server
// sends as text, such as wp-config.txt or wp-config.php_bak. Every part behind
// the base name must be a PHP, text or backup ending.
func isRenamedWPConfig(lower string) bool {
	rest, ok := strings.CutPrefix(lower, "wp-config")
	if !ok {
		return false
	}
	parts := strings.FieldsFunc(rest, func(r rune) bool { return r == '.' || r == '_' || r == '-' })
	if len(parts) == 0 || isASCIIAlphaNumeric(rest[0]) {
		return false
	}
	for _, part := range parts {
		if part != "txt" && !phpExecExts[part] && !isBackupSuffix(part) {
			return false
		}
	}
	return true
}

func isDotenvName(lower string) bool {
	return lower == ".env" || strings.HasPrefix(lower, ".env.")
}

// isBenignExposedName matches shipped samples and templates that carry no
// secret and must never be flagged.
func isBenignExposedName(lower string) bool {
	if lower == "wp-config-sample.php" {
		return true
	}
	if stripped, ok := stripBackupSuffixes(lower); ok && stripped == "wp-config-sample.php" {
		return true
	}
	for _, template := range []string{".env.example", ".env.sample", ".env.dist", ".env.default"} {
		if lower == template || strings.HasPrefix(lower, template+".") || strings.HasPrefix(lower, template+"~") {
			return true
		}
	}
	return strings.HasSuffix(lower, ".dist") || strings.HasSuffix(lower, ".default")
}

func hasDBDumpSuffix(lower string) bool {
	for _, base := range dbDumpSuffixes {
		for _, archive := range dbDumpArchiveSuffixes {
			if strings.HasSuffix(lower, base+archive) {
				return true
			}
		}
	}
	return false
}

func isBackupArchive(lower string) bool {
	if strings.HasSuffix(lower, ".wpress") {
		return true
	}
	hasArchiveExt := false
	for _, e := range archiveExts {
		if strings.HasSuffix(lower, e) {
			hasArchiveExt = true
			break
		}
	}
	if !hasArchiveExt {
		return false
	}
	for _, tok := range backupTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	for _, tok := range delimitedBackupTokens {
		if hasDelimitedFilenameToken(lower, tok) {
			return true
		}
	}
	return false
}

func hasDelimitedFilenameToken(name, token string) bool {
	for start := 0; start <= len(name)-len(token); {
		i := strings.Index(name[start:], token)
		if i < 0 {
			return false
		}
		i += start
		beforeOK := i == 0 || !isASCIIAlphaNumeric(name[i-1])
		after := i + len(token)
		afterOK := after == len(name) || !isASCIIAlphaNumeric(name[after])
		if beforeOK && afterOK {
			return true
		}
		start = i + 1
	}
	return false
}

func isASCIIAlphaNumeric(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}

// stripBackupSuffix removes a single trailing backup marker (a "~" or a
// terminal dot-segment such as ".old" / ".bak-20260515") and reports whether
// one was found.
func stripBackupSuffix(lower string) (string, bool) {
	if strings.HasSuffix(lower, "~") {
		return strings.TrimSuffix(lower, "~"), true
	}
	idx := strings.LastIndexByte(lower, '.')
	if idx <= 0 {
		return lower, false
	}
	seg := lower[idx+1:]
	if isBackupSuffix(seg) {
		return lower[:idx], true
	}
	return lower, false
}

func stripBackupSuffixes(lower string) (string, bool) {
	stripped := lower
	found := false
	for {
		next, ok := stripBackupSuffix(stripped)
		if !ok {
			return stripped, found
		}
		stripped = next
		found = true
	}
}

func isBackupSuffix(seg string) bool {
	if backupSuffixSet[seg] || isASCIIDigits(seg) {
		return true
	}
	// "bak-20260515-124446", "bak_1", "save1" style timestamped variants.
	for _, p := range []string{"bak-", "bak_", "old-", "old_", "save-", "save_", "backup-", "backup_", "orig-", "orig_"} {
		if strings.HasPrefix(seg, p) {
			return true
		}
	}
	for _, p := range []string{"bak", "old", "save", "backup", "orig"} {
		if strings.HasPrefix(seg, p) && isASCIIDigits(strings.TrimPrefix(seg, p)) {
			return true
		}
	}
	return false
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// looksLikePHPSource reports whether the name (with its backup suffix already
// removed) is a PHP source file the server would serve as text.
func looksLikePHPSource(stripped string) bool {
	return hasPHPExecExtension(stripped)
}

func hasPHPExecExtension(name string) bool {
	idx := strings.LastIndexByte(name, '.')
	if idx < 0 {
		return false
	}
	ext := name[idx+1:]
	return phpExecExts[ext]
}

// looksLikeConfig reports whether a source backup carries configuration /
// credentials, warranting Critical instead of High.
func looksLikeConfig(stripped string) bool {
	for _, tok := range []string{"config", "wp-config", "settings", "database", "db-config", "credentials", "secret"} {
		if strings.Contains(stripped, tok) {
			return true
		}
	}
	return false
}
