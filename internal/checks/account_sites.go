package checks

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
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

// A site can contain links to other accounts. Read regular files through
// their pinned parent, including files used by the phishing check.
func openAccountContent(ctx context.Context, path string) (*os.File, error) {
	if accountSitesFrom(ctx) == nil {
		return openTenantRegularFile(path)
	}
	dir, err := openTenantDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	file, err := dir.open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if err == nil {
			err = errNonRegularFile
		}
		return nil, err
	}
	return file, nil
}

// readAccountDir lists a directory like osFS.ReadDir. In a site it follows no
// link: one can take the place of a directory after the listing that named it.
func readAccountDir(ctx context.Context, path string) ([]os.DirEntry, error) {
	if _, production := osFS.(realOS); !production || accountSitesFrom(ctx) == nil {
		return osFS.ReadDir(path)
	}
	dir, err := openTenantDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir(-1)
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for i, entry := range entries {
		entries[i] = accountDirEntry{entry, filepath.Join(path, entry.Name())}
	}
	return entries, err
}

// The entries of a pinned directory do not know its path.
type accountDirEntry struct {
	os.DirEntry
	path string
}

func (e accountDirEntry) Info() (os.FileInfo, error) { return osFS.Lstat(e.path) }

// A partial digest cannot authorize a move. Use the same byte budget as
// the account scan, including a larger limit chosen by the operator.
func scanIdentityLimit(ctx context.Context) int64 {
	opts, ok := ScanOptionsFromContext(ctx)
	if !ok || opts.HomesOnly || ctx.Value(siteRootsRunKey{}) == nil {
		return 0
	}
	if opts.MaxFileBytes > 0 {
		return opts.MaxFileBytes
	}
	return contentFingerprintMaxBytes
}

// Name-based checks have no content snapshot of their own.
func accountFileIdentity(ctx context.Context, path string, info os.FileInfo) string {
	limit := scanIdentityLimit(ctx)
	if limit == 0 || info == nil || !info.Mode().IsRegular() || info.Size() > limit {
		return ""
	}
	f, err := openAccountContent(ctx, path)
	if err != nil {
		siteReadGapsFrom(ctx).addError(path, err)
		return ""
	}
	defer func() { _ = f.Close() }()
	identity := scanFileIdentity(f, info)
	if identity == "" {
		siteReadGapsFrom(ctx).add(path)
	}
	return identity
}

// Content checks already have the digest of the bytes they inspected.
// Reopening the name could bind the finding to a later edit.
func accountContentIdentity(ctx context.Context, info os.FileInfo, digest string) string {
	limit := scanIdentityLimit(ctx)
	if limit == 0 || info == nil || info.Size() > limit || digest == "" {
		return ""
	}
	return contentIdentity(info, digest)
}

// contentIdentity names a file and its whole content, without times. It is
// empty when either is unknown.
func contentIdentity(info os.FileInfo, digest string) string {
	prefix := scanIdentityPrefix(info)
	if prefix == "" || digest == "" {
		return ""
	}
	return prefix + digest
}

func scanIdentityPrefix(info os.FileInfo) string {
	id, ok := selfWriteIdentityFromFileInfo(info)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d:", id.Device, id.Inode, info.Size())
}

// expected bounds the read even if the file grows. A change of times
// alone between detection and quarantine is not a change of content.
func scanFileIdentity(f *os.File, expected os.FileInfo) string {
	identity, _ := readFileIdentity(f, expected, nil)
	return identity
}

// readFileIdentity completes the detector's prefix from the same open file.
// Callers that act on the file distinguish a changed source from an I/O error.
func readFileIdentity(f *os.File, expected os.FileInfo, prefix []byte) (string, error) {
	offset := int64(len(prefix))
	remaining := expected.Size() - offset
	h := sha256.New()
	_, _ = h.Write(prefix)
	n, err := io.Copy(h, io.NewSectionReader(f, offset, remaining))
	if err != nil {
		return "", err
	}
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if n != remaining || !sameFileAndSize(expected, info) {
		return "", refuseFileResponse(fmt.Errorf("%s", changedSinceScan))
	}
	return contentIdentity(info, fmt.Sprintf("%x", h.Sum(nil))), nil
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
// discovered directory, and remembers a site that changed. inHome marks a
// document root right below the home: the home walk reads the same directory to
// the same depth.
func eachAccountSite(ctx context.Context, walk func(path string, inHome bool)) {
	s := accountSitesFrom(ctx)
	if s == nil {
		return
	}
	for _, rec := range s.own {
		if ctx.Err() != nil {
			return
		}
		base := filepath.Base(rec.Path)
		inHome := filepath.Dir(rec.Path) == s.home && accountContentDir(base)
		if s.unchanged(rec) {
			walk(rec.Path, inHome)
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
	for _, f := range companionSweepFindings(ctx, cfg, out) {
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

const siteOwnerUnknown = "CSM knows no owner for this site. Nothing was changed. Check the file, then run csm clean on it or remove it yourself"

// bind uses the scan snapshot, including scan-only sites. A fresh action
// lookup cannot tell whether the site changed and came back during the walk.
// Below the fix roots an account scan acts whoever owns the site.
func (s *accountSites) bind(rows []alert.Finding) {
	roots := sync.OnceValue(func() []string {
		return effectiveFixRoots(fixQuarantineAllowedRoots, quarantineExtraRoots...)
	})
	outside := func(path string) bool {
		_, err := sanitizeFixPath(path, roots())
		return outsideEveryRoot(path, roots(), err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range rows {
		f := &rows[i]
		root, ok := s.snap.siteToBind(f, nil)
		if !ok {
			continue
		}
		f.Site = siteBinding(root)
		switch {
		case s.changed[root.Path]:
			f.ScanQuarantineRefusal = "The site changed during the scan. Check the directory, then scan again"
		case s.account == "":
			f.ScanQuarantineRefusal = siteOwnerUnknown
		case !eligibleFullScanChecks[f.Check] || !outside(f.FilePath):
			continue
		case root.Uses()&SiteUseFileAction == 0:
			// A later discovery cannot upgrade a scan-only declaration.
			f.ScanQuarantineRefusal = fmt.Sprintf("the web server configuration alone does not allow changes in %s. Nothing was changed. %s", EscapeSiteText(root.Path), listSiteAdvice)
		case root.Account == "":
			f.ScanQuarantineRefusal = siteOwnerUnknown
		case root.Account != s.account:
			f.ScanQuarantineRefusal = "The scanned account does not own this site. Check the file manually"
		case f.ScanFileIdentity == "":
			// A directory finding cannot authorize a later file at that name.
			f.ScanQuarantineRefusal = "The scan could not verify the whole file. Check its path, size and read access before scanning again"
		}
	}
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
	{"site_webshells", siteContentCheck(func(_ context.Context, _ *config.Config, site string) *alert.Finding {
		if !webshellDirs[filepath.Base(site)] {
			return nil
		}
		f := webshellDirectoryFinding(site)
		return &f
	}, func(ctx context.Context, cfg *config.Config, site string, findings *[]alert.Finding) {
		scanForWebshells(ctx, site, webshellScanMaxDepth, webshellNames, webshellDirs, cfg, findings)
	})},
	{"site_php_content", siteCheck(func(ctx context.Context, cfg *config.Config, site string, inHome bool, findings *[]alert.Finding) {
		var dirs []string
		if !inHome {
			dirs = suspiciousPHPDirs(site)
		}
		// The scan of the site around it stops here.
		if filepath.Base(site) == "wp-content" {
			dirs = append(dirs, suspiciousPHPDirs(filepath.Dir(site))...)
		}
		if !inHome && inSuspiciousPHPDir(site) {
			dirs = append(dirs, site)
		}
		for _, dir := range dirs {
			if inNestedSite(ctx, site, dir) {
				continue
			}
			// Any of these directories can be missing.
			info, err := osFS.Stat(dir)
			if err == nil && !info.IsDir() || os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
				continue
			}
			if link := linkBelow(site, dir); link != "" {
				// Other directories can lie behind the same link. The scan
				// reports an equal row once.
				*findings = append(*findings, siteGapFinding("The PHP check does not follow the symbolic link %s in the site %s, so findings may be missing. Check the files behind the link yourself", EscapeSiteText(link), EscapeSiteText(site)))
				continue
			}
			scanDirForObfuscatedPHP(ctx, dir, suspiciousPHPMaxDepth, cfg, findings)
		}
	})},
	{"site_phishing", siteContentCheck(func(ctx context.Context, cfg *config.Config, site string) *alert.Finding {
		return analyzeDirectoryStructure(ctx, site, AccountFromContext(ctx), cfg)
	}, func(ctx context.Context, cfg *config.Config, site string, findings *[]alert.Finding) {
		scanForPhishing(ctx, site, phishingScanMaxDepth, AccountFromContext(ctx), cfg, findings)
	})},
}

// linkBelow returns the first link on the way from site to dir, or "".
func linkBelow(site, dir string) string {
	link := ""
	for ; dir != site; dir = filepath.Dir(dir) {
		if info, err := osFS.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
			link = dir
		}
	}
	return link
}

func siteGapFinding(format string, args ...any) alert.Finding {
	return alert.Finding{Severity: alert.Warning, Check: "account_scan", Message: fmt.Sprintf(format, args...)}
}

func inSuspiciousPHPDir(site string) bool {
	for dir := site; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if slices.Contains(suspiciousPHPDirs(filepath.Dir(filepath.Dir(dir))), dir) {
			return true
		}
	}
	return false
}

// siteContentCheck judges the directory of each site and then walks it. The
// walk of a home already covers a document root right below it, but judges only
// the directories inside. Read failures of that directory are not reported.
func siteContentCheck(directory func(ctx context.Context, cfg *config.Config, site string) *alert.Finding, walk func(ctx context.Context, cfg *config.Config, site string, findings *[]alert.Finding)) CheckFunc {
	return siteCheck(func(ctx context.Context, cfg *config.Config, site string, inHome bool, findings *[]alert.Finding) {
		if inHome {
			ctx = context.WithValue(ctx, siteReadGapsKey{}, &siteReadGaps{})
		}
		ignored := scanRespectsIgnores(ctx, cfg) && PathMatchesIgnore(site, cfg.Suppressions.IgnorePaths)
		if directory != nil && !ignored {
			if f := directory(ctx, cfg, site); f != nil {
				*findings = append(*findings, *f)
			}
		}
		if !inHome {
			walk(ctx, cfg, site, findings)
		}
	})
}

func siteCheck(check func(context.Context, *config.Config, string, bool, *[]alert.Finding)) CheckFunc {
	return func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		var findings []alert.Finding
		eachAccountSite(ctx, func(site string, inHome bool) {
			first := len(findings)
			gaps := &siteReadGaps{}
			siteCtx := context.WithValue(ctx, siteReadGapsKey{}, gaps)
			check(siteCtx, cfg, site, inHome, &findings)
			report := func(g *siteReadGaps, format string) {
				if g == nil || g.paths == nil {
					return
				}
				what := EscapeSiteText(g.first)
				if n := len(g.paths); n > 1 {
					what += fmt.Sprintf(" and %d more", n-1)
				}
				findings = append(findings, siteGapFinding(format, what, EscapeSiteText(site)))
			}
			report(gaps, "CSM could not read %s in the site %s, so findings may be missing. Check the path and its permissions, then scan again")
			report(gaps.archives, "CSM could not check the archive %s in the site %s, so findings may be missing. Scan again. If this repeats, look for archive worker errors in the CSM log")
			// Keep finished sites when a later one runs out of time.
			publishAccountScanFindings(ctx, findings[first:])
		})
		return findings
	}
}
