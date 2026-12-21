package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
)

// Seams for tests: fresh platform facts, the configuration input of one
// discovery and the owner lookup.
var (
	siteRootsPlatform = platform.DetectFreshWithOverrides
	siteConfigInput   = newTrustedWebConfigInput
	siteOwner         = platform.SiteOwner
)

const (
	remedySiteRootPath    = "Point the directive at a directory outside system trees, reached only through root-owned links or links owned by the site owner."
	remedySiteRootAbsent  = "Create the directory or remove the directive."
	remedySiteRootAccess  = "Check the permissions of every directory on the path, then rerun discovery."
	remedySiteRootChanged = "Rerun discovery once the site directory stops changing."
	remedySiteRootOwner   = "Fix the local account records or the UID_MIN setting so the site owner can be resolved."
	remedySiteService     = "Check that systemctl can report the web server service, then rerun discovery."
	remedySiteMainFile    = "Set web_server.config_dir to the directory holding the main configuration file."
	remedySiteLiteSpeed   = "Native LiteSpeed configuration is not read yet. List its sites in account_roots to scan them; discovery still stays incomplete."
	remedySiteConfigured  = "Create the directory or correct the account_roots entry."
	remedySiteCancelled   = "Rerun the scan; the next run discovers again."
)

// SiteUse is a set of things a site source permits for its root.
type SiteUse uint8

const (
	SiteUseScan SiteUse = 1 << iota
	SiteUseGrant
	SiteUseFileAction
	SiteUseAccountResponse
)

// siteSourceUses is the authority of one declaration. A mapping that only
// applies under a condition is evidence for scans, never for writes or
// account responses.
func siteSourceUses(conditional bool) SiteUse {
	if conditional {
		return SiteUseScan
	}
	return SiteUseScan | SiteUseGrant | SiteUseFileAction | SiteUseAccountResponse
}

// SiteSource is one declaration that names a site root: a web server
// directive or a configured account root.
type SiteSource struct {
	Family platform.WebServer
	// Kind is the directive or setting, such as "DocumentRoot", "Alias",
	// "UserDir", "root" or "account_roots".
	Kind string
	File string
	// Line is one-based, 0 when no line applies.
	Line int
	// Path is the path as declared, before resolution.
	Path string
	// Links lists the links followed from Path to the root.
	Links       []string
	Conditional bool
	Uses        SiteUse
}

// siteRootCandidate is a declared root before path validation: Path is
// absolute and cleaned but not resolved.
type siteRootCandidate struct {
	Path   string
	Source SiteSource
	// UserDir must still start at the account home checked during expansion.
	home *apacheUserHome
}

// SiteRoot is one validated site directory and every source naming it.
type SiteRoot struct {
	Path     string
	Dev, Ino uint64
	UID      uint32
	// Account is empty when the owner is not an eligible local account.
	Account string
	Sources []SiteSource
}

// SiteIssueSeverity says whether an issue costs discovery completeness.
type SiteIssueSeverity uint8

const (
	// SiteIssueGap means some site may be missing from the result. It is
	// the zero value so an unset severity never reads as complete.
	SiteIssueGap SiteIssueSeverity = iota
	// SiteIssueWarn leaves the result complete but is worth telling the
	// operator.
	SiteIssueWarn
)

// SiteIssue is one discovery diagnostic. Source may be partial. Every text
// field is escaped; none carries a raw configuration line.
type SiteIssue struct {
	Source SiteSource
	// Path is the affected path or directive argument.
	Path     string
	Reason   string
	Remedy   string
	Severity SiteIssueSeverity
}

// SiteRoots is one discovery snapshot.
type SiteRoots struct {
	// Roots is sorted by path.
	Roots    []SiteRoot
	Issues   []SiteIssue
	Complete bool

	// index is built with the snapshot and shared, read-only, by its copies.
	index *siteRootIndex
}

// siteRootIndex answers Deepest without rebuilding per lookup.
type siteRootIndex struct {
	paths    []string
	docroots *DocrootIndex
}

func newSiteRootIndex(roots []SiteRoot) *siteRootIndex {
	paths := make([]string, len(roots))
	for i, r := range roots {
		paths[i] = r.Path
	}
	return &siteRootIndex{paths: paths, docroots: NewDocrootIndex(paths)}
}

// newSiteIssue builds an issue with every text field escaped. Configuration
// files and tenant directories can hold terminal control sequences.
func newSiteIssue(src SiteSource, path, reason, remedy string, severity SiteIssueSeverity) SiteIssue {
	src.Kind = escapeSiteText(src.Kind)
	src.File = escapeSiteText(src.File)
	src.Path = escapeSiteText(src.Path)
	src.Links = slices.Clone(src.Links)
	for i, link := range src.Links {
		src.Links[i] = escapeSiteText(link)
	}
	return SiteIssue{
		Source:   src,
		Path:     escapeSiteText(path),
		Reason:   escapeSiteText(reason),
		Remedy:   escapeSiteText(remedy),
		Severity: severity,
	}
}

// escapeSiteText writes control and format characters, invalid UTF-8 and
// backslashes as escapes, so a diagnostic cannot drive a terminal or hide
// text and an escape in the input stays distinguishable.
func escapeSiteText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\':
			b.WriteString(`\\`)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			if r < 0x100 {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// siteIssueFromConfig converts a configuration read problem. Any part of
// the tree that was not read may declare a site, so it is a gap.
func siteIssueFromConfig(fam platform.WebServer, i webConfigIssue) SiteIssue {
	return newSiteIssue(SiteSource{Family: fam, File: i.File, Line: i.Line}, i.Target, i.Reason,
		"Fix the web server configuration so every included file is a readable root-owned file, then rerun discovery.", SiteIssueGap)
}

// Uses is what the root's sources permit together. A record holds only
// validated sources, each already limited by its own conditions and owner.
func (r SiteRoot) Uses() SiteUse {
	var u SiteUse
	for _, src := range r.Sources {
		u |= src.Uses
	}
	return u
}

// Deepest returns the root that is path or, by whole components, its
// deepest ancestor: /srv/site-old is not inside /srv/site.
func (s SiteRoots) Deepest(path string) (SiteRoot, bool) {
	path = filepath.Clean(path)
	idx := s.index
	// A literal, or a copy whose caller changed its roots, needs its own.
	if idx == nil || len(idx.paths) != len(s.Roots) {
		idx = newSiteRootIndex(s.Roots)
	}
	i, ok := idx.find(path)
	if ok && s.Roots[i].Path != idx.paths[i] {
		idx = newSiteRootIndex(s.Roots)
		i, ok = idx.find(path)
	}
	if !ok {
		return SiteRoot{}, false
	}
	return cloneSiteRoot(s.Roots[i]), true
}

func (x *siteRootIndex) find(path string) (int, bool) {
	if i, ok := slices.BinarySearch(x.paths, path); ok {
		return i, true
	}
	return slices.BinarySearch(x.paths, x.docroots.Lookup(path))
}

// Nested returns every root strictly inside root, whatever its owner. A
// walk of root prunes them before any owner filter: each starts its own
// walk, so every file is visited once, under its deepest root.
func (s SiteRoots) Nested(root string) []string {
	prefix := filepath.Clean(root) + "/"
	var out []string
	for _, r := range s.Roots {
		if strings.HasPrefix(r.Path, prefix) {
			out = append(out, r.Path)
		}
	}
	return out
}

// ForAccount returns copies of the roots attributed to account. "" selects
// the unattributed roots, each still its own record.
func (s SiteRoots) ForAccount(account string) []SiteRoot {
	var out []SiteRoot
	for _, r := range s.Roots {
		if r.Account == account {
			out = append(out, cloneSiteRoot(r))
		}
	}
	return out
}

func cloneSiteSource(src SiteSource) SiteSource {
	src.Links = slices.Clone(src.Links)
	return src
}

func cloneSiteRoot(r SiteRoot) SiteRoot {
	r.Sources = slices.Clone(r.Sources)
	for i := range r.Sources {
		r.Sources[i] = cloneSiteSource(r.Sources[i])
	}
	return r
}

// clone is a deep copy: callers sharing a run snapshot cannot change it.
func (s SiteRoots) clone() SiteRoots {
	s.Roots = slices.Clone(s.Roots)
	for i := range s.Roots {
		s.Roots[i] = cloneSiteRoot(s.Roots[i])
	}
	s.Issues = slices.Clone(s.Issues)
	for i := range s.Issues {
		s.Issues[i].Source = cloneSiteSource(s.Issues[i].Source)
	}
	return s
}

type siteRootsRunKey struct{}

// siteRootsRun is the discovery of one run, made on first use. done closes
// once snap is set.
type siteRootsRun struct {
	ctx  context.Context
	cfg  *config.Config
	once sync.Once
	done chan struct{}
	snap SiteRoots
}

// WithSiteRoots attaches a site discovery for one run: the first caller
// resolves it from cfg and fresh platform facts, every later caller in the
// run gets a copy. The returned context must not outlive the run: the
// snapshot has no other expiry.
func WithSiteRoots(ctx context.Context, cfg *config.Config) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	run := &siteRootsRun{cfg: cfg, done: make(chan struct{})}
	run.ctx = context.WithValue(ctx, siteRootsRunKey{}, run)
	return run.ctx
}

// siteRootsFrom returns the run's snapshot, or a fresh one outside a run.
// A caller whose own context ends first gets an incomplete snapshot; the
// run's discovery continues for the others.
func siteRootsFrom(ctx context.Context, cfg *config.Config) SiteRoots {
	if ctx == nil {
		ctx = context.Background()
	}
	run, ok := ctx.Value(siteRootsRunKey{}).(*siteRootsRun)
	if !ok {
		return ResolveSiteRoots(ctx, cfg)
	}
	run.once.Do(func() {
		obs.SafeGo("site-roots", func() {
			// A panic leaves the zero snapshot, which is incomplete.
			defer close(run.done)
			run.snap = ResolveSiteRoots(run.ctx, run.cfg)
		})
	})
	select {
	case <-run.done:
		return run.snap.clone()
	default:
	}
	select {
	case <-run.done:
		return run.snap.clone()
	case <-ctx.Done():
		var r siteRootsResolver
		r.ctx = ctx
		r.stopped()
		return r.snapshot()
	}
}

// ResolveSiteRoots discovers the site roots of a host without a hosting
// panel: the roots each running Apache and Nginx declares, joined with the
// configured account_roots. A panel host gets an empty, complete result
// without any discovery read; its roots come from the panel paths.
func ResolveSiteRoots(ctx context.Context, cfg *config.Config) SiteRoots {
	if ctx == nil {
		ctx = context.Background()
	}
	r := siteRootsResolver{ctx: ctx, byPath: make(map[string]int)}
	if r.stopped() {
		return r.snapshot()
	}
	info := siteRootsPlatform()
	// Panel roots come from the panel paths. Incomplete, so a consumer that
	// reads this by mistake holds purges back instead of retiring findings.
	if info.Panel != platform.PanelNone {
		return SiteRoots{}
	}
	for _, src := range info.SiteConfigSources() {
		r.family(src)
	}
	if info.WebServer == platform.WSLiteSpeed {
		// Its sites are unknown, whatever account_roots lists.
		r.add(SiteSource{Family: platform.WSLiteSpeed}, "", "native LiteSpeed configuration is not read yet", remedySiteLiteSpeed, SiteIssueGap)
	}
	if cfg != nil {
		r.configured(cfg.AccountRoots)
	}
	r.stopped()
	return r.snapshot()
}

type siteRootsResolver struct {
	ctx       context.Context
	roots     []SiteRoot
	byPath    map[string]int
	issues    []SiteIssue
	cancelled bool
}

func (r *siteRootsResolver) add(src SiteSource, path, reason, remedy string, severity SiteIssueSeverity) {
	r.issues = append(r.issues, newSiteIssue(src, path, reason, remedy, severity))
}

// stopped records a cancellation once: what was resolved stays, but the
// snapshot can no longer prove that nothing else exists.
func (r *siteRootsResolver) stopped() bool {
	if !r.cancelled && r.ctx.Err() != nil {
		r.cancelled = true
		r.add(SiteSource{}, "", "discovery cancelled: "+r.ctx.Err().Error(), remedySiteCancelled, SiteIssueGap)
	}
	return r.cancelled
}

func (r *siteRootsResolver) snapshot() SiteRoots {
	slices.SortFunc(r.roots, func(a, b SiteRoot) int { return strings.Compare(a.Path, b.Path) })
	gap := slices.ContainsFunc(r.issues, func(i SiteIssue) bool { return i.Severity == SiteIssueGap })
	return SiteRoots{Roots: r.roots, Issues: r.issues, Complete: !gap, index: newSiteRootIndex(r.roots)}
}

// family reads one web server family when its service is running. A
// stopped server's leftover configuration says nothing about what is served.
func (r *siteRootsResolver) family(src platform.SiteConfigSource) {
	if src.State == platform.ServiceInactive || r.stopped() {
		return
	}
	switch {
	case src.State != platform.ServiceActive:
		r.add(SiteSource{Family: src.Family}, "", fmt.Sprintf("%s service state is unknown", src.Family), remedySiteService, SiteIssueGap)
		return
	case src.Err != nil:
		r.add(SiteSource{Family: src.Family, File: src.MainFile}, src.MainFile, src.Err.Error(), remedySiteMainFile, SiteIssueGap)
		return
	}
	var candidates []siteRootCandidate
	var issues []SiteIssue
	switch src.Family {
	case platform.WSApache:
		candidates, issues = apacheSiteRoots(assembleApacheConfigFrom(siteConfigInput(), src.MainFile))
	case platform.WSNginx:
		dirs, readIssues := nginxDirectivesFrom(siteConfigInput(), src.MainFile)
		// Platform data has no verified runtime prefix, so relative and
		// default roots stay gaps.
		candidates, issues = nginxSiteRoots(dirs, readIssues, "")
	}
	r.issues = append(r.issues, issues...)
	for _, c := range candidates {
		if r.stopped() {
			return
		}
		root, issues, ok := resolveSiteRootPath(c)
		r.issues = append(r.issues, issues...)
		if ok {
			r.discovered(root)
		}
	}
}

// discovered merges one validated source into the record for its path.
func (r *siteRootsResolver) discovered(root SiteRoot) {
	i, ok := r.byPath[root.Path]
	if !ok {
		r.byPath[root.Path] = len(r.roots)
		r.roots = append(r.roots, root)
		return
	}
	rec := &r.roots[i]
	if rec.Dev != root.Dev || rec.Ino != root.Ino || rec.UID != root.UID || rec.Account != root.Account {
		r.add(root.Sources[0], root.Path, "site directory changed during discovery", remedySiteRootChanged, SiteIssueGap)
		return
	}
	rec.Sources = append(rec.Sources, root.Sources...)
}

// configured expands account_roots as scans always have: glob, then stat
// following links. Only a match that is itself the record's path and
// passes platform.ResolveAccountRoots, which refuses links in any
// component, keeps write authority. An alias is scan evidence for its
// target; only an independent discovery can authorize that target.
func (r *siteRootsResolver) configured(patterns []string) {
	if len(patterns) == 0 {
		return
	}
	// Its error only narrows write authority; doctor reports it.
	writable, _ := platform.ResolveAccountRoots(patterns)
	for _, pattern := range patterns {
		if r.stopped() {
			return
		}
		src := SiteSource{Kind: "account_roots", Path: pattern}
		matches, complete := checkedWebRootGlob(pattern)
		if !complete {
			r.add(src, pattern, "account_roots pattern could not be fully expanded", remedySiteRootAccess, SiteIssueGap)
		}
		found := false
		for _, m := range matches {
			if r.configuredMatch(m, writable) {
				found = true
			}
		}
		if complete && !found {
			r.add(src, pattern, "account_roots pattern matches no directory", remedySiteConfigured, SiteIssueWarn)
		}
	}
}

// configuredMatch adds one glob match and reports whether it named a
// directory, even one that could not be used.
func (r *siteRootsResolver) configuredMatch(m string, writable []string) bool {
	src := SiteSource{Kind: "account_roots", Path: m}
	info, err := osFS.Stat(m)
	switch {
	case os.IsNotExist(err):
		return false
	case err != nil:
		r.add(src, m, err.Error(), remedySiteRootAccess, SiteIssueGap)
		return true
	case !info.IsDir():
		return false
	}
	canonical, err := filepath.EvalSymlinks(m)
	if err != nil {
		r.add(src, m, err.Error(), remedySiteRootAccess, SiteIssueGap)
		return true
	}
	if InJailMount(canonical) {
		return true
	}
	again, err := osFS.Stat(canonical)
	if err != nil || !os.SameFile(info, again) {
		r.add(src, m, "site directory changed during discovery", remedySiteRootChanged, SiteIssueGap)
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		r.add(src, m, "directory identity unavailable", remedySiteRootAccess, SiteIssueGap)
		return true
	}
	dev, ino := uint64(st.Dev), st.Ino

	// Deduplicate by identity: an alias joins the record of its target.
	rec := -1
	for i := range r.roots {
		if r.roots[i].Dev == dev && r.roots[i].Ino == ino {
			rec = i
			break
		}
	}
	joined := rec >= 0
	if !joined {
		if _, taken := r.byPath[canonical]; taken {
			r.add(src, m, "site directory changed during discovery", remedySiteRootChanged, SiteIssueGap)
			return true
		}
		rec = len(r.roots)
		r.byPath[canonical] = rec
		r.roots = append(r.roots, SiteRoot{Path: canonical, Dev: dev, Ino: ino, UID: st.Uid})
	}
	root := &r.roots[rec]

	src.Uses = SiteUseScan
	if root.Path == m && slices.Contains(writable, m) {
		src.Uses = siteSourceUses(false)
	}
	name, eligible, err := siteOwner(root.UID)
	switch {
	case err != nil:
		src.Uses &^= SiteUseFileAction | SiteUseAccountResponse
		r.add(src, root.Path, "owner lookup failed: "+err.Error(), remedySiteRootOwner, SiteIssueGap)
	case !eligible:
		src.Uses &^= SiteUseAccountResponse
	case !joined:
		root.Account = name
	case name != root.Account:
		src.Uses &^= SiteUseAccountResponse
	}
	root.Sources = append(root.Sources, src)
	return true
}
