package checks

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	siteRootsPlatform  = platform.DetectFreshWithOverrides
	siteConfigInput    = newTrustedWebConfigInput
	openConfiguredSite = platform.OpenAccountRoot
	discoverSiteRoots  = ResolveSiteRoots
	// siteOwner replaces the owner lookup in tests; nil in production.
	siteOwner func(uid uint32) (name string, ok bool, err error)
)

// PinSiteDiscoveryForTest makes site discovery see no web server and no
// account owner, and returns a function that restores it. Only the
// configured roots are found, all unattributed. For tests only: a test
// host's sites and accounts are never the ones a test describes.
func PinSiteDiscoveryForTest() func() {
	prevPlatform, prevOwner := siteRootsPlatform, siteOwner
	siteRootsPlatform = func() platform.Info {
		// SiteConfigSources stats main files even for inactive services.
		return platform.Info{Panel: platform.Detect().Panel, WebServer: platform.WSNone,
			ApacheState: platform.ServiceInactive, NginxState: platform.ServiceInactive}
	}
	siteOwner = func(uint32) (string, bool, error) { return "", false, nil }
	return func() { siteRootsPlatform, siteOwner = prevPlatform, prevOwner }
}

// StubSiteDiscoveryForTest makes every discovery return discover's result
// and returns a function that restores it. For tests outside this package:
// the result skips the panel check, so set the platform too.
func StubSiteDiscoveryForTest(discover func() SiteRoots) func() {
	prev := discoverSiteRoots
	discoverSiteRoots = func(context.Context, *config.Config) SiteRoots { return discover() }
	return func() { discoverSiteRoots = prev }
}

// AccountRootsSteps follows every advice to add a site to account_roots.
// Without the directory or the grant the account root check of csm doctor
// fails. Without csm rehash the daemon may refuse to start.
const AccountRootsSteps = `but only if root alone controls a dedicated directory above it. Then run csm rehash, install the output of csm systemd-roots, run systemctl daemon-reload and restart CSM. See "Before you list a site" in the custom account roots guide`

const (
	remedySiteCoverage    = " To cover a site until then, add its directory to account_roots, " + AccountRootsSteps + ". Discovery stays incomplete until the mapping is resolved."
	remedySiteLiteralPath = "Use a literal absolute path to the intended file or directory." + remedySiteCoverage
	remedySiteRootPath    = "Choose a dedicated site directory outside system trees and jailed mounts, such as /srv/sites/shop. Avoid links, parent traversal and control characters."
	remedySiteRootAbsent  = "Create the directory or remove the directive."
	remedySiteRootAccess  = "Check the permissions of every directory on the path, then run csm doctor again."
	remedySiteRootChanged = "Run csm doctor again once the site directory stops changing."
	remedySiteRootOwner   = "Fix the local account records or the UID_MIN setting so the site owner can be resolved."
	remedySiteService     = "Check that systemctl can report the web server service, then run csm doctor again."
	remedySiteMainFile    = "Check the main file and its permissions. The web_server.config_dir setting applies only to the primary server. For Apache on RHEL, use the directory containing conf/httpd.conf."
	remedySiteLiteSpeed   = "To let scans and real-time monitoring cover a LiteSpeed site, add its directory to account_roots, " + AccountRootsSteps + ". Discovery stays incomplete while LiteSpeed is the web server, because CSM cannot tell whether account_roots names every site."
	remedySiteConfigured  = "Create the directory or correct the account_roots entry."
	remedySitePattern     = "Correct this entry. Until then CSM refuses manual fixes and restores under every account_roots entry outside /home."
	remedySiteTreeOwner   = "Use a path whose directories and links belong to root or the same site owner. Check both sides of each link. For example, when www-data owns /var/www and another user owns a site below it, change the owner of /var/www itself to root, not of its contents, and keep it open for the site owners and the web server, for example with mode 0755. Then www-data can no longer create, rename or delete entries directly in it."
	remedySiteSharedAll   = "Remove write access for other users and any non-root group from the directory that holds this entry. If it must stay shared, such as /tmp, point the directive at a path outside it."
	remedySiteSharedGroup = "Remove group write access from the directory that holds this entry, or set the sticky bit on that directory."
	remedySiteCancelled   = "Run the command again; each run repeats discovery."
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
	Links []string
	// TenantLinks are those of Links that a user other than root controls.
	TenantLinks []string
	Conditional bool
	Uses        SiteUse
	// mapped and home let a file action follow a web server declaration
	// again. They are unset for account_roots. An issue about one
	// declared path carries mapped too. One about a whole UserDir home carries
	// the home there, and in folders the paths UserDir would declare below it.
	mapped  string
	folders []string
	home    *apacheUserHome
	// chooser is whose link led to the root, as siteBoundary.uid.
	chooser uint32
}

// siteBoundary is a path no file action may touch, because a site there is
// not certain. What a non-root link chose counts only for sites of that link's
// owner: a tenant decides where its links lead, and must not be able to block
// fixes in another owner's site.
type siteBoundary struct {
	path string
	// uid owns the first non-root link on the way to path, 0 without one.
	uid uint32
}

// stops reports whether b holds for a fix of path in site.
func (b siteBoundary) stops(site SiteRoot, path string) bool {
	return (b.uid == 0 || b.uid == site.UID) && (isPathWithinOrEqual(path, b.path) || isPathWithinOrEqual(b.path, path))
}

// siteRootCandidate is a declared root before path validation: Path is
// absolute and cleaned but not resolved.
type siteRootCandidate struct {
	Path   string
	Source SiteSource
	// UserDir must still start at the account home checked during expansion.
	home     *apacheUserHome
	resolver *siteRootsResolver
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
	// Keep raw coverage boundaries separate from escaped diagnostics.
	refused []string
	// boundaries are what file actions use instead of refused. They include
	// declared directories that did not exist, and hold back no purge.
	boundaries []siteBoundary
	// variable lists the literal directories before a variable in a root
	// directive, uncleaned. The sites below them are unknown, so they stop a
	// file action there. They hold back no purge.
	variable []string
	// down lists the servers this discovery took no site from at all: stopped,
	// or with a configuration it could not read.
	down []platform.WebServer
}

// Problems returns the issues in reading order: gaps first, so a consumer
// that shows only some hides none of them behind lesser ones, then by file
// and line.
func (s SiteRoots) Problems() []SiteIssue {
	issues := slices.Clone(s.Issues)
	slices.SortStableFunc(issues, func(a, b SiteIssue) int {
		return cmp.Or(cmp.Compare(a.Severity, b.Severity), strings.Compare(a.Source.File, b.Source.File), cmp.Compare(a.Source.Line, b.Source.Line))
	})
	return issues
}

// Location is the file and line of a declaration.
func (s SiteSource) Location() string {
	if s.Line == 0 {
		return s.File
	}
	return fmt.Sprintf("%s:%d", s.File, s.Line)
}

// Message renders an issue, whose text is already escaped. It does not name
// the directive: some issues report one that is missing.
func (i SiteIssue) Message() string {
	var parts []string
	switch {
	case i.Source.File != "":
		parts = append(parts, i.Source.Location())
	case i.Source.Kind == "account_roots":
		parts = append(parts, i.Source.Kind)
	}
	declared, reason := cmp.Or(i.Source.Path, i.Path), i.Reason
	if declared != "" && declared != i.Source.File {
		parts = append(parts, declared)
	}
	if i.Path != "" && i.Path != declared {
		reason += " at " + i.Path
	}
	return strings.Join(append(parts, reason), ": ")
}

// newSiteIssue builds an issue with every text field escaped. Configuration
// files and tenant directories can hold terminal control sequences.
func newSiteIssue(src SiteSource, path, reason, remedy string, severity SiteIssueSeverity) SiteIssue {
	src.Kind = EscapeSiteText(src.Kind)
	src.File = EscapeSiteText(src.File)
	src.Path = EscapeSiteText(src.Path)
	src.Links = slices.Clone(src.Links)
	for i, link := range src.Links {
		src.Links[i] = EscapeSiteText(link)
	}
	src.TenantLinks = slices.Clone(src.TenantLinks)
	for i, link := range src.TenantLinks {
		src.TenantLinks[i] = EscapeSiteText(link)
	}
	return SiteIssue{
		Source:   src,
		Path:     EscapeSiteText(path),
		Reason:   EscapeSiteText(reason),
		Remedy:   EscapeSiteText(remedy),
		Severity: severity,
	}
}

// EscapeSiteText writes controls, format characters, line breaks, invalid UTF-8 and
// backslashes as escapes, so a diagnostic cannot drive a terminal or hide
// text and an escape in the input stays distinguishable.
func EscapeSiteText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\':
			b.WriteString(`\\`)
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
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
	remedy := "Correct the reported configuration problem and check the web server syntax."
	switch {
	case strings.HasPrefix(i.Reason, "untrusted:"):
		remedy = "Use regular root-owned configuration files under real root-owned directories. Neither files nor directories should be writable by group or others."
	case strings.HasPrefix(i.Reason, "unreadable"), i.Reason == "include directory unreadable", i.Reason == "no include match":
		remedy = "Check that the configuration path exists and that CSM can read it and its parent directories."
	case strings.HasSuffix(i.Reason, "ServerRoot"), i.Reason == "ServerRoot in a section", i.Reason == "include base unknown":
		remedy = "Set a literal absolute ServerRoot outside sections before relative includes."
	case strings.HasPrefix(i.Reason, "variable-dependent"):
		remedy = "Use literal directive names and include paths so CSM can read the entire configuration."
	case i.Reason == "include cycle", i.Reason == "include depth exceeded":
		remedy = "Remove any include cycle and shorten nested include chains."
	}
	return newSiteIssue(SiteSource{Family: fam, File: i.File, Line: i.Line}, i.Target, i.Reason, remedy+" Then run csm doctor again.", SiteIssueGap)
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
	// The sorted roots are the index. A separate path cache would go
	// stale when a caller replaces a path in its copy.
	for {
		i, ok := slices.BinarySearchFunc(s.Roots, path, func(r SiteRoot, p string) int {
			return strings.Compare(r.Path, p)
		})
		if ok {
			return cloneSiteRoot(s.Roots[i]), true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return SiteRoot{}, false
		}
		path = parent
	}
}

// Nested returns every root strictly inside root, whatever its owner. A
// walk of root prunes them before any owner filter: each starts its own
// walk, so every file is visited once, under its deepest root.
func (s SiteRoots) Nested(root string) []string {
	root = filepath.Clean(root)
	prefix := strings.TrimSuffix(root, "/") + "/"
	var out []string
	for _, r := range s.Roots {
		if r.Path != root && strings.HasPrefix(r.Path, prefix) {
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
	src.TenantLinks = slices.Clone(src.TenantLinks)
	src.folders = slices.Clone(src.folders)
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
	s.refused = slices.Clone(s.refused)
	s.boundaries = slices.Clone(s.boundaries)
	s.variable = slices.Clone(s.variable)
	s.down = slices.Clone(s.down)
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
	// actions is snap.forActions, for use once done is closed.
	actions func() SiteRoots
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
	run.actions = sync.OnceValue(func() SiteRoots { return run.snap.forActions() })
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
		return resolveScanSiteRoots(ctx, cfg)
	}
	run.once.Do(func() {
		obs.SafeGo("site-roots", func() {
			defer close(run.done)
			run.snap = resolveScanSiteRoots(run.ctx, run.cfg)
		})
	})
	select {
	case <-run.done:
	default:
		select {
		case <-run.done:
		case <-ctx.Done():
			return SiteRoots{Issues: []SiteIssue{siteCancellation(ctx.Err())}}
		}
	}
	snap := run.snap.clone()
	// A finished result outlives individual waiters, but never gives
	// a cancelled run permission to purge findings.
	if err := run.ctx.Err(); err != nil {
		snap.Complete = false
		if !slices.ContainsFunc(snap.Issues, func(i SiteIssue) bool { return i.Remedy == remedySiteCancelled }) {
			snap.Issues = append(snap.Issues, siteCancellation(err))
		}
	}
	return snap
}

// siteDiscoveryObserver receives the result of every scan and real-time
// discovery.
var siteDiscoveryObserver atomic.Pointer[func(SiteRoots)]

// ObserveSiteDiscovery sets the function told about each finished discovery.
// It must not change the snapshot. A cancelled discovery is not reported:
// its problems are not the host's. The daemon sets it; other commands scan
// without one.
func ObserveSiteDiscovery(fn func(SiteRoots)) {
	if fn == nil {
		siteDiscoveryObserver.Store(nil)
		return
	}
	siteDiscoveryObserver.Store(&fn)
}

// The rolling scanner accepts directory names with a trailing slash.
// Normalize only scan input, leaving validation for grants and fixes alone.
func resolveScanSiteRoots(ctx context.Context, cfg *config.Config) SiteRoots {
	scan := &config.Config{}
	if cfg != nil {
		scan.AccountRoots = slices.Clone(cfg.AccountRoots)
	}
	for i, pattern := range scan.AccountRoots {
		scan.AccountRoots[i] = strings.TrimRight(pattern, "/")
	}
	snap := discoverSiteRoots(ctx, scan)
	if observe := siteDiscoveryObserver.Load(); observe != nil && ctx.Err() == nil {
		(*observe)(snap)
	}
	return snap
}

// ResolveSiteRoots discovers the site roots of a host without a hosting
// panel: the roots each running Apache and Nginx declares, joined with the
// configured account_roots. A panel host gets an empty, incomplete result
// without any discovery read; its roots come from the panel paths.
func ResolveSiteRoots(ctx context.Context, cfg *config.Config) (snap SiteRoots) {
	// Standalone callers have no worker recovery boundary. Never publish
	// a partially constructed record or expose the panic payload.
	defer func() {
		if recover() != nil {
			const reason = "site discovery panicked"
			obs.CaptureMsg("site-roots", reason)
			snap = SiteRoots{Issues: []SiteIssue{newSiteIssue(SiteSource{}, "", reason, remedySiteCancelled, SiteIssueGap)}}
		}
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	r := siteRootsResolver{ctx: ctx, byPath: make(map[string]int), records: sync.OnceValues(siteAccounts)}
	if r.stopped() {
		return r.snapshot()
	}
	info := siteRootsPlatform()
	// Panel roots come from the panel paths. Incomplete, so a consumer that
	// reads this by mistake holds purges back instead of retiring findings.
	if info.Panel != platform.PanelNone {
		return SiteRoots{}
	}
	if r.stopped() {
		return r.snapshot()
	}
	for _, src := range info.SiteConfigSources() {
		r.family(src)
	}
	if info.WebServer == platform.WSLiteSpeed {
		// Its sites are unknown, whatever account_roots lists.
		r.add(SiteSource{Family: platform.WSLiteSpeed}, "", "native LiteSpeed configuration is not read yet", remedySiteLiteSpeed, SiteIssueGap)
	}
	if cfg != nil && !r.stopped() {
		r.configured(cfg.AccountRoots)
	}
	return r.snapshot()
}

type siteRootsResolver struct {
	ctx       context.Context
	roots     []SiteRoot
	byPath    map[string]int
	records   siteAccountRecords
	issues    []SiteIssue
	refused   []string
	variable  []string
	cancelled bool

	boundaries []siteBoundary
	down       []platform.WebServer
}

// refuse marks declared paths for purges and for file actions.
func (r *siteRootsResolver) refuse(paths ...string) {
	r.hold(paths...)
	r.bound(0, paths...)
}

// hold keeps the findings at paths from being purged.
func (r *siteRootsResolver) hold(paths ...string) {
	for _, path := range paths {
		if filepath.IsAbs(path) {
			r.refused = append(r.refused, filepath.Clean(path))
		}
	}
}

// bound stops file actions at paths that the links of uid chose.
func (r *siteRootsResolver) bound(uid uint32, paths ...string) {
	for _, path := range paths {
		if filepath.IsAbs(path) {
			r.boundaries = append(r.boundaries, siteBoundary{filepath.Clean(path), uid})
		}
	}
}

// variableRoot keeps the directory that literal, the text of a root directive
// before its first variable, ends in. Only directives that name a whole site
// count: a capture in alias, AliasMatch, ScriptAlias, ScriptAliasMatch or
// VirtualScriptAlias picks files inside one site, so a fix below such a target
// keeps the authority of the site around it. A ".." after the variable is not
// followed.
func (r *siteRootsResolver) variableRoot(literal string) {
	dir := literal[:max(strings.LastIndexByte(literal, '/'), 0)]
	if filepath.IsAbs(dir) && !slices.Contains(r.variable, dir) {
		r.variable = append(r.variable, dir)
	}
}

// variableDirs returns the directories the variable roots name, literally and
// through links.
func (s SiteRoots) variableDirs() []siteBoundary {
	var dirs []siteBoundary
	for _, prefix := range s.variable {
		dirs = append(dirs, siteBoundary{path: filepath.Clean(prefix)})
		if dir, ok := followSiteLinks(prefix); ok {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// forActions leaves out each root that no source may name for a fix. A root
// that a non-root link chose counts only when the link's owner owns it and it
// is not inside another tenant's site. Inside a root-owned site it still
// counts, so its files keep their owner's site, but only for a source that may
// authorize fixes: one for scans alone would leave the files without a fix.
// The cost is that the tenant's site cannot be moved out of root's by a fix.
func (s SiteRoots) forActions() SiteRoots {
	var kept []SiteRoot
	// The roots are sorted, so an outer site comes before those inside it.
	for _, r := range s.Roots {
		if slices.ContainsFunc(r.Sources, func(src SiteSource) bool {
			return src.chooser == 0 || src.chooser == r.UID && !slices.ContainsFunc(kept, func(outer SiteRoot) bool {
				return (outer.UID != 0 || src.Uses&SiteUseFileAction == 0) && outer.UID != r.UID && isPathWithinOrEqual(r.Path, outer.Path)
			})
		}) {
			kept = append(kept, r)
		}
	}
	s.Roots = kept
	return s
}

func (r *siteRootsResolver) add(src SiteSource, path, reason, remedy string, severity SiteIssueSeverity) {
	r.issues = append(r.issues, newSiteIssue(src, path, reason, remedy, severity))
}

func siteCancellation(err error) SiteIssue {
	return newSiteIssue(SiteSource{}, "", "discovery cancelled: "+err.Error(), remedySiteCancelled, SiteIssueGap)
}

// stopped records a cancellation once: what was resolved stays, but the
// snapshot can no longer prove that nothing else exists.
func (r *siteRootsResolver) stopped() bool {
	if err := r.ctx.Err(); err != nil && !r.cancelled {
		r.cancelled = true
		r.issues = append(r.issues, siteCancellation(err))
	}
	return r.cancelled
}

func (r *siteRootsResolver) snapshot() SiteRoots {
	slices.SortFunc(r.roots, func(a, b SiteRoot) int { return strings.Compare(a.Path, b.Path) })
	gap := slices.ContainsFunc(r.issues, func(i SiteIssue) bool { return i.Severity == SiteIssueGap })
	cancelled := r.stopped()
	return SiteRoots{Roots: r.roots, Issues: r.issues, refused: r.refused, boundaries: r.boundaries, variable: r.variable, down: r.down, Complete: !gap && !cancelled}
}

// family reads one web server family when its service is running or failed:
// an outage does not take a server's sites away. A stopped server's leftover
// configuration says nothing about what is served.
func (r *siteRootsResolver) family(src platform.SiteConfigSource) {
	if src.State == platform.ServiceInactive {
		r.down = append(r.down, src.Family)
		return
	}
	if r.stopped() {
		return
	}
	switch {
	case src.State != platform.ServiceActive && src.State != platform.ServiceFailed:
		r.down = append(r.down, src.Family)
		r.add(SiteSource{Family: src.Family}, "", fmt.Sprintf("%s service state is unknown", src.Family), remedySiteService, SiteIssueGap)
		return
	case src.Err != nil:
		r.down = append(r.down, src.Family)
		r.add(SiteSource{Family: src.Family, File: src.MainFile}, src.MainFile, src.Err.Error(), remedySiteMainFile, SiteIssueGap)
		return
	}
	var candidates []siteRootCandidate
	var issues []SiteIssue
	switch src.Family {
	case platform.WSApache:
		candidates, issues = apacheSiteRoots(assembleApacheConfigFrom(siteConfigInput(), src.MainFile), r)
	case platform.WSNginx:
		dirs, readIssues := nginxDirectivesFrom(siteConfigInput(), src.MainFile)
		// Platform data has no verified runtime prefix, so relative and
		// default roots stay gaps.
		candidates, issues = nginxSiteRoots(dirs, readIssues, "", r)
	}
	r.issues = append(r.issues, issues...)
	// A read problem names no directive. Without one the server was read, and
	// it declares nothing CSM can use.
	if len(candidates) == 0 && slices.ContainsFunc(issues, func(i SiteIssue) bool { return i.Source.Kind == "" }) {
		r.down = append(r.down, src.Family)
	}
	for _, c := range candidates {
		if r.stopped() {
			return
		}
		c.resolver = r
		root, issues, ok := resolveSiteRootPath(c)
		for i := range issues {
			issues[i].Source.mapped = c.Path
		}
		r.issues = append(r.issues, issues...)
		if ok {
			root.Sources[0].mapped, root.Sources[0].home = c.Path, c.home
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
		r.hold(root.Path)
		r.bound(root.Sources[0].chooser, root.Path)
		r.add(root.Sources[0], root.Path, "site directory changed during discovery", remedySiteRootChanged, SiteIssueGap)
		return
	}
	rec.Sources = append(rec.Sources, root.Sources...)
}

// Check the same patterns and literal directories as ResolveAccountRoots.
// Expanding twice would descend into jails and could grant authority based
// on a different directory that occupied the same name earlier.
func (r *siteRootsResolver) configured(patterns []string) {
	if len(patterns) == 0 {
		return
	}
	byID := make(map[siteDirectoryID]int, len(r.roots))
	for i, root := range r.roots {
		byID[siteDirectoryID{root.Dev, root.Ino}] = i
	}
	for _, pattern := range patterns {
		if r.stopped() {
			return
		}
		src := SiteSource{Kind: "account_roots", Path: pattern}
		if err := platform.ValidateAccountRootPattern(pattern); err != nil {
			r.add(src, pattern, err.Error(), remedySitePattern, SiteIssueGap)
			continue
		}
		fs := &siteGlobFS{pathGlobFS: osFS, ctx: r.ctx}
		matches, complete := checkedPathGlob(pattern, 0, pathGlobSyntax{
			match: filepath.Match, join: filepath.Join, hasMeta: pathGlobHasMeta,
		}, fs)
		if r.stopped() {
			return
		}
		if !fs.checkParents() {
			complete = false
			fs.failed = slices.AppendSeq(fs.failed, maps.Keys(fs.parents))
			matches = slices.DeleteFunc(matches, fs.belowChangedParent)
		}
		if !complete {
			// A glob is not a directory name. Its literal prefix bounds the
			// subtrees whose names could not be enumerated.
			prefix := pattern
			for pathGlobHasMeta(prefix) {
				prefix = filepath.Dir(prefix)
			}
			r.hold(prefix)
			// A tenant can break one directory of the pattern. That says
			// nothing about the sites beside it.
			if len(fs.failed) != 0 {
				prefix = ""
			}
			r.bound(0, append(fs.failed, prefix)...)
			r.add(src, pattern, "account_roots pattern could not be fully expanded", remedySiteRootAccess, SiteIssueGap)
		}
		found := false
		for _, m := range matches {
			if r.stopped() {
				return
			}
			if r.configuredMatch(m, byID) {
				found = true
			}
		}
		if complete && !found {
			if _, known := r.byPath[pattern]; known && !pathGlobHasMeta(pattern) {
				r.refuse(pattern)
				r.add(src, pattern, errSiteMatchChanged.Error(), remedySiteRootChanged, SiteIssueGap)
			} else {
				r.add(src, pattern, "account_roots pattern matches no directory", remedySiteConfigured, SiteIssueWarn)
			}
		}
	}
}

// A single configured glob can span every account on the host.
type siteGlobFS struct {
	pathGlobFS
	ctx     context.Context
	parents map[string]os.FileInfo
	// failed lists the directories that could not be read.
	failed []string
}

func (fs *siteGlobFS) Stat(path string) (os.FileInfo, error) {
	if err := fs.ctx.Err(); err != nil {
		return nil, err
	}
	info, err := statSiteMatch(fs.pathGlobFS, path)
	if err != nil && !webRootAbsent(err) {
		fs.failed = append(fs.failed, path)
	}
	if err == nil && info.IsDir() {
		if fs.parents == nil {
			fs.parents = make(map[string]os.FileInfo)
		}
		fs.parents[path] = info
	}
	return info, err
}

// checkedPathGlob stats each parent before listing it. Even an empty
// listing can go stale while a later sibling is being read. Keep only
// changed parents so none of their old entries can authorize a new site.
func (fs *siteGlobFS) checkParents() bool {
	for path, before := range fs.parents {
		if fs.ctx.Err() != nil {
			return false
		}
		after, err := fs.pathGlobFS.Stat(path)
		if err == nil && sameConfiguredDirectory(before, after) {
			delete(fs.parents, path)
		}
	}
	return len(fs.parents) == 0
}

func (fs *siteGlobFS) belowChangedParent(path string) bool {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if _, changed := fs.parents[dir]; changed {
			return true
		}
		if dir == "/" {
			return false
		}
	}
}

var errSiteMatchChanged = errors.New("site directory changed during discovery")

// Each glob step has already seen the entry. Only a dangling link can
// still be present without its target.
func statSiteMatch(fs pathGlobFS, path string) (os.FileInfo, error) {
	info, err := fs.Stat(path)
	if os.IsNotExist(err) {
		link, linkErr := fs.Lstat(path)
		if linkErr != nil || link.Mode()&os.ModeSymlink == 0 {
			return nil, errSiteMatchChanged
		}
	}
	return info, err
}

func (fs *siteGlobFS) ReadDir(path string) ([]os.DirEntry, error) {
	entries, err := fs.readDir(path)
	if err != nil {
		fs.failed = append(fs.failed, path)
	}
	// checkedPathGlob treats ENOENT as absence, but Stat saw this directory.
	if webRootAbsent(err) {
		return nil, errSiteMatchChanged
	}
	return entries, err
}

func (fs *siteGlobFS) readDir(path string) ([]os.DirEntry, error) {
	// A lexical jail check misses a parent reached through a configured link.
	if len(jailMountRoots()) == 0 {
		return fs.pathGlobFS.ReadDir(path)
	}
	dir, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	return readScanDirIn(fs.pathGlobFS, dir)
}

type siteDirectoryID struct{ dev, ino uint64 }

func configuredIdentity(info os.FileInfo) (siteDirectoryID, uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return siteDirectoryID{}, 0, false
	}
	return siteDirectoryID{uint64(st.Dev), st.Ino}, st.Uid, true
}

func sameConfiguredDirectory(a, b os.FileInfo) bool {
	id, uid, ok := configuredIdentity(a)
	other, owner, valid := configuredIdentity(b)
	return ok && valid && id == other && uid == owner
}

// configuredMatch adds one glob match and reports whether it named a
// directory, even one that could not be used.
func (r *siteRootsResolver) configuredMatch(m string, byID map[siteDirectoryID]int) bool {
	src := SiteSource{Kind: "account_roots", Path: m}
	var canonical string
	refused := func(reason, remedy string) bool {
		r.refuse(m)
		r.hold(canonical)
		r.bound(src.chooser, canonical)
		r.add(src, m, reason, remedy, SiteIssueGap)
		return true
	}
	changed := func() bool {
		return refused("site directory changed during discovery", remedySiteRootChanged)
	}
	_, known := r.byPath[m]
	info, err := statSiteMatch(osFS, m)
	switch {
	case err == errSiteMatchChanged || known && os.IsNotExist(err):
		return changed()
	case os.IsNotExist(err):
		return false
	case err != nil:
		return refused(err.Error(), remedySiteRootAccess)
	case !info.IsDir():
		if known {
			return changed()
		}
		return false
	}
	canonical, err = filepath.EvalSymlinks(m)
	if err != nil {
		return refused(err.Error(), remedySiteRootAccess)
	}
	if canonical != m {
		src.chooser = siteLinkChooser(m, canonical)
	}
	if known && canonical != m {
		return changed()
	}
	if InJailMount(canonical) {
		return true
	}
	observed, observedUID, ok := configuredIdentity(info)
	if !ok {
		return refused("directory identity unavailable", remedySiteRootAccess)
	}
	dir, pinned, err := openConfiguredSite(canonical)
	if err != nil {
		return refused(err.Error(), remedySiteRootAccess)
	}
	// Hold the original directory across owner lookup to prevent inode reuse.
	defer func() { _ = dir.Close() }()
	id, uid, ok := configuredIdentity(pinned)
	if !ok || id != observed || uid != observedUID {
		return changed()
	}
	rec, joined := byID[id]
	// A replacement may itself already be a known site. Prefer an
	// exact path and check its identity before merging any aliases.
	if i, taken := r.byPath[canonical]; taken {
		rec, joined = i, true
	}
	if joined {
		root := r.roots[rec]
		if root.Dev != id.dev || root.Ino != id.ino || root.UID != uid {
			return changed()
		}
	}

	name, eligible, err := r.records.owner(uid)
	// Owner lookup reads external account data. Check both ends of the
	// mapping again before committing the source to the snapshot.
	target, resolveErr := filepath.EvalSymlinks(m)
	if resolveErr != nil || target != canonical {
		return changed()
	}
	reopened, again, openErr := openConfiguredSite(canonical)
	if openErr != nil {
		return changed()
	}
	defer func() { _ = reopened.Close() }()
	if !sameConfiguredDirectory(pinned, again) {
		return changed()
	}

	if !joined {
		rec = len(r.roots)
		r.byPath[canonical], byID[id] = rec, rec
		r.roots = append(r.roots, SiteRoot{Path: canonical, Dev: id.dev, Ino: id.ino, UID: uid})
	}
	root := &r.roots[rec]
	src.Uses = SiteUseScan
	// Only the original literal match can pass the no-follow check.
	if m == canonical && root.Path == m {
		src.Uses = siteSourceUses(false)
	}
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
