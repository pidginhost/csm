//go:build linux

package checks

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

// Seams for tests: the pinned lookup of one path entry and the final reopen.
var (
	siteRootEntry  = openPinnedEntry
	siteRootReopen = reopenSiteRoot
)

// FakeSiteHostForTest makes site discovery read the real files of the host
// info describes, whoever owns them, with no account owners, and returns a
// function that restores it. For tests outside this package.
func FakeSiteHostForTest(info platform.Info, fixture string) func() {
	prevPlatform, prevInput, prevOwner := siteRootsPlatform, siteConfigInput, siteOwner
	siteRootsPlatform = func() platform.Info { return info }
	siteConfigInput = func() webConfigInput { return auditWebConfigInput{} }
	siteOwner = func(uint32) (string, bool, error) { return "", false, nil }
	// A user namespace can map /tmp to an unrelated UID. Model only
	// ancestors of the fixture as root-owned, including on retrace.
	prevEntry := siteRootEntry
	siteRootEntry = func(parent *safepath.Dir, path, name string, judge func(string, os.FileInfo) error) (*safepath.Dir, *os.File, string, os.FileInfo, error) {
		dir, file, target, entry, err := prevEntry(parent, path, name, judge)
		if err == nil && strings.HasPrefix(fixture, path+"/") {
			st := *entry.Sys().(*syscall.Stat_t)
			st.Uid = 0
			entry = siteFixtureAncestor{entry, &st}
		}
		return dir, file, target, entry, err
	}
	return func() {
		siteRootsPlatform, siteConfigInput, siteOwner = prevPlatform, prevInput, prevOwner
		siteRootEntry = prevEntry
	}
}

type siteFixtureAncestor struct {
	os.FileInfo
	stat *syscall.Stat_t
}

func (a siteFixtureAncestor) Sys() any { return a.stat }

// errSiteRootFile stops the walk at a regular file before it is opened: a
// file target is never read.
var errSiteRootFile = errors.New("regular file")

func siteRootJudge(_ string, info os.FileInfo) error {
	if info.Mode().IsRegular() {
		return errSiteRootFile
	}
	return nil
}

type siteRootFailKind uint8

const (
	siteRootFailGap siteRootFailKind = iota
	// siteRootFailAbsent is a missing literal component.
	siteRootFailAbsent
	// siteRootFailLinkAbsent is a dangling link, a loop or too many links.
	siteRootFailLinkAbsent
	// siteRootFailFile is a regular file as the final target.
	siteRootFailFile
)

type siteRootFailure struct {
	path, reason, remedy string
	kind                 siteRootFailKind
}

// siteRootLink is one link followed. Its target directory is the one the
// walk stands in once the queue is back to remaining entries.
type siteRootLink struct {
	path      string
	uid       uint32
	remaining int
	resolved  bool
	targetUID uint32
	// holder owns the directory the link is in. tree is the topmost
	// directory above the link that the link's owner owns, "" when none is.
	holder uint32
	tree   string
}

type siteRootDir struct {
	dir  *safepath.Dir
	info os.FileInfo
}

// A canonical reopen alone cannot detect a rotated source link, a change
// of owner, or a replaced ancestor with the same leaf moved back under it.
type siteRootStep struct {
	name   string
	info   os.FileInfo
	target string
	popped bool
}

// siteRootWalk resolves a path from /, one pinned component at a time.
type siteRootWalk struct {
	stack []siteRootDir
	names []string
	links []siteRootLink
	steps []siteRootStep
	final os.FileInfo
	// absent is the first missing component, also behind a link.
	absent string

	tenantUID uint32
	treeIssue *siteRootFailure
}

// The first non-root directory can control every name beneath it, even
// root-owned links moved into place. Its owner stays the only non-root
// owner across ".." and links. An absolute target may retrace the trusted
// ancestors.
func (w *siteRootWalk) observe(path, name, target string, info os.FileInfo) {
	st := info.Sys().(*syscall.Stat_t)
	w.steps = append(w.steps, siteRootStep{name: name, info: info, target: target})
	parent := w.top().info
	switch {
	// Group write grants nothing: whatever a member puts in place still
	// faces the owner checks and the replay.
	case parent.Mode().Perm()&0o002 != 0 && (parent.Mode()&os.ModeSticky == 0 ||
		target != "" && st.Uid != 0 && st.Uid != siteRootUID(parent)):
		w.treeIssue = &siteRootFailure{path, "entry can be replaced in a shared directory", remedySiteSharedAll, siteRootFailGap}
	// A member of a non-root group could rename a root-owned link here and
	// give it root's authority, unless the sticky bit keeps root's entries.
	// Directories still face the owner checks.
	case target != "" && st.Uid == 0 && siteRootUID(parent) == 0 && parent.Mode()&os.ModeSticky == 0 &&
		parent.Mode().Perm()&0o020 != 0 && parent.Sys().(*syscall.Stat_t).Gid != 0:
		w.treeIssue = &siteRootFailure{path, "entry can be replaced in a shared directory", remedySiteSharedGroup, siteRootFailGap}
	case w.tenantUID == 0 && target == "":
		w.tenantUID = st.Uid
	case w.tenantUID != 0 && st.Uid != 0 && st.Uid != w.tenantUID:
		w.treeIssue = &siteRootFailure{path, "path crosses directory owners", remedySiteTreeOwner, siteRootFailGap}
	}
}

// The tenant can move a root-owned link anywhere under a directory it
// controls. Use the current ancestry, including after leaving one tenant
// tree and entering another directory under the same UID.
func (w *siteRootWalk) linkOwner(info os.FileInfo) uint32 {
	if uid := siteRootUID(info); uid != 0 {
		return uid
	}
	for _, ancestor := range w.stack[1:] {
		if uid := siteRootUID(ancestor.info); uid != 0 {
			return uid
		}
	}
	return 0
}

// tree is the topmost directory of the current branch that uid owns.
func (w *siteRootWalk) tree(uid uint32) string {
	for i, d := range w.stack[1:] {
		if siteRootUID(d.info) == uid {
			return "/" + strings.Join(w.names[:i+1], "/")
		}
	}
	return ""
}

func (w *siteRootWalk) close() {
	for _, d := range w.stack {
		_ = d.dir.Close()
	}
}

func (w *siteRootWalk) top() siteRootDir { return w.stack[len(w.stack)-1] }

func (w *siteRootWalk) pop() {
	// Record how to retrace a discarded branch without holding descriptors
	// for every directory ever visited by a long link chain.
	w.steps = append(w.steps, siteRootStep{name: w.names[len(w.names)-1], info: w.top().info, popped: true})
	_ = w.detach().Close()
}

func (w *siteRootWalk) detach() *safepath.Dir {
	dir := w.top().dir
	w.stack, w.names = w.stack[:len(w.stack)-1], w.names[:len(w.names)-1]
	return dir
}

func sameSiteEntry(a, b os.FileInfo) bool {
	before, after := a.Sys().(*syscall.Stat_t), b.Sys().(*syscall.Stat_t)
	return sameWebConfigInode(a, b) && a.Mode() == b.Mode() &&
		before.Uid == after.Uid && before.Gid == after.Gid
}

// Check each name back to /, including parents left by absolute links
// and "..". A second forward walk can miss a rename behind it while it
// is opening a descendant in the old, still pinned directory.
func (w *siteRootWalk) retrace() bool {
	canonical, leaf := w.canonical(), w.top().dir
	for _, s := range slices.Backward(w.steps) {
		parent := w.top()
		path := w.canonical()
		if !s.popped && s.target == "" {
			parent = w.stack[len(w.stack)-2]
		} else {
			path = filepath.Join(path, s.name)
		}
		dir, _, target, info, err := siteRootEntry(parent.dir, path, s.name, siteRootJudge)
		if err != nil {
			return false
		}
		match := target == s.target && sameSiteEntry(s.info, info)
		if dir != nil && (!match || !s.popped) {
			_ = dir.Close()
		}
		if !match {
			return false
		}
		if s.popped {
			w.stack = append(w.stack, siteRootDir{dir, info})
			w.names = append(w.names, s.name)
		} else if dir != nil {
			d := w.detach()
			if d == leaf {
				// Prevent inode reuse until the final no-follow reopen.
				defer func() { _ = leaf.Close() }()
			} else {
				_ = d.Close()
			}
		}
	}
	info, err := siteRootReopen(canonical)
	return err == nil && sameSiteEntry(w.final, info)
}

func (w *siteRootWalk) canonical() string { return "/" + strings.Join(w.names, "/") }

func (w *siteRootWalk) linkPaths() []string {
	var out []string
	for _, l := range w.links {
		out = append(out, l.path)
	}
	return out
}

// settle records the target directory of every link whose target the walk
// has just finished.
func (w *siteRootWalk) settle(remaining int) {
	for i := range w.links {
		if l := &w.links[i]; !l.resolved && l.remaining == remaining {
			l.resolved, l.targetUID = true, siteRootUID(w.top().info)
		}
	}
}

// pending is the innermost link whose target is not yet reached.
func (w *siteRootWalk) pending() string {
	for i := len(w.links) - 1; i >= 0; i-- {
		if !w.links[i].resolved {
			return w.links[i].path
		}
	}
	return ""
}

// resolve walks path in filesystem order. A link is read from its pinned
// parent and its target replaces it in the queue, so a following ".."
// leaves the target, never the link's own directory. No component is
// opened inside a forbidden tree or a jail mount.
func (w *siteRootWalk) resolve(path string, home *apacheUserHome) *siteRootFailure {
	root, err := safepath.OpenDirNoFollow("/")
	if err != nil {
		return siteRootErrFailure("/", err)
	}
	info, err := root.Info()
	if err != nil {
		_ = root.Close()
		return siteRootErrFailure("/", err)
	}
	w.stack = []siteRootDir{{root, info}}
	queue := splitSitePath(path)
	// Count from the end so a linked home base cannot shift the home entry.
	var homeSuffix int
	if home != nil {
		homeSuffix = len(queue) - len(splitSitePath(home.path))
	}
	for {
		w.settle(len(queue))
		if len(queue) == 0 {
			w.final = w.top().info
			return w.treeIssue
		}
		if w.treeIssue != nil {
			return w.treeIssue
		}
		name := queue[0]
		queue = queue[1:]
		switch name {
		case ".":
			continue
		case "..":
			if len(w.stack) > 1 {
				w.pop()
			}
			continue
		}
		current := "/" + strings.Join(append(w.names[:len(w.names):len(w.names)], name), "/")
		switch {
		case platform.InForbiddenSiteTree(current):
			return &siteRootFailure{current, "forbidden system tree", remedySiteRootPath, siteRootFailGap}
		case InJailMount(current):
			return &siteRootFailure{current, "inside a jailed-shell mount", remedySiteRootPath, siteRootFailGap}
		}
		dir, _, target, info, err := siteRootEntry(w.top().dir, current, name, siteRootJudge)
		switch {
		case errors.Is(err, errSiteRootFile) && len(queue) == 0:
			return &siteRootFailure{current, "not a directory", remedySiteRootPath, siteRootFailFile}
		case errors.Is(err, errSiteRootFile):
			return &siteRootFailure{current, "not a directory", remedySiteRootPath, siteRootFailGap}
		case errors.Is(err, fs.ErrNotExist):
			w.absent = current
			if link := w.pending(); link != "" {
				return &siteRootFailure{link, "link target does not exist", remedySiteRootPath, siteRootFailLinkAbsent}
			}
			return &siteRootFailure{current, "directory does not exist", remedySiteRootAbsent, siteRootFailAbsent}
		case err != nil:
			return siteRootErrFailure(current, err)
		}
		if home != nil && len(queue) == homeSuffix && w.pending() == "" {
			if target != "" || !sameWebConfigInode(home.info, info) || siteRootUID(home.info) != siteRootUID(info) {
				if dir != nil {
					_ = dir.Close()
				}
				return &siteRootFailure{home.path, "home changed during discovery", remedySiteRootChanged, siteRootFailGap}
			}
			home = nil
		}
		w.observe(current, name, target, info)
		if target != "" {
			uid := w.linkOwner(info)
			w.links = append(w.links, siteRootLink{path: current, uid: uid, remaining: len(queue), holder: siteRootUID(w.top().info), tree: w.tree(uid)})
			if w.treeIssue != nil {
				return w.treeIssue
			}
			if len(w.links) > webConfigMaxLinks {
				return &siteRootFailure{current, "link loop or more than 40 links", remedySiteRootPath, siteRootFailLinkAbsent}
			}
			if strings.ContainsFunc(target, unicode.IsControl) {
				return &siteRootFailure{current, "control characters in link target", remedySiteRootPath, siteRootFailGap}
			}
			if filepath.IsAbs(target) {
				for len(w.stack) > 1 {
					w.pop()
				}
			}
			queue = append(splitSitePath(target), queue...)
			continue
		}
		w.stack, w.names = append(w.stack, siteRootDir{dir, info}), append(w.names, name)
	}
}

// splitSitePath keeps "." and ".." for the walk to resolve in order.
func splitSitePath(path string) []string {
	return strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
}

func siteRootErrFailure(path string, err error) *siteRootFailure {
	var untrusted *webConfigUntrusted
	var errno syscall.Errno
	switch {
	case errors.As(err, &untrusted) && untrusted.reason == "replaced during open":
		return &siteRootFailure{path, "replaced during resolution", remedySiteRootChanged, siteRootFailGap}
	case errors.As(err, &untrusted):
		return &siteRootFailure{path, untrusted.reason, remedySiteRootPath, siteRootFailGap}
	case errors.As(err, &errno):
		return &siteRootFailure{path, errno.Error(), remedySiteRootAccess, siteRootFailGap}
	}
	return &siteRootFailure{path, err.Error(), remedySiteRootAccess, siteRootFailGap}
}

func siteRootUID(info os.FileInfo) uint32 { return info.Sys().(*syscall.Stat_t).Uid }

func reopenSiteRoot(path string) (os.FileInfo, error) {
	dir, err := safepath.OpenDirNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return dir.Info()
}

// normalizeSiteRootPath collapses repeated and trailing separators. It
// keeps "." and "..": the path policy refuses a declared "..".
func normalizeSiteRootPath(path string) (string, string) {
	switch {
	case path == "":
		return "", "empty path"
	case strings.ContainsFunc(path, unicode.IsControl):
		return "", "control characters in path"
	case !strings.HasPrefix(path, "/"):
		return "", "relative path"
	}
	return "/" + strings.Join(splitSitePath(path), "/"), ""
}

// siteFileAliasKinds map a URL to a filesystem path that may be a single
// file. Such a file is an ordinary mapping, not a site.
var siteFileAliasKinds = map[string]bool{
	"Alias": true, "ScriptAlias": true, "AliasMatch": true, "ScriptAliasMatch": true, "alias": true,
}

// linkFailure reports the first followed link whose owner may not decide where
// the walk ends: only root, or the account that also owns the target and the
// final directory. eligible and ownerErr are the final owner's lookup.
func (w *siteRootWalk) linkFailure(records siteAccountRecords, eligible bool, ownerErr error) *siteRootFailure {
	var finalUID uint32
	if w.final != nil {
		finalUID = siteRootUID(w.final)
	}
	for _, l := range w.links {
		if !l.resolved || l.uid == 0 {
			continue
		}
		linkEligible, err := eligible, ownerErr
		if l.uid != finalUID {
			_, linkEligible, err = records.owner(l.uid)
		}
		switch {
		case err != nil:
			return &siteRootFailure{l.path, "link owner lookup failed: " + err.Error(), remedySiteRootOwner, siteRootFailGap}
		case !linkEligible:
			return &siteRootFailure{l.path, "link owner is not a regular account", remedySiteRootPath, siteRootFailGap}
		case l.targetUID != l.uid:
			return &siteRootFailure{l.path, "link target has a different owner", remedySiteRootPath, siteRootFailGap}
		case w.final != nil && finalUID != l.uid:
			return &siteRootFailure{l.path, "site directory has a different owner", remedySiteRootPath, siteRootFailGap}
		}
	}
	return nil
}

// end is where the walk stopped: the final directory, the missing name or the
// component that failed.
func (w *siteRootWalk) end(failure *siteRootFailure) string {
	switch {
	case w.final != nil:
		return w.canonical()
	case w.absent != "":
		return w.absent
	}
	return failure.path
}

// chooser says who decided that the walk reaches end, and lists the links up
// to the one that settles it, each with who led the walk to it. The result is
// 0 for the declaration, for root's links and for an account's link that stays
// in the tree it is in, and the account for a link to something else the
// account owns. A link that breaks the rules of linkFailure makes it noSiteUID
// whatever the later links are. So does one without a target directory whose
// next hop is in a directory its owner does not own.
func (w *siteRootWalk) chooser(end string, records siteAccountRecords) (uid uint32, links []siteBoundary) {
	for i, l := range w.links {
		links = append(links, siteBoundary{l.path, uid})
		if l.uid == 0 {
			continue
		}
		next, holder := end, siteRootUID(w.top().info)
		if i+1 < len(w.links) {
			next, holder = w.links[i+1].path, w.links[i+1].holder
		}
		if l.resolved {
			holder = l.targetUID
		}
		_, eligible, err := records.owner(l.uid)
		if err != nil || !eligible || holder != l.uid || uid != 0 && uid != l.uid {
			return noSiteUID, links
		}
		if l.tree == "" || !isPathWithinOrEqual(next, l.tree) {
			uid = l.uid
		}
	}
	return uid, links
}

// followSiteLinks returns the directory path leads to when every link on it
// could also lead a site root there, and who chose it. The path policy does
// not apply: path is a parent of sites, not a site.
func followSiteLinks(path string, records siteAccountRecords) (boundary siteBoundary, ok bool) {
	var w siteRootWalk
	defer w.close()
	if w.resolve(path, nil) != nil {
		return boundary, false
	}
	boundary.path = w.canonical()
	boundary.uid, _ = w.chooser(boundary.path, records)
	return boundary, boundary.uid != noSiteUID && w.retrace()
}

// siteLinkChooser says who chose that path leads to canonical, even when no
// site root may be there.
func siteLinkChooser(path, canonical string, records siteAccountRecords) uint32 {
	var w siteRootWalk
	defer w.close()
	end := w.end(w.resolve(path, nil))
	// The links may have moved since canonical was read.
	if !isPathWithinOrEqual(canonical, end) {
		return noSiteUID
	}
	uid, _ := w.chooser(end, records)
	return uid
}

// resolveSiteRootPath validates one declared root: the declared and final
// paths pass the site path policy, every link qualifies, and the final
// directory reopened from / is the one the walk reached. Its owner decides
// the account. ok is false when no root results; issues say why unless the
// absence is ordinary.
func resolveSiteRootPath(c siteRootCandidate) (root SiteRoot, issues []SiteIssue, ok bool) {
	src := c.Source
	if c.resolver == nil {
		c.resolver = &siteRootsResolver{}
	}
	var resolved string
	var links []siteBoundary
	fail := func(path, reason, remedy string, severity SiteIssueSeverity) (SiteRoot, []SiteIssue, bool) {
		if severity == SiteIssueGap {
			c.resolver.hold(c.Path, path, resolved)
			c.resolver.boundaries = append(c.resolver.boundaries, links...)
			c.resolver.bound(0, c.Path)
			c.resolver.bound(src.chooser, path, resolved)
		}
		return SiteRoot{}, []SiteIssue{newSiteIssue(src, path, reason, remedy, severity)}, false
	}
	declared, reason := normalizeSiteRootPath(c.Path)
	switch {
	case reason != "":
		return fail(c.Path, reason, remedySiteRootPath, SiteIssueGap)
	case strings.ContainsFunc(src.Path, unicode.IsControl):
		// Apache's lexical cleanup can discard a control-bearing component.
		return fail(src.Path, "control characters in path", remedySiteRootPath, SiteIssueGap)
	case platform.RefusedSiteRoot(declared):
		return fail(declared, "refused site root", remedySiteRootPath, SiteIssueGap)
	}

	var w siteRootWalk
	defer w.close()
	failure := w.resolve(declared, c.home)
	src.chooser, links = w.chooser(w.end(failure), c.resolver.records)
	// Unlike a refused path, a missing one holds back no purge.
	c.resolver.bound(src.chooser, w.absent)
	src.Links = w.linkPaths()
	var finalUID uint32
	var name string
	var eligible bool
	var ownerErr error
	if w.final != nil {
		resolved = w.canonical()
		finalUID = siteRootUID(w.final)
		if c.home == nil {
			name, eligible, ownerErr = c.resolver.records.owner(finalUID)
		} else {
			// A UserDir mapping requires a registered home, even when the
			// final directory is root-owned and has no account. One discovery
			// reads the accounts once, so a change during it shows next run.
			accounts, err := c.resolver.records.list()
			if err != nil {
				return fail(c.home.path, "account enumeration failed: "+err.Error(), remedyApacheAccounts, SiteIssueGap)
			}
			if !slices.Contains(accounts, c.home.account) {
				return fail(c.home.path, "account changed during discovery", remedySiteRootChanged, SiteIssueGap)
			}
			if finalUID == c.home.account.UID {
				name, eligible = c.home.account.Name, true
			}
		}
	}
	// Report a bad link target even if a later component also failed.
	if bad := w.linkFailure(c.resolver.records, eligible, ownerErr); bad != nil {
		return fail(bad.path, bad.reason, bad.remedy, SiteIssueGap)
	}

	if failure != nil {
		userDir := src.Kind == "UserDir"
		switch {
		case failure.kind == siteRootFailFile && siteFileAliasKinds[src.Kind],
			failure.kind == siteRootFailAbsent && userDir,
			failure.kind == siteRootFailLinkAbsent && userDir:
			return SiteRoot{}, nil, false
		case failure.kind == siteRootFailAbsent:
			return fail(failure.path, failure.reason, failure.remedy, SiteIssueWarn)
		}
		return fail(failure.path, failure.reason, failure.remedy, SiteIssueGap)
	}

	canonical := w.canonical()
	if platform.RefusedSiteRoot(canonical) {
		return fail(canonical, "refused site root", remedySiteRootPath, SiteIssueGap)
	}

	info, err := siteRootReopen(canonical)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fail(canonical, "disappeared after validation", remedySiteRootChanged, SiteIssueGap)
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
		return fail(canonical, "replaced after validation", remedySiteRootChanged, SiteIssueGap)
	case err != nil:
		f := siteRootErrFailure(canonical, err)
		return fail(f.path, f.reason, f.remedy, SiteIssueGap)
	}
	if !sameSiteEntry(w.final, info) {
		return fail(canonical, "replaced after validation", remedySiteRootChanged, SiteIssueGap)
	}

	if !w.retrace() {
		return fail(declared, "mapping changed during validation", remedySiteRootChanged, SiteIssueGap)
	}

	st := info.Sys().(*syscall.Stat_t)
	root = SiteRoot{Path: canonical, Dev: uint64(st.Dev), Ino: st.Ino, UID: finalUID}
	switch {
	case ownerErr != nil:
		src.Uses &^= SiteUseFileAction | SiteUseAccountResponse
		issues = append(issues, newSiteIssue(src, canonical, "owner lookup failed: "+ownerErr.Error(), remedySiteRootOwner, SiteIssueGap))
	case eligible:
		root.Account = name
	default:
		src.Uses &^= SiteUseAccountResponse
	}
	root.Sources = []SiteSource{src}
	return root, issues, true
}
