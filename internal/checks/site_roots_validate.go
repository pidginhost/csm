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

// Seams for tests: the pinned lookup of one path entry, the final reopen
// and the owner lookup.
var (
	siteRootEntry  = openPinnedEntry
	siteRootReopen = reopenSiteRoot
	siteOwner      = platform.SiteOwner
)

const (
	remedySiteRootPath    = "Point the directive at a directory outside system trees, reached only through root-owned links or links owned by the site owner."
	remedySiteRootAbsent  = "Create the directory or remove the directive."
	remedySiteRootAccess  = "Check the permissions of every directory on the path, then rerun discovery."
	remedySiteRootChanged = "Rerun discovery once the site directory stops changing."
	remedySiteRootOwner   = "Fix the local account records or the UID_MIN setting so the site owner can be resolved."
)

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
}

type siteRootDir struct {
	dir  *safepath.Dir
	info os.FileInfo
}

// A canonical reopen alone cannot detect a rotated source link, a change
// of owner, or a replaced ancestor with the same leaf moved back under it.
type siteRootStep struct {
	dev, ino uint64
	uid      uint32
	mode     os.FileMode
	target   string
}

// siteRootWalk resolves a path from /, one pinned component at a time.
type siteRootWalk struct {
	stack []siteRootDir
	names []string
	links []siteRootLink
	steps []siteRootStep
	final os.FileInfo

	tenantPath string
	tenantUID  uint32
	treeIssue  *siteRootFailure
}

// The first non-root directory can control every name beneath it, even
// root-owned links moved into place. Its owner stays the only non-root
// owner across ".." and links. An absolute target may retrace the trusted
// ancestors.
func (w *siteRootWalk) observe(path, target string, info os.FileInfo) {
	st := info.Sys().(*syscall.Stat_t)
	w.steps = append(w.steps, siteRootStep{uint64(st.Dev), st.Ino, st.Uid, info.Mode(), target})
	parent := w.top().info
	switch {
	// Group write grants nothing: whatever a member puts in place still
	// faces the owner checks and the replay.
	case parent.Mode().Perm()&0o002 != 0 && (parent.Mode()&os.ModeSticky == 0 ||
		target != "" && st.Uid != 0 && st.Uid != siteRootUID(parent)):
		w.treeIssue = &siteRootFailure{path, "entry can be replaced in a shared directory", remedySiteRootPath, siteRootFailGap}
	// A member of a non-root group could rename a root-owned link here and
	// give it root's authority, unless the sticky bit keeps root's entries.
	// Directories still face the owner checks.
	case target != "" && st.Uid == 0 && siteRootUID(parent) == 0 && parent.Mode()&os.ModeSticky == 0 &&
		parent.Mode().Perm()&0o020 != 0 && parent.Sys().(*syscall.Stat_t).Gid != 0:
		w.treeIssue = &siteRootFailure{path, "entry can be replaced in a shared directory", remedySiteRootPath, siteRootFailGap}
	case w.tenantPath == "" && target == "" && st.Uid != 0:
		w.tenantPath, w.tenantUID = path, st.Uid
	case w.tenantPath != "" && st.Uid != 0 && st.Uid != w.tenantUID:
		w.treeIssue = &siteRootFailure{path, "path crosses directory owners", remedySiteRootPath, siteRootFailGap}
	}
}

// linkOwner is the UID whose authority a link carries. The tenant can move
// a root-owned link into its own tree, so there the link answers to the
// same owner checks as one the tenant made. Beyond that tree the tenant's
// own links already bind the final directory to the tenant.
func (w *siteRootWalk) linkOwner(info os.FileInfo) uint32 {
	uid := siteRootUID(info)
	if uid == 0 && w.tenantPath != "" && safepath.Within(w.canonical(), w.tenantPath) {
		return w.tenantUID
	}
	return uid
}

func (w *siteRootWalk) close() {
	for _, d := range w.stack {
		_ = d.dir.Close()
	}
	w.stack = nil
}

func (w *siteRootWalk) top() siteRootDir { return w.stack[len(w.stack)-1] }

func (w *siteRootWalk) pop() {
	_ = w.top().dir.Close()
	w.stack, w.names = w.stack[:len(w.stack)-1], w.names[:len(w.names)-1]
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
		w.observe(current, target, info)
		if target != "" {
			w.links = append(w.links, siteRootLink{path: current, uid: w.linkOwner(info), remaining: len(queue)})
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

// resolveSiteRootPath validates one declared root: the declared and final
// paths pass the site path policy, every link qualifies, and the final
// directory reopened from / is the one the walk reached. Its owner decides
// the account. ok is false when no root results; issues say why unless the
// absence is ordinary.
func resolveSiteRootPath(c siteRootCandidate) (root SiteRoot, issues []SiteIssue, ok bool) {
	src := c.Source
	fail := func(path, reason, remedy string, severity SiteIssueSeverity) (SiteRoot, []SiteIssue, bool) {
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
	src.Links = w.linkPaths()
	var finalUID uint32
	var name string
	var eligible bool
	var ownerErr error
	if w.final != nil {
		finalUID = siteRootUID(w.final)
		name, eligible, ownerErr = siteOwner(finalUID)
		if c.home != nil && eligible && name != c.home.account {
			return fail(c.home.path, "account changed during discovery", remedySiteRootChanged, SiteIssueGap)
		}
	}
	// Report a bad link target even if a later component also failed.
	for _, l := range w.links {
		if !l.resolved || l.uid == 0 {
			continue
		}
		linkEligible, err := eligible, ownerErr
		if l.uid != finalUID {
			_, linkEligible, err = siteOwner(l.uid)
		}
		switch {
		case err != nil:
			return fail(l.path, "link owner lookup failed: "+err.Error(), remedySiteRootOwner, SiteIssueGap)
		case !linkEligible:
			return fail(l.path, "link owner is not a regular account", remedySiteRootPath, SiteIssueGap)
		case l.targetUID != l.uid:
			return fail(l.path, "link target has a different owner", remedySiteRootPath, SiteIssueGap)
		case w.final != nil && finalUID != l.uid:
			return fail(l.path, "site directory has a different owner", remedySiteRootPath, SiteIssueGap)
		}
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
	if !sameWebConfigInode(w.final, info) || siteRootUID(info) != finalUID {
		return fail(canonical, "replaced after validation", remedySiteRootChanged, SiteIssueGap)
	}

	// Keep the final directory pinned without doubling the descriptor
	// cost of deep paths during the second walk.
	for len(w.stack) > 1 {
		_ = w.stack[0].dir.Close()
		w.stack = w.stack[1:]
	}

	// Replay from the declaration, including entries discarded by an
	// absolute link or "..". Identical targets imply identical lookup names.
	var check siteRootWalk
	defer check.close()
	if check.resolve(declared, c.home) != nil || !slices.Equal(w.steps, check.steps) {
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
