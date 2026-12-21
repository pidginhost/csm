//go:build linux

package checks

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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
	siteRootReopen = safepath.OpenDirNoFollow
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

// siteRootWalk resolves a path from /, one pinned component at a time.
type siteRootWalk struct {
	stack []siteRootDir
	names []string
	links []siteRootLink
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
func (w *siteRootWalk) resolve(path string) *siteRootFailure {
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
	for {
		w.settle(len(queue))
		if len(queue) == 0 {
			return nil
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
		case target != "":
			w.links = append(w.links, siteRootLink{path: current, uid: siteRootUID(info), remaining: len(queue)})
			if len(w.links) > webConfigMaxLinks {
				return &siteRootFailure{current, "link loop or more than 40 links", remedySiteRootPath, siteRootFailLinkAbsent}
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
	case platform.RefusedSiteRoot(declared):
		return fail(declared, "refused site root", remedySiteRootPath, SiteIssueGap)
	}

	var w siteRootWalk
	defer w.close()
	failure := w.resolve(declared)
	src.Links = w.linkPaths()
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
	final := w.top().info
	finalUID := siteRootUID(final)
	switch {
	case strings.ContainsFunc(canonical, unicode.IsControl):
		return fail(canonical, "control characters in path", remedySiteRootPath, SiteIssueGap)
	case platform.RefusedSiteRoot(canonical):
		return fail(canonical, "refused site root", remedySiteRootPath, SiteIssueGap)
	}
	for _, l := range w.links {
		if l.uid == 0 {
			continue
		}
		_, eligible, err := siteOwner(l.uid)
		switch {
		case err != nil:
			return fail(l.path, "link owner lookup failed: "+err.Error(), remedySiteRootOwner, SiteIssueGap)
		case !eligible:
			return fail(l.path, "link owner is not a regular account", remedySiteRootPath, SiteIssueGap)
		case l.targetUID != l.uid:
			return fail(l.path, "link target has a different owner", remedySiteRootPath, SiteIssueGap)
		case finalUID != l.uid:
			return fail(l.path, "site directory has a different owner", remedySiteRootPath, SiteIssueGap)
		}
	}

	reopened, err := siteRootReopen(canonical)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fail(canonical, "disappeared after validation", remedySiteRootChanged, SiteIssueGap)
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
		return fail(canonical, "replaced after validation", remedySiteRootChanged, SiteIssueGap)
	case err != nil:
		f := siteRootErrFailure(canonical, err)
		return fail(f.path, f.reason, f.remedy, SiteIssueGap)
	}
	info, err := reopened.Info()
	_ = reopened.Close()
	if err != nil || !sameWebConfigInode(final, info) {
		return fail(canonical, "replaced after validation", remedySiteRootChanged, SiteIssueGap)
	}

	st := info.Sys().(*syscall.Stat_t)
	root = SiteRoot{Path: canonical, Dev: uint64(st.Dev), Ino: st.Ino, UID: finalUID}
	name, eligible, err := siteOwner(finalUID)
	switch {
	case err != nil:
		src.Uses &^= SiteUseFileAction | SiteUseAccountResponse
		issues = append(issues, newSiteIssue(src, canonical, "owner lookup failed: "+err.Error(), remedySiteRootOwner, SiteIssueGap))
	case eligible:
		root.Account = name
	default:
		src.Uses &^= SiteUseAccountResponse
	}
	root.Sources = []SiteSource{src}
	return root, issues, true
}
