package checks

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/platform"
)

const (
	remedyNginxSyntax  = "Fix the directive syntax; nginx -t reports it."
	remedyNginxContext = "Set root in http, server, location or a location if, and alias only in an unnamed location; nginx -t reports it."
	remedyNginxPrefix  = "Set a literal absolute root." + remedySiteCoverage
)

type nginxSiteRootExtractor struct {
	prefix   string
	children map[int][]nginxDirective
	roots    []siteRootCandidate
	issues   []SiteIssue
	seen     map[string]bool
}

// nginxSiteRoots extracts the site root candidates of an expanded nginx
// configuration: the root or alias each http server and location uses.
// The issues start with the reader's own problems. prefix is a verified
// absolute runtime prefix, or "" when none is known; it resolves relative
// paths and the compiled "html" default. Only literal paths count.
func nginxSiteRoots(dirs []nginxDirective, readerIssues []webConfigIssue, prefix string) ([]siteRootCandidate, []SiteIssue) {
	x := nginxSiteRootExtractor{children: make(map[int][]nginxDirective), seen: make(map[string]bool)}
	if filepath.IsAbs(prefix) && !slices.Contains(strings.Split(prefix, "/"), "..") {
		x.prefix = filepath.Clean(prefix)
	}
	for _, i := range readerIssues {
		x.issues = append(x.issues, siteIssueFromConfig(platform.WSNginx, i))
	}
	// nginx merges inherited settings after reading the whole block, so
	// index every block before resolving any mapping.
	for _, d := range dirs {
		if d.ParentID != 0 {
			x.children[d.ParentID] = append(x.children[d.ParentID], d)
		}
	}
	for _, h := range dirs {
		if h.Block && h.Name == "http" && h.Context == "" {
			x.http(h)
		}
	}
	return x.roots, x.issues
}

func (x *nginxSiteRootExtractor) http(h nginxDirective) {
	hmap, hset := x.mapping(h)
	defaults := x.defaults(h, nginxRootDefaults{})
	for _, s := range x.children[h.BlockID] {
		if !s.Block || s.Name != "server" {
			continue
		}
		smap, sset := x.mapping(s)
		if smap != nil {
			// Explicit roots count even when no request reaches them.
			x.emit(*smap, false)
		}
		for _, c := range x.children[s.BlockID] {
			switch {
			case c.Block && c.Name == "location":
				x.location(c)
			case c.Block && c.Name == "if":
				x.mapping(c)
			}
		}
		// An unresolved override never falls back to an inherited path.
		if sset || x.defaultCovered(s, defaults) {
			continue
		}
		switch {
		case hmap != nil:
			x.emit(*hmap, false)
		case hset:
		case x.prefix == "":
			x.issue(SiteSource{Kind: "root", File: s.File, Line: s.Line, Path: "html"}, "html", "no root is set and the location of nginx's default html directory is unknown", remedyNginxPrefix)
		default:
			x.root(filepath.Join(x.prefix, "html"), SiteSource{Kind: "root", File: s.File, Line: s.Line, Path: "html"})
		}
	}
}

// location adds the mappings a location and its nested scopes set. A
// location without one uses its parent's, which the parent already added.
func (x *nginxSiteRootExtractor) location(l nginxDirective) {
	if m, _ := x.mapping(l); m != nil {
		x.emit(*m, false)
	}
	for _, c := range x.children[l.BlockID] {
		switch {
		case !c.Block:
		case c.Name == "location":
			x.location(c)
		case c.Name == "if":
			if m, _ := x.mapping(c); m != nil {
				x.emit(*m, true)
			}
		case c.Name == "limit_except":
			x.mapping(c)
		}
	}
}

// mapping returns the one usable root or alias block b sets. set reports
// whether b overrides its parent at all; an override with problems is
// reported and leaves m nil.
func (x *nginxSiteRootExtractor) mapping(b nginxDirective) (m *nginxDirective, set bool) {
	named := len(b.Args) == 1 && strings.HasPrefix(b.Args[0], "@")
	aliasOK := b.Name == "location" && !named
	rootOK := b.Name != "limit_except" && (b.Name != "if" || b.Context == "location")
	for _, c := range x.children[b.BlockID] {
		if !nginxMapping(c) {
			continue
		}
		switch {
		case c.Block || len(c.Args) != 1 || c.Args[0] == "":
			// Never echo the arguments of a malformed directive.
			c.Args = nil
			x.directiveIssue(c, "malformed directive", remedyNginxSyntax)
		case !rootOK || c.Name == "alias" && !aliasOK:
			x.directiveIssue(c, "unsupported mapping context", remedyNginxContext)
		case set:
			x.directiveIssue(c, "conflicting mappings", remedyNginxSyntax)
		default:
			m = &c
		}
		if set {
			m = nil
		}
		set = true
	}
	return m, set
}

func nginxMapping(d nginxDirective) bool {
	return d.Name == "root" || d.Name == "alias"
}

// nginxRootDefaults follows settings that can make even a proxy use its
// root. A location can override proxy_store, including turning it off.
type nginxRootDefaults struct {
	tryFiles, errorPage, proxyStore bool
	proxyHeader, header, trailer    bool
}

func (x *nginxSiteRootExtractor) defaults(b nginxDirective, inherited nginxRootDefaults) nginxRootDefaults {
	children := x.children[b.BlockID]
	inherited.proxyHeader = nginxHeaderLookup(children, "proxy_set_header", inherited.proxyHeader)
	inherited.header = nginxHeaderLookup(children, "add_header", inherited.header)
	inherited.trailer = nginxHeaderLookup(children, "add_trailer", inherited.trailer)
	for _, d := range children {
		switch d.Name {
		case "try_files":
			inherited.tryFiles = true
		case "error_page":
			inherited.errorPage = true
		case "proxy_store":
			if len(d.Args) == 1 {
				inherited.proxyStore = d.Args[0] == "on" || nginxMayUseRoot(d.Args[0])
			}
		}
	}
	return inherited
}

// Each group of headers is inherited only without local declarations.
func nginxHeaderLookup(children []nginxDirective, name string, inherited bool) bool {
	for _, d := range children {
		if d.Name == name {
			if nginxResolvesRoot(d.Args) {
				return true
			}
			inherited = false
		}
	}
	return inherited
}

// A server return runs before location selection. Otherwise a prefix /
// must cover unmatched requests, and every competing location must also
// be independent of the server's default root.
func (x *nginxSiteRootExtractor) defaultCovered(s nginxDirective, inherited nginxRootDefaults) bool {
	defaults := x.defaults(s, inherited)
	returned, lookup := x.rewritePhase(s)
	if defaults.errorPage || lookup {
		return false
	}
	if returned {
		return !defaults.header && !defaults.trailer
	}
	catchAll := slices.ContainsFunc(x.children[s.BlockID], func(c nginxDirective) bool {
		return c.Block && c.Name == "location" && (slices.Equal(c.Args, []string{"/"}) ||
			slices.Equal(c.Args, []string{"^~", "/"}) || slices.Equal(c.Args, []string{"^~/"}))
	})
	return catchAll && x.locationsCovered(s, defaults)
}

func (x *nginxSiteRootExtractor) locationsCovered(b nginxDirective, inherited nginxRootDefaults) bool {
	for _, c := range x.children[b.BlockID] {
		// Even an unresolved mapping overrides the default throughout its subtree.
		if !c.Block || c.Name != "location" || slices.ContainsFunc(x.children[c.BlockID], nginxMapping) {
			continue
		}
		defaults := x.defaults(c, inherited)
		returned, lookup := x.rewritePhase(c)
		if defaults.errorPage || defaults.header || defaults.trailer || lookup || !returned && !x.proxyOnly(c, defaults) {
			return false
		}
		// A nested location is selected before its parent's return runs.
		if !x.locationsCovered(c, defaults) {
			return false
		}
	}
	return true
}

func (x *nginxSiteRootExtractor) proxyOnly(l nginxDirective, defaults nginxRootDefaults) bool {
	if defaults.tryFiles || defaults.proxyStore || defaults.proxyHeader || !x.hasSimple(l, "proxy_pass") {
		return false
	}
	// A method-specific handler can replace the location's proxy.
	handlers := []string{"fastcgi_pass", "scgi_pass", "uwsgi_pass", "mp4", "flv"}
	if x.hasSimple(l, handlers...) {
		return false
	}
	return !slices.ContainsFunc(x.children[l.BlockID], func(d nginxDirective) bool {
		if d.Block {
			return d.Name == "limit_except" && x.hasSimple(d, handlers...)
		}
		return strings.HasPrefix(d.Name, "proxy_") && nginxResolvesRoot(d.Args)
	})
}

// Rewrite instructions run in declaration order. A return preempts even
// local try_files. A break or rewrite can bypass a later return.
func (x *nginxSiteRootExtractor) rewritePhase(b nginxDirective) (returned, lookup bool) {
	for _, d := range x.children[b.BlockID] {
		switch d.Name {
		case "break", "rewrite":
			return false, true
		case "if":
			if nginxFileTest(d.Args) || nginxResolvesRoot(d.Args) || x.branchMayLookup(d) {
				return false, true
			}
		case "set", "return":
			if nginxResolvesRoot(d.Args) {
				return false, true
			}
			if !d.Block && d.Name == "return" {
				return true, false
			}
		}
	}
	return false, false
}

// A preflight response can set headers without changing control flow.
// The condition itself is evaluated before any root in the branch applies.
func (x *nginxSiteRootExtractor) branchMayLookup(b nginxDirective) bool {
	children := x.children[b.BlockID]
	if b.Context == "location" && slices.ContainsFunc(children, nginxMapping) {
		return false
	}
	for _, d := range children {
		if d.Block || nginxResolvesRoot(d.Args) {
			return true
		}
		switch d.Name {
		case "set", "return", "add_header", "add_trailer":
		default:
			return true
		}
	}
	return false
}

// A variable can carry the request filename indirectly through set or map.
// A literal maintenance flag outside the site does not use the document root.
func nginxMayUseRoot(path string) bool {
	return strings.HasPrefix(path, "$") || nginxRootVariable.MatchString(path)
}

var nginxRootVariable = regexp.MustCompile(`(?i)\$\{?(?:document_root|realpath_root|request_filename)\b`)
var nginxRealpathRoot = regexp.MustCompile(`(?i)\$\{?realpath_root\b`)

func nginxResolvesRoot(args []string) bool {
	return slices.ContainsFunc(args, nginxRealpathRoot.MatchString)
}

func nginxFileTest(args []string) bool {
	if len(args) > 0 && args[0] == "(" {
		args = args[1:]
	}
	if len(args) < 2 {
		return false
	}
	switch strings.TrimPrefix(args[0], "(") {
	case "-f", "!-f", "-d", "!-d", "-e", "!-e", "-x", "!-x":
		return nginxMayUseRoot(args[1])
	}
	return false
}

// hasSimple checks only direct, non-block directives.
func (x *nginxSiteRootExtractor) hasSimple(b nginxDirective, names ...string) bool {
	return slices.ContainsFunc(x.children[b.BlockID], func(c nginxDirective) bool { return !c.Block && slices.Contains(names, c.Name) })
}

var nginxSiteVariable = regexp.MustCompile(`\$(?:[a-zA-Z0-9_]+|\{[a-zA-Z0-9_]+\})`)

// emit adds the path a root or alias directive names, or why it names none.
func (x *nginxSiteRootExtractor) emit(d nginxDirective, conditional bool) {
	arg := d.Args[0]
	src := SiteSource{Kind: d.Name, File: d.File, Line: d.Line, Path: arg, Conditional: conditional}
	switch {
	case strings.Contains(arg, "$"):
		switch problem := dynamicSitePathProblem(arg, x.prefix, strings.HasPrefix(arg, "$")); {
		case problem != "":
			x.issue(src, arg, problem, remedySiteRootPath)
		case strings.Contains(nginxSiteVariable.ReplaceAllString(arg, ""), "$"):
			x.issue(src, arg, "malformed variable reference", remedyNginxSyntax)
		case nginxCaptureReference(arg):
			x.report(src, arg, "target depends on the matched URL", remedySiteLiteralPath, true)
		default:
			x.report(src, arg, "variable-dependent path", remedySiteLiteralPath, true)
		}
	case slices.Contains(strings.Split(arg, "/"), ".."):
		// Cleaning before link resolution could authorize a different directory.
		x.issue(src, arg, "parent traversal", "Use a path without '..' components.")
	case filepath.IsAbs(arg):
		x.root(filepath.Clean(arg), src)
	case x.prefix == "":
		x.issue(src, arg, "relative path with unknown nginx prefix", remedyNginxPrefix)
	default:
		x.root(filepath.Join(x.prefix, arg), src)
	}
}

// nginxCaptureReference reports a $1-$9 regex capture reference.
func nginxCaptureReference(arg string) bool {
	for i := 0; i+1 < len(arg); i++ {
		if arg[i] == '$' && arg[i+1] >= '1' && arg[i+1] <= '9' {
			return true
		}
	}
	return false
}

func (x *nginxSiteRootExtractor) directiveIssue(d nginxDirective, reason, remedy string) {
	path := ""
	if len(d.Args) == 1 {
		path = d.Args[0]
	}
	x.issue(SiteSource{Kind: d.Name, File: d.File, Line: d.Line, Path: path, Conditional: d.Context == "if"}, path, reason, remedy)
}

func (x *nginxSiteRootExtractor) root(path string, src SiteSource) {
	src.Family = platform.WSNginx
	src.Uses = siteSourceUses(src.Conditional)
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s\x00%t", path, src.Kind, src.File, src.Line, src.Path, src.Conditional)
	if x.seen[key] {
		return
	}
	x.seen[key] = true
	x.roots = append(x.roots, siteRootCandidate{Path: path, Source: src})
}

func (x *nginxSiteRootExtractor) issue(src SiteSource, path, reason, remedy string) {
	x.report(src, path, reason, remedy, false)
}

func (x *nginxSiteRootExtractor) report(src SiteSource, path, reason, remedy string, variable bool) {
	src.Family = platform.WSNginx
	key := fmt.Sprintf("issue\x00%s\x00%s\x00%d\x00%s\x00%s\x00%t", src.Kind, src.File, src.Line, path, reason, src.Conditional)
	if x.seen[key] {
		return
	}
	x.seen[key] = true
	issue := newSiteIssue(src, path, reason, remedy, SiteIssueGap)
	issue.VariablePath = variable
	x.issues = append(x.issues, issue)
}
