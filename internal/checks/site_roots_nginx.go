package checks

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/platform"
)

const (
	remedyNginxLiteralPath = "Use a literal absolute path, or list the directory in account_roots."
	remedyNginxSyntax      = "Fix the directive syntax; nginx -t reports it."
	remedyNginxContext     = "Set root in http, server, location or a location if, and alias only in a location; nginx -t reports it."
	remedyNginxPrefix      = "Set an absolute root, or list the directory in account_roots."
)

// nginxDefaultLookups are the directives that keep a location that would
// use the implicit default from being terminal: they rewrite, redirect
// internally, look up files or swap the content handler for one that reads
// below the root.
var nginxDefaultLookups = []string{"rewrite", "break", "try_files", "error_page", "fastcgi_pass", "scgi_pass", "uwsgi_pass", "mp4", "flv"}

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
	if filepath.IsAbs(prefix) {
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
	hmap, hset := x.mapping(h, false)
	for _, s := range x.children[h.BlockID] {
		if !s.Block || s.Name != "server" {
			continue
		}
		smap, sset := x.mapping(s, false)
		if smap != nil {
			// Explicit roots count even when no request reaches them.
			x.emit(*smap, false)
		}
		for _, c := range x.children[s.BlockID] {
			switch {
			case c.Block && c.Name == "location":
				x.location(c)
			case c.Block && c.Name == "if":
				x.unsupported(c)
			}
		}
		// An unresolved override never falls back to an inherited path.
		if sset || x.defaultCovered(h, s) {
			continue
		}
		switch {
		case hmap != nil:
			x.emit(*hmap, false)
		case hset:
		case x.prefix == "":
			x.issue(SiteSource{Kind: "root", File: s.File, Line: s.Line, Path: "html"}, "html", "no root and no verified nginx prefix", remedyNginxPrefix)
		default:
			x.root(filepath.Join(x.prefix, "html"), SiteSource{Kind: "root", File: s.File, Line: s.Line, Path: "html"})
		}
	}
}

// location adds the mappings a location and its nested scopes set. A
// location without one uses its parent's, which the parent already added.
func (x *nginxSiteRootExtractor) location(l nginxDirective) {
	if m, _ := x.mapping(l, true); m != nil {
		x.emit(*m, false)
	}
	for _, c := range x.children[l.BlockID] {
		switch {
		case !c.Block:
		case c.Name == "location":
			x.location(c)
		case c.Name == "if":
			if m, _ := x.mapping(c, false); m != nil {
				x.emit(*m, true)
			}
		case c.Name == "limit_except":
			x.unsupported(c)
		}
	}
}

// mapping returns the one usable root or alias block b sets. set reports
// whether b overrides its parent at all; an override with problems is
// reported and leaves m nil.
func (x *nginxSiteRootExtractor) mapping(b nginxDirective, aliasOK bool) (m *nginxDirective, set bool) {
	var found []nginxDirective
	for _, c := range x.children[b.BlockID] {
		if !c.Block && (c.Name == "root" || c.Name == "alias") {
			found = append(found, c)
		}
	}
	usable := len(found) == 1
	for i, c := range found {
		switch {
		case c.Name == "alias" && !aliasOK:
			x.directiveIssue(c, "unsupported mapping context", remedyNginxContext)
			usable = false
		case i > 0:
			x.directiveIssue(c, "conflicting mappings", remedyNginxSyntax)
		}
	}
	if !usable {
		return nil, len(found) > 0
	}
	return &found[0], true
}

// unsupported reports every mapping in a block nginx accepts none in.
func (x *nginxSiteRootExtractor) unsupported(b nginxDirective) {
	for _, c := range x.children[b.BlockID] {
		if !c.Block && (c.Name == "root" || c.Name == "alias") {
			x.directiveIssue(c, "unsupported mapping context", remedyNginxContext)
		}
	}
}

// defaultCovered reports whether no request of server s can reach a lookup
// against its implicit default. An unconditional server return ends every
// request in the server rewrite phase, before any location is chosen. A
// catch-all location / covers it when every location has a mapping of its
// own or of a location ancestor, or ends in proxy_pass or return without a
// local lookup, inherited try_files included. An error_page redirect or a server rewrite or break can
// escape either.
func (x *nginxSiteRootExtractor) defaultCovered(h, s nginxDirective) bool {
	if x.has(h, "error_page") || x.has(s, "rewrite", "break", "error_page") || x.skippingIf(s) {
		return false
	}
	if x.hasSimple(s, "return") {
		return true
	}
	catchAll := slices.ContainsFunc(x.children[s.BlockID], func(c nginxDirective) bool {
		return c.Block && c.Name == "location" && (slices.Equal(c.Args, []string{"/"}) || slices.Equal(c.Args, []string{"^~", "/"}))
	})
	// Locations inherit try_files, which looks up files before a proxy
	// runs; only a return ends the request before it.
	handlers := []string{"proxy_pass", "return"}
	if x.has(h, "try_files") || x.has(s, "try_files") {
		handlers = []string{"return"}
	}
	var reachesDefault func(b nginxDirective, mapped bool) bool
	reachesDefault = func(b nginxDirective, mapped bool) bool {
		for _, c := range x.children[b.BlockID] {
			if !c.Block || c.Name != "location" {
				continue
			}
			// An own override, even an unresolved one, never uses the default.
			own := mapped || x.hasSimple(c, "root", "alias")
			terminal := x.hasSimple(c, handlers...) && !x.has(c, nginxDefaultLookups...) && !x.skippingIf(c)
			if !own && !terminal || reachesDefault(c, own) {
				return true
			}
		}
		return false
	}
	return catchAll && !reachesDefault(s, false)
}

// skippingIf reports an if block in b holding anything but return or set,
// such as rewrite or break, which can skip a later return.
func (x *nginxSiteRootExtractor) skippingIf(b nginxDirective) bool {
	return slices.ContainsFunc(x.children[b.BlockID], func(c nginxDirective) bool {
		return c.Block && c.Name == "if" && slices.ContainsFunc(x.children[c.BlockID], func(d nginxDirective) bool {
			return d.Name != "return" && d.Name != "set"
		})
	})
}

// has reports whether b directly holds a directive named one of names.
func (x *nginxSiteRootExtractor) has(b nginxDirective, names ...string) bool {
	return slices.ContainsFunc(x.children[b.BlockID], func(c nginxDirective) bool { return slices.Contains(names, c.Name) })
}

// hasSimple is has for simple directives only.
func (x *nginxSiteRootExtractor) hasSimple(b nginxDirective, names ...string) bool {
	return slices.ContainsFunc(x.children[b.BlockID], func(c nginxDirective) bool { return !c.Block && slices.Contains(names, c.Name) })
}

// emit adds the path a root or alias directive names, or why it names none.
func (x *nginxSiteRootExtractor) emit(d nginxDirective, conditional bool) {
	if len(d.Args) != 1 || d.Args[0] == "" {
		// Never echo the arguments of a malformed directive.
		x.directiveIssue(nginxDirective{Name: d.Name, File: d.File, Line: d.Line}, "malformed directive", remedyNginxSyntax)
		return
	}
	arg := d.Args[0]
	src := SiteSource{Kind: d.Name, File: d.File, Line: d.Line, Path: arg, Conditional: conditional}
	switch {
	case nginxCaptureReference(arg):
		x.issue(src, arg, "target depends on the matched URL", remedyNginxLiteralPath)
	case strings.Contains(arg, "$"):
		x.issue(src, arg, "variable-dependent path", remedyNginxLiteralPath)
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
	x.issue(SiteSource{Kind: d.Name, File: d.File, Line: d.Line, Path: path}, path, reason, remedy)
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
	src.Family = platform.WSNginx
	key := fmt.Sprintf("issue\x00%s\x00%s\x00%d\x00%s\x00%s", src.Kind, src.File, src.Line, path, reason)
	if x.seen[key] {
		return
	}
	x.seen[key] = true
	x.issues = append(x.issues, newSiteIssue(src, path, reason, remedy, SiteIssueGap))
}
