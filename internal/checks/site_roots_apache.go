package checks

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/platform"
)

// siteAccounts lists the local accounts eligible to own sites.
var siteAccounts = platform.SiteAccounts

// userDirStat checks a per-user folder the way mod_userdir does, following links.
var userDirStat = os.Stat

const (
	remedyApacheLiteralPath   = "Use a literal absolute path, or list the directory in account_roots."
	remedyApacheServerRoot    = "Set ServerRoot once, outside conditional sections, or use an absolute path."
	remedyApacheDocumentRoot  = "Set DocumentRoot in this virtual host or in the main server."
	remedyApacheSyntax        = "Fix the directive syntax; apachectl configtest reports it."
	remedyApacheUserDir       = "Use literal relative UserDir directory names, or list the folders in account_roots."
	remedyApacheUserDirName   = "Add a UserDir directory name, or remove the enabled users."
	remedyApacheEnabledUser   = "Remove the user from UserDir enabled, or list the folder in account_roots."
	remedyApacheAccounts      = "Make /etc/passwd and /etc/login.defs readable and valid."
	remedyApacheHomeBase      = "Keep the home directly below a supported home base, or list the folder in account_roots."
	remedyApacheHomeOwner     = "Make the home directory a directory owned by its account."
	remedyApacheUserDirFolder = "Check the folder permissions; its presence could not be confirmed."
)

// apacheSetting is one occurrence of a directive that a later one replaces.
type apacheSetting struct {
	line        apacheConfigLine
	args        []string
	conditional bool
}

type apacheSettingBranch struct {
	apacheSetting
	key    string
	sticky bool
}

// apacheSettings holds the possible values of one replaceable directive in
// one scope: the last unconditional value and the conditional values no
// later unconditional value replaced.
type apacheSettings struct {
	final    *apacheSetting
	branches []apacheSettingBranch
}

func (s *apacheSettings) add(line apacheConfigLine, args []string, c apacheCondition) {
	key, sticky := c.key, c.sticky
	v := apacheSetting{line: line, args: args, conditional: c.conditional}
	if key == "" {
		s.final = &v
		// Read-time sections are decided when read, so a later value
		// replaces them whichever way they went.
		s.branches = slices.DeleteFunc(s.branches, func(b apacheSettingBranch) bool { return !b.sticky })
		return
	}
	for i := range s.branches {
		if s.branches[i].key == key {
			s.branches[i] = apacheSettingBranch{v, key, sticky}
			return
		}
	}
	s.branches = append(s.branches, apacheSettingBranch{v, key, sticky})
}

func (s *apacheSettings) values() []apacheSetting {
	var out []apacheSetting
	if s.final != nil {
		out = append(out, *s.final)
	}
	for _, b := range s.branches {
		out = append(out, b.apacheSetting)
	}
	return out
}

// apacheCondition is when a line applies. key is the condition inside the
// line's server scope, "" when the line holds whenever its scope exists;
// sticky lines are not replaced by a later unconditional one; conditional
// is set when any section, including one around the virtual host, guards
// the line.
type apacheCondition struct {
	key         string
	sticky      bool
	conditional bool
}

// apacheLineCondition returns the condition of line in a scope opened under
// outer. A line in a lost section has an unknown scope and condition, so it
// is a possibility of its own that neither replaces nor is replaced.
func apacheLineCondition(line apacheConfigLine, ctx apacheLineContext, outer string) apacheCondition {
	if line.lostScope {
		return apacheCondition{key: fmt.Sprintf("\x00lost %s:%d", line.File, line.Line), sticky: true, conditional: true}
	}
	// The stack below the virtual host is a prefix of the line's stack.
	key := strings.TrimPrefix(strings.TrimPrefix(ctx.Condition, outer), "\x1e")
	return apacheCondition{key: key, sticky: ctx.LateCondition, conditional: ctx.Condition != ""}
}

// apacheUserDir is the mod_userdir state of one server scope. Conditional
// disables are dropped: they cannot rule out a mapping.
type apacheUserDir struct {
	// conditional marks a virtual host opened inside a conditional
	// section: every mapping of the scope is conditional.
	conditional               bool
	dirs                      apacheSettings
	globalSet, globalDisabled bool
	// condEnable marks a conditional global enable after the last
	// unconditional global keyword; stickyEnable one no keyword replaces.
	condEnable, stickyEnable bool
	// enabled maps a named user to whether only conditional lines enable it.
	enabled     map[string]bool
	enabledLine map[string]apacheConfigLine
	disabled    map[string]bool
	enableLines []apacheConfigLine
}

type apacheSiteRootExtractor struct {
	asm        apacheAssembly
	roots      []siteRootCandidate
	issues     []SiteIssue
	seen       map[string]bool
	accounts   []platform.SiteAccount
	accountErr error
	loaded     bool
}

// apacheSiteRoots extracts the site root candidates of an assembled Apache
// configuration: DocumentRoot per server scope, Alias and ScriptAlias
// targets and UserDir folders. The issues start with the assembly's own
// read problems. Only literal paths count; variables are never expanded.
func apacheSiteRoots(asm apacheAssembly) ([]siteRootCandidate, []SiteIssue) {
	x := apacheSiteRootExtractor{asm: asm, seen: make(map[string]bool)}
	for _, i := range asm.Issues {
		x.issues = append(x.issues, siteIssueFromConfig(platform.WSApache, i))
	}
	vhosts := apacheVHostScopes(asm.Lines)
	docRoots := make([]apacheSettings, len(vhosts)+1)
	userDirs := make([]apacheUserDir, len(vhosts)+1)
	outer := make([]string, len(vhosts)+1)
	for _, vh := range vhosts {
		outer[vh.ID] = vh.Condition
		userDirs[vh.ID].conditional = vh.Condition != ""
	}
	var aliases []func()
	walkApacheLines(asm.Lines, func(line apacheConfigLine, fields []string, ctx apacheLineContext) {
		c := apacheLineCondition(line, ctx, outer[ctx.VHostID])
		switch strings.ToLower(fields[0]) {
		case "documentroot":
			docRoots[ctx.VHostID].add(line, fields[1:], c)
		case "alias", "scriptalias", "aliasmatch", "scriptaliasmatch":
			aliases = append(aliases, func() { x.alias(line, fields, ctx, c) })
		case "userdir":
			x.userDirLine(&userDirs[ctx.VHostID], line, fields[1:], c)
		}
	})

	main := docRoots[0].values()
	for _, v := range main {
		x.documentRoot(v, v.line.File, v.line.Line)
	}
	if docRoots[0].final == nil && len(vhosts) == 0 {
		x.issue(SiteSource{Kind: "DocumentRoot", File: asm.File}, "", "no DocumentRoot and no virtual hosts", remedyApacheDocumentRoot)
	}
	for _, vh := range vhosts {
		own := &docRoots[vh.ID]
		for _, v := range own.values() {
			x.documentRoot(v, vh.File, vh.Line)
		}
		if own.final != nil {
			continue
		}
		// Without an unconditional main value some reading leaves none.
		if docRoots[0].final == nil {
			x.issue(SiteSource{Kind: "DocumentRoot", File: vh.File, Line: vh.Line}, "", "virtual host has no DocumentRoot", remedyApacheDocumentRoot)
		}
		for _, v := range main {
			// The main server already contributed its roots; an
			// indeterminate one leaves this virtual host unknown too.
			if _, reason, remedy := x.resolveDocumentRoot(v); reason != "" {
				x.issue(SiteSource{Kind: "DocumentRoot", File: vh.File, Line: vh.Line, Path: apacheSettingPath(v), Conditional: v.conditional},
					apacheSettingPath(v), reason, remedy)
			}
		}
	}

	for _, alias := range aliases {
		alias()
	}
	for id := range userDirs {
		x.userDir(userDirs, id)
	}
	return x.roots, x.issues
}

func (x *apacheSiteRootExtractor) root(path string, src SiteSource) {
	src.Family = platform.WSApache
	src.Uses = siteSourceUses(src.Conditional)
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s\x00%t", path, src.Kind, src.File, src.Line, src.Path, src.Conditional)
	if x.seen[key] {
		return
	}
	x.seen[key] = true
	x.roots = append(x.roots, siteRootCandidate{Path: path, Source: src})
}

func (x *apacheSiteRootExtractor) issue(src SiteSource, path, reason, remedy string) {
	src.Family = platform.WSApache
	key := fmt.Sprintf("issue\x00%s\x00%s\x00%d\x00%s\x00%s", src.Kind, src.File, src.Line, path, reason)
	if x.seen[key] {
		return
	}
	x.seen[key] = true
	x.issues = append(x.issues, newSiteIssue(src, path, reason, remedy, SiteIssueGap))
}

// apacheSettingPath is the declared path of a one-argument setting.
func apacheSettingPath(v apacheSetting) string {
	if len(v.args) != 1 {
		return ""
	}
	return v.args[0]
}

// resolveDocumentRoot returns the absolute root v declares, or why it has
// none. httpd resolves DocumentRoot after reading the whole configuration,
// so a relative one uses the final ServerRoot.
func (x *apacheSiteRootExtractor) resolveDocumentRoot(v apacheSetting) (path, reason, remedy string) {
	arg := apacheSettingPath(v)
	switch {
	case arg == "":
		return "", "malformed directive", remedyApacheSyntax
	case apacheArgumentHasVariable(arg):
		return "", "variable-dependent path", remedyApacheLiteralPath
	case filepath.IsAbs(arg):
		return filepath.Clean(arg), "", ""
	case !filepath.IsAbs(x.asm.ServerRoot):
		return "", "relative path with unknown ServerRoot", remedyApacheServerRoot
	}
	return filepath.Join(x.asm.ServerRoot, arg), "", ""
}

// documentRoot adds v, reporting an indeterminate value at file:line: the
// directive for the main server, the opening line for a virtual host.
func (x *apacheSiteRootExtractor) documentRoot(v apacheSetting, file string, line int) {
	src := SiteSource{Kind: "DocumentRoot", File: v.line.File, Line: v.line.Line, Path: apacheSettingPath(v), Conditional: v.conditional}
	path, reason, remedy := x.resolveDocumentRoot(v)
	if reason != "" {
		src.File, src.Line = file, line
		x.issue(src, src.Path, reason, remedy)
		return
	}
	x.root(path, src)
}

var apacheAliasKinds = map[string]string{
	"alias": "Alias", "scriptalias": "ScriptAlias", "aliasmatch": "AliasMatch", "scriptaliasmatch": "ScriptAliasMatch",
}

// alias adds the filesystem target of one alias directive. Every alias
// counts: they do not replace each other.
func (x *apacheSiteRootExtractor) alias(line apacheConfigLine, fields []string, ctx apacheLineContext, c apacheCondition) {
	kind := apacheAliasKinds[strings.ToLower(fields[0])]
	match := strings.HasSuffix(kind, "Match")
	src := SiteSource{Kind: kind, File: line.File, Line: line.Line, Conditional: c.conditional}
	switch {
	case len(fields) == 3:
		src.Path = fields[2]
	case len(fields) == 2 && !match && len(ctx.Scope) > 0 && strings.HasPrefix(strings.ToLower(ctx.Scope[len(ctx.Scope)-1]), "location"):
		// Inside Location the single argument is the target.
		src.Path = fields[1]
	default:
		x.issue(src, "", "malformed directive", remedyApacheSyntax)
		return
	}
	target := src.Path
	switch {
	case apacheArgumentHasVariable(target):
		x.issue(src, target, "variable-dependent path", remedyApacheLiteralPath)
	case strings.Contains(target, "%{"):
		x.issue(src, target, "expression-dependent path", remedyApacheLiteralPath)
	case match && apacheSubstitutionDependent(target):
		x.issue(src, target, "target depends on the matched URL", remedyApacheLiteralPath)
	case !filepath.IsAbs(target):
		x.issue(src, target, "relative path", remedyApacheLiteralPath)
	default:
		x.root(filepath.Clean(target), src)
	}
}

// apacheSubstitutionDependent reports whether ap_pregsub would change
// target: a $0-$9 backreference or a backslash escape.
func apacheSubstitutionDependent(target string) bool {
	for i := 0; i < len(target); i++ {
		if target[i] == '\\' || target[i] == '$' && i+1 < len(target) && target[i+1] >= '0' && target[i+1] <= '9' {
			return true
		}
	}
	return false
}

// userDirLine applies one UserDir directive, as mod_userdir's set_user_dir
// does, to the state of its scope.
func (x *apacheSiteRootExtractor) userDirLine(s *apacheUserDir, line apacheConfigLine, args []string, c apacheCondition) {
	src := SiteSource{Kind: "UserDir", File: line.File, Line: line.Line}
	if len(args) == 0 {
		x.issue(src, "", "malformed directive", remedyApacheSyntax)
		return
	}
	for _, arg := range args {
		if apacheArgumentHasVariable(arg) {
			x.issue(src, arg, "variable-dependent path", remedyApacheLiteralPath)
			return
		}
	}
	conditional, sticky := c.key != "", c.sticky
	names := args[1:]
	switch strings.ToLower(args[0]) {
	case "disable", "disabled":
		switch {
		case conditional:
		case len(names) == 0:
			s.globalSet, s.globalDisabled, s.condEnable = true, true, s.stickyEnable
		default:
			if s.disabled == nil {
				s.disabled = make(map[string]bool)
			}
			for _, n := range names {
				s.disabled[n] = true
			}
		}
	case "enable", "enabled":
		s.enableLines = append(s.enableLines, line)
		switch {
		case len(names) == 0 && conditional:
			s.condEnable = true
			s.stickyEnable = s.stickyEnable || sticky
		case len(names) == 0:
			s.globalSet, s.globalDisabled, s.condEnable = true, false, s.stickyEnable
		default:
			if s.enabled == nil {
				s.enabled, s.enabledLine = make(map[string]bool), make(map[string]apacheConfigLine)
			}
			for _, n := range names {
				if onlyConditional, ok := s.enabled[n]; !ok || onlyConditional {
					s.enabled[n] = conditional
				}
				if _, ok := s.enabledLine[n]; !ok {
					s.enabledLine[n] = line
				}
			}
		}
	default:
		s.dirs.add(line, args, c)
	}
}

// userDirAlternativeReason says why a UserDir directory name is not a
// literal folder below the home, or "" when it is one.
func userDirAlternativeReason(alt string) string {
	switch {
	case alt == "":
		return "empty directory name"
	case strings.Contains(alt, ":"):
		return "redirect"
	case strings.Contains(alt, "*"):
		return "template"
	case filepath.IsAbs(alt):
		return "absolute path template"
	case slices.Contains(strings.Split(alt, "/"), ".."):
		return "parent traversal"
	}
	return ""
}

func (x *apacheSiteRootExtractor) loadAccounts() error {
	if !x.loaded {
		x.loaded = true
		x.accounts, x.accountErr = siteAccounts()
	}
	return x.accountErr
}

// userDir adds the per-user folders scope id maps. A virtual host takes
// the main server's directory names and global state unless it sets its
// own; mod_userdir never merges the named user lists into it.
func (x *apacheSiteRootExtractor) userDir(scopes []apacheUserDir, id int) {
	s, m := &scopes[id], &scopes[0]
	dirs := s.dirs.values()
	globalDisabled, condEnable := s.globalDisabled, s.condEnable
	if id != 0 {
		if s.dirs.final == nil {
			dirs = append(dirs, m.dirs.values()...)
		}
		if !s.globalSet {
			globalDisabled, condEnable = m.globalDisabled, s.condEnable || m.condEnable
		}
	}
	if globalDisabled && !condEnable && len(s.enabled) == 0 {
		return
	}
	if len(dirs) == 0 {
		// enabled alone names no folder; without UserDir nothing maps.
		if len(s.enableLines) != 0 {
			line := s.enableLines[0]
			x.issue(SiteSource{Kind: "UserDir", File: line.File, Line: line.Line}, "", "enabled without a directory name", remedyApacheUserDirName)
		}
		return
	}
	usable := false
	for _, d := range dirs {
		for _, alt := range d.args {
			if reason := userDirAlternativeReason(alt); reason != "" {
				x.issue(SiteSource{Kind: "UserDir", File: d.line.File, Line: d.line.Line, Path: alt, Conditional: d.conditional}, alt, reason, remedyApacheUserDir)
			} else {
				usable = true
			}
		}
	}
	if !usable {
		return
	}
	at := SiteSource{Kind: "UserDir", File: dirs[0].line.File, Line: dirs[0].line.Line}
	if err := x.loadAccounts(); err != nil {
		x.issue(at, "", "account enumeration failed: "+err.Error(), remedyApacheAccounts)
		return
	}

	eligible := make(map[string]bool, len(x.accounts))
	for _, a := range x.accounts {
		eligible[a.Name] = true
	}
	named := make([]string, 0, len(s.enabled))
	for n := range s.enabled {
		named = append(named, n)
	}
	sort.Strings(named)
	for _, n := range named {
		if !eligible[n] && !s.disabled[n] {
			line := s.enabledLine[n]
			x.issue(SiteSource{Kind: "UserDir", File: line.File, Line: line.Line}, n, "enabled user is not an eligible local account", remedyApacheEnabledUser)
		}
	}

	bases := accountHomeRoots()
	for _, a := range x.accounts {
		if s.disabled[a.Name] {
			continue
		}
		mapCond := false
		if globalDisabled {
			onlyConditional, listed := s.enabled[a.Name]
			switch {
			case listed:
				mapCond = onlyConditional
			case condEnable:
				mapCond = true
			default:
				continue
			}
		}
		home, ok := x.userDirHome(a, bases, at)
		if !ok {
			continue
		}
		for _, d := range dirs {
			x.userDirFolder(home, d, mapCond || s.conditional)
		}
	}
}

// userDirHome returns a's home when it is a directory a owns directly
// below one of bases, reporting any other registered home.
func (x *apacheSiteRootExtractor) userDirHome(a platform.SiteAccount, bases []string, at SiteSource) (string, bool) {
	home := filepath.Clean(a.Home)
	inBase := false
	for _, b := range bases {
		inBase = inBase || filepath.IsAbs(a.Home) && filepath.Dir(home) == filepath.Clean(b)
	}
	if !inBase {
		x.issue(at, home, "home outside account bases", remedyApacheHomeBase)
		return "", false
	}
	info, err := os.Lstat(home)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false
	}
	if err != nil {
		x.issue(at, home, "home unreadable", remedyApacheHomeOwner)
		return "", false
	}
	if uid, _, ok := sensitiveFileOwnership(info); !ok || !info.IsDir() || uid != a.UID {
		x.issue(at, home, "home not owned by the account", remedyApacheHomeOwner)
		return "", false
	}
	return home, true
}

// userDirFolder adds the first existing folder of d's alternatives, as
// mod_userdir serves it. A folder the web server worker fails to stat the
// same way root does is absent, as translate_userdir treats it. Any other
// failure may hide the folder that is served, so the alternatives after
// it are only scan evidence.
func (x *apacheSiteRootExtractor) userDirFolder(home string, d apacheSetting, mapCond bool) {
	uncertain := false
	for _, alt := range d.args {
		if userDirAlternativeReason(alt) != "" {
			uncertain = true
			continue
		}
		path := filepath.Join(home, alt)
		if _, err := userDirStat(path); err != nil {
			if !userDirFolderAbsent(err) {
				x.issue(SiteSource{Kind: "UserDir", File: d.line.File, Line: d.line.Line, Path: alt, Conditional: d.conditional}, path, "per-user folder unreadable", remedyApacheUserDirFolder)
				uncertain = true
			}
			continue
		}
		x.root(path, SiteSource{Kind: "UserDir", File: d.line.File, Line: d.line.Line, Path: alt, Conditional: d.conditional || mapCond || uncertain})
		return
	}
}

// userDirFolderAbsent reports a stat failure that does not depend on who
// stats: a missing entry or a tenant link that loops or names too long a
// path. Counting those as gaps would let any tenant make discovery
// incomplete with one link.
func userDirFolderAbsent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENAMETOOLONG)
}
