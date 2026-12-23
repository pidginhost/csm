package checks

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"unicode"

	"github.com/pidginhost/csm/internal/platform"
)

// siteAccounts lists the local accounts eligible to own sites.
var siteAccounts siteAccountRecords = platform.SiteAccounts

// siteAccountRecords supplies the local accounts of one discovery.
type siteAccountRecords func() ([]platform.SiteAccount, error)

func (r siteAccountRecords) list() ([]platform.SiteAccount, error) {
	if r == nil {
		return siteAccounts()
	}
	return r()
}

func (r siteAccountRecords) owner(uid uint32) (name string, ok bool, err error) {
	if siteOwner != nil {
		return siteOwner(uid)
	}
	accounts, err := r.list()
	if err != nil {
		return "", false, err
	}
	name, ok = platform.SiteOwner(accounts, uid)
	return name, ok, nil
}

// userDirStat checks a per-user folder the way mod_userdir does, following links.
var userDirStat = os.Stat

const (
	remedyApacheServerRoot    = "Set ServerRoot once, outside conditional sections, or use an absolute path."
	remedyApacheDocumentRoot  = "Set DocumentRoot in this virtual host or in the main server."
	remedyApacheSyntax        = "Correct the directive and check the configuration with apachectl configtest."
	remedyApacheUserDir       = "Use literal relative UserDir directory names." + remedySiteCoverage
	remedyApacheUserDirName   = "Add a UserDir directory name, or remove the enabled users."
	remedyApacheEnabledUser   = "Check the account name and eligibility in UserDir enabled." + remedySiteCoverage
	remedyApacheAccounts      = "Make /etc/passwd and /etc/login.defs readable and valid."
	remedyApacheHomeBase      = "Keep the home directly below a supported home base." + remedySiteCoverage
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
	// A later value in the enclosing section also wins whenever a
	// nested read-time section was active.
	prefix := key + "\x1e"
	s.branches = slices.DeleteFunc(s.branches, func(b apacheSettingBranch) bool {
		return !b.sticky && strings.HasPrefix(b.key, prefix)
	})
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

// apacheUserDir is the mod_userdir state of one server scope.
type apacheUserDir struct {
	// conditional marks a virtual host opened inside a conditional
	// section: every mapping of the scope is conditional.
	conditional               bool
	configured, unconditional bool
	dirs, global              apacheSettings
	// APR tables compare usernames without regard to ASCII case.
	enabled  map[string]apacheEnabledUser
	disabled map[string]bool
}

type apacheEnabledUser struct {
	name        string
	line        apacheConfigLine
	conditional bool
}

type apacheSiteRootExtractor struct {
	asm        apacheAssembly
	roots      []siteRootCandidate
	issues     []SiteIssue
	seen       map[string]bool
	accounts   []platform.SiteAccount
	eligible   map[string]bool
	bases      []string
	homes      map[string]apacheUserHome
	folders    map[string]apacheFolderStatus
	accountErr error
	loaded     bool
	resolver   *siteRootsResolver
}

// apacheSiteRoots extracts the site root candidates of an assembled Apache
// configuration: DocumentRoot per server scope, Alias and ScriptAlias
// targets and UserDir folders. The issues start with the assembly's own
// read problems. Only literal paths count; variables are never expanded, and
// mod_vhost_alias templates are only reported.
func apacheSiteRoots(asm apacheAssembly, resolver *siteRootsResolver) ([]siteRootCandidate, []SiteIssue) {
	if resolver == nil {
		resolver = &siteRootsResolver{}
	}
	x := apacheSiteRootExtractor{asm: asm, resolver: resolver, seen: make(map[string]bool)}
	for _, i := range asm.Issues {
		x.issues = append(x.issues, siteIssueFromConfig(platform.WSApache, i))
	}
	vhosts := apacheVHostScopes(asm.Lines)
	docRoots := make([]apacheSettings, len(vhosts)+1)
	virtualDocs := make([]apacheSettings, len(vhosts)+1)
	virtualScripts := make([]apacheSettings, len(vhosts)+1)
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
		// The IP form sets the same value as the name form.
		case "virtualdocumentroot", "virtualdocumentrootip":
			virtualDocs[ctx.VHostID].add(line, fields, c)
		case "virtualscriptalias", "virtualscriptaliasip":
			virtualScripts[ctx.VHostID].add(line, fields, c)
		case "alias", "scriptalias", "aliasmatch", "scriptaliasmatch":
			aliases = append(aliases, func() { x.alias(line, fields, ctx, c) })
		case "userdir":
			x.userDirLine(&userDirs[ctx.VHostID], line, fields[1:], c)
		}
	})

	main := docRoots[0].values()
	for _, v := range main {
		x.documentRoot(v, v.line.File, v.line.Line, false)
	}
	if docRoots[0].final == nil && len(vhosts) == 0 {
		x.issue(SiteSource{Kind: "DocumentRoot", File: asm.File}, "", "no DocumentRoot and no virtual hosts", remedyApacheDocumentRoot)
	}
	for _, vh := range vhosts {
		own := &docRoots[vh.ID]
		for _, v := range own.values() {
			x.documentRoot(v, vh.File, vh.Line, false)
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
			x.documentRoot(v, vh.File, vh.Line, true)
		}
	}

	// A virtual host without a template inherits the main one, which is
	// reported once where it is declared.
	for id := range virtualDocs {
		for _, v := range slices.Concat(virtualDocs[id].values(), virtualScripts[id].values()) {
			x.virtual(v)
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

func (x *apacheSiteRootExtractor) root(path string, src SiteSource, home *apacheUserHome) {
	src.Family = platform.WSApache
	src.Uses = siteSourceUses(src.Conditional)
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s\x00%t", path, src.Kind, src.File, src.Line, src.Path, src.Conditional)
	if x.seen[key] {
		return
	}
	x.seen[key] = true
	x.roots = append(x.roots, siteRootCandidate{Path: path, Source: src, home: home})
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

var (
	apacheSiteVariable   = regexp.MustCompile(`\$\{[^{}]+\}`)
	apacheSiteExpression = regexp.MustCompile(`%\{[^{}]+\}`)
)

func (x *apacheSiteRootExtractor) dynamicPath(src SiteSource, reason string) {
	if apacheArgumentHasVariable(apacheSiteVariable.ReplaceAllString(src.Path, "")) {
		x.issue(src, src.Path, "malformed variable reference", remedyApacheSyntax)
		return
	}
	x.issue(src, src.Path, reason, remedySiteLiteralPath)
}

// A virtual host inherits the main server's gaps, but the main server
// already contributed any usable root. Relative paths use the final ServerRoot.
func (x *apacheSiteRootExtractor) documentRoot(v apacheSetting, file string, line int, inherited bool) {
	arg := apacheSettingPath(v)
	src := SiteSource{Kind: "DocumentRoot", File: file, Line: line, Path: arg, Conditional: v.conditional}
	switch {
	case arg == "":
		x.issue(src, arg, "malformed directive", remedyApacheSyntax)
	case apacheArgumentHasVariable(arg):
		literal, _, _ := strings.Cut(arg, "${")
		if !filepath.IsAbs(literal) && literal != "" && filepath.IsAbs(x.asm.ServerRoot) {
			literal = x.asm.ServerRoot + "/" + literal
		}
		x.resolver.variableRoot(literal)
		x.dynamicPath(src, "variable-dependent path")
	case !filepath.IsAbs(arg) && !filepath.IsAbs(x.asm.ServerRoot):
		x.issue(src, arg, "relative path with unknown ServerRoot", remedyApacheServerRoot)
	case !inherited:
		src.File, src.Line = v.line.File, v.line.Line
		path := filepath.Clean(arg)
		if !filepath.IsAbs(arg) {
			path = filepath.Join(x.asm.ServerRoot, arg)
		}
		x.root(path, src, nil)
	}
}

var apacheVirtualKinds = map[string]string{
	"virtualdocumentroot": "VirtualDocumentRoot", "virtualdocumentrootip": "VirtualDocumentRootIP",
	"virtualscriptalias": "VirtualScriptAlias", "virtualscriptaliasip": "VirtualScriptAliasIP",
}

// virtual reports a mod_vhost_alias setting, which picks a directory for each
// request from the host name or address. v.args starts with the directive.
func (x *apacheSiteRootExtractor) virtual(v apacheSetting) {
	src := SiteSource{Kind: apacheVirtualKinds[strings.ToLower(v.args[0])], File: v.line.File, Line: v.line.Line, Conditional: v.conditional}
	if len(v.args) == 2 {
		src.Path = v.args[1]
	}
	switch {
	case strings.EqualFold(src.Path, "none"):
	case !strings.HasPrefix(src.Path, "/") && !apacheArgumentHasVariable(src.Path):
		x.issue(src, src.Path, "malformed directive", remedyApacheSyntax)
	default:
		if strings.HasPrefix(src.Kind, "VirtualDocumentRoot") {
			x.resolver.variableRoot(apacheTemplateLiteral(src.Path))
		}
		x.dynamicPath(src, "per-host path template")
	}
}

// apacheTemplateLiteral is a template up to its first variable, "%%" being a
// literal percent sign. A template without one is a directory by itself.
func apacheTemplateLiteral(path string) string {
	path = strings.ReplaceAll(path, "%%", "\x00")
	end := len(path)
	for _, mark := range []string{"%", "${"} {
		if i := strings.Index(path, mark); i >= 0 {
			end = min(end, i)
		}
	}
	if end == len(path) {
		path += "/"
		end++
	}
	return strings.ReplaceAll(path[:end], "\x00", "%")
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
	expression := len(fields) == 2
	substitution := expression || match
	switch {
	case substitution && strings.Contains(target, `\`):
		x.issue(src, target, "unsupported backslash escape", remedySiteLiteralPath)
	case expression && strings.Contains(apacheSiteExpression.ReplaceAllString(target, ""), "%{"):
		x.issue(src, target, "malformed expression", remedyApacheSyntax)
	case apacheArgumentHasVariable(target):
		x.dynamicPath(src, "variable-dependent path")
	case expression && (strings.Contains(target, "%{") || apacheSubstitutionDependent(target)):
		x.dynamicPath(src, "expression-dependent path")
	case match && apacheSubstitutionDependent(target):
		x.dynamicPath(src, "target depends on the matched URL")
	case !filepath.IsAbs(target):
		x.issue(src, target, "relative path", remedySiteLiteralPath)
	default:
		x.root(filepath.Clean(target), src, nil)
	}
}

func apacheCaptureAtStart(path string) bool {
	return len(path) >= 2 && path[0] == '$' && path[1] >= '0' && path[1] <= '9'
}

func apacheSubstitutionDependent(target string) bool {
	for i := range target {
		if apacheCaptureAtStart(target[i:]) {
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
	if apacheArgumentHasVariable(args[0]) {
		// The first word can expand to a keyword instead of a folder.
		// Diagnose later alternatives without installing an uncertain mapping.
		d := apacheSetting{line: line, args: args, conditional: c.conditional}
		for _, alt := range args {
			x.userDirAlternative(d, alt)
		}
		return
	}
	conditional := c.key != ""
	s.configured = true
	s.unconditional = s.unconditional || !conditional
	keyword := lowerASCII(args[0])
	disable := keyword == "disable" || keyword == "disabled"
	if !disable && keyword != "enable" && keyword != "enabled" {
		s.dirs.add(line, args, c)
		return
	}
	if len(args) == 1 {
		s.global.add(line, args, c)
		return
	}
	for _, n := range args[1:] {
		if apacheArgumentHasVariable(n) {
			x.issue(src, n, "variable-dependent user name", "List literal account names after UserDir enabled or disabled.")
			continue
		}
		key := lowerASCII(n)
		if disable {
			if !conditional {
				if s.disabled == nil {
					s.disabled = make(map[string]bool)
				}
				s.disabled[key] = true
			}
			continue
		}
		if s.enabled == nil {
			s.enabled = make(map[string]apacheEnabledUser)
		}
		if prev, ok := s.enabled[key]; !ok || prev.conditional && !conditional {
			s.enabled[key] = apacheEnabledUser{name: n, line: line, conditional: conditional}
		}
	}
}

// A conditional disable cannot rule out a mapping under the fallback.
func (s *apacheUserDir) globalState() (disabled, conditionalEnable bool) {
	enabled := func(v apacheSetting) bool {
		return strings.EqualFold(v.args[0], "enable") || strings.EqualFold(v.args[0], "enabled")
	}
	disabled = s.global.final != nil && !enabled(*s.global.final)
	for _, b := range s.global.branches {
		if enabled(b.apacheSetting) {
			return disabled, true
		}
	}
	return disabled, false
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

func (x *apacheSiteRootExtractor) userDirAlternative(d apacheSetting, alt string) bool {
	src := SiteSource{Kind: "UserDir", File: d.line.File, Line: d.line.Line, Path: alt, Conditional: d.conditional}
	literal := alt
	// A literal folder normally reaches path validation. A variable first
	// word prevents the entire list from reaching it.
	if apacheArgumentHasVariable(alt) || apacheArgumentHasVariable(d.args[0]) {
		// A colon inside a variable default does not make the path a redirect.
		literal = apacheSiteVariable.ReplaceAllString(alt, "_")
		switch {
		case strings.ContainsFunc(alt, unicode.IsControl):
			x.issue(src, alt, "control characters in path", remedyApacheUserDir)
			return false
		case apacheArgumentHasVariable(literal):
			x.issue(src, alt, "malformed variable reference", remedyApacheUserDir)
			return false
		}
	}
	if reason := userDirAlternativeReason(literal); reason != "" {
		x.issue(src, alt, reason, remedyApacheUserDir)
		return false
	}
	if literal != alt {
		x.issue(src, alt, "variable-dependent path", remedyApacheUserDir)
		return false
	}
	return true
}

func (x *apacheSiteRootExtractor) loadAccounts() error {
	if !x.loaded {
		x.loaded = true
		x.accounts, x.accountErr = x.resolver.records.list()
		if x.accountErr != nil {
			return x.accountErr
		}
		x.bases = accountHomeRoots()
		x.homes = make(map[string]apacheUserHome)
		x.folders = make(map[string]apacheFolderStatus)
		x.eligible = make(map[string]bool, len(x.accounts))
		for _, a := range x.accounts {
			x.eligible[lowerASCII(a.Name)] = true
		}
	}
	return x.accountErr
}

// A vhost with no UserDir directive uses the entire main configuration.
// Only when the module has local settings does httpd call its merge hook,
// which inherits directory names and global state but drops named lists.
func (x *apacheSiteRootExtractor) userDir(scopes []apacheUserDir, id int) {
	s, m := &scopes[id], &scopes[0]
	conditional := s.conditional
	if id != 0 && !s.configured {
		if !conditional {
			return // Already emitted by the main server.
		}
		s = m
	}
	dirs := s.dirs.values()
	globalDisabled, condEnable := s.globalState()
	if s != m {
		// If all local directives are guarded, the merge itself is conditional.
		conditional = conditional || !s.unconditional
		if s.dirs.final == nil {
			dirs = append(dirs, m.dirs.values()...)
		}
		if s.global.final == nil {
			disabled, enabled := m.globalState()
			globalDisabled, condEnable = disabled, condEnable || enabled
		}
	}
	named := make([]string, 0, len(s.enabled))
	for n := range s.enabled {
		if !s.disabled[n] {
			named = append(named, n)
		}
	}
	if globalDisabled && !condEnable && len(named) == 0 {
		return
	}
	sort.Strings(named)
	if len(dirs) == 0 {
		for _, n := range named {
			user := s.enabled[n]
			x.issue(SiteSource{Kind: "UserDir", File: user.line.File, Line: user.line.Line, Conditional: conditional || user.conditional}, "", "enabled without a directory name", remedyApacheUserDirName)
		}
		return
	}
	usable := false
	for _, d := range dirs {
		for _, alt := range d.args {
			if x.userDirAlternative(d, alt) {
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

	for _, n := range named {
		if !x.eligible[n] {
			user := s.enabled[n]
			x.issue(SiteSource{Kind: "UserDir", File: user.line.File, Line: user.line.Line, Conditional: conditional || user.conditional}, user.name, "enabled user is not an eligible local account", remedyApacheEnabledUser)
		}
	}

	for _, a := range x.accounts {
		name := lowerASCII(a.Name)
		if s.disabled[name] {
			continue
		}
		mapCond := conditional
		if globalDisabled {
			user, listed := s.enabled[name]
			if !listed && !condEnable {
				continue
			}
			mapCond = mapCond || !listed || user.conditional
		}
		home, ok := x.homes[a.Name]
		if !ok {
			home = userDirHome(a, x.bases)
			x.homes[a.Name] = home
		}
		if home.reason != "" {
			x.resolver.refuse(home.path)
			src := at
			src.mapped = filepath.Clean(home.path)
			src.folders = userDirFolders(src.mapped, dirs)
			x.issue(src, home.path, home.reason, home.remedy)
		} else if home.path != "" {
			for _, d := range dirs {
				x.userDirFolder(&home, d, mapCond)
			}
		}
	}
}

// Cache filesystem observations for one assembly, independently of the
// directive and condition that determine the authority of each source.
type apacheUserHome struct {
	path, reason, remedy string
	account              platform.SiteAccount
	info                 os.FileInfo
}

func userDirHome(a platform.SiteAccount, bases []string) apacheUserHome {
	home := filepath.Clean(a.Home)
	inBase := false
	for _, b := range bases {
		inBase = inBase || filepath.IsAbs(a.Home) && filepath.Dir(home) == filepath.Clean(b)
	}
	if !inBase || slices.Contains(strings.Split(a.Home, "/"), "..") {
		return apacheUserHome{path: a.Home, reason: "home outside account bases", remedy: remedyApacheHomeBase}
	}
	info, err := osFS.Lstat(home)
	link := err == nil && info.Mode()&os.ModeSymlink != 0
	if link {
		// A dangling or looping link cannot contain a site. Never accept
		// a linked home on the strength of the target's ownership.
		info, err = osFS.Stat(home)
	}
	if userDirFolderAbsent(err) || err == nil && !info.IsDir() {
		return apacheUserHome{}
	}
	if err != nil {
		return apacheUserHome{path: home, reason: "home unreadable", remedy: remedyApacheHomeOwner}
	}
	if uid, _, ok := sensitiveFileOwnership(info); link || !ok || uid != a.UID {
		return apacheUserHome{path: home, reason: "home not owned by the account", remedy: remedyApacheHomeOwner}
	}
	return apacheUserHome{path: home, account: a, info: info}
}

// userDirFolders lists every folder dirs can name below home.
func userDirFolders(home string, dirs []apacheSetting) (folders []string) {
	for _, d := range dirs {
		for _, alt := range d.args {
			if !apacheArgumentHasVariable(alt) && userDirAlternativeReason(alt) == "" {
				folders = append(folders, filepath.Join(home, alt))
			}
		}
	}
	return folders
}

type apacheFolderStatus uint8

const (
	folderAbsent apacheFolderStatus = iota
	folderUnreadable
	folderNotDirectory
	folderDirectory
)

func (x *apacheSiteRootExtractor) folderStatus(path string) apacheFolderStatus {
	if status, ok := x.folders[path]; ok {
		return status
	}
	info, err := userDirStat(path)
	var status apacheFolderStatus
	switch {
	case userDirFolderAbsent(err):
		status = folderAbsent
	case err != nil:
		status = folderUnreadable
	case info.IsDir():
		status = folderDirectory
	default:
		status = folderNotDirectory
	}
	x.folders[path] = status
	return status
}

// mod_userdir selects the first successful stat, even for a non-directory.
// An earlier uncertain result limits later alternatives to scan evidence.
func (x *apacheSiteRootExtractor) userDirFolder(home *apacheUserHome, d apacheSetting, mapCond bool) {
	uncertain := d.conditional || mapCond
	for _, alt := range d.args {
		if apacheArgumentHasVariable(alt) || userDirAlternativeReason(alt) != "" {
			uncertain = true
			continue
		}
		// Preserve trailing slashes and /. for the kernel's directory check.
		path := home.path + "/" + alt
		src := SiteSource{Kind: "UserDir", File: d.line.File, Line: d.line.Line, Path: alt, Conditional: uncertain}
		switch x.folderStatus(path) {
		case folderAbsent:
			continue
		case folderUnreadable:
			x.resolver.refuse(path)
			src.mapped = filepath.Clean(path)
			x.issue(src, path, "per-user folder unreadable", remedyApacheUserDirFolder)
			uncertain = true
		case folderNotDirectory:
			return
		case folderDirectory:
			x.root(filepath.Clean(path), src, home)
			return
		}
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
