package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// .htaccess hardened detection / cleaning.
//
// Detection emits a specific finding name for each pattern so operators
// can suppress, route, or auto-respond per attack pattern instead of
// relying on the generic htaccess_injection / htaccess_handler_abuse
// categories. Cleaning is gated by AutoResponse.CleanHtaccess and is
// always backed up under /opt/csm/quarantine/pre_clean/.
//
// Each detector returns matches as byte ranges into the file
// content; the cleaner merges all ranges (deduplicating overlaps),
// removes them, and writes the result atomically. If post-clean
// content is identical to pre-clean (no detector matched anything
// new), no write happens and no backup is created.

// htaccessBackupDirRoot is the parent directory under which
// CleanHtaccessFile writes unique recovery backups. Exposed
// as a package var so tests can redirect it to a t.TempDir().
var htaccessBackupDirRoot = "/opt/csm/quarantine/pre_clean"

// htaccessByteRange is a half-open [start, end) byte slice into the
// file content. Cleaning removes the bytes; the line ending after
// `end` is included when `end` falls just before a `\n` so we do
// not leave a blank line behind.
type htaccessByteRange struct {
	Start int
	End   int
}

// htaccessMatch is one finding-worthy hit returned by a detector.
type htaccessMatch struct {
	Range   htaccessByteRange
	Excerpt string // the offending line(s), trimmed for the finding details
	// Retain keeps the match out of the cleaner's removal set: the line is
	// reported for review, but removing it automatically could break the site.
	Retain bool
}

// htaccessDetector pairs a finding category with a function that
// scans the content and reports every range the detector wants
// removed. Adding a pattern is one entry in this slice.
type htaccessDetector struct {
	Name          string
	Severity      alert.Severity
	Detect        func(content []byte, path string) []htaccessMatch
	DetectContext func(context.Context, []byte, string) []htaccessMatch
}

// htaccessSpamTLDs lists TLDs commonly abused for spam-redirect
// .htaccess injections. Operators on legitimate hosts in these TLDs
// can suppress the finding by file path.
var htaccessSpamTLDs = []string{
	".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".click",
	".country", ".loan", ".work", ".top",
}

// htaccessNonScriptDirHints names directory components where PHP
// execution is rarely legitimate. .htaccess files inside one of
// these get the htaccess_php_in_uploads finding when they map
// non-PHP extensions to a PHP handler.
//
// /tmp/ is intentionally NOT in this list even though attackers
// drop payloads there: a real-world .htaccess inside /tmp/ would
// only be reached if the webserver served /tmp/, which is rare
// outside misconfigurations -- and including it caused
// false-positive matches against Linux t.TempDir() paths under
// /tmp/ in the test suite. The auto_prepend detector covers the
// /tmp/ payload-target angle separately.
var htaccessNonScriptDirHints = []string{
	"/uploads/", "/images/", "/cache/",
	"/wp-content/uploads/", "/wp-content/cache/",
	"/files/", "/media/",
}

// htaccessSuspiciousAutoPrependPaths are scratch locations that a prelude
// script is never legitimately served from.
var htaccessSuspiciousAutoPrependPaths = []string{
	"/tmp/", "/dev/shm/", "/var/tmp/",
}

// Apache accepts quoted directive arguments, including paths with spaces.
// Keep the quotes in the capture; autoPrependTargetSuspicious removes them
// after the parser has found the complete target.
const htaccessPreludeTargetPattern = `("[^"\r\n]*"|'[^'\r\n]*'|\S+)`

// reAutoPrependTarget captures the argument of either prelude directive in
// any of the forms .htaccess and php.ini fragments use.
var reAutoPrependTarget = regexp.MustCompile(`(?i)auto_(?:prepend|append)_file["']?(?:[\t ]*=[\t ]*|[\t ]+)` + htaccessPreludeTargetPattern)

// autoPrependTargetIsKnownPrelude reports whether target names a prelude
// script shipped by a security plugin. Only the basename is consulted: every
// other byte of the directive is text the account owner types, so a
// substring test anywhere else on the line is an exemption the attacker
// controls.
func autoPrependTargetIsKnownPrelude(target string) bool {
	base := preludeBase(target)
	switch base {
	case "wordfence-waf.php", "malcare-waf.php":
		return true
	}
	return strings.HasPrefix(base, "sucuri") && strings.HasSuffix(base, ".php")
}

func preludeBase(target string) string {
	return strings.ToLower(filepath.Base(strings.ReplaceAll(target, `\`, "/")))
}

// rssslPreludeName is the prelude Really Simple Security installs.
const rssslPreludeName = "advanced-headers.php"

// rssslPreludeBound reports whether an unquoted target is the Really Simple
// Security prelude of the site whose .htaccess carries the directive. The
// plugin writes WP_CONTENT_DIR/advanced-headers.php, absolute and verbatim,
// into the .htaccess of the site root, so its target is the wp-content
// directory beside that file. The file name alone is no evidence: the
// plugin's marker block is text anyone who can write the .htaccess can copy
// and point anywhere.
func rssslPreludeBound(target, htaccessPath string) bool {
	if !filepath.IsAbs(target) || target != filepath.Clean(target) || !strings.HasSuffix(target, "/wp-content/"+rssslPreludeName) {
		return false
	}
	site := filepath.Dir(htaccessPath)
	if target == filepath.Join(site, "wp-content", rssslPreludeName) {
		return true
	}
	// Fanotify resolves a symlinked docroot, while the plugin or the
	// scheduled scan can name its alias. Resolve only the site directories;
	// the raw target must still have the exact suffix and no dot segments.
	resolvedSite, err := filepath.EvalSymlinks(site)
	if err != nil {
		return false
	}
	targetSite, err := filepath.EvalSymlinks(filepath.Dir(filepath.Dir(target)))
	return err == nil && targetSite == resolvedSite
}

// autoPrependTargetSuspicious reports whether an auto_prepend_file or
// auto_append_file target can point at code the account owner controls.
// htaccessPath is the file carrying the directive. A target in a scratch
// location is suspicious whatever its name. Unless it is a known plugin
// prelude, a target is also suspicious when it is not a PHP file at all, is
// relative (it resolves inside the docroot), lives under any home directory,
// or shares the .htaccess file's own account tree. An unbound Really Simple Security target is always reported. Other
// root-owned paths elsewhere (/etc, /opt, /usr) need root to write and are
// left alone; "none" merely disables an inherited prelude.
func autoPrependTargetSuspicious(target, htaccessPath string) bool {
	target = strings.Trim(strings.TrimSpace(target), `"'`)
	lower := strings.ToLower(target)
	if lower == "" || lower == "none" {
		return false
	}
	if preludeBase(target) == rssslPreludeName {
		return !rssslPreludeBound(target, htaccessPath)
	}
	// PHP resolves lexical dot segments before opening the file. Classify the
	// same normalized path so an account-controlled target cannot hide behind
	// an apparently root-owned prefix such as /etc/../home/user/prelude.php.
	lower = strings.ToLower(filepath.Clean(target))
	if inPreludeScratchDir(lower) {
		return true
	}
	// A known name is no evidence when dot segments lead out of the site to a
	// scratch directory, or behind a stream wrapper such as file://.
	if autoPrependTargetIsKnownPrelude(target) && !strings.Contains(target, ":") {
		site := filepath.Dir(htaccessPath)
		return !filepath.IsAbs(target) && !inPreludeScratchDir(site+"/") && inPreludeScratchDir(filepath.Join(site, target))
	}
	if !strings.HasSuffix(lower, ".php") || !strings.HasPrefix(lower, "/") || underAccountRoot(lower) {
		return true
	}
	if tree := htaccessAccountTree(htaccessPath); tree != "" && strings.HasPrefix(lower, strings.ToLower(tree)+"/") {
		return true
	}
	return false
}

func inPreludeScratchDir(path string) bool {
	return slices.ContainsFunc(htaccessSuspiciousAutoPrependPaths, func(dir string) bool {
		return strings.HasPrefix(path, dir)
	})
}

// htaccessAccountTree returns the first two path components of the .htaccess
// location (/home/<user>, /var/www/<vhosts>), which is the tree the account
// can write to under every supported panel layout.
func htaccessAccountTree(htaccessPath string) string {
	parts := strings.Split(filepath.Clean(htaccessPath), "/")
	if len(parts) < 4 || parts[0] != "" {
		return ""
	}
	return "/" + parts[1] + "/" + parts[2]
}

// htaccessTrackingHeaders is a small allowlist of header *names*
// known to be used in injection campaigns. Scoped intentionally;
// false positives on legitimate analytics/CDN headers are worse
// than missed detections here.
var htaccessTrackingHeaders = []string{
	"X-Track-", "X-Affiliate-", "X-Promo-", "X-Click-ID",
}

var (
	// Match both forms because mod_php and some LSAPI builds honor either
	// directive in .htaccess.
	reAutoPrepend    = regexp.MustCompile(`(?i)^[\t ]*php(?:_admin)?_value[\t ]+["']?(auto_(?:prepend|append)_file)(?:["'][\t ]*|[\t ]+)` + htaccessPreludeTargetPattern)
	reUACloakTest    = regexp.MustCompile(`(?i)%\{(?:HTTP_USER_AGENT|HTTP:User-Agent)\}`)
	reHTTPScheme     = regexp.MustCompile(`(?i)^https?:`)
	reFilesMatchOpen = regexp.MustCompile(`(?i)^\s*<FilesMatch\s+["']?[^"'>]*\\\.(php|phtml|ph[2-7])[^"'>]*["']?\s*>`)

	// crawlerUARegex matches the UA strings frequently used in cloak
	// conditions: search-engine bots and social-share scrapers. Used
	// as a positive filter on the htaccess_user_agent_cloak finding;
	// matching one of these names is what makes a UA-keyed redirect
	// suspicious.
	crawlerUARegex = regexp.MustCompile(`(?i)(googlebot|bingbot|baiduspider|yandex|facebookexternalhit|slurp|duckduckbot)`)
	// searchCrawlerUARegex names the indexers a cloak targets. Operator
	// blocklists are made of scrapers and SEO tools; a list whose members
	// are mostly search engines is a cloak whatever its length, because no
	// site blocks Googlebot, Bingbot, Yandex and Baidu together.
	searchCrawlerUARegex = regexp.MustCompile(`(?i)googlebot|bingbot|baiduspider|yandex|slurp|duckduckbot|applebot|sogou|seznambot|petalbot`)
)

// htaccessDetectors is the registry. Detectors run in slice order for
// deterministic finding emission. Overlapping removal ranges are merged later.
var htaccessDetectors = []htaccessDetector{
	{
		Name:     "htaccess_php_in_uploads",
		Severity: alert.Critical,
		Detect:   detectPHPInUploads,
	},
	{
		Name:     "htaccess_auto_prepend",
		Severity: alert.Critical,
		Detect:   detectAutoPrepend,
	},
	{
		Name:     "htaccess_user_agent_cloak",
		Severity: alert.High,
		Detect:   detectUserAgentCloak,
	},
	{
		Name:     "htaccess_spam_redirect",
		Severity: alert.High,
		Detect:   detectSpamRedirect,
	},
	{
		Name:          "htaccess_filesmatch_shield",
		Severity:      alert.Critical,
		Detect:        detectFilesMatchShield,
		DetectContext: detectFilesMatchShieldContext,
	},
	{
		Name:     "htaccess_rewrite_off_shield",
		Severity: alert.High,
		Detect:   detectRewriteOffShield,
	},
	{
		Name:     "htaccess_header_injection",
		Severity: alert.High,
		Detect:   detectHeaderInjection,
	},
	{
		Name:     "htaccess_errordocument_hijack",
		Severity: alert.High,
		Detect:   detectErrorDocumentHijack,
	},
	{
		Name:     "htaccess_cgi_handler_abuse",
		Severity: alert.Critical,
		Detect:   detectCGIHandlerAbuse,
	},
	{
		Name:     "htaccess_security_disabled",
		Severity: alert.High,
		Detect:   detectSecurityDisabled,
	},
}

func htaccessDetectorNames() []string {
	names := make([]string, 0, len(htaccessDetectors))
	for _, detector := range htaccessDetectors {
		names = append(names, detector.Name)
	}
	return names
}

// handlerIsCGI reports whether an Apache handler/MIME token routes matching
// files to a CGI interpreter (as opposed to serving them statically). This is
// the CGI counterpart of handlerIsPHP.
func handlerIsCGI(token string) bool {
	token = strings.ToLower(strings.Trim(strings.TrimSpace(token), `"'`))
	switch token {
	case "cgi-script",
		"fcgid-script",
		"fastcgi-script",
		"application/x-httpd-cgi",
		"application/x-httpd-fcgi":
		return true
	}
	return false
}

// conventionalCGIExt reports whether ext (leading dot, lowercase) is one a
// legitimate cgi-bin routes to a CGI handler. A CGI handler mapped onto any
// other extension is the webshell-arming remap.
func conventionalCGIExt(ext string) bool {
	switch ext {
	case ".cgi", ".fcg", ".fcgi", ".pl", ".py", ".rb":
		return true
	}
	return false
}

type cgiHandlerContext struct {
	onlyConventional bool
}

func openCGIHandlerContext(line string) (cgiHandlerContext, bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	switch {
	case strings.HasPrefix(lower, "<filesmatch"):
		return cgiHandlerContext{
			onlyConventional: filesMatchTargetsOnlyConventionalCGI(apacheContainerArgument(line)),
		}, true
	case strings.HasPrefix(lower, "<files"):
		name := strings.ToLower(strings.TrimSpace(apacheContainerArgument(line)))
		if name == "" || strings.Contains(name, "/") {
			return cgiHandlerContext{}, true
		}
		if strings.HasPrefix(name, "~") {
			return cgiHandlerContext{
				onlyConventional: filesMatchTargetsOnlyConventionalCGI(name),
			}, true
		}
		ext := normalizeExt(filepath.Ext(name))
		if ext == "" {
			return cgiHandlerContext{}, true
		}
		return cgiHandlerContext{
			onlyConventional: conventionalCGIExt(ext),
		}, true
	default:
		return cgiHandlerContext{}, false
	}
}

func filesMatchTargetsOnlyConventionalCGI(pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if strings.HasPrefix(pattern, "~") {
		pattern = strings.TrimSpace(strings.TrimPrefix(pattern, "~"))
	}
	if len(pattern) >= 2 {
		quote := pattern[0]
		if (quote == '"' || quote == '\'') && pattern[len(pattern)-1] == quote {
			pattern = pattern[1 : len(pattern)-1]
		}
	}
	pattern = strings.ToLower(strings.TrimSpace(pattern))

	switch {
	case strings.HasSuffix(pattern, `\z`):
		pattern = pattern[:len(pattern)-2]
	case strings.HasSuffix(pattern, "$"):
		pattern = pattern[:len(pattern)-1]
	default:
		// An unanchored "\.cgi" also matches names such as shell.cgi.jpg.
		return false
	}

	dot := lastRegexLiteralDot(pattern)
	if dot < 0 || strings.Contains(pattern[:dot], "|") {
		return false
	}
	extPattern := pattern[dot+2:]
	switch {
	case strings.HasPrefix(extPattern, "(?:") && strings.HasSuffix(extPattern, ")"):
		extPattern = extPattern[3 : len(extPattern)-1]
	case strings.HasPrefix(extPattern, "(") && strings.HasSuffix(extPattern, ")"):
		extPattern = extPattern[1 : len(extPattern)-1]
	}
	parts := strings.Split(extPattern, "|")
	exts := make([]string, 0, len(parts))
	for _, part := range parts {
		ext := normalizeExt(part)
		if ext == "" {
			return false
		}
		exts = append(exts, ext)
	}
	return allConventionalCGIExts(exts)
}

// lastRegexLiteralDot returns the escape backslash before the final literal
// dot. An odd backslash run escapes the dot; an even run leaves it as a regex
// wildcard and cannot prove an extension-only match.
func lastRegexLiteralDot(pattern string) int {
	for dot := len(pattern) - 1; dot >= 0; dot-- {
		if pattern[dot] != '.' {
			continue
		}
		backslashes := 0
		for i := dot - 1; i >= 0 && pattern[i] == '\\'; i-- {
			backslashes++
		}
		if backslashes%2 == 1 {
			return dot - 1
		}
	}
	return -1
}

func allConventionalCGIExts(exts []string) bool {
	if len(exts) == 0 {
		return false
	}
	for _, ext := range exts {
		if !conventionalCGIExt(ext) {
			return false
		}
	}
	return true
}

func cgiHandlerTargetsOnlyConventional(contexts []cgiHandlerContext) bool {
	for _, context := range contexts {
		// Nested file containers intersect. Any conventional-only container
		// therefore prevents the handler from reaching a custom extension even
		// when another container is broader.
		if context.onlyConventional {
			return true
		}
	}
	return false
}

func cgiExtensionListIsSuspicious(tokens []string) bool {
	for _, token := range tokens {
		ext := normalizeExt(token)
		// AddHandler and AddType treat every remaining token as an
		// extension. If the shared plain-extension parser cannot normalize
		// one, it is still a custom target and must fail closed.
		if ext == "" || !conventionalCGIExt(ext) {
			return true
		}
	}
	return false
}

type cgiOptionsScope struct {
	name           string
	neutralized    bool
	childMayEnable bool
}

func apacheContainerTag(line string) (name string, closing bool, ok bool) {
	line = strings.TrimSpace(line)
	if len(line) < 3 || line[0] != '<' {
		return "", false, false
	}
	end := strings.IndexByte(line, '>')
	if end < 0 {
		return "", false, false
	}
	tag := strings.TrimSpace(line[1:end])
	if tag == "" || strings.HasPrefix(tag, "!") {
		return "", false, false
	}
	if strings.HasPrefix(tag, "/") {
		closing = true
		tag = strings.TrimSpace(tag[1:])
	}
	if fields := strings.Fields(tag); len(fields) > 0 {
		return strings.ToLower(fields[0]), closing, true
	}
	return "", false, false
}

func unquoteApacheOption(token string) (string, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	if token[0] == '"' || token[0] == '\'' {
		if len(token) < 2 || token[len(token)-1] != token[0] {
			return "", false
		}
		token = token[1 : len(token)-1]
	}
	if token == "" || strings.ContainsAny(token, `"'`) {
		return "", false
	}
	return strings.ToLower(token), true
}

// applyCGIOptions follows Apache's Options parser for the ExecCGI bit. Bare
// option lists replace the inherited set, while lists made only of +/- tokens
// merge with it. All and None may start a list before relative adjustments.
func applyCGIOptions(fields []string, neutralized bool) (bool, bool) {
	if len(fields) < 2 {
		return false, false
	}

	first := true
	merge := false
	allOrNone := false
	for _, field := range fields[1:] {
		token, ok := unquoteApacheOption(field)
		if !ok {
			return false, false
		}

		var action byte
		switch {
		case token[0] == '+' || token[0] == '-':
			action = token[0]
			token = token[1:]
			if token == "" || (!merge && !first && !allOrNone) {
				return false, false
			}
			merge = true
		case first:
			neutralized = true
		case merge:
			return false, false
		}

		switch token {
		case "none":
			if !first || merge {
				return false, false
			}
			neutralized = true
			allOrNone = true
		case "all":
			if !first || merge {
				return false, false
			}
			neutralized = false
			allOrNone = true
		case "execcgi", "runscripts":
			neutralized = action == '-'
		case "indexes", "includes", "includesnoexec", "followsymlinks",
			"symlinksifownermatch", "multiviews":
		default:
			return false, false
		}
		first = false
	}
	return neutralized, true
}

// cgiExecutionNeutralized reports whether CGI execution is disabled for every
// request in this directory. Conditional or scoped Options blocks cannot prove
// a global disable and may re-enable ExecCGI after directory options merge.
func cgiExecutionNeutralized(content []byte) bool {
	neutralized := false
	nestedMayEnable := false
	var scopes []cgiOptionsScope

	for _, logical := range htaccessLogicalByteLines(content) {
		line := strings.TrimSpace(logical.text)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if name, closing, ok := apacheContainerTag(line); ok {
			if !closing {
				scopes = append(scopes, cgiOptionsScope{
					name:        name,
					neutralized: true,
				})
				continue
			}
			if len(scopes) == 0 || scopes[len(scopes)-1].name != name {
				return false
			}
			scope := scopes[len(scopes)-1]
			scopes = scopes[:len(scopes)-1]
			mayEnable := !scope.neutralized || scope.childMayEnable
			if len(scopes) == 0 {
				nestedMayEnable = nestedMayEnable || mayEnable
			} else {
				scopes[len(scopes)-1].childMayEnable =
					scopes[len(scopes)-1].childMayEnable || mayEnable
			}
			continue
		}

		fields := apacheDirectiveFields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "Options") {
			continue
		}
		var valid bool
		if len(scopes) == 0 {
			neutralized, valid = applyCGIOptions(fields, neutralized)
		} else {
			scope := &scopes[len(scopes)-1]
			scope.neutralized, valid = applyCGIOptions(fields, scope.neutralized)
		}
		if !valid {
			return false
		}
	}

	return len(scopes) == 0 && neutralized && !nestedMayEnable
}

// detectCGIHandlerAbuse flags an .htaccess that maps a non-conventional
// extension (or the whole directory) to a CGI interpreter. An attacker uses
// this to make an uploaded Perl/binary file execute: e.g.
// `AddHandler cgi-script .alfa` / `AddType application/x-httpd-cgi .alfa`.
func detectCGIHandlerAbuse(content []byte, _ string) []htaccessMatch {
	// A cgi-script handler mapping is inert when the directory disables CGI
	// execution, so a hardening block that maps .php to cgi-script alongside
	// Options -ExecCGI is not webshell arming and must not be flagged or
	// auto-cleaned out of a legitimate security plugin's .htaccess.
	if cgiExecutionNeutralized(content) {
		return nil
	}
	var out []htaccessMatch
	var contexts []cgiHandlerContext
	for _, logical := range htaccessLogicalByteLines(content) {
		line := strings.TrimSpace(logical.text)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if context, ok := openCGIHandlerContext(line); ok {
			contexts = append(contexts, context)
			continue
		}
		if closesPHPHandlerContext(line) {
			if len(contexts) > 0 {
				contexts = contexts[:len(contexts)-1]
			}
			continue
		}

		fields := apacheDirectiveFields(line)
		if len(fields) < 2 || !handlerIsCGI(fields[1]) {
			continue
		}
		var flagged, retain bool
		switch strings.ToLower(fields[0]) {
		case "addhandler", "addtype":
			exts := fields[2:]
			flagged = cgiExtensionListIsSuspicious(exts)
			if hash := slices.IndexFunc(exts, func(ext string) bool { return strings.HasPrefix(ext, "#") }); hash >= 0 {
				// Apache maps the words of a trailing remark as well, but
				// removing the line could stop the site's own scripts.
				words := slices.DeleteFunc(exts[hash:], func(ext string) bool { return !strings.HasPrefix(ext, ".") })
				retain = !cgiExtensionListIsSuspicious(exts[:hash+len(words)])
			}
		case "sethandler", "forcetype":
			flagged = !cgiHandlerTargetsOnlyConventional(contexts)
		}
		if flagged {
			out = append(out, htaccessMatch{
				Range:   logical.span,
				Excerpt: trimExcerpt(content, logical.span.Start, logical.span.End),
				Retain:  retain,
			})
		}
	}
	return out
}

func normalizeModSecurityDirective(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		default:
			return -1
		}
	}, name)
}

func modSecurityDirectiveDisablesWAF(name, value string) bool {
	name = normalizeModSecurityDirective(name)
	value = strings.ToLower(strings.Trim(strings.TrimSpace(value), `"'`))

	switch value {
	case "off":
		switch name {
		case "secruleengine",
			"secfilterengine",
			"secfilterscanpost",
			"secruleinheritance",
			"secrequestbodyaccess",
			"secengine",
			"secscanpost":
			return true
		}
	case "detectiononly":
		switch name {
		case "secruleengine", "secfilterengine", "secengine":
			return true
		}
	}
	return false
}

// detectSecurityDisabled flags a per-account .htaccess that disables
// ModSecurity enforcement, request inspection, or inherited rules. A customer
// .htaccess never legitimately weakens those controls; attackers do it to mask
// an intrusion. Punctuation is removed from directive names so known
// obfuscated spellings are classified without matching unrelated settings such
// as SecAuditEngine or SecStatusEngine. The mod_security 1.x spellings
// (SecFilterEngine, SecFilterScanPOST) are live too: LiteSpeed accepts them
// inside <IfModule mod_security.c> and by default lets .htaccess switch its WAF
// off with them, which is how Magento's stock block disables it.
func detectSecurityDisabled(content []byte, _ string) []htaccessMatch {
	var out []htaccessMatch
	for _, logical := range htaccessLogicalByteLines(content) {
		fields := apacheDirectiveFields(strings.TrimSpace(logical.text))
		if len(fields) < 2 || !modSecurityDirectiveDisablesWAF(fields[0], fields[1]) {
			continue
		}
		out = append(out, htaccessMatch{
			Range:   logical.span,
			Excerpt: trimExcerpt(content, logical.span.Start, logical.span.End),
		})
	}
	return out
}

// AuditHtaccessFile runs AuditHtaccessContent against the file at path:
// every finding, and the merged byte ranges a generic finding's manual fix
// removes.
func AuditHtaccessFile(path string) ([]alert.Finding, []htaccessByteRange) {
	findings, ranges, _ := auditHtaccessFile(path, false)
	return findings, ranges
}

func auditHtaccessFile(path string, shield bool) ([]alert.Finding, []htaccessByteRange, bool) {
	if filepath.Base(path) != ".htaccess" {
		return nil, nil, true
	}
	f, err := openAccountConfig(path)
	if err != nil {
		return nil, nil, errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	content, ok, err := readHtaccessFileBounded(f)
	if htaccessOversized(ok, err) {
		return []alert.Finding{{
			Severity:  alert.High,
			Check:     "htaccess_injection",
			Message:   fmt.Sprintf(".htaccess too large to audit: %s", path),
			Details:   fmt.Sprintf("File exceeds %d bytes; a real .htaccess is a few kilobytes. Inspect it by hand.", htaccessMaxFileBytes),
			FilePath:  path,
			Timestamp: time.Now(),
		}}, nil, false
	}
	if err != nil || !ok {
		return nil, nil, os.IsNotExist(err)
	}
	findings, ranges := AuditHtaccessContent(path, content)
	if shield {
		findings = append(findings, ShieldOverrideFindings(path, content)...)
	}
	return findings, ranges, true
}

// AuditHtaccessContent judges content with the generic scanner and every
// per-pattern detector: what realtime reports and what a generic finding's
// manual fix removes.
func AuditHtaccessContent(path string, content []byte) ([]alert.Finding, []htaccessByteRange) {
	return auditHtaccessContent(context.Background(), path, content)
}

func auditHtaccessContent(ctx context.Context, path string, content []byte) ([]alert.Finding, []htaccessByteRange) {
	if ctx.Err() != nil {
		return nil, nil
	}
	legacy, matches := auditHtaccessLegacyContent(path, content, htaccessSuspiciousPatterns, htaccessSafePatterns)
	var findings []alert.Finding
	var ranges []htaccessByteRange
	for i, finding := range legacy {
		// The specific prelude detector reports retained matches. Do not add a
		// generic finding that would advertise automatic removal for them.
		// Handler abuse arrives with the per-pattern set below.
		if !matches[i].Retain && finding.Check != "htaccess_handler_abuse" {
			findings = append(findings, finding)
			ranges = append(ranges, matches[i].Range)
		}
	}
	patternFindings, patternRanges := auditHtaccessPatternsContext(ctx, path, content, nil)
	if ctx.Err() != nil {
		return nil, nil
	}
	return append(findings, patternFindings...), htaccessRemovalRanges(content, append(ranges, patternRanges...))
}

// auditHtaccessPatterns runs the per-pattern detectors plus handler abuse.
// Automatic cleaning and their manual fix act on this set: the rest of the
// generic scanner also flags directives a site may rely on, such as a PHP
// handler for .html pages.
func auditHtaccessPatterns(path string, content []byte) ([]alert.Finding, []htaccessByteRange) {
	return auditHtaccessPatternsContext(context.Background(), path, content, nil)
}

func auditHtaccessPatternsContext(ctx context.Context, path string, content []byte, allow func(string) bool) ([]alert.Finding, []htaccessByteRange) {
	var findings []alert.Finding
	var ranges []htaccessByteRange
	if allow == nil || allow("htaccess_handler_abuse") {
		var abuse []htaccessMatch
		findings, abuse = htaccessHandlerAbuse(path, content)
		for _, m := range abuse {
			ranges = append(ranges, m.Range)
		}
	}
	for _, d := range htaccessDetectors {
		if ctx.Err() != nil {
			return nil, nil
		}
		if allow != nil && !allow(d.Name) {
			continue
		}
		var matches []htaccessMatch
		if d.DetectContext != nil {
			matches = d.DetectContext(ctx, content, path)
		} else {
			matches = d.Detect(content, path)
		}
		for _, m := range matches {
			findings = append(findings, alert.Finding{
				Severity:  d.Severity,
				Check:     d.Name,
				Message:   fmt.Sprintf("%s in %s", d.Name, path),
				Details:   fmt.Sprintf("File: %s\nMatch: %s", path, m.Excerpt),
				FilePath:  path,
				Timestamp: time.Now(),
			})
			if !m.Retain {
				ranges = append(ranges, m.Range)
			}
		}
	}
	return findings, htaccessRemovalRanges(content, ranges)
}

// CleanHtaccessFile audits the file, computes the removal range
// set, backs up the original, and writes the trimmed content.
// Returns success=false with no Action when no detector matched
// (i.e., nothing to clean).
//
// Caller is responsible for gating on cfg.AutoResponse.CleanHtaccess
// before invoking; this function will clean unconditionally if
// detectors find anything.
//
// It is the clean an operator started: s can also select the discovered site
// path is in.
func (s SiteTarget) CleanHtaccessFile(path string) RemediationResult {
	s.operator = true
	return s.cleanHtaccessFile(path, nil, nil)
}

// cleanHtaccessFile removes only directives of the checks allow admits; nil
// admits all of them.
func (s SiteTarget) cleanHtaccessFile(path string, expected os.FileInfo, allow func(check string) bool) RemediationResult {
	if filepath.Base(path) != ".htaccess" {
		audit := newCleanAction(path)
		const refusal = "automated .htaccess remediation only applies to .htaccess files"
		audit.finish(refusal)
		return RemediationResult{Refused: true, Error: refusal}
	}
	var ranges int
	rw, result := s.rewriteAccountConfigFile(path, expected, func(resolved string, original []byte) ([]byte, string, error) {
		cleaned, n, err := cleanHtaccessContent(resolved, original, allow)
		// Only the automatic responder supplies a version. The second
		// audit of the directives can outlast a reload.
		if expected != nil && ResponseDryRun(nil) {
			return nil, "", errFileResponseSuppressed
		}
		if err != nil {
			return nil, "", refuseFileResponse(err)
		}
		ranges = n
		return cleaned, fmt.Sprintf("htaccess clean: %d ranges removed (%d -> %d bytes)", n, len(original), len(cleaned)), nil
	})
	if !result.Success {
		return result
	}
	bytesRemoved := len(rw.original) - len(rw.content)
	companionSweeps.add(rw.resolved, rw.info, time.Now())
	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("removed %d malicious byte(s) from %s", bytesRemoved, rw.resolved),
		Description: fmt.Sprintf("Cleaned .htaccess: %d ranges, %d bytes removed (backup: %s)", ranges, bytesRemoved, rw.backupPath),
	}
}

// cleanHtaccessContent returns original without the directives the
// per-pattern detectors remove, and how many byte ranges went.
func cleanHtaccessContent(path string, original []byte, allow func(string) bool) ([]byte, int, error) {
	_, ranges := auditHtaccessPatternsContext(context.Background(), path, original, allow)
	if len(ranges) == 0 {
		return nil, 0, errors.New("no malicious directives found to remove")
	}
	cleaned := applyRangeRemoval(original, ranges)
	if len(cleaned) == len(original) {
		return nil, 0, errors.New("no bytes removed (range computation produced empty diff)")
	}
	return cleaned, len(ranges), nil
}

// PreviewCleanHtaccessFile shows the change CleanHtaccessFile would make to
// path as a unified diff. It writes no backup, file or action record.
func (s SiteTarget) PreviewCleanHtaccessFile(path string) (string, error) {
	if filepath.Base(path) != ".htaccess" {
		return "", errors.New("automated .htaccess remediation only applies to .htaccess files")
	}
	resolved, info, pin, err := s.resolve(path, effectiveFixRoots(fixHtaccessAllowedRoots))
	if err != nil {
		return "", err
	}
	defer pin.close()
	target, err := pin.open(resolved, info)
	if err != nil {
		return "", fmt.Errorf("cannot open: %w", err)
	}
	defer target.Close()
	original, ok, err := readHtaccessFileBounded(target.File)
	if err != nil {
		return "", fmt.Errorf("cannot read: %w", err)
	}
	if !ok {
		return "", errors.New(".htaccess too large to clean automatically")
	}
	if previewTooLarge(original) {
		return "", errPreviewTooLarge
	}
	cleaned, _, err := cleanHtaccessContent(resolved, original, nil)
	if err != nil {
		return "", err
	}
	return renderChangeDiff(resolved, original, cleaned)
}

// htaccessRemovalRanges widens the detectors' ranges until removing them
// leaves complete directives behind, and merges them.
func htaccessRemovalRanges(content []byte, in []htaccessByteRange) []htaccessByteRange {
	if len(in) == 0 {
		return nil
	}
	conditions, ok := removedRuleConditions(content, mergeRanges(in))
	if !ok {
		return nil
	}
	merged := mergeRanges(append(conditions, in...))
	var out []htaccessByteRange
	for _, r := range merged {
		// Apache reads text below a kept line's backslash as part of that
		// line. Removing it would pull the next directive in its place.
		for r.Start > 0 && r.Start < r.End && endsInBackslash(content[:r.Start-1]) &&
			(len(out) == 0 || out[len(out)-1].End < r.Start-1) {
			r.Start = lineEndAt(content, r.Start) + 1
		}
		if r.Start >= r.End {
			continue
		}
		// The same text below a removed line would become a directive.
		for r.End < len(content) && endsInBackslash(content[:r.End]) {
			r.End = lineEndAt(content, r.End+1)
		}
		out = append(out, r)
	}
	return mergeRanges(out)
}

// endsInBackslash reports whether Apache joins line with the next one. It drops
// a single carriage return before it looks for the backslash.
func endsInBackslash(line []byte) bool {
	return bytes.HasSuffix(bytes.TrimSuffix(line, []byte("\r")), []byte(`\`))
}

func lineEndAt(content []byte, pos int) int {
	if i := bytes.IndexByte(content[pos:], '\n'); i >= 0 {
		return pos + i
	}
	return len(content)
}

// htaccessDirective is a logical line and its place among the directives of the
// file, not counting comments and blank lines.
type htaccessDirective struct {
	htaccessLogicalByteLine
	index     int
	guard     int // opening directive of the innermost optional section
	ambiguous bool
}

// rewriteRuleChains returns each RewriteRule after the RewriteCond lines that
// feed it. Apache collects conditions across other directives until a rule
// takes them.
func rewriteRuleChains(content []byte) [][]htaccessDirective {
	type rewriteContext struct {
		pending   []htaccessDirective
		ambiguous bool
	}
	var chains [][]htaccessDirective
	var outer []rewriteContext
	var current rewriteContext
	index, guard := 0, 0
	var guards []int
	for _, line := range htaccessLogicalByteLines(content) {
		text := strings.TrimSpace(line.text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		index++
		name, closing, isTag := apacheContainerTag(text)
		if !isTag {
			name = htaccessDirectiveName(text)
		}
		switch name {
		case "rewritecond":
			current.pending = append(current.pending, htaccessDirective{htaccessLogicalByteLine: line, index: index, guard: guard})
		case "rewriterule":
			// If a section skips this rule, earlier conditions can
			// reach the next unconditional rule instead.
			for _, cond := range current.pending {
				if cond.guard != guard {
					current.ambiguous = true
				}
			}
			rule := htaccessDirective{line, index, guard, current.ambiguous}
			chains = append(chains, append(current.pending, rule))
			current.pending = nil
			if guard == 0 {
				current.ambiguous = false
			}
		case "ifmodule", "ifdefine", "ifversion", "ifdirective", "ifsection", "iffile":
			// A positive test for mod_rewrite is true whenever these
			// rules can run. Other tests may omit the section entirely.
			if !closing {
				guards = append(guards, guard)
				arg := apacheContainerArgument(text)
				if name != "ifmodule" || arg != "mod_rewrite.c" && arg != "rewrite_module" {
					guard = index
				}
			} else if n := len(guards); n > 0 {
				guard, guards = guards[n-1], guards[:n-1]
			}
		case "files", "filesmatch", "if", "elseif", "else":
			// These sections collect conditions of their own.
			if !closing {
				outer = append(outer, current)
				current = rewriteContext{}
			} else if n := len(outer); n > 0 {
				current, outer = outer[n-1], outer[:n-1]
			}
		}
	}
	return chains
}

// removedRuleConditions returns the ranges of the RewriteCond lines that feed
// a RewriteRule in removed. A condition left behind would apply to the next
// kept rule.
func removedRuleConditions(content []byte, removed []htaccessByteRange) ([]htaccessByteRange, bool) {
	var out []htaccessByteRange
	for _, chain := range rewriteRuleChains(content) {
		conds, rule := chain[:len(chain)-1], chain[len(chain)-1]
		for len(removed) > 0 && removed[0].End <= rule.span.Start {
			removed = removed[1:]
		}
		if len(removed) == 0 {
			break
		}
		if removed[0].Start >= rule.span.End {
			continue
		}
		if rule.ambiguous {
			return nil, false
		}
		for i, cond := range conds {
			r := cond.span
			// Comments inside the chain go with it.
			if next := chain[i+1]; next.index == cond.index+1 {
				r.End = next.span.End
			}
			out = append(out, r)
		}
	}
	return out, true
}

// mergeRanges normalises the input slice: sort by start, then merge
// overlapping or adjacent ranges so cleaning produces deterministic
// output regardless of detector order.
func mergeRanges(in []htaccessByteRange) []htaccessByteRange {
	if len(in) == 0 {
		return nil
	}
	cp := make([]htaccessByteRange, len(in))
	copy(cp, in)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Start < cp[j].Start })
	out := []htaccessByteRange{cp[0]}
	for _, r := range cp[1:] {
		last := &out[len(out)-1]
		if r.Start <= last.End {
			if r.End > last.End {
				last.End = r.End
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// applyRangeRemoval slices `content` minus every range in `ranges`
// (which mergeRanges has already sorted/merged). Each removal also
// includes the trailing newline if `end` lands on one, so we do not
// leave a blank line behind.
func applyRangeRemoval(content []byte, ranges []htaccessByteRange) []byte {
	out := make([]byte, 0, len(content))
	cursor := 0
	for _, r := range ranges {
		if r.Start > cursor {
			out = append(out, content[cursor:r.Start]...)
		}
		end := r.End
		if end < len(content) && content[end] == '\n' {
			end++
		}
		cursor = end
	}
	if cursor < len(content) {
		out = append(out, content[cursor:]...)
	}
	return out
}

type htaccessPhysicalByteLine struct {
	text  string
	start int
	end   int
}

type htaccessLogicalByteLine struct {
	text string
	span htaccessByteRange
}

func splitHtaccessPhysicalByteLines(content []byte) []htaccessPhysicalByteLine {
	var lines []htaccessPhysicalByteLine
	for start := 0; start <= len(content); {
		if start == len(content) {
			lines = append(lines, htaccessPhysicalByteLine{
				text:  "",
				start: start,
				end:   start,
			})
			break
		}
		end := start
		for end < len(content) && content[end] != '\n' {
			end++
		}
		lines = append(lines, htaccessPhysicalByteLine{
			text:  string(content[start:end]),
			start: start,
			end:   end,
		})
		if end == len(content) {
			break
		}
		start = end + 1
	}
	return lines
}

func htaccessLogicalByteLines(content []byte) []htaccessLogicalByteLine {
	physical := splitHtaccessPhysicalByteLines(content)
	var out []htaccessLogicalByteLine
	for i := 0; i < len(physical); {
		start := physical[i].start
		var end int
		var sb strings.Builder
		for {
			body, continues := htaccessContinuationBody(physical[i].text, i < len(physical)-1)
			end = physical[i].end
			if continues {
				sb.WriteString(body)
				i++
				continue
			}
			sb.WriteString(body)
			break
		}
		out = append(out, htaccessLogicalByteLine{
			text: unquoteDirectiveName(sb.String()),
			span: htaccessByteRange{Start: start, End: end},
		})
		i++
	}
	return out
}

// logicalLineMatch reports the whole directive on line and quotes text, the
// part a detector matched.
func logicalLineMatch(line htaccessLogicalByteLine, text string) htaccessMatch {
	return htaccessMatch{Range: line.span, Excerpt: trimExcerpt([]byte(text), 0, len(text))}
}

// detectPHPInUploads flags handler and type mappings
// and RewriteRule H=/T= flags that map to PHP when the .htaccess lives inside a directory where
// PHP execution is rarely legitimate.
func detectPHPInUploads(content []byte, path string) []htaccessMatch {
	if !pathInNonScriptDir(path) {
		return nil
	}
	var out []htaccessMatch
	for _, line := range htaccessLogicalByteLines(content) {
		_, rewrites := rewriteRulePHPContext(line.text)
		fields := apacheDirectiveFields(line.text)
		var mapped bool
		if len(fields) >= 2 && handlerIsPHP(fields[1]) {
			switch strings.ToLower(fields[0]) {
			case "sethandler", "forcetype":
				mapped = true
			case "addhandler", "addtype":
				mapped = len(fields) > 2
			}
		}
		if rewrites || mapped {
			out = append(out, htaccessMatch{
				Range:   line.span,
				Excerpt: trimExcerpt(content, line.span.Start, line.span.End),
			})
		}
	}
	return out
}

func pathInNonScriptDir(path string) bool {
	lower := strings.ToLower(path)
	for _, dir := range htaccessNonScriptDirHints {
		if strings.Contains(lower, dir) {
			return true
		}
	}
	return false
}

// detectAutoPrepend flags PHP auto_prepend_file and auto_append_file
// directives whose target the account owner can write to (see
// autoPrependTargetSuspicious).
func detectAutoPrepend(content []byte, path string) []htaccessMatch {
	var out []htaccessMatch
	for _, line := range htaccessLogicalByteLines(content) {
		m := reAutoPrepend.FindStringSubmatch(line.text)
		if m == nil || !autoPrependTargetSuspicious(m[2], path) {
			continue
		}
		match := logicalLineMatch(line, m[0])
		// A WordPress installed below the site root puts the plugin's
		// real prelude outside the bound location, so a mismatch is
		// reported for review but never removed automatically.
		match.Retain = strings.EqualFold(m[1], "auto_prepend_file") && preludeBase(strings.Trim(m[2], `"'`)) == rssslPreludeName
		out = append(out, match)
	}
	return out
}

// rewriteArguments splits a RewriteCond or RewriteRule line the way
// mod_rewrite does: quotes may enclose any argument, a quoted argument needs no
// space after it, and a backslash keeps a space inside an argument. Flags come
// back lowercased.
func rewriteArguments(line string) (first, second string, flags []string) {
	_, rest := rewriteArgument(line)
	first, rest = rewriteArgument(rest)
	second, rest = rewriteArgument(rest)
	return first, second, rewriteFlags(rest)
}

func rewriteFlags(rest string) []string {
	var flags []string
	list, _ := rewriteArgument(rest)
	if !strings.HasSuffix(list, "]") {
		// Unquoted spaces between flags.
		list = strings.Trim(rest, "\"' \t")
	}
	for flag := range strings.SplitSeq(strings.Trim(list, "[]"), ",") {
		flags = append(flags, strings.ToLower(strings.TrimSpace(flag)))
	}
	return flags
}

func rewriteArgument(text string) (arg, rest string) {
	text = strings.TrimLeft(text, " \t\r\v\f")
	if text == "" {
		return "", ""
	}
	end := " \t\r\v\f"
	if text[0] == '"' || text[0] == '\'' {
		end, text = text[:1], text[1:]
	}
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) && strings.IndexByte(" \t\r\v\f", text[i+1]) >= 0 {
			i++
		} else if strings.IndexByte(end, text[i]) >= 0 {
			return text[:i], text[i+1:]
		}
	}
	return text, ""
}

// uaCloakDefensiveFlags lists RewriteRule flags that, when set on the
// rule paired with a UA cond, indicate defensive blocking rather than
// content cloaking. Apache combines these flags with a comma so each
// flag is matched as a whole entry of the bracketed flag list.
var uaCloakDefensiveFlags = []string{"f", "forbidden", "g", "gone"}

// uaCloakBlocklistThreshold is the number of OR-list entries in the
// UA cond's regex that converts the cond from "potential cloak" to
// "operator-installed bot blocklist". A cond with 4+ alternation
// entries is overwhelmingly a defensive block (the canonical
// SoftAculous / Apache Bad Bots list ships ~20+ entries).
const uaCloakBlocklistThreshold = 4

// uaCloakAlternationCount counts the top-level "|" alternation
// branches in a UA cond regex pattern, ignoring "|" characters inside
// nested parentheses. Used to identify long bot blocklists.
func uaCloakAlternationCount(pattern string) int {
	return len(uaCloakAlternationBranches(pattern))
}

// uaCloakAlternationBranches splits a UA cond regex pattern on its
// top-level "|" alternations, ignoring "|" inside nested parentheses.
func uaCloakAlternationBranches(pattern string) []string {
	depth := 0
	inClass := false
	prevEscape := false
	start := 0
	var branches []string
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if prevEscape {
			prevEscape = false
			continue
		}
		switch c {
		case '\\':
			prevEscape = true
		case '[':
			if !inClass {
				inClass = true
			}
		case ']':
			if inClass {
				inClass = false
			}
		case '(':
			if !inClass {
				depth++
			}
		case ')':
			if !inClass && depth > 0 {
				depth--
			}
		case '|':
			if !inClass && depth <= 1 {
				branches = append(branches, pattern[start:i])
				start = i + 1
			}
		}
	}
	return append(branches, pattern[start:])
}

// uaCloakSearchCrawlerMajority reports whether more than half of the UA
// alternatives across the given cond patterns name search-engine crawlers.
// Such a chain is a cloak target list, not a scraper blocklist, so the
// long-list gates must not silence it.
func uaCloakSearchCrawlerMajority(patterns []string) bool {
	total, search := 0, 0
	for _, p := range patterns {
		for _, branch := range uaCloakAlternationBranches(p) {
			total++
			if searchCrawlerUARegex.MatchString(branch) {
				search++
			}
		}
	}
	return total > 0 && search*2 > total
}

// uaCloakRuleIsDefensive reports whether a RewriteRule fed by a UA cond is a
// no-op ("-" substitution) or a forbid ([F]/[G] flag). Both shapes are
// defensive, not cloaking. A rule without a substitution is not understood and
// so not cleared.
func uaCloakRuleIsDefensive(rule string) bool {
	_, substitution, flags := rewriteArguments(rule)
	if substitution == "" {
		return false
	}
	return substitution == "-" || rewriteRejectsRequest(flags)
}

func rewriteRejectsRequest(flags []string) bool {
	return slices.ContainsFunc(flags, func(flag string) bool {
		if slices.Contains(uaCloakDefensiveFlags, flag) {
			return true
		}
		key, value, _ := strings.Cut(flag, "=")
		// With a non-redirect status mod_rewrite discards the substitution.
		return (key == "r" || key == "redirect") && len(value) == 3 &&
			(value[0] == '4' || value[0] == '5') && isAllDigits(value)
	})
}

func htaccessDirectiveName(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(fields[0])
}

// detectUserAgentCloak flags RewriteCond %{HTTP_USER_AGENT}
// directives that match a known crawler UA AND are part of an active
// content-cloaking rule. Four suppression gates filter legitimate
// shapes before emitting the High alert:
//
//  1. Negated cond ("RewriteCond %{HTTP_USER_AGENT} !..."): the rule
//     applies only when the UA is NOT this crawler. Cache plugins
//     (WP Fastest Cache, WP Super Cache) ship long negated lists to
//     exclude social-share scrapers from the cached-content rewrite.
//
//  2. Long alternation (>= uaCloakBlocklistThreshold OR-branches):
//     operator-installed defensive blocklists ship many bot UAs in
//     a single OR chain paired with a [F] forbid or sinkhole rewrite.
//     Cloakers use one or two crawler names.
//
//  3. Long multi-line chain: the canonical Apache "Bad Bots" snippet
//     puts each scraper UA on its own RewriteCond line, terminated
//     by one RewriteRule. The chain length is the blocklist signal;
//     per-cond alternation is always 1.
//
//  4. Paired RewriteRule is defensive ("-" substitution, [F]/[G]
//     flag, or absent): the cond is part of a forbid / env-var-set
//     block, not a content swap.
//
// Removing the rule also removes the conditions that feed it: without them the
// rule would redirect every visitor.
func detectUserAgentCloak(content []byte, _ string) []htaccessMatch {
	var out []htaccessMatch
	for _, chain := range rewriteRuleChains(content) {
		conds, rule := chain[:len(chain)-1], chain[len(chain)-1]
		// Gate 4: paired RewriteRule is defensive.
		if uaCloakRuleIsDefensive(rule.text) {
			continue
		}
		// UA patterns, split where a cond on something else stands between.
		groups := [][]string{nil}
		var unit []byte
		for _, cond := range conds {
			unit = append(append(unit, content[cond.span.Start:cond.span.End]...), '\n')
			test, pattern, _ := rewriteArguments(cond.text)
			if !reUACloakTest.MatchString(test) {
				groups = append(groups, nil)
				continue
			}
			groups[len(groups)-1] = append(groups[len(groups)-1], pattern)
		}
		unit = append(unit, content[rule.span.Start:rule.span.End]...)
		match := htaccessMatch{Range: rule.span, Excerpt: trimExcerpt(unit, 0, len(unit))}
		for _, group := range groups {
			for range uaCloakConds(group) {
				out = append(out, match)
			}
		}
	}
	return out
}

// uaCloakConds counts the adjacent UA cond patterns in group that pass gates 1
// to 3 of detectUserAgentCloak.
func uaCloakConds(group []string) int {
	// A chain whose UA alternatives are mostly search-engine crawlers is a
	// cloak target list, not a scraper blocklist: gates 2 and 3 do not
	// apply to it and only the paired rule (gate 4) can clear it.
	searchList := uaCloakSearchCrawlerMajority(group)
	// Gate 3: long multi-line chain = bot blocklist.
	if !searchList && len(group) >= uaCloakBlocklistThreshold {
		return 0
	}
	n := 0
	for _, pattern := range group {
		// Gate 1: negated cond.
		if !crawlerUARegex.MatchString(pattern) || strings.HasPrefix(pattern, "!") {
			continue
		}
		// Gate 2: long alternation list = bot blocklist.
		if !searchList && uaCloakAlternationCount(pattern) >= uaCloakBlocklistThreshold {
			continue
		}
		n++
	}
	return n
}

// detectSpamRedirect flags RewriteRule, Redirect and RedirectMatch directives
// whose target host is on a known spam TLD. Operator-supplied legitimate hosts
// in these TLDs need a per-path suppression.
func detectSpamRedirect(content []byte, path string) []htaccessMatch {
	var out []htaccessMatch
	ownDomains := sync.OnceValue(func() map[string]bool { return accountDomains(path) })
	for _, line := range htaccessLogicalByteLines(content) {
		switch htaccessDirectiveName(line.text) {
		case "rewriterule":
			_, rest := rewriteArgument(line.text)
			_, rest = rewriteArgument(rest)
			target, rest := rewriteArgument(rest)
			if !rewriteRejectsRequest(rewriteFlags(rest)) && slices.ContainsFunc(redirectHosts(target), hostOnSpamTLD) {
				out = append(out, logicalLineMatch(line, strings.TrimSuffix(line.text, rest)))
			}
		case "redirect", "redirectmatch", "redirectpermanent", "redirecttemp":
			// Sites move single pages with these, so on such a TLD they
			// mostly name the site itself.
			foreign := func(host string) bool {
				return hostOnSpamTLD(host) && !hostInDomains(host, ownDomains())
			}
			// Only the final argument can be a destination. Gone and
			// non-redirect status codes take just a source pattern.
			args := apacheArguments(line.text)
			// Redirect may omit the source path in a location context.
			if len(args) < 2 || len(args) == 2 && !strings.EqualFold(args[0], "redirect") ||
				strings.EqualFold(args[1], "gone") ||
				(isAllDigits(args[1]) && !strings.HasPrefix(args[1], "3")) {
				continue
			}
			if slices.ContainsFunc(redirectHosts(args[len(args)-1]), foreign) {
				out = append(out, logicalLineMatch(line, line.text))
			}
		}
	}
	return out
}

// A subdomain can belong to a different account. The most specific
// entry wins, including an explicit mapping to another owner.
func hostInDomains(host string, domains map[string]bool) bool {
	if len(host) > 253 {
		return false
	}
	for {
		if own, found := domains[host]; found {
			return own
		}
		_, suffix, ok := strings.Cut(host, ".")
		if !ok {
			return false
		}
		host = suffix
	}
}

// accountDomains records which domains belong to the account holding
// htaccessPath. A folder name counts only where root made the folder.
func accountDomains(htaccessPath string) map[string]bool {
	domains := make(map[string]bool)
	for dir := filepath.Dir(htaccessPath); dir != "/" && dir != "."; dir = filepath.Dir(dir) {
		// An account named "xyz" does not own every .xyz domain.
		if !strings.Contains(filepath.Base(dir), ".") {
			continue
		}
		parent, err := osFS.Stat(filepath.Dir(dir))
		if err == nil && fileOwnerTrusted(parent) && parent.Mode().Perm()&0o022 == 0 {
			domain := strings.TrimPrefix(strings.ToLower(filepath.Base(dir)), "www.")
			if strings.Contains(domain, ".") {
				domains[domain] = true
			}
		}
	}
	data, err := osFS.ReadFile(userdataDomainsPath)
	if err != nil {
		return domains
	}
	vhosts, _ := parseUserdataDomainRootsChecked(string(data))
	var user string
	depth := 0
	for _, vh := range vhosts {
		if len(vh.docroot) >= depth && isPathWithinOrEqual(htaccessPath, vh.docroot) {
			if len(vh.docroot) == depth && user != vh.user {
				user = ""
			} else {
				user, depth = vh.user, len(vh.docroot)
			}
		}
	}
	if user != "" {
		for _, vh := range vhosts {
			domain := strings.TrimSuffix(vh.domain, ".")
			if strings.Contains(domain, ".") {
				own, known := domains[domain]
				domains[domain] = vh.user == user && (!known || own)
			}
		}
	}
	return domains
}

// apacheVariable matches what Apache expands inside a redirect target:
// %{NAME}, ${map:key}, and the $1, %1 and $& backreferences. A key can hold
// another variable.
const apacheVariable = `(?:[%$]\{(?:[^{}]|\{[^{}]*\})*\}|[%$]\{[^}]*\}|[%$][0-9&])`

var (
	apacheVariableRe = regexp.MustCompile(apacheVariable)
	// The start of an absolute web address. A variable can hold any part of the
	// scheme, or stand empty between its characters.
	reRedirectScheme = regexp.MustCompile(`(?i)^(?:https?|(?:[^/?#]|` + apacheVariable + `)*` + apacheVariable +
		`(?:[^/?#]|` + apacheVariable + `)*):` + apacheVariable + `*/` + apacheVariable + `*/`)
)

// mod_rewrite and RedirectMatch drop a backslash and keep the character after
// it.
func dropBackslashes(target string) string {
	return strings.ReplaceAll(target, `\`, "")
}

// redirectHosts returns the hosts an Apache redirect target can lead to.
// A variable after the host usually starts the path ("https://host%{REQUEST_URI}"),
// but it can also be empty or part of the host, so the text is read both ways:
// up to the first variable, and as a whole without the variables.
func redirectHosts(target string) []string {
	target = dropBackslashes(target)
	scheme := reRedirectScheme.FindString(target)
	if scheme == "" {
		return nil
	}
	// A quote can be part of the user information before the host.
	rest := strings.TrimRight(target[len(scheme):], `"'`)
	beforeVariable := rest
	if loc := apacheVariableRe.FindStringIndex(rest); loc != nil {
		beforeVariable = rest[:loc[0]]
	}
	var hosts []string
	for _, text := range []string{beforeVariable, apacheVariableRe.ReplaceAllString(rest, "")} {
		if host := authorityHost(text); host != "" && !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// authorityHost returns the host at the start of text, the part of a URL after
// its two slashes, without user, port or the dot of a fully qualified name.
// url.Parse refuses a whole address over one odd character, so it cannot be
// used on text an attacker writes.
func authorityHost(text string) string {
	if end := strings.IndexAny(text, `/\?#`); end >= 0 {
		text = text[:end]
	}
	text = text[strings.LastIndexByte(text, '@')+1:]
	if strings.HasPrefix(text, "[") {
		text, _, _ = strings.Cut(text[1:], "]")
	} else {
		text, _, _ = strings.Cut(text, ":")
	}
	return strings.ToLower(strings.Trim(text, "."))
}

func hostOnSpamTLD(host string) bool {
	for _, tld := range htaccessSpamTLDs {
		if strings.HasSuffix(host, tld) {
			return true
		}
	}
	return false
}

// reFilesMatchExtensionTail strips the canonical PHP extension suffix
// from a FilesMatch pattern so the remaining literal can be examined.
// Anchors and end-of-string markers are left to the caller.
var reFilesMatchExtensionTail = regexp.MustCompile(`(?i)\\\.(?:php|phtml|ph[2-7])\$?\)?$`)

// filesMatchPatternIsTargeted reports whether the FilesMatch regex
// names at least one specific PHP filename rather than granting access
// to every .php file in the directory. Stock plugins ship targeted
// patterns ("wpc\.php$", "ps_facetedsearch-.+\.php$",
// "(webp-on-demand\.php|webp-realizer\.php)$"); the malicious shape
// is a bare wildcard ("\.php$", ".*\.php$", "[^/]+\.php$").
//
// The check is character-class based: any literal alphanumeric, dash,
// or underscore in the pattern (after stripping the trailing
// "\.php$" / "\.phtml$" extension) means the pattern names something
// specific. A pattern composed only of regex meta-characters (".",
// "*", "^", "$", "[", "]", "(", ")", "|", "+", "?", "\\") is treated
// as a wildcard and continues to the wildcard-context check.
//
// The test is applied per alternative: `^(a|.*)\.php$` carries a literal
// yet still matches every .php through its second branch, and treating it
// as targeted let an attacker write a shield the detector skipped. Every
// top-level alternative (after unwrapping one outer group) must name
// something; escapes such as `\w` and character classes do not count.
func filesMatchPatternIsTargeted(pattern string) bool {
	stripped := reFilesMatchExtensionTail.ReplaceAllString(pattern, "")
	stripped = strings.TrimSuffix(strings.TrimPrefix(stripped, "^"), "$")
	if inner, ok := unwrapOuterGroup(stripped); ok {
		stripped = inner
	}
	alternatives := topLevelAlternatives(stripped)
	if len(alternatives) == 0 {
		return false
	}
	for _, alt := range alternatives {
		if !regexAlternativeNamesSomething(alt) {
			return false
		}
	}
	return true
}

// htaccessParentPHPFileCount counts sibling handler files up to the gate's
// threshold. Used to differentiate a plugin directory full of legitimate
// PHP dispatchers from a freshly-attacker-written upload directory
// containing one or zero PHP files.
//
// Errors (parent missing, permission denied, race) return 0 - the
// caller treats that as "not enough sibling PHP" and keeps firing.
func htaccessParentPHPFileCount(ctx context.Context, htaccessPath string) int {
	parent := filepath.Dir(htaccessPath)
	dir, err := openTenantDirectory(parent)
	if err != nil {
		return 0
	}
	defer func() { _ = dir.Close() }()
	n := 0
	for ctx.Err() == nil {
		entries, readErr := dir.ReadDir(companionReadDirBatch)
		for _, e := range entries {
			if ctx.Err() != nil {
				return 0
			}
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			switch ext {
			case ".php", ".phtml", ".ph2", ".ph3", ".ph4", ".ph5", ".ph6", ".ph7":
				n++
				if n >= filesMatchShieldSiblingThreshold {
					return n
				}
			}
		}
		if readErr != nil {
			return n
		}
	}
	return n
}

// filesMatchShieldSiblingThreshold is the number of sibling PHP files
// that converts a bare-wildcard FilesMatch shield from "fire" to
// "treat as legitimate plugin allowlist". A directory with 3+ stock
// PHP dispatchers existing alongside the shield is overwhelmingly
// likely to be a legitimate webapp module (KCFinder ships ~5,
// PrestaShop modules ship ~10+, vendor dispatchers ship a handful).
// The attacker drop pattern is .htaccess + one or zero PHP files.
const filesMatchShieldSiblingThreshold = 3

// detectFilesMatchShield finds <FilesMatch ...\.php(tml)?> blocks
// that grant Allow from all or Require all granted -- the canonical
// "let everyone execute everything we just dropped" pattern. The
// returned range covers the full block, opening tag through closing
// tag inclusive.
//
// Two suppression gates run before emitting the finding:
//
//  1. Targeted pattern: if the FilesMatch regex names a specific
//     filename ("wpc\.php$", named allowlist, or prefix pattern), it
//     is a legitimate plugin allowlist and is skipped.
//
//  2. Bare wildcard with sibling PHP context: if the FilesMatch is a
//     bare wildcard but the .htaccess parent directory contains
//     multiple sibling PHP dispatchers, the shield is protecting an
//     existing legitimate plugin layout, not a freshly-dropped
//     dropper. Threshold is filesMatchShieldSiblingThreshold.
//
// Both gates fail-open: any uncertainty (parse failure, IO error)
// keeps the original Critical alert firing. The sibling-PHP gate
// requires the htaccess path so the detector now reads it from the
// caller (passed as the second argument to all htaccessDetector.Detect
// implementations).
func detectFilesMatchShield(content []byte, path string) []htaccessMatch {
	return detectFilesMatchShieldContext(context.Background(), content, path)
}

func detectFilesMatchShieldContext(ctx context.Context, content []byte, path string) []htaccessMatch {
	var out []htaccessMatch
	var open []htaccessLogicalByteLine
	siblingCount, lastGrant := -1, -1
	for _, line := range htaccessLogicalByteLines(content) {
		if ctx.Err() != nil {
			return nil
		}
		name, closing, _ := apacheContainerTag(line.text)
		if name != "filesmatch" {
			if htaccessLineGrantsAccess(line.text) {
				lastGrant = line.span.Start
			}
			continue
		}
		if !closing {
			open = append(open, line)
			continue
		}
		if len(open) == 0 {
			continue
		}
		opening := open[len(open)-1]
		open = open[:len(open)-1]
		tag := reFilesMatchOpen.FindString(opening.text)
		if tag == "" || lastGrant < opening.span.Start {
			continue
		}

		// Apache decodes doubled backslashes before PCRE sees the pattern.
		fields, complete := parseApacheDirectiveFields(apacheContainerText(strings.TrimSpace(tag)))
		if complete && len(fields) == 1 && filesMatchPatternIsTargeted(fields[0]) {
			continue
		}
		// Bare wildcard: check sibling PHP count. A directory with
		// multiple stock PHP dispatchers is a legitimate plugin layout.
		// Not inside an upload-style tree, though: there the siblings
		// are whatever the uploader chose to drop, and three dummy .php
		// files are the cheapest way to silence this finding.
		if path != "" && !htaccessInUploadTree(path) {
			if siblingCount < 0 {
				siblingCount = htaccessParentPHPFileCount(ctx, path)
			}
			if ctx.Err() != nil {
				return nil
			}
			if siblingCount >= filesMatchShieldSiblingThreshold {
				continue
			}
		}

		out = append(out, htaccessMatch{
			Range:   htaccessByteRange{Start: opening.span.Start, End: line.span.End},
			Excerpt: trimExcerpt(content, opening.span.Start, line.span.End),
		})
	}
	return out
}

// detectHeaderInjection flags Header directives that send a header whose name
// is on the small tracking-header allowlist. Generic CSP / HSTS /
// X-Frame-Options headers do not match.
func detectHeaderInjection(content []byte, _ string) []htaccessMatch {
	var out []htaccessMatch
	for _, line := range htaccessLogicalByteLines(content) {
		if htaccessDirectiveName(line.text) != "header" {
			continue
		}
		fields, _ := parseApacheDirectiveFields(line.text)
		action := 1
		if len(fields) > 1 && (strings.EqualFold(fields[1], "always") || strings.EqualFold(fields[1], "onsuccess")) {
			action = 2
		}
		if len(fields) < action+2 || !headerNameSuspicious(fields[action+1]) {
			continue
		}
		switch strings.ToLower(fields[action]) {
		case "set", "add", "append", "merge", "setifempty":
			out = append(out, logicalLineMatch(line, strings.Join(fields[:action+2], " ")))
		}
	}
	return out
}

func headerNameSuspicious(name string) bool {
	lower := strings.ToLower(name)
	for _, h := range htaccessTrackingHeaders {
		if strings.HasPrefix(lower, strings.ToLower(h)) {
			return true
		}
	}
	return false
}

// errorDocumentHostShareThreshold bounds how short a host-vs-path
// substring match can be while still treating the redirect as
// "same-brand". Three characters is the floor: anything shorter would
// match incidental segments ("us" inside "user", "co" inside "co.uk")
// and let an attacker tunnel through with a name like "co.evil.com".
const errorDocumentHostShareThreshold = 4

// errorDocumentHostIsSameBrand reports whether the URL host's
// "registrable label" (the leftmost segment of the public suffix +
// 1) shares an alphanumeric stem of >= errorDocumentHostShareThreshold
// chars with any path component of the .htaccess file. This catches
// the dominant legitimate shape: a custom 404 redirect to the site's
// own homepage on the same brand domain.
//
// Examples:
//
//	/home/acme/public_html/.htaccess + https://acmegroup.example
//	  -> account "acme" is a substring of label "acmegroup" -> same-brand
//
//	/home/shop/example-shop.com/.htaccess + https://www.example-shop.com/404
//	  -> domain dir "example-shop.com" contains label "example-shop" -> same-brand
//
//	/home/victim/public_html/.htaccess + https://attacker.com/landing
//	  -> "attacker" shares no >=4-char stem with any path component -> different-brand
func errorDocumentHostIsSameBrand(htaccessPath, urlHost string) bool {
	label := registrableLabel(urlHost)
	if len(label) < errorDocumentHostShareThreshold {
		return false
	}
	labelLower := strings.ToLower(label)
	for _, component := range strings.Split(htaccessPath, string(filepath.Separator)) {
		if component == "" || component == "public_html" || component == "home" {
			continue
		}
		comp := strings.ToLower(component)
		if longestCommonAlnumRun(comp, labelLower) >= errorDocumentHostShareThreshold {
			return true
		}
	}
	return false
}

// registrableLabel extracts the leftmost segment of the public
// suffix + 1: for "www.example-shop.com" returns "example-shop", for
// "acmegroup.example" returns "acmegroup". This is heuristic - we treat
// the last dot-separated segment as the TLD - but it is robust to
// the common cases (single-segment TLD, two-segment country code TLD
// like "co.uk" handled by stripping known double-segment suffixes).
//
// Returns "" for inputs that look like an IPv4 dotted quad: numeric
// targets are flagged separately and never qualify as same-brand.
func registrableLabel(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	// IPv4 dotted quad: each segment must be 1-3 digits.
	if isIPv4(host) {
		return ""
	}
	// Strip a leading "www." for canonical comparison.
	host = strings.TrimPrefix(host, "www.")
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return host
	}
	// Two-segment public suffix heuristic: "co.uk", "co.za",
	// "com.au" etc. If the second-to-last segment is one of these
	// short country-code prefixes, the registrable label is the
	// THIRD-from-last segment.
	if len(parts) >= 3 {
		penultimate := parts[len(parts)-2]
		twoSegmentCC := map[string]bool{
			"co": true, "com": true, "net": true, "org": true,
			"ac": true, "gov": true, "edu": true,
		}
		if twoSegmentCC[penultimate] {
			return parts[len(parts)-3]
		}
	}
	return parts[len(parts)-2]
}

// isIPv4 reports whether s parses as a dotted-quad IPv4 address.
// IPv6 / hex / mixed forms are caught separately by IP-target
// signalling above the same-brand check.
func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// longestCommonAlnumRun returns the length of the longest common
// substring of a and b that consists entirely of alphanumeric
// characters. Symbols (".", "-", "_") segment the run so an
// "example-shop" path component can match a "example-shop.com" URL
// host on the "example" stem without crediting the dash.
func longestCommonAlnumRun(a, b string) int {
	best := 0
	// Walk a, accumulate alnum tokens, check each token against b.
	tokens := splitAlnumTokens(a)
	bLower := b
	for _, tok := range tokens {
		if len(tok) < best {
			continue
		}
		// Find tok inside b: contiguous alnum substring match.
		if strings.Contains(bLower, tok) {
			if len(tok) > best {
				best = len(tok)
			}
		}
	}
	return best
}

// splitAlnumTokens splits s on any non-alphanumeric character, returning
// the maximal alphanumeric runs.
func splitAlnumTokens(s string) []string {
	var out []string
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlnum && start == -1 {
			start = i
		} else if !isAlnum && start != -1 {
			out = append(out, s[start:i])
			start = -1
		}
	}
	if start != -1 {
		out = append(out, s[start:])
	}
	return out
}

// detectErrorDocumentHijack flags ErrorDocument directives whose
// target is an external http(s) URL pointing at a host that is not one
// of the account's domains and does NOT share a brand stem with the
// .htaccess file's path, which is all there is without a domain map. Same-brand
// redirects (custom 404 -> site homepage) are extremely common and
// must not be flagged. Spam-TLD targets and IP-address targets are
// always flagged regardless of any brand match.
func detectErrorDocumentHijack(content []byte, path string) []htaccessMatch {
	var out []htaccessMatch
	ownDomains := sync.OnceValue(func() map[string]bool { return accountDomains(path) })
	for _, line := range htaccessLogicalByteLines(content) {
		if htaccessDirectiveName(line.text) != "errordocument" {
			continue
		}
		// Apache reads only the scheme here before it expands the target, and
		// shows any other text as the page.
		args := apacheArguments(line.text)
		if len(args) < 3 || !reHTTPScheme.MatchString(args[2]) || !reRedirectScheme.MatchString(dropBackslashes(args[2])) {
			continue
		}
		hosts := redirectHosts(args[2])
		// Spam TLDs and IP-address targets always fire. Both are
		// signals of compromise even when the path-share heuristic
		// would otherwise consider the host same-brand.
		alwaysFires := slices.ContainsFunc(hosts, func(host string) bool { return hostOnSpamTLD(host) || isIPv4(host) })
		// Same-brand check only when we have a path to compare
		// against. Detector is sometimes called with an empty path
		// (unit tests of the regex alone); fail-closed.
		otherBrand := func(host string) bool {
			return !errorDocumentHostIsSameBrand(path, host) && !hostInDomains(host, ownDomains())
		}
		if !alwaysFires && path != "" && len(hosts) > 0 && !slices.ContainsFunc(hosts, otherBrand) {
			continue
		}
		out = append(out, logicalLineMatch(line, strings.Join(args[:3], " ")))
	}
	return out
}

// trimExcerpt returns up to ~200 bytes of the matched content,
// trimmed and with newlines collapsed, for finding details.
func trimExcerpt(content []byte, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(content) {
		end = len(content)
	}
	s := strings.TrimSpace(string(content[start:end]))
	s = strings.ReplaceAll(s, "\n", " | ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
