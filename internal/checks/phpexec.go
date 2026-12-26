package checks

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/contenttype"
)

// PHPExecutionOverlay is an immutable snapshot of inherited .htaccess PHP
// handler mappings for one directory. Realtime monitors can cache it and test
// arbitrary filenames without duplicating the periodic scanner's parser.
type PHPExecutionOverlay struct {
	overlay phpHandlerOverlay
}

// ResolvePHPExecutionOverlay reconstructs the PHP handler mappings inherited
// by fileDir from docroot through the directory's own .htaccess file.
func ResolvePHPExecutionOverlay(docroot, fileDir string) PHPExecutionOverlay {
	return PHPExecutionOverlay{overlay: reconstructOverlay(docroot, fileDir)}
}

// Executes reports whether nameLower is handled as PHP by this overlay.
func (o PHPExecutionOverlay) Executes(nameLower string) bool {
	return o.overlay.executes(nameLower)
}

// isExecutablePHPName is the stock-handler extension gate; per-directory
// .htaccess handler remappings are layered on top via phpHandlerOverlay.
func isExecutablePHPName(nameLower string) bool {
	return contenttype.IsExecutablePHPName(nameLower)
}

// phpHandlerOverlay carries the extra PHP execution mappings discovered from
// .htaccess files while walking a directory tree. Apache merges a parent
// directory's directives into its children, so the overlay accumulates down
// the recursion: a mapping declared in a parent applies to every descendant.
type phpHandlerOverlay struct {
	// exts holds extra ".ext" entries (lowercase, leading dot) that a local
	// AddHandler/AddType maps to a PHP handler, e.g. "AddHandler
	// application/x-httpd-php .inc".
	exts map[string]struct{}
	// names holds exact lowercase basenames matched by a <Files> container.
	names map[string]struct{}
	// scanAll is set when a SetHandler/ForceType routes the PHP interpreter
	// for the whole directory with no extension filter. Every file in the
	// subtree then executes as PHP and must be content-analysed.
	scanAll bool
	// unrestricted marks a <Files> or <FilesMatch> context whose pattern selects files
	// by name rather than by extension ("logo", "^(config|data)$", or any
	// alternative without a "\." marker). A PHP handler inside it executes
	// files no extension list describes, so it is treated like a
	// directory-wide handler.
	unrestricted bool
	phpNames     phpNameScope
}

// Scopes are nested so merging inherited patterns takes the wider one.
// Only unanchored patterns need to cover names such as "a.php.jpg".
type phpNameScope uint8

const (
	stockPHPNames phpNameScope = iota
	singleDigitPHPNames
	versionedPHPNames
	loosePHPNames
)

// Only the extension letters ignore case: \D is not \d. A hyphen in a
// version class must join two digits, never stand for a literal hyphen.
const phpVersionDigit = `(?:\\d|\[(?:[0-9](?:-[0-9])?)+\])`

var singleDigitPHPPattern = regexp.MustCompile(`^(?i:php)` + phpVersionDigit + `\??$`)

var phpNamePattern = func() *regexp.Regexp {
	const (
		version = `(?:\d+|` + phpVersionDigit + `[*+?]?|\((?:\?:)?[0-9|]+\)\??)?`
		name    = `(?:(?i:php)` + version + `|(?i:phtml))`
		group   = `\((?:\?i?:)?`
		ext     = `\\\.(?:` + name + `|` + group + name + `(?:\|` + name + `)*\))`
	)
	return regexp.MustCompile(`(?:` + ext + `|` + group + ext + `(?:\|` + ext + `)*\))(?:\$|\\z)?$`)
}()

func (o phpHandlerOverlay) active() bool {
	return o.scanAll || o.phpNames != stockPHPNames || len(o.exts) > 0 || len(o.names) > 0
}

// executes reports whether a file named nameLower (lowercased) runs as PHP
// under this overlay, either by a stock extension, a directory-wide handler,
// or an .htaccess-mapped extension.
func (o phpHandlerOverlay) executes(nameLower string) bool {
	if o.scanAll {
		return true
	}
	if isExecutablePHPName(nameLower) {
		return true
	}
	switch o.phpNames {
	case loosePHPNames:
		if strings.Contains(nameLower, ".php") || strings.Contains(nameLower, ".phtml") {
			return true
		}
	case singleDigitPHPNames, versionedPHPNames:
		base := strings.TrimRight(nameLower, "0123456789")
		if strings.HasSuffix(base, ".php") && (o.phpNames == versionedPHPNames || len(nameLower)-len(base) == 1) {
			return true
		}
	}
	if _, ok := o.names[nameLower]; ok {
		return true
	}
	for ext := range o.exts {
		if strings.HasSuffix(nameLower, ext) {
			return true
		}
	}
	return false
}

// mergeDirHtaccess merges dir's .htaccess. One that exists but cannot be read
// whole may carry any handler, so every file below dir is then treated as PHP.
func (o phpHandlerOverlay) mergeDirHtaccess(dir string) (phpHandlerOverlay, error) {
	return o.mergeHandlerFile(readHtaccessBounded(filepath.Join(dir, ".htaccess")))
}

func (o phpHandlerOverlay) mergeHandlerFile(data []byte, ok bool, err error) (phpHandlerOverlay, error) {
	switch {
	case ok:
		return o.mergeHtaccess(data), nil
	case os.IsNotExist(err):
		return o, nil
	case errors.Is(err, errNonRegularFile):
		// Not a failed read: one account's FIFO must not leave the scan of
		// the whole host incomplete.
		err = nil
	}
	o.scanAll = true
	return o, err
}

// mergeHtaccess returns a new overlay combining the receiver (inherited from
// the parent directory) with any PHP handler directives found in the .htaccess
// at dirHtaccessContent. The receiver is never mutated, so sibling directories
// do not see each other's mappings.
func (o phpHandlerOverlay) mergeHtaccess(content []byte) phpHandlerOverlay {
	if len(content) == 0 {
		return o
	}
	parsed := parsePHPHandlerDirectives(content)
	if !parsed.active() {
		return o
	}

	merged := phpHandlerOverlay{scanAll: o.scanAll || parsed.scanAll, phpNames: max(o.phpNames, parsed.phpNames)}
	if len(o.exts) > 0 || len(parsed.exts) > 0 {
		merged.exts = make(map[string]struct{}, len(o.exts)+len(parsed.exts))
		for e := range o.exts {
			merged.exts[e] = struct{}{}
		}
		for e := range parsed.exts {
			merged.exts[e] = struct{}{}
		}
	}
	if len(o.names) > 0 || len(parsed.names) > 0 {
		merged.names = make(map[string]struct{}, len(o.names)+len(parsed.names))
		for name := range o.names {
			merged.names[name] = struct{}{}
		}
		for name := range parsed.names {
			merged.names[name] = struct{}{}
		}
	}
	return merged
}

// parsePHPHandlerDirectives extracts extension-to-PHP mappings from .htaccess
// content. It recognises:
//
//	AddHandler <php-handler> .ext [.ext...]
//	AddType    <php-mime>    .ext [.ext...]
//	SetHandler <php-handler>            (no extension -> whole directory)
//	ForceType  <php-mime>               (no extension -> whole directory)
//	RewriteRule <pattern> <target> [H=<php-handler>] or [T=<php-mime>]
//
// A directive counts as PHP when its handler/MIME token names PHP directly or
// routes through proxy-fcgi. x-httpd-php-source is excluded because it renders
// highlighted source instead of executing. Matching is case-insensitive.
func parsePHPHandlerDirectives(content []byte) phpHandlerOverlay {
	var overlay phpHandlerOverlay
	var contexts []phpHandlerOverlay
	// Merging is a union, so a context already merged is not walked again.
	merged := 0
	merge := func() {
		mergeContext(&overlay, contexts[merged:])
		merged = len(contexts)
	}

	for _, logical := range joinHtaccessContinuations(strings.Split(string(content), "\n")) {
		line := strings.TrimSpace(logical.text)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if ctx, ok := openPHPHandlerContext(line); ok {
			contexts = append(contexts, ctx)
			continue
		}
		if closesPHPHandlerContext(line) {
			if len(contexts) > 0 {
				contexts = contexts[:len(contexts)-1]
				merged = min(merged, len(contexts))
			}
			continue
		}

		fields := apacheDirectiveFields(line)
		if len(fields) < 2 {
			continue
		}
		directive := strings.ToLower(fields[0])
		handler := fields[1]

		switch directive {
		case "addhandler", "addtype":
			if !handlerIsPHP(handler) {
				continue
			}
			// Remaining fields are extensions.
			addExtensions(&overlay, normalizedExts(fields[2:]))
			if len(fields) == 2 {
				merge()
			}
		case "sethandler", "forcetype":
			if !handlerIsPHP(handler) {
				continue
			}
			exts := normalizedExts(fields[2:])
			if len(exts) > 0 {
				addExtensions(&overlay, exts)
				continue
			}
			if len(contexts) > 0 {
				merge()
				continue
			}
			// No extension or file filter: the handler applies to every
			// file in this directory.
			overlay.scanAll = true
		case "rewriterule":
			if ctx, ok := rewriteRulePHPContext(line); ok {
				mergeContext(&overlay, []phpHandlerOverlay{ctx})
			}
		}
	}
	return overlay
}

// rewriteRulePHPContext returns the files a RewriteRule line routes to PHP with its
// H (handler) or T (type) flag.
func rewriteRulePHPContext(line string) (phpHandlerOverlay, bool) {
	if htaccessDirectiveName(line) != "rewriterule" {
		return phpHandlerOverlay{}, false
	}
	pattern, target, flags := rewriteArguments(line)
	if !slices.ContainsFunc(flags, rewriteFlagSetsPHP) {
		return phpHandlerOverlay{}, false
	}
	// A rule that leads to a PHP script does not run the matched file.
	if script, _, _ := strings.Cut(target, "?"); isExecutablePHPName(strings.ToLower(script)) {
		return phpHandlerOverlay{}, false
	}
	if strings.HasPrefix(pattern, "!") {
		return phpHandlerOverlay{unrestricted: true}, true
	}
	// Rewrite patterns often capture the whole path: ^(.+\.php)$.
	body, anchored := strings.CutSuffix(strings.TrimPrefix(pattern, "^"), "$")
	if group, ok := unwrapOuterGroup(body); ok && !strings.HasPrefix(group, "?") {
		pattern = group
		if anchored {
			pattern += "$"
		}
	}
	return overlayForFilesMatch(pattern), true
}

// rewriteFlagSetsPHP reports whether a lowercased RewriteRule flag selects PHP,
// or a value that Apache completes with a variable and that can become PHP.
func rewriteFlagSetsPHP(flag string) bool {
	key, value, _ := strings.Cut(flag, "=")
	switch strings.TrimSpace(key) {
	case "h", "handler", "t", "type":
	default:
		return false
	}
	value = strings.TrimSpace(value)
	if handlerIsPHP(value) {
		return true
	}
	variable := apacheVariableRe.FindStringIndex(value)
	const phpType = "application/x-httpd-php"
	return variable != nil && strings.HasPrefix(phpType, value[:variable[0]])
}

func handlerIsPHP(token string) bool {
	token = strings.ToLower(strings.Trim(strings.TrimSpace(token), `"'`))
	// The source viewer renders highlighted source instead of executing.
	if strings.Contains(token, "php-source") {
		return false
	}
	if strings.Contains(token, "php") {
		return true
	}
	// cPanel/PHP-FPM .htaccess wiring can use a custom socket alias whose
	// path does not include the literal "php". A proxy-fcgi handler still
	// routes matching files to an executable backend, so remapped extensions
	// must be treated as PHP-executed for scanning and .htaccess alerts.
	return strings.HasPrefix(token, "proxy:") && strings.Contains(token, "fcgi://")
}

// normalizeExt turns an .htaccess extension token into a lowercase
// leading-dot extension, rejecting anything that is not a plain extension
// token (e.g. a stray flag or MIME fragment).
func normalizeExt(token string) string {
	t := strings.ToLower(strings.Trim(strings.TrimSpace(token), `"'`))
	t = strings.TrimPrefix(t, ".")
	if t == "" {
		return ""
	}
	for _, r := range t {
		alnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !alnum && r != '_' && r != '-' {
			return ""
		}
	}
	return "." + t
}

// htaccessLogicalLine is one Apache directive after joining physical
// continuation lines. text is the joined directive (continuation backslashes
// removed); lines are the original physical lines it spans, so a per-line
// rewrite can drop or keep them together. start is the 0-based index of the
// first physical line.
type htaccessLogicalLine struct {
	text  string
	lines []string
	start int
}

// joinHtaccessContinuations groups physical .htaccess lines into logical
// directives, honoring Apache's trailing-backslash line continuation: a line
// ending in "\" is joined with the next. Without this, a directive split as
// "AddHandler ...php \" + ".jpg" reads as two harmless physical lines and
// every per-line scanner misses the remap.
func joinHtaccessContinuations(physical []string) []htaccessLogicalLine {
	var out []htaccessLogicalLine
	for i := 0; i < len(physical); {
		start := i
		var sb strings.Builder
		var span []string
		for {
			cur := physical[i]
			span = append(span, cur)
			body, continues := htaccessContinuationBody(cur, i < len(physical)-1)
			if continues {
				sb.WriteString(body)
				i++
				continue
			}
			sb.WriteString(body)
			break
		}
		out = append(out, htaccessLogicalLine{text: unquoteDirectiveName(sb.String()), lines: span, start: start})
		i++
	}
	return out
}

// unquoteDirectiveName drops the quotes Apache accepts around a directive name.
func unquoteDirectiveName(line string) string {
	text := strings.TrimLeft(line, " \t")
	if text == "" || text[0] != '"' && text[0] != '\'' {
		return line
	}
	name, rest, closed := strings.Cut(text[1:], text[:1])
	if !closed {
		return line
	}
	return name + " " + rest
}

func htaccessContinuationBody(line string, hasNext bool) (string, bool) {
	// On CRLF input (strings.Split keeps the trailing "\r") the continuation
	// backslash sits before the carriage return, so strip it before the suffix
	// test and from the joined text.
	body := strings.TrimRight(line, "\r")
	// A trailing backslash continues only when a next line exists; a backslash on
	// the final line is left literal, matching Apache.
	if !hasNext || !strings.HasSuffix(body, `\`) {
		return body, false
	}
	if htaccessContainerLineKeepsTrailingBackslash(body) {
		return body, false
	}
	return body[:len(body)-1], true
}

func htaccessContainerLineKeepsTrailingBackslash(body string) bool {
	candidate := strings.TrimSpace(strings.TrimSuffix(body, `\`))
	if !strings.Contains(candidate, ">") {
		return false
	}
	if _, ok := openPHPHandlerContext(candidate); ok {
		return true
	}
	return closesPHPHandlerContext(candidate)
}

func apacheDirectiveFields(line string) []string {
	fields := strings.Fields(line)
	// Apache starts a comment only at the start of a line. In a list of
	// extensions a later # is one more name; other directives refuse it.
	if len(fields) > 0 && (strings.EqualFold(fields[0], "AddHandler") || strings.EqualFold(fields[0], "AddType")) {
		return fields
	}
	for i, field := range fields {
		if strings.HasPrefix(field, "#") {
			return fields[:i]
		}
	}
	return fields
}

func normalizedExts(tokens []string) []string {
	var exts []string
	for _, token := range tokens {
		if ext := normalizeExt(token); ext != "" {
			exts = append(exts, ext)
		}
	}
	return exts
}

func addExtensions(overlay *phpHandlerOverlay, exts []string) {
	if len(exts) == 0 {
		return
	}
	for _, ext := range exts {
		if isExecutablePHPName("x" + ext) {
			continue
		}
		if overlay.exts == nil {
			overlay.exts = make(map[string]struct{}, len(exts))
		}
		overlay.exts[ext] = struct{}{}
	}
}

func mergeContext(overlay *phpHandlerOverlay, contexts []phpHandlerOverlay) {
	for _, ctx := range contexts {
		overlay.phpNames = max(overlay.phpNames, ctx.phpNames)
		if ctx.unrestricted {
			// The container selects files by name: the handler can reach
			// any file in the directory, so every file must be analysed.
			overlay.scanAll = true
		}
		if len(ctx.exts) > 0 {
			if overlay.exts == nil {
				overlay.exts = make(map[string]struct{}, len(ctx.exts))
			}
			for ext := range ctx.exts {
				overlay.exts[ext] = struct{}{}
			}
		}
		if len(ctx.names) > 0 {
			if overlay.names == nil {
				overlay.names = make(map[string]struct{}, len(ctx.names))
			}
			for name := range ctx.names {
				overlay.names[name] = struct{}{}
			}
		}
	}
}

func openPHPHandlerContext(line string) (phpHandlerOverlay, bool) {
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "<files"):
		arg := apacheContainerText(line)
		fields, complete := parseApacheDirectiveFields(arg)
		// In a Files container httpd takes an unterminated quoted
		// argument up to the closing bracket.
		if !complete {
			for _, quote := range []string{`"`, "'"} {
				if parts, ok := parseApacheDirectiveFields(arg + quote); ok {
					fields = parts
					break
				}
			}
		}
		if strings.HasPrefix(lower, "<filesmatch") {
			return overlayForFilesMatch(strings.Join(fields, " ")), true
		}
		if len(fields) > 0 && fields[0] == "~" {
			return overlayForFilesMatch(strings.Join(fields[1:], " ")), true
		}
		name := strings.ToLower(strings.Join(fields, " "))
		if name == "" || strings.Contains(name, "/") {
			return phpHandlerOverlay{}, true
		}
		if strings.ContainsAny(name, "*?[") {
			overlay := phpHandlerOverlay{}
			ext := normalizeExt(filepath.Ext(name))
			if ext == "" {
				// "evil.*" and "logo*" match files of any extension.
				overlay.unrestricted = true
				return overlay, true
			}
			addExtensions(&overlay, []string{ext})
			return overlay, true
		}
		overlay := phpHandlerOverlay{names: map[string]struct{}{name: {}}}
		return overlay, true
	default:
		return phpHandlerOverlay{}, false
	}
}

func closesPHPHandlerContext(line string) bool {
	lower := strings.ToLower(line)
	return strings.HasPrefix(lower, "</filesmatch") || strings.HasPrefix(lower, "</files")
}

func apacheContainerText(line string) string {
	start := strings.IndexAny(line, " \t")
	end := strings.LastIndexByte(line, '>')
	if start < 0 || end <= start {
		return ""
	}
	return strings.TrimSpace(line[start:end])
}

func apacheContainerArgument(line string) string {
	arg := apacheContainerText(line)
	if len(arg) >= 2 {
		quote := arg[0]
		if (quote == '"' || quote == '\'') && arg[len(arg)-1] == quote {
			arg = arg[1 : len(arg)-1]
		}
	}
	return arg
}

func overlayForFilesMatch(pattern string) phpHandlerOverlay {
	overlay := phpHandlerOverlay{}
	branches := topLevelAlternatives(pattern)
	if branches == nil {
		return phpHandlerOverlay{unrestricted: true}
	}
	for _, branch := range branches {
		if overlay.addFilesMatchExtensions(branch) {
			continue
		}
		match := phpNamePattern.FindStringIndex(branch)
		if match == nil || !filesMatchPrefixComplete(branch[:match[0]]) {
			return phpHandlerOverlay{unrestricted: true}
		}
		if strings.HasSuffix(branch, "$") || strings.HasSuffix(branch, `\z`) {
			overlay.phpNames = max(overlay.phpNames, versionedPHPNames)
		} else {
			overlay.phpNames = loosePHPNames
		}
	}
	return overlay
}

// A suffix must start at a top-level atom boundary. For example, the
// apparent extension in [\.php[57] is part of a single character class.
// Requiring a dot somewhere else in the branch would not prove this.
func filesMatchPrefixComplete(prefix string) bool {
	p := filesMatchRegexParser{pattern: prefix}
	_, valid := p.sequence(0)
	return valid && p.pos == len(prefix)
}

// filesMatchSelectsByName reports whether a FilesMatch pattern can match a
// filename without requiring a literal dot. An empty or unsupported pattern
// is treated as unrestricted so the content scanner fails toward coverage.
func filesMatchSelectsByName(pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return true
	}
	p := filesMatchRegexParser{pattern: pattern}
	requiresDot, valid := p.alternation(0)
	return !valid || p.pos != len(pattern) || !requiresDot
}

type filesMatchRegexParser struct {
	pattern string
	pos     int
}

// alternation returns true only when every branch requires a literal dot.
// That conservative proof is enough to keep extension-only handlers narrow;
// regex constructs outside the small parser fall back to scanning all names.
func (p *filesMatchRegexParser) alternation(stop byte) (bool, bool) {
	allRequireDot := true
	for {
		requiresDot, valid := p.sequence(stop)
		if !valid {
			return false, false
		}
		allRequireDot = allRequireDot && requiresDot
		if p.pos < len(p.pattern) && p.pattern[p.pos] == '|' {
			p.pos++
			continue
		}
		if stop != 0 {
			if p.pos >= len(p.pattern) || p.pattern[p.pos] != stop {
				return false, false
			}
			p.pos++
		}
		return allRequireDot, true
	}
}

func (p *filesMatchRegexParser) sequence(stop byte) (bool, bool) {
	requiresDot := false
	for p.pos < len(p.pattern) {
		if p.pattern[p.pos] == '|' || (stop != 0 && p.pattern[p.pos] == stop) {
			break
		}
		atomRequiresDot, valid := p.atom()
		if !valid {
			return false, false
		}
		if p.pos < len(p.pattern) {
			switch p.pattern[p.pos] {
			case '*', '?':
				atomRequiresDot = false
				p.pos++
			case '+':
				p.pos++
			case '{':
				minimum, next, ok := regexRepeatMinimum(p.pattern, p.pos)
				if !ok {
					return false, false
				}
				p.pos = next
				if minimum == 0 {
					atomRequiresDot = false
				}
			}
		}
		requiresDot = requiresDot || atomRequiresDot
	}
	return requiresDot, true
}

func (p *filesMatchRegexParser) atom() (bool, bool) {
	if p.pos >= len(p.pattern) {
		return false, false
	}
	c := p.pattern[p.pos]
	p.pos++
	switch c {
	case '\\':
		if p.pos >= len(p.pattern) {
			return false, false
		}
		escaped := p.pattern[p.pos]
		p.pos++
		// Quoting and control escapes change which punctuation is active.
		if strings.ContainsRune("QEc", rune(escaped)) {
			return false, false
		}
		return escaped == '.', true
	case '[':
		return p.characterClass()
	case '(':
		// PCRE verbs such as (*ACCEPT) can finish before the suffix.
		if p.pos < len(p.pattern) && p.pattern[p.pos] == '*' {
			return false, false
		}
		parseRequirement := true
		if p.pos < len(p.pattern) && p.pattern[p.pos] == '?' {
			p.pos++
			switch {
			case p.pos < len(p.pattern) && p.pattern[p.pos] == ':':
				p.pos++
			case p.regexFlagGroup():
			case p.pos < len(p.pattern) && strings.ContainsRune("!=<>", rune(p.pattern[p.pos])):
				parseRequirement = false
			default:
				return false, false
			}
		}
		requiresDot, valid := p.alternation(')')
		return parseRequirement && requiresDot, valid
	case ')':
		return false, false
	default:
		return false, true
	}
}

func (p *filesMatchRegexParser) regexFlagGroup() bool {
	start := p.pos
	for p.pos < len(p.pattern) {
		c := p.pattern[p.pos]
		if c == ':' || c == ')' {
			if p.pos == start {
				return false
			}
			if c == ':' {
				p.pos++
			}
			return true
		}
		// Extended mode can turn the apparent suffix into a comment.
		if !strings.ContainsRune("isU-", rune(c)) {
			p.pos = start
			return false
		}
		p.pos++
	}
	p.pos = start
	return false
}

func (p *filesMatchRegexParser) characterClass() (bool, bool) {
	if p.pos < len(p.pattern) && p.pattern[p.pos] == '^' {
		p.pos++
	}
	// A closing bracket in the first position is a class member.
	if p.pos < len(p.pattern) && p.pattern[p.pos] == ']' {
		p.pos++
	}
	for p.pos < len(p.pattern) {
		c := p.pattern[p.pos]
		p.pos++
		if c == ']' {
			// Even a class that currently contains only a dot is not used as
			// an extension proof: the extension extractor deliberately handles
			// only escaped-dot forms. Treating it as unrestricted keeps the two
			// decisions aligned and cannot lose content coverage.
			return false, true
		}
		if c == '[' && p.pos < len(p.pattern) && p.pattern[p.pos] == ':' {
			p.pos++
			if p.pos < len(p.pattern) && p.pattern[p.pos] == '^' {
				p.pos++
			}
			for p.pos < len(p.pattern) && p.pattern[p.pos] >= 'a' && p.pattern[p.pos] <= 'z' {
				p.pos++
			}
			if !strings.HasPrefix(p.pattern[p.pos:], ":]") {
				return false, false
			}
			p.pos += 2
		}
		if c == '\\' {
			// PCRE ignores a stray \E, so a following ] may still be
			// the first member rather than the end of the class.
			if p.pos >= len(p.pattern) || strings.ContainsRune("QEc", rune(p.pattern[p.pos])) {
				return false, false
			}
			p.pos++
		}
	}
	return false, false
}

func regexRepeatMinimum(pattern string, start int) (int, int, bool) {
	end := strings.IndexByte(pattern[start+1:], '}')
	if end < 0 {
		return 0, start, false
	}
	end += start + 1
	fields := strings.Split(pattern[start+1:end], ",")
	if len(fields) > 2 || fields[0] == "" {
		return 0, start, false
	}
	minimum, err := strconv.Atoi(fields[0])
	if err != nil || minimum < 0 {
		return 0, start, false
	}
	if len(fields) == 2 && fields[1] != "" {
		maximum, err := strconv.Atoi(fields[1])
		if err != nil || maximum < minimum {
			return 0, start, false
		}
	}
	return minimum, end + 1, true
}

// Only an active group opener can introduce a comment, extended mode or
// a verb such as (*ACCEPT). The same bytes inside a class are literal.
var hiddenRegexText = regexp.MustCompile(`^\((?:\*|\?(?:#|[A-Za-z^]*x))`)

// nextToken returns the first byte of a token, consuming escapes and classes
// whole so grouping, splitting and filename checks see the same boundaries.
func (p *filesMatchRegexParser) nextToken() (byte, bool) {
	c := p.pattern[p.pos]
	if c == '\\' || c == '[' {
		_, valid := p.atom()
		return c, valid
	}
	if c == '(' && hiddenRegexText.MatchString(p.pattern[p.pos:]) {
		return c, false
	}
	p.pos++
	return c, true
}

// topLevelAlternatives splits a regex on "|" at nesting depth zero only,
// ignoring "|" inside groups, character classes and after a backslash.
// A nil result means the boundaries cannot be determined.
func topLevelAlternatives(pattern string) []string {
	p := filesMatchRegexParser{pattern: pattern}
	var out []string
	depth := 0
	start := 0
	for p.pos < len(pattern) {
		c, valid := p.nextToken()
		if !valid {
			return nil
		}
		switch {
		case c == '(':
			depth++
		case c == ')':
			if depth > 0 {
				depth--
			}
		case c == '|' && depth == 0:
			out = append(out, pattern[start:p.pos-1])
			start = p.pos
		}
	}
	return append(out, pattern[start:])
}

// A fixed extension list can also include cPanel's optional version
// digit. Keep it separate from remaps even in a mixed list.
func (o *phpHandlerOverlay) addFilesMatchExtensions(pattern string) bool {
	switch {
	case strings.HasSuffix(pattern, `\z`):
		pattern = strings.TrimSuffix(pattern, `\z`)
	case strings.HasSuffix(pattern, "$"):
		pattern = strings.TrimSuffix(pattern, "$")
	default:
		return false
	}
	dot := lastRegexLiteralDot(pattern)
	if dot < 0 || !filesMatchPrefixComplete(pattern[:dot]) {
		return false
	}
	suffix := pattern[dot+2:]
	if strings.HasPrefix(suffix, "(") && strings.HasSuffix(suffix, ")") {
		suffix = strings.TrimPrefix(suffix[1:len(suffix)-1], "?:")
	}
	var exts []string
	scope := stockPHPNames
	for part := range strings.SplitSeq(suffix, "|") {
		if singleDigitPHPPattern.MatchString(part) {
			scope = max(scope, singleDigitPHPNames)
			continue
		}
		part = strings.ToLower(part)
		ext := normalizeExt(part)
		if ext == "" || ext != "."+part {
			return false
		}
		if phpExtension(ext) {
			continue
		}
		if digits, ok := strings.CutPrefix(part, "php"); ok && strings.Trim(digits, "0123456789") == "" {
			scope = versionedPHPNames
			continue
		}
		exts = append(exts, ext)
	}
	o.phpNames = max(o.phpNames, scope)
	addExtensions(o, exts)
	return true
}

func phpPathExecutes(path, nameLower string) bool {
	if isExecutablePHPName(nameLower) {
		return true
	}

	overlay := phpHandlerOverlay{}
	for _, dir := range htaccessAncestorDirs(path) {
		htaccess, ok, err := readHtaccessBounded(filepath.Join(dir, ".htaccess"))
		if htaccessOversized(ok, err) {
			// A .htaccess too large to read may carry any handler: fail
			// toward coverage and treat the name as executable.
			return true
		}
		if err == nil && ok {
			overlay = overlay.mergeHtaccess(htaccess)
		}
	}
	return overlay.executes(nameLower)
}

func htaccessAncestorDirs(path string) []string {
	dir := filepath.Clean(filepath.Dir(path))
	if dir == "." {
		return nil
	}

	var dirs []string
	for {
		dirs = append(dirs, dir)
		if stopHtaccessAncestorWalk(dir) {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	for i, j := 0, len(dirs)-1; i < j; i, j = i+1, j-1 {
		dirs[i], dirs[j] = dirs[j], dirs[i]
	}
	return dirs
}

func stopHtaccessAncestorWalk(dir string) bool {
	// Stop at an account home: "<root>/<account>" is not inside an account,
	// while "<root>/<account>/x" is.
	if _, _, inside := accountRootOf(dir); inside {
		return false
	}
	parent := filepath.Dir(dir)
	return isAccountRoot(parent) && filepath.Base(dir) != "" && dir != parent
}
