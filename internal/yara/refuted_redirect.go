package yara

import (
	"bytes"
	"net/netip"
	"regexp"
	"strconv"

	"golang.org/x/net/publicsuffix"
)

const rewriteBlank = " \t\v\f\r"

var (
	rewriteCrawler = regexp.MustCompile(`googlebot|bingbot|yandex|baidu`)
	rewritePort    = regexp.MustCompile(`:[0-9]*$`)
	// A rewrite rule can only run when mod_rewrite is present.
	rewriteModule = regexp.MustCompile(`^<ifmodule[ \t\v\f\r]+["']?(?:mod_rewrite\.c|rewrite_module)["']?[ \t\v\f\r]*>`)
	// Flags that leave the next rule tied to the same visitor.
	rewritePasses = regexp.MustCompile(`^(?:(?:e|env|s|skip|co|cookie|t|type)=|(?:c|chain|nc|nocase|ne|noescape)$)`)
	// Only plain quotes hold a value together. After an escaped one a comma
	// still ends the flag.
	rewriteQuotedEnv = regexp.MustCompile(`^(?:e|env)=(?:"[^"]*"|'[^']*')`)
	// Patterns that match every path, also the empty one of a home page.
	rewriteEveryPath = regexp.MustCompile(`^(?:\^?|\$|\^?(?:\.\*|\(\.\*\))\$?)$`)
	// Words that ordinary browsers send.
	rewriteBrowser = regexp.MustCompile(`mozilla|gecko|webkit|khtml|chrome|safari|firefox|edge|opera|windows|macintosh|linux|android|iphone|ipad|mobile`)
	// Sections whose rules apply in the list around them, unless they are skipped,
	// and sections with a list of their own.
	rewriteScope = regexp.MustCompile(`^<(/?)(?:(if(?:module|define|version|file|directive|section))|if|elseif|else|(?:files|directory|location|proxy)(?:match)?|virtualhost)[ \t\v\f\r>]`)
)

// crawlerRedirect reports whether a crawler condition leads to a redirect to
// another host. The content can be a configuration file or a program that writes
// one. Text of one kind could hide a redirect from a reader of the other, so
// each reads all of it, in a buffer of its own.
func crawlerRedirect(content []byte) bool {
	text := bytes.Clone(content)
	for i, c := range text {
		if 'A' <= c && c <= 'Z' {
			text[i] = c + 'a' - 'A'
		}
	}
	var scan rewriteScan
	return scan.configuration(bytes.Clone(text)) || programRedirects(text)
}

func (s *rewriteScan) configuration(text []byte) bool {
	comment := false
	for len(text) > 0 {
		line, rest, more := bytes.Cut(text, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		if bytes.HasPrefix(rewriteStart(line), []byte("#")) {
			comment = bytes.HasSuffix(line, []byte("\\"))
			text = rest
			continue
		}
		// A continuation can split a word. Join before splitting arguments.
		// Still recognise a fresh condition after arbitrary surrounding text.
		for more && bytes.HasSuffix(line, []byte("\\")) && !bytes.HasPrefix(rewriteStart(rest), []byte("rewritecond")) {
			var next []byte
			next, rest, more = bytes.Cut(rest, []byte("\n"))
			line = append(line[:len(line)-1], bytes.TrimSuffix(next, []byte("\r"))...)
		}
		text = rest
		line = rewriteStart(line)
		if isRewriteDirective(line) && bytes.ContainsAny(line, scriptQuotes) {
			line = continuedExpression(line, rest)
		}
		// Apache skips a rule on a continued comment. Other servers may not, so
		// it can redirect but cannot consume the condition.
		before := *s
		if s.line(line) {
			return true
		}
		if comment {
			before.crawler = before.crawler || s.crawler
			*s = before
		}
		comment = false
	}
	return false
}

func rewriteStart(b []byte) []byte {
	return bytes.TrimLeft(bytes.TrimPrefix(b, []byte("\ufeff")), rewriteBlank)
}

type rewriteScan struct {
	rewriteVisitors
	// A continued comment can close and reopen sections on a copied line.
	// Its saved state must keep the original outer levels intact.
	sections *rewriteLevel
}

type rewriteLevel struct {
	parent   *rewriteLevel
	outer    rewriteVisitors
	separate bool
	optional bool
}

// A crawler can be selected by a pending condition or be the only visitor
// left after a previous rule sent everyone else away.
type rewriteVisitors struct {
	crawler bool // a pending condition names a crawler
	tested  bool // a condition waits for the next rule
	spared  bool // each waiting condition spares only crawlers
	skips   int  // following rules that a chain or a skip can pass over
	gone    bool // everyone but a crawler has left
}

func (s *rewriteScan) section(line []byte) {
	m := rewriteScope.FindSubmatch(line)
	if m == nil {
		return
	}
	if len(m[1]) == 0 {
		s.sections = &rewriteLevel{parent: s.sections, outer: s.rewriteVisitors, separate: len(m[2]) == 0, optional: !rewriteModule.Match(line)}
		if s.sections.separate {
			s.rewriteVisitors = rewriteVisitors{}
		}
		return
	}
	if s.sections == nil {
		return
	}
	level := *s.sections
	s.sections = level.parent
	switch {
	case level.separate:
		// A directory, file or virtual host has its own list of rules.
		s.rewriteVisitors = level.outer
	case level.optional:
		// A skipped block cannot consume an outer condition or prove
		// that visitors left. A condition set inside can still apply.
		level.outer.crawler = level.outer.crawler || s.crawler
		if !level.outer.tested && s.spared {
			level.outer.condition(true)
		}
		level.outer.skips = max(level.outer.skips, s.skips)
		s.rewriteVisitors = level.outer
	}
}

func (v *rewriteVisitors) condition(sparesCrawler bool) {
	v.spared = sparesCrawler && (v.spared || !v.tested)
	v.tested = true
}

// rule reports whether only a crawler reaches a rule, and then follows who
// leaves at it.
func (v *rewriteVisitors) rule(pattern []byte, flags rewriteFlagSet) bool {
	alone := v.gone
	if v.skips == 0 && flags.leaves && rewriteEveryPath.Match(pattern) {
		switch {
		case v.tested && v.spared:
			v.gone = true
		case !v.tested && alone:
			v.gone = false // the crawler leaves here too
		}
	}
	v.tested, v.spared = false, false
	v.skips = max(v.skips-1, flags.skips)
	return alone
}

// sparesCrawler reports whether a negated test holds for every visitor but a
// crawler. A name that browsers send too would spare them as well.
func sparesCrawler(pattern []byte) bool {
	names, negated := bytes.CutPrefix(pattern, []byte("!"))
	if !negated {
		return false
	}
	for name := range bytes.SplitSeq(names, []byte("|")) {
		if rewriteBrowser.Match(name) && !rewriteCrawler.Match(name) {
			return false
		}
	}
	return true
}

const scriptQuotes = "\"'\x60"

// A bundled script can contain many quoted directives on one line. Consume
// each string once, so a flag in a later string cannot affect an earlier rule.
func programRedirects(text []byte) bool {
	var scan rewriteScan
	for len(text) > 0 {
		// A line that starts with # is read too. It can be the end of a string.
		i := bytes.IndexAny(text, scriptQuotes+"\\")
		if i < 0 {
			break
		}
		quote := text[i]
		letter := i > 0 && unitWordByte(text[i-1])
		// A quoted example on its own after # is still a comment. A
		// program can close a string and write rules later on that line.
		prefix := text[bytes.LastIndexByte(text[:i], '\n')+1 : i]
		example := quote != '\\' && bytes.Equal(bytes.TrimRight(rewriteStart(prefix), rewriteBlank), []byte("#"))
		text = text[i+1:]
		switch {
		case quote == '\\':
			if len(text) == 0 || text[0] != 'n' || !rewriteStatement(rewriteStart(text[1:])) {
				continue
			}
			// A copied block can start with the section itself. Dropping
			// that opening would pair its last test with an outside rule.
			if head := rewriteStart(prefix); rewriteScope.Match(head) {
				scan.section(head)
			}
			quote, text = 0, text[1:]
		case quote == '\'' && letter && len(text) > 0 && unitWordByte(text[0]) && !isRewriteDirective(text):
			continue // an apostrophe in prose
		}
		for open := true; open; {
			var body []byte
			body, text, quote, open = parseScriptString(text, quote, false)
			comment := example && isRewriteDirective(rewriteStart(body)) && bytes.IndexByte(body, '\n') < 0
			example = false
			if comment {
				continue
			}
			if scan.configuration(body) {
				return true
			}
		}
	}
	return false
}

func rewriteStatement(line []byte) bool {
	return isRewriteDirective(line) || rewriteScope.Match(line)
}

// rewriteStatements finds where directives start in one line. Without a blank an
// argument reaches the end of the line, so its end is kept for the next start.
type rewriteStatements struct {
	from, left int // bytes from its start, and from the argument after it
}

// A directive name immediately before the flags can be the end of
// the previous argument. A new directive needs two arguments of its own.
func (s *rewriteStatements) start(line []byte) bool {
	line = rewriteStart(line)
	if !isRewriteDirective(line) {
		return rewriteScope.Match(line)
	}
	_, rest := rewriteArgument(line)
	rest = bytes.TrimLeft(rest, rewriteBlank)
	switch {
	case len(rest) == 0:
		return false
	case rest[0] == '"' || rest[0] == '\'':
		_, rest = rewriteArgument(rest)
		rest = bytes.TrimLeft(rest, rewriteBlank)
	case len(rest) <= s.from && len(rest) > s.left:
		rest = rest[len(rest)-s.left:]
	default:
		s.from = len(rest)
		_, rest = rewriteArgument(rest)
		rest = bytes.TrimLeft(rest, rewriteBlank)
		s.left = len(rest)
	}
	return len(rest) != 0 && rest[0] != '#'
}

// A copied string can have written newlines without surrounding quotes.
// A newline escape in the pattern or a quoted argument belongs to that
// argument, even if the next word happens to name a directive.
func (s *rewriteScan) line(line []byte) bool {
	if !bytes.Contains(line, []byte(`\n`)) {
		return s.directive(line, false)
	}
	var next rewriteStatements
	copied := false
	for rewriteStatement(line) {
		var rest []byte
		if line[0] == '<' {
			_, rest, _ = bytes.Cut(line, []byte(">"))
		} else {
			_, rest = rewriteArgument(line)
			_, rest = rewriteArgument(rest)
			rest = bytes.TrimLeft(rest, rewriteBlank)
			if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
				_, rest = rewriteArgument(rest)
			}
		}
		i := len(line) - len(rest)
		for ; i+1 < len(line); i++ {
			if line[i] == '#' && i > 0 && bytes.IndexByte([]byte(rewriteBlank), line[i-1]) >= 0 {
				return s.directive(line, copied)
			}
			if line[i] == '\\' && line[i+1] == 'n' && next.start(line[i+2:]) {
				break
			}
		}
		if i+1 >= len(line) {
			break
		}
		if s.directive(line[:i], true) {
			return true
		}
		copied = true
		line = rewriteStart(line[i+2:])
	}
	return s.directive(line, copied || bytes.HasSuffix(line, []byte(`\n`)))
}

// parseScriptString decodes one string in place. A quote before a
// directive starts a fresh string even after a stray quote in prose.
// Without an opening quote, stop at the physical line ending.
func parseScriptString(text []byte, quote byte, inRule bool) (body, rest []byte, next byte, open bool) {
	body = text[:0]
	for len(text) > 0 {
		c := text[0]
		if c == 'r' && scriptDirective(text) {
			inRule = true
		}
		text = text[1:]
		if isScriptQuote(c) && scriptDirective(rewriteStart(text)) {
			return body, text, c, true
		}
		if quote == 0 && c == '\n' {
			break
		}
		if quote != 0 && c == quote {
			tail := concatenatedString(text, inRule)
			if len(tail) == 0 || scriptDirective(rewriteStart(tail[1:])) {
				break
			}
			quote, text = tail[0], tail[1:]
			continue
		}
		if c == '\\' && len(text) > 0 {
			if n := continuation(text); n > 0 {
				text = text[n:]
				continue
			}
			switch text[0] {
			case 'n':
				if quote != '\'' || rewriteStatement(rewriteStart(text[1:])) {
					c, text = '\n', text[1:]
				}
			case 'r', 't':
				if quote != '\'' {
					c = '\r'
					if text[0] == 't' {
						c = '\t'
					}
					text = text[1:]
				}
			case '\\', '"', '\'':
				c, text = text[0], text[1:]
			}
		}
		body = append(body, c)
	}
	return body, text, 0, false
}

func isScriptQuote(c byte) bool {
	return bytes.IndexByte([]byte(scriptQuotes), c) >= 0
}

func scriptDirective(text []byte) bool {
	const n = len("rewritecond")
	if len(text) >= n+2 && text[n] == '\\' && (text[n+1] == 't' || text[n+1] == 'r') {
		text = text[:n]
	}
	return isRewriteDirective(text)
}

func startsConcat(text []byte) bool {
	return len(text) > 0 && (text[0] == '.' || text[0] == '+')
}

// The raw reading of a multiline script needs its flags too. Look only up
// to the next directive and keep the original lines for the configuration.
func continuedExpression(line, rest []byte) []byte {
	line = line[:len(line):len(line)]
	prev := bytes.TrimRight(line, rewriteBlank)
	for len(rest) > 0 {
		next, tail, _ := bytes.Cut(rest, []byte("\n"))
		next = bytes.TrimRight(rewriteStart(next), rewriteBlank)
		if !startsConcat(next) && !startsConcat(prev[len(prev)-1:]) {
			break
		}
		if len(next) == 0 || next[0] == '#' || isRewriteDirective(next) || bytes.HasSuffix(next, []byte("\\")) {
			break
		}
		next, _, end := bytes.Cut(next, []byte(`\n`))
		line = append(line, ' ')
		line = append(line, next...)
		if end {
			break
		}
		prev, rest = next, tail
	}
	return line
}

// A path expression can separate the URL and its flags. Only a quote
// after a concatenation operator starts the next piece of the rule.
// Only a rule needs to look through nested strings. Stop at the next
// directive, even inside an argument. It can be a writer in its own right,
// and this keeps failed searches from crossing the same text repeatedly.
func concatenatedString(text []byte, inRule bool) []byte {
	const space = rewriteBlank + "\n"
	text = bytes.TrimLeft(text, space)
	if !startsConcat(text) {
		return nil
	}
	depth, joins := 0, false
	var quote byte
	escaped := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == 'r' && scriptDirective(text[i:]):
			return nil
		case quote != 0:
			if !escaped && c == quote {
				quote = 0
			}
			escaped = !escaped && c == '\\'
			continue
		case c == ' ' || '\t' <= c && c <= '\r':
			continue
		case isScriptQuote(c) && depth == 0:
			if joins {
				return text[i:]
			}
			return nil
		case isScriptQuote(c):
			if !inRule {
				return nil
			}
			quote = c
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			if depth--; depth < 0 {
				return nil
			}
		case c == ';' || c == ',' && depth == 0:
			return nil
		}
		joins = c == '.' || c == '+'
	}
	return nil
}

// continuation returns the length of the line end that starts b, which follows
// a backslash.
func continuation(b []byte) int {
	if bytes.HasPrefix(b, []byte("\n")) {
		return 1
	}
	if bytes.HasPrefix(b, []byte("\r\n")) {
		return 2
	}
	return 0
}

func isRewriteDirective(line []byte) bool {
	const size = len("rewritecond")
	if len(line) == 0 {
		return false
	}
	if line[0] == '"' || line[0] == '\'' {
		if len(line) < size+2 || line[size+1] != line[0] {
			return false
		}
		line = line[1 : size+1]
	}
	return len(line) >= size && (len(line) == size || bytes.IndexByte([]byte(rewriteBlank), line[size]) >= 0) &&
		(string(line[:size]) == "rewritecond" || string(line[:size]) == "rewriterule")
}

// directive reports whether line redirects a crawler to another host.
func (s *rewriteScan) directive(line []byte, copied bool) bool {
	if len(line) > 0 && line[0] == '<' {
		s.section(line)
		return false
	}
	if !isRewriteDirective(line) {
		return false
	}
	name, rest := rewriteArgument(line)
	first, rest := rewriteArgument(rest)
	second, rest := rewriteArgument(rest)
	if string(name) == "rewritecond" {
		if string(first) == "expr" {
			first = second
		}
		crawler := bytes.Contains(first, []byte("http_user_agent")) && rewriteCrawler.Match(second)
		s.condition(crawler && sparesCrawler(second))
		s.crawler = s.crawler || crawler
		return false
	}
	flags := rewriteFlags(second, rest, copied)
	if alone := s.rule(first, flags); !s.crawler && !alone {
		return false
	}
	address, external := rewriteTarget(second)
	if external && !flags.stops {
		return true
	}
	s.crawler = s.crawler && flags.passes && !address
	return false
}

// What a variable leaves in a target: this site's own host, or any text, which
// can be none.
const (
	anyText = 0
	ownHost = 1
)

// expandTarget replaces variables as Apache does before it reads the address.
// The text inside one is only its name, whatever it looks like.
func expandTarget(target []byte) []byte {
	out := make([]byte, 0, len(target))
	type brace struct {
		start            int
		mapKey, fallback bool
	}
	var open []brace
	variable := byte(0) // the last byte if it can start a variable
	for i := 0; i < len(target); i++ {
		c := target[i]
		sign := variable
		variable = 0
		var current *brace
		if len(open) > 0 {
			current = &open[len(open)-1]
		}
		switch {
		case c == '\\' && (current == nil || current.fallback) && i+1 < len(target):
			// Inside a variable it stays part of the name.
			i++
			c = target[i]
		case c == '%' || c == '$':
			variable = c
		case c == '{' && sign != 0:
			open = append(open, brace{start: len(out) - 1})
		case c == '{' && current != nil:
			open = append(open, brace{start: len(out)})
		case c == ':' && current != nil && !current.fallback && out[current.start] == '$':
			current.mapKey = true
		case c == '|' && current != nil && current.mapKey && !current.fallback:
			// A missing map expands its default. Drop the key now so nested
			// defaults are written once, directly into the result.
			out = out[:current.start]
			current.fallback = true
			continue
		case c == '}' && current != nil:
			start := current.start
			open = open[:len(open)-1]
			if current.fallback {
				continue
			}
			if out[start] == '{' {
				break
			}
			mark := byte(anyText)
			if out[start] == '%' {
				switch string(out[start+2:]) {
				case "http_host", "http:host", "server_name", "server_addr":
					mark = ownHost
				case "request_uri", "request_filename", "script_filename", "document_root":
					mark = '/'
				}
			}
			out, c = out[:start], mark
		case '0' <= c && c <= '9' && sign != 0:
			out, c = out[:len(out)-1], anyText
		}
		out = append(out, c)
	}
	return out
}

// rewriteTarget reports whether a substitution is a full address, and whether
// that address names another host.
func rewriteTarget(target []byte) (address, external bool) {
	expanded := bytes.ReplaceAll(expandTarget(target), []byte{anyText}, nil)
	scheme, host, address := bytes.Cut(expanded, []byte("://"))
	if !address || bytes.ContainsAny(scheme, "/?") {
		return false, false
	}
	if end := bytes.IndexAny(host, "/?# \t"); end >= 0 {
		host = host[:end]
	}
	host = host[bytes.LastIndexByte(host, '@')+1:]
	// In a script the string can end here. A user name can hold a quote.
	if end := bytes.IndexAny(host, scriptQuotes); end >= 0 {
		host = host[:end]
	}
	if bytes.HasPrefix(host, []byte("[")) {
		ip, _, _ := bytes.Cut(host[1:], []byte("]"))
		addr, err := netip.ParseAddr(string(ip))
		return true, err == nil && !addr.IsLoopback()
	}
	host = bytes.TrimSuffix(rewritePort.ReplaceAll(host, nil), []byte("."))
	if own := bytes.TrimSuffix(host, []byte{ownHost}); len(own) < len(host) && (len(own) == 0 || own[len(own)-1] == '.') {
		return true, false
	}
	host = bytes.ReplaceAll(host, []byte{ownHost}, nil)
	if ip, ok := rewriteIPv4(host); ok {
		return true, ip>>24 != 127
	}
	// A variable stood before the last dots. It was the site's own name when only
	// a public ending such as co.uk follows.
	if i := bytes.LastIndex(append([]byte("."), host...), []byte("..")); i >= 0 {
		name := string(host[i+1:])
		// Sites also share endings that are not public, such as a hosting name.
		ending, public := publicsuffix.PublicSuffix(name)
		return true, ending != name || !public && bytes.IndexByte(host[i+1:], '.') >= 0
	}
	dot := bytes.LastIndexByte(host, '.')
	return true, dot > 0 && len(bytes.Trim(host[dot+1:], "0123456789")) > 0
}

// A numeric URL host can use one to four numbers. The final number
// supplies all remaining octets. Leading zeroes select octal.
func rewriteIPv4(host []byte) (uint64, bool) {
	var ip uint64
	for bits := 32; bits >= 8; bits -= 8 {
		part, rest, more := bytes.Cut(host, []byte("."))
		if !more {
			last, err := strconv.ParseUint(string(part), 0, bits)
			return ip | last, err == nil
		}
		octet, err := strconv.ParseUint(string(part), 0, 8)
		if err != nil {
			break
		}
		ip |= octet << (bits - 8)
		host = rest
	}
	return 0, false
}

// A quoted argument needs no separating blank. In an unquoted argument a
// backslash keeps any Apache whitespace inside the argument.
func rewriteArgument(b []byte) (arg, rest []byte) {
	b = bytes.TrimLeft(b, rewriteBlank)
	if len(b) == 0 {
		return nil, nil
	}
	var quote byte
	if b[0] == '"' || b[0] == '\'' {
		quote, b = b[0], b[1:]
	}
	for i := 0; i < len(b); i++ {
		if quote != 0 && b[i] == quote || quote == 0 && bytes.IndexByte([]byte(rewriteBlank), b[i]) >= 0 {
			return b[:i], b[i+1:]
		}
		if b[i] == '\\' && i+1 < len(b) && (quote != 0 || bytes.IndexByte([]byte(rewriteBlank), b[i+1]) >= 0) {
			i++
		}
	}
	return b, nil
}

// rewriteFlagSet is what the flags of a rule do.
type rewriteFlagSet struct {
	stops  bool // no redirect is sent
	passes bool // the next rule stays tied to the same visitor
	leaves bool // whoever matches reaches no later rule, and the others reach the next one
	skips  int  // following rules that some visitors pass over
}

// Only the flags argument can override an implicit external redirect. A
// bracket in a URL, a flag value or trailing text does not end the list.
func rewriteFlags(target, rest []byte, copied bool) rewriteFlagSet {
	// The raw reading of a multiline script also sees the flags.
	// Resolve a string boundary here before judging an implicit redirect.
	rest = bytes.TrimLeft(rest, rewriteBlank)
	if after, ok := bytes.CutPrefix(rest, []byte(`\\\n`)); ok {
		rest, copied = after, true
	}
	tail := rest
	if len(tail) > 0 && isScriptQuote(tail[0]) {
		tail = tail[1:]
	}
	if more := concatenatedString(tail, true); len(more) > 0 {
		rest, _, _, _ = parseScriptString(more[1:], more[0], true)
		copied = false
		rest, _, _ = bytes.Cut(rest, []byte("\n"))
		// If the closing quote touched the target, the joined text
		// before the first blank is still part of the path.
		if len(target) > 0 && isScriptQuote(target[len(target)-1]) && len(rest) > 0 && bytes.IndexByte([]byte(rewriteBlank), rest[0]) < 0 {
			_, rest = rewriteArgument(rest)
		}
	}
	flags := bytes.TrimLeft(rest, rewriteBlank+scriptQuotes+"\\")
	if len(flags) == 0 || flags[0] != '[' {
		return rewriteFlagSet{}
	}
	// Without an opening quote the script reader can miss the condition.
	// Keep both readings of a copied list until the last action in each.
	set := rewriteActions(flags[1:])
	if copied && (bytes.Contains(flags, []byte(`\"`)) || bytes.Contains(flags, []byte(`\'`))) {
		decoded, _, _, _ := parseScriptString(flags[1:], 0, true)
		decoded, _, _ = bytes.Cut(decoded, []byte("\n"))
		other := rewriteActions(decoded)
		set.stops, set.passes = set.stops && other.stops, set.passes || other.passes
		set.leaves, set.skips = set.leaves && other.leaves, max(set.skips, other.skips)
	}
	return set
}

func rewriteActions(flags []byte) rewriteFlagSet {
	stops, passes, marks, ends := false, true, false, false
	last, again, chained := false, false, false
	skips := 0
	// A later action can still send the crawler to the original address.
	for {
		flags = bytes.TrimLeft(flags, rewriteBlank)
		i := rewriteFlagEnd(flags)
		if i < 0 {
			return rewriteFlagSet{}
		}
		flag := bytes.TrimRight(flags[:i], rewriteBlank)
		key, value, _ := bytes.Cut(flag, []byte("="))
		switch string(key) {
		case "p", "proxy", "f", "forbidden", "g", "gone":
			stops = true
		case "l", "last", "end":
			ends, last = true, true
		case "n", "next":
			ends, again = true, true
		case "e", "env":
			marks = true
		case "s", "skip":
			marks = true
			n, _ := strconv.Atoi(string(value))
			skips = max(skips, n)
		case "c", "chain":
			marks, chained = true, true
		case "r", "redirect":
			ends = true
			stops = rewriteRedirectStops(value, stops)
		}
		passes = passes && rewritePasses.Match(flag)
		if flags[i] == ']' {
			break
		}
		flags = flags[i+1:]
	}
	// A rule that marks the crawler can carry any other flag that does not end
	// the round.
	set := rewriteFlagSet{stops: stops, passes: !stops && (passes || marks && !ends), skips: skips}
	if (last || stops) && !again {
		set.leaves, set.skips = true, 0 // a visitor who leaves skips nothing
	}
	if chained {
		// Whoever does not match passes over the next rule.
		set.leaves, set.skips = false, max(set.skips, 1)
	}
	return set
}

func rewriteRedirectStops(value []byte, stopped bool) bool {
	switch string(value) {
	case "", "temp", "permanent", "seeother":
		return false
	}
	// The reader that can override a refusal takes the first three
	// digits. The one that accepts leading zeroes keeps the refusal.
	code := bytes.TrimLeft(value, "0")
	if len(code) < 3 {
		return stopped
	}
	status, err := strconv.Atoi(string(code[:3]))
	if err != nil || status < 100 || status >= 600 {
		return stopped
	}
	return status < 300 || status >= 400 || stopped && len(code) != len(value)
}

// A quoted environment value can contain commas, blanks and closing
// brackets. Skip it before looking for the next separator.
func rewriteFlagEnd(flags []byte) int {
	i := 0
	if quoted := rewriteQuotedEnv.FindIndex(flags); quoted != nil {
		i = quoted[1]
	}
	for ; i < len(flags); i++ {
		switch flags[i] {
		case ',':
			return i
		case ']':
			// A bracket inside a value need not end the list.
			if i+1 == len(flags) || bytes.IndexByte([]byte(rewriteBlank+scriptQuotes+"\\#"), flags[i+1]) >= 0 {
				return i
			}
		}
	}
	return -1
}
