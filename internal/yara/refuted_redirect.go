package yara

import (
	"bytes"
	"regexp"
	"strconv"
)

const rewriteBlank = " \t\v\f\r"

var (
	rewriteCrawler = regexp.MustCompile(`googlebot|bingbot|yandex|baidu`)
	// Another host, not this machine. A variable after it can start the path.
	rewriteHost     = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9.-]*\.[a-z]{2,}|(?:[1-9]|[1-9][0-9]|1[013-9][0-9]|12[0-689]|2[0-5][0-9])(?:\.[0-9]{1,3}){3})`)
	rewriteVariable = regexp.MustCompile(`[%$](?:\{[^}]*\}|[0-9])`)
	rewritePort     = regexp.MustCompile(`:[0-9\x00]*$`)
	// Sections whose rules Apache can skip while an earlier condition waits.
	rewriteSection = regexp.MustCompile(`^<(/?)(?:if(?:module|define|version|file|directive|section)?|elseif|else|files(?:match)?)[ \t\v\f\r>]`)
	// Flags that leave the next rule tied to the same visitor.
	rewritePasses = regexp.MustCompile(`^(?:(?:e|env|s|skip|co|cookie|t|type)=|(?:c|chain|nc|nocase|ne|noescape)$)`)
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
	return configRedirects(bytes.Clone(text)) || programRedirects(text)
}

func configRedirects(text []byte) bool {
	var scan rewriteScan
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
		if !isRewriteDirective(line) && !rewriteSection.Match(line) {
			comment = false
			continue
		}
		// A written newline is a boundary only when another directive follows. It
		// can be part of a pattern.
		for i := 0; i+1 < len(line); i++ {
			if line[i] == '\\' && line[i+1] == 'n' && isRewriteDirective(rewriteStart(line[i+2:])) {
				line[i], line[i+1] = ' ', '\n'
			}
		}
		// Apache skips a rule on a continued comment. Other servers may not, so
		// it can redirect but cannot consume the condition.
		waiting := comment && scan.crawler
		if scan.statements(line) {
			return true
		}
		scan.crawler = scan.crawler || waiting
		comment = false
	}
	return false
}

func rewriteStart(b []byte) []byte {
	return bytes.TrimLeft(bytes.TrimPrefix(b, []byte("\ufeff")), rewriteBlank)
}

type rewriteScan struct {
	crawler bool
	depth   int // sections opened since the crawler condition
}

// A bundled script can contain many quoted directives on one line. Consume
// each string once, so a flag in a later string cannot affect an earlier rule.
func programRedirects(text []byte) bool {
	var scan rewriteScan
	for {
		i := bytes.IndexAny(text, "\"'\\")
		if i < 0 {
			return false
		}
		quote, letter := text[i], i > 0 && unitWordByte(text[i-1])
		text = text[i+1:]
		switch {
		case quote == '\\':
			// A written newline can also start a directive outside a string.
			if len(text) == 0 || text[0] != 'n' || !isRewriteDirective(rewriteStart(text[1:])) {
				continue
			}
			quote, text = 0, text[1:]
		case quote == '\'' && letter && len(text) > 0 && unitWordByte(text[0]) && !isRewriteDirective(text):
			continue // an apostrophe in prose
		}
		for open := true; open; {
			var body []byte
			body, text, quote, open = parseScriptString(text, quote)
			if scan.statements(body) {
				return true
			}
		}
	}
}

func (s *rewriteScan) statements(body []byte) bool {
	for part := range bytes.SplitSeq(body, []byte("\n")) {
		if s.directive(rewriteStart(part)) {
			return true
		}
	}
	return false
}

// parseScriptString decodes the string that starts text, up to its quote, or up to
// the end of the line without one. A doubled backslash before n is part of the
// pattern, not a line break. A quote before a directive always opens a string,
// because the one that seemed to be open was stray, as in a comment. Then next
// is that quote.
func parseScriptString(text []byte, quote byte) (body, rest []byte, next byte, open bool) {
	body = text[:0]
	for len(text) > 0 {
		c := text[0]
		text = text[1:]
		if (c == '"' || c == '\'') && isRewriteDirective(text) {
			return body, text, c, true
		}
		if quote == 0 && c == '\n' {
			break
		}
		if quote != 0 && c == quote {
			// A concatenated path can put the flags in a later string.
			tail := bytes.TrimLeft(text, rewriteBlank)
			if len(tail) == 0 || tail[0] != '.' && tail[0] != '+' {
				break
			}
			i := bytes.IndexAny(tail, "\"';")
			if i < 0 || tail[i] == ';' || isRewriteDirective(rewriteStart(tail[i+1:])) {
				break
			}
			quote, text = tail[i], tail[i+1:]
			continue
		}
		if c == '\\' && len(text) > 0 {
			if n := continuation(text); n > 0 {
				text = text[n:]
				continue
			}
			switch text[0] {
			case 'n':
				if quote != '\'' || isRewriteDirective(rewriteStart(text[1:])) {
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
func (s *rewriteScan) directive(line []byte) bool {
	if m := rewriteSection.FindSubmatch(line); m != nil {
		if len(m[1]) == 0 {
			s.depth++
		} else if s.depth > 0 {
			s.depth--
		}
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
		if !s.crawler && bytes.Contains(first, []byte("http_user_agent")) && rewriteCrawler.Match(second) {
			s.crawler, s.depth = true, 0
		}
		return false
	}
	if !s.crawler {
		return false
	}
	stops, passes := rewriteFlags(rest)
	address, external := rewriteTarget(second)
	if external && !stops {
		return true
	}
	// Whether a section applies is not known here, so its rules end nothing.
	s.crawler = s.depth > 0 || passes && !address
	return false
}

// rewriteTarget reports whether a substitution is a full address, and whether
// that address names another host. Apache drops the backslashes, and a variable
// can be empty.
func rewriteTarget(target []byte) (address, external bool) {
	if bytes.IndexByte(target, '\\') >= 0 {
		target = bytes.ReplaceAll(target, []byte("\\"), nil)
	}
	scheme, host, address := bytes.Cut(target, []byte("://"))
	if !address || bytes.ContainsAny(scheme, "/?") {
		return false, false
	}
	if end := bytes.IndexAny(host, "/?# \t\"'"); end >= 0 {
		host = host[:end]
	}
	host = host[bytes.LastIndexByte(host, '@')+1:]
	if rewriteHost.Match(host) {
		return true, true
	}
	if bytes.HasPrefix(host, []byte("[")) {
		return true, !bytes.HasPrefix(host, []byte("[::1]"))
	}
	host = rewriteVariable.ReplaceAll(host, []byte{0})
	host = bytes.TrimSuffix(rewritePort.ReplaceAll(host, nil), []byte("."))
	// An address can be one number.
	if ip, err := strconv.ParseUint(string(bytes.Trim(host, "\x00")), 0, 32); err == nil {
		return true, ip>>24 != 127
	}
	// The last two names decide. The own host in a variable has none here.
	dot := bytes.LastIndexByte(host, '.')
	if dot < 0 {
		return true, false
	}
	top, name := host[dot+1:], host[:dot]
	name = name[bytes.LastIndexByte(name, 0)+1:]
	return true, len(name) > 0 && name[len(name)-1] != '.' && len(top) > 0 && bytes.IndexByte(top, 0) < 0 && len(bytes.Trim(top, "0123456789")) > 0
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

// Only the flags argument can override an implicit external redirect. A
// bracket in a URL, a flag value or trailing text does not end the list.
func rewriteFlags(rest []byte) (stops, passes bool) {
	flags, _ := rewriteArgument(rest)
	if !bytes.HasSuffix(flags, []byte("]")) {
		// Some servers accept blanks between flags. A script may also
		// close its string immediately after the final bracket.
		flags = bytes.TrimLeft(rest, rewriteBlank+"\"'\\")
		for i, c := range flags {
			if c == ']' && (i+1 == len(flags) || bytes.IndexByte([]byte(rewriteBlank+"\"'\\"), flags[i+1]) >= 0) {
				flags = flags[:i+1]
				break
			}
		}
	}
	if len(flags) < 2 || flags[0] != '[' || flags[len(flags)-1] != ']' {
		return false, false
	}
	passes = true
	marks, ends := false, false
	for item := range bytes.SplitSeq(flags[1:len(flags)-1], []byte(",")) {
		flag := bytes.Trim(item, rewriteBlank)
		key, value, _ := bytes.Cut(flag, []byte("="))
		switch string(key) {
		case "p", "proxy", "f", "forbidden", "g", "gone":
			return true, false
		case "l", "last", "end", "n", "next":
			ends = true
		case "e", "env", "s", "skip", "c", "chain":
			marks = true
		case "r", "redirect":
			ends = true
			// With a non-redirect status Apache discards the substitution.
			if len(value) == 3 && value[0] >= '1' && value[0] <= '5' && value[0] != '3' {
				return true, false
			}
		}
		passes = passes && rewritePasses.Match(flag)
	}
	// A rule that marks the crawler can carry any other flag that does not end
	// the round.
	return false, passes || marks && !ends
}
