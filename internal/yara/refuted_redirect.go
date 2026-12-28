package yara

import (
	"bytes"
	"regexp"
)

const rewriteBlank = " \t\v\f\r"

var (
	rewriteCrawler = regexp.MustCompile(`googlebot|bingbot|yandex|baidu`)
	// Another host. Apache variables such as %{HTTP_HOST} and this machine are not.
	rewriteHost = regexp.MustCompile(`^https?://(?:[a-z0-9][a-z0-9.-]*\.[a-z]{2,}|(?:[1-9]|[1-9][0-9]|1[013-9][0-9]|12[0-689]|2[0-5][0-9])(?:\.[0-9]{1,3}){3})`)
	// Flags that leave the next rule tied to the same visitor.
	rewritePasses = regexp.MustCompile(`^(?:(?:e|env|s|skip|co|cookie|t|type)=|(?:c|chain|nc|nocase|ne|noescape)$)`)
)

// crawlerRedirect reports whether a crawler condition leads to a redirect to
// another host. Work in a private buffer: the other rules need the original.
func crawlerRedirect(content []byte) bool {
	text := bytes.Clone(content)
	for i, c := range text {
		if 'A' <= c && c <= 'Z' {
			text[i] = c + 'a' - 'A'
		}
	}
	var scan rewriteScan
	var comment bool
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
		// A rule on a continued comment cannot consume the condition.
		previous := scan.crawler
		if scan.readLine(line) {
			return true
		}
		if comment {
			scan.crawler = previous || scan.crawler
			comment = false
		}
	}
	return false
}

func rewriteStart(b []byte) []byte {
	return bytes.TrimLeft(bytes.TrimPrefix(b, []byte("\ufeff")), rewriteBlank)
}

type rewriteScan struct {
	crawler bool
	quote   byte // open script string across physical lines
}

// A bundled script can contain many quoted directives on one line. Consume
// each string once, so a flag in a later string cannot affect an earlier rule.
func (s *rewriteScan) readLine(line []byte) bool {
	if s.quote == 0 && isRewriteDirective(line) {
		// In configuration, only treat a written newline as a boundary
		// when another directive follows. It can be part of a pattern.
		for i := 0; i+1 < len(line); i++ {
			if line[i] == '\\' && line[i+1] == 'n' && isRewriteDirective(rewriteStart(line[i+2:])) {
				line[i], line[i+1] = ' ', '\n'
			}
		}
		return s.statements(line)
	}
	for len(line) > 0 {
		if s.quote == 0 {
			i := bytes.IndexAny(line, "\"'\\")
			if i < 0 {
				break
			}
			c := line[i]
			// An apostrophe in prose does not open a string.
			if c == '\'' && i > 0 && i+1 < len(line) && unitWordByte(line[i-1]) && unitWordByte(line[i+1]) {
				line = line[i+1:]
				continue
			}
			line = line[i+1:]
			if c == '\\' {
				if len(line) == 0 || line[0] != 'n' {
					continue
				}
				line = line[1:]
			} else {
				s.quote = c
			}
		}
		var body []byte
		body, line = s.scriptString(line)
		if s.statements(body) {
			return true
		}
	}
	return false
}

func (s *rewriteScan) statements(body []byte) bool {
	for part := range bytes.SplitSeq(body, []byte("\n")) {
		if parseRewriteDirective(rewriteStart(part), &s.crawler) {
			return true
		}
	}
	return false
}

// Decode the delimiters used by scripts writing configuration. A doubled
// backslash before n is part of the pattern, not a line break.
func (s *rewriteScan) scriptString(line []byte) ([]byte, []byte) {
	body := line[:0]
	for len(line) > 0 {
		c := line[0]
		line = line[1:]
		if c == s.quote && s.quote != 0 {
			// A concatenated path can put the flags in a later string.
			tail := bytes.TrimLeft(line, rewriteBlank)
			if len(tail) > 0 && (tail[0] == '.' || tail[0] == '+') {
				i := bytes.IndexAny(tail, "\"';")
				if i >= 0 && tail[i] != ';' && !isRewriteDirective(rewriteStart(tail[i+1:])) {
					s.quote, line = tail[i], tail[i+1:]
					continue
				}
			}
			s.quote = 0
			break
		}
		if c == '\\' && len(line) > 0 {
			switch line[0] {
			case 'n':
				if s.quote != '\'' || isRewriteDirective(rewriteStart(line[1:])) {
					c, line = '\n', line[1:]
				}
			case 'r', 't':
				if s.quote != '\'' {
					c = '\r'
					if line[0] == 't' {
						c = '\t'
					}
					line = line[1:]
				}
			case '\\', '"', '\'':
				c, line = line[0], line[1:]
			}
		}
		body = append(body, c)
	}
	return body, line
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

func parseRewriteDirective(line []byte, crawler *bool) bool {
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
		*crawler = *crawler || bytes.Contains(first, []byte("http_user_agent")) && rewriteCrawler.Match(second)
		return false
	}
	if !*crawler {
		return false
	}
	*crawler = false
	stops, pass := rewriteFlags(rest)
	if stops {
		return false
	}
	// Apache drops a backslash quoting the first character of the substitution.
	second = bytes.TrimPrefix(second, []byte(`\`))
	if rewriteHost.Match(second) {
		return true
	}
	*crawler = pass && !bytes.HasPrefix(second, []byte("http://")) && !bytes.HasPrefix(second, []byte("https://"))
	return false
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
	for item := range bytes.SplitSeq(flags[1:len(flags)-1], []byte(",")) {
		flag := bytes.Trim(item, rewriteBlank)
		key, value, _ := bytes.Cut(flag, []byte("="))
		switch string(key) {
		case "p", "proxy", "f", "forbidden", "g", "gone":
			return true, false
		case "r", "redirect":
			// With a non-redirect status Apache discards the substitution.
			if len(value) == 3 && value[0] >= '1' && value[0] <= '5' && value[0] != '3' {
				return true, false
			}
		}
		passes = passes && rewritePasses.Match(flag)
	}
	return false, passes
}
