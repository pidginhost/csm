package yara

import (
	"bytes"
	"regexp"
)

const (
	rewriteBlank = " \t\v\f\r"
	rewriteQuote = "\"'\\"
	// Longer flags are not read. The file is then judged as if they were harmless
	// to the redirect, so filler hides nothing.
	maxRewriteFlags = 4096
)

var (
	rewriteCrawler = regexp.MustCompile(`googlebot|bingbot|yandex|baidu`)
	// Another host. Apache variables such as %{HTTP_HOST} and this machine are not.
	rewriteHost     = regexp.MustCompile(`^https?://(?:[a-z0-9][a-z0-9.-]*\.[a-z]{2,}|(?:[1-9]|[1-9][0-9]|1[013-9][0-9]|12[0-689]|2[0-5][0-9])(?:\.[0-9]{1,3}){3})`)
	rewriteRedirect = regexp.MustCompile(`[\[,\s\v](?:r(?:=3[0-9][0-9])?|redirect(?:=(?:3[0-9][0-9]|temp|permanent|seeother))?)[,\s\v\]]`)
	// Flags that leave the next rule tied to the same visitor.
	rewritePasses = regexp.MustCompile(`^(?:(?:e|env|s|skip|co|cookie|t|type)=|(?:c|chain|nc|nocase|ne|noescape)$)`)
)

// crawlerRedirect reports whether a crawler condition leads to a redirect to
// another host. The content is either a configuration file or a program that
// writes one, and what starts and ends a line differs.
func crawlerRedirect(content []byte) bool {
	text := bytes.Clone(content)
	for i, c := range text {
		if 'A' <= c && c <= 'Z' {
			text[i] = c + 'a' - 'A'
		}
	}
	return redirectsCrawlers(text, false) || redirectsCrawlers(text, true)
}

// redirectsCrawlers reads lower case text. In a program a directive also starts
// after a quote or a written \n, and a written \n ends it.
func redirectsCrawlers(text []byte, program bool) bool {
	var line rewriteLine
	crawler := false
	for at := 0; ; {
		i := bytes.Index(text[at:], []byte("rewrite"))
		if i < 0 {
			return false
		}
		start := at + i
		at = start + len("rewrite")
		isCond := bytes.HasPrefix(text[at:], []byte("cond"))
		if !isCond && (!crawler || !bytes.HasPrefix(text[at:], []byte("rule"))) {
			continue
		}
		before := bytes.TrimRight(text[:start], rewriteBlank)
		before = bytes.TrimSuffix(before, []byte("\ufeff"))
		first := len(before) == 0 || before[len(before)-1] == '\n'
		if !first && (!program || !bytes.HasSuffix(before, []byte(`\n`)) && !bytes.ContainsAny(before[len(before)-1:], `"'`)) {
			continue
		}
		body := at + len("cond")
		if body >= line.end {
			line.read(text, body, program)
		}
		if isCond {
			crawler = crawler || line.namesCrawler(text, body)
			continue
		}
		switch line.rule(text, body, program) {
		case ruleRedirects:
			return true
		case ruleEnds:
			// The line before may be a comment that runs over this one.
			crawler = bytes.HasSuffix(before, []byte("\\\n")) || bytes.HasSuffix(before, []byte("\\\r\n"))
		}
	}
}

type rewriteVerdict int

const (
	rulePasses rewriteVerdict = iota
	ruleEnds
	ruleRedirects
)

// rewriteLine holds what the directives on one line share, so a line with many
// of them is read once.
type rewriteLine struct {
	start    int
	end      int
	stop     int // where the line ends if a written \n is only text
	agent    int // next HTTP_USER_AGENT, or end
	crawler  int // last crawler name, or -1
	redirect int // last redirect flag, or -1
}

func (l *rewriteLine) read(text []byte, from int, program bool) {
	l.start, l.end = from, from
	for l.end < len(text) && text[l.end] != '\n' {
		if text[l.end] == '\\' {
			if n := continuation(text[l.end:]); n > 0 {
				l.end += n
				continue
			}
			if program && bytes.HasPrefix(text[l.end:], []byte(`\n`)) {
				break
			}
			l.end++
		}
		l.end++
	}
	l.end = min(l.end, len(text))
	if l.stop < l.end {
		l.stop = l.end
		for program && l.stop < len(text) && text[l.stop] != '\n' {
			l.stop += max(1, continuation(text[l.stop:]))
		}
	}
	l.agent, l.crawler, l.redirect = -1, -1, -1
	for _, m := range rewriteCrawler.FindAllIndex(text[from:l.end], -1) {
		l.crawler = from + m[0]
	}
	// Two flags share the comma between them. The line end closes the last one.
	for next := from; ; {
		m := rewriteRedirect.FindIndex(text[next:min(l.end+1, len(text))])
		if m == nil {
			break
		}
		l.redirect = next + m[0]
		next = l.redirect + 1
	}
}

func (l *rewriteLine) namesCrawler(text []byte, from int) bool {
	const agent = "http_user_agent"
	if l.agent < from {
		l.agent = l.end
		if i := bytes.Index(text[from:l.end], []byte(agent)); i >= 0 {
			l.agent = from + i
		}
	}
	return l.crawler >= l.agent+len(agent)
}

// rule judges a RewriteRule from the end of its name. A written \n can be part
// of its pattern, so only what follows the address ends there.
func (l *rewriteLine) rule(text []byte, from int, program bool) rewriteVerdict {
	rest := text[from:l.stop]
	if len(rest) > 0 && unitWordByte(rest[0]) {
		return rulePasses // another word
	}
	pattern := afterBlank(rest)
	if len(pattern) == len(rest) {
		return ruleEnds
	}
	target := afterBlank(afterArgument(pattern))
	address := bytes.TrimLeft(target, rewriteQuote)
	if host := rewriteHost.FindIndex(address); host != nil {
		at := l.stop - len(address) + host[1]
		line := *l
		if at < line.start || at > line.end {
			line.read(text, at, program)
		}
		if line.redirect >= at || redirectsWhole(text[l.stop-len(target):line.end], program) {
			return ruleRedirects
		}
	}
	if flags, _, ok := rewriteFlags(afterBlank(afterArgument(target))); ok && onlyPasses(flags) {
		return rulePasses
	}
	return ruleEnds
}

// redirectsWhole judges an address without a redirect flag, which still
// redirects. Program text can add flags later. Only the end of the line, or
// flags in the same string, show that it does not.
func redirectsWhole(target []byte, program bool) bool {
	rest := afterArgument(target)
	argument := target[:len(target)-len(rest)]
	rest = afterBlank(rest)
	flags, after, ok := rewriteFlags(rest)
	if program && len(after) > 0 && (!ok || bytes.ContainsAny(argument, `"'`)) {
		return false
	}
	return !ok || keepsRedirect(flags)
}

// continuation returns the length of a backslash and the line end after it.
func continuation(b []byte) int {
	switch {
	case bytes.HasPrefix(b, []byte("\\\n")):
		return 2
	case bytes.HasPrefix(b, []byte("\\\r\n")):
		return 3
	}
	return 0
}

func afterBlank(b []byte) []byte {
	for {
		b = bytes.TrimLeft(b, rewriteBlank)
		n := continuation(b)
		if n == 0 {
			return b
		}
		b = b[n:]
	}
}

// afterArgument splits as Apache does: a quote needs its partner, and a
// backslash keeps a blank or a quote inside the argument.
func afterArgument(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	if quote := b[0]; quote == '"' || quote == '\'' {
		for i := 1; i < len(b); i++ {
			switch b[i] {
			case quote:
				return b[i+1:]
			case '\\':
				i++
			}
		}
		return nil
	}
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case bytes.IndexByte([]byte(rewriteBlank), c) >= 0:
			return b[i:]
		case c == '\\' && continuation(b[i:]) > 0:
			return b[i:]
		case c == '\\' && i+1 < len(b) && (b[i+1] == ' ' || b[i+1] == '\t'):
			i++
		}
	}
	return nil
}

// rewriteFlags returns what the brackets at the start of b hold, and the rest.
func rewriteFlags(b []byte) (flags, after []byte, ok bool) {
	open := bytes.TrimLeft(b, rewriteQuote)
	end := bytes.IndexByte(open, ']')
	if end < 0 || open[0] != '[' {
		return nil, b, false
	}
	return open[1:end], bytes.TrimLeft(open[end+1:], rewriteBlank+rewriteQuote), true
}

// keepsRedirect reports whether no flag refuses or proxies the request.
func keepsRedirect(flags []byte) bool {
	return everyFlag(flags, func(flag []byte) bool {
		return len(flag) == 0 || bytes.IndexByte([]byte("pfg"), flag[0]) < 0 ||
			string(flag) == "pt" || string(flag) == "passthrough"
	})
}

func onlyPasses(flags []byte) bool {
	return everyFlag(flags, rewritePasses.Match)
}

func everyFlag(flags []byte, ok func([]byte) bool) bool {
	if len(flags) > maxRewriteFlags {
		return true
	}
	for flag := range bytes.SplitSeq(flags, []byte(",")) {
		if !ok(bytes.Trim(flag, rewriteBlank+rewriteQuote+"\n")) {
			return false
		}
	}
	return true
}
