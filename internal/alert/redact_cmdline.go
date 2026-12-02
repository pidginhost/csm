package alert

import (
	"path"
	"strings"
)

const redactedToken = "[REDACTED]"

// RedactCommandLine masks credential-bearing arguments in a command line
// (or any text quoting one): the MySQL family's attached -pSECRET, KEY=VALUE
// tokens whose key names a password, token, secret or API key (on options
// and on environment assignments alike), separated --password VALUE forms,
// curl-style user:password pairs, HTTP authorization, cookie and token
// headers, bearer tokens, and URL userinfo or query credentials.
// Whitespace is preserved so the rest of the line stays readable.
func RedactCommandLine(s string) string {
	if s == "" {
		return s
	}
	display, tokens := splitTokens(s)
	if len(tokens) == 0 {
		return display
	}

	mysqlAt := -1
	sshpassAt := -1
	curlAt := -1
	for i, tok := range tokens {
		base := strings.ToLower(path.Base(strings.Trim(tok.text, "\"'")))
		if mysqlAt < 0 && mysqlFamily[base] {
			mysqlAt = i
		}
		if sshpassAt < 0 && base == "sshpass" {
			sshpassAt = i
		}
		if curlAt < 0 && base == "curl" {
			curlAt = i
		}
	}

	changed := false
	redactNext := false
	redactNextPair := false
	sshpassPending := false
	headerNext := false
	authNext := false
	for i := range tokens {
		tok := &tokens[i]
		text := tok.text

		switch {
		case redactNext:
			redactNext = false
			tok.text = redactedToken
			changed = changed || tok.text != text
			continue
		case redactNextPair:
			redactNextPair = false
			if r, ok := redactPair(text); ok {
				tok.text = r
				changed = true
				continue
			}
		case authNext:
			authNext = false
			if authSchemes[strings.ToLower(text)] {
				redactNext = true
				continue
			}
			tok.text = redactedToken
			changed = changed || tok.text != text
			continue
		}

		flagged := headerNext
		headerNext = false
		if r, next, ok := redactHeaderArg(text, flagged); ok {
			tok.text = r
			changed = changed || r != text
			redactNext = next == headerValueNext
			authNext = next == headerAuthNext
			continue
		}
		if text == "-H" || headerFlags[strings.ToLower(text)] {
			headerNext = true
			continue
		}
		if text == "Bearer" || text == "BEARER" || (curlAt >= 0 && i > curlAt && text == "-b") {
			redactNext = true
			continue
		}

		if mysqlAt >= 0 && i > mysqlAt && len(text) > 2 && strings.HasPrefix(text, "-p") && text[2] != '-' {
			tok.text = "-p" + redactedToken
			changed = true
			continue
		}
		if sshpassAt >= 0 && i == sshpassAt {
			sshpassPending = true
		}
		if sshpassPending && i > sshpassAt && len(text) > 2 && strings.HasPrefix(text, "-p") && text[2] != '-' {
			sshpassPending = false
			tok.text = "-p" + redactedToken
			changed = true
			continue
		}
		if sshpassPending && i > sshpassAt && text == "-p" {
			sshpassPending = false
			redactNext = true
			continue
		}
		if separatedSecretFlags[strings.ToLower(text)] {
			redactNext = true
			continue
		}
		if eq := strings.IndexByte(text, '='); eq > 0 && eq < len(text)-1 &&
			separatedSecretFlags[strings.ToLower(text[:eq])] && text[eq+1:] != redactedToken {
			tok.text = text[:eq+1] + redactedToken
			changed = true
			continue
		}
		if separatedPairFlags[strings.ToLower(text)] {
			redactNextPair = true
			continue
		}
		hasURL := strings.Contains(text, "://")
		// An assignment can contain a URL as its value. An equals sign
		// inside the URL itself must never make its authority a secret key.
		eq := strings.IndexByte(text, '=')
		if !hasURL || (eq >= 0 && eq < strings.Index(text, "://")) {
			if r, ok := redactAssignments(text); ok {
				tok.text = r
				changed = true
				continue
			}
		}
		if !tok.argv {
			if r, ok := redactBearerWords(text); ok {
				tok.text, text = r, r
				changed = true
			}
		}
		if tok.argv && strings.ContainsAny(text, " \t\n\r\v\f") {
			if r := RedactCommandLine(text); r != text {
				tok.text = r
				changed = true
				continue
			}
		}
		if hasURL {
			if r := redactURLToken(text); r != text {
				tok.text = r
				changed = true
			}
			continue
		}
		if r, ok := redactAssignments(text); ok {
			tok.text = r
			changed = true
		}
	}
	if changed {
		var b strings.Builder
		b.Grow(len(display))
		last := 0
		for _, tok := range tokens {
			b.WriteString(display[last:tok.start])
			b.WriteString(tok.text)
			last = tok.end
		}
		b.WriteString(display[last:])
		display = b.String()
	}
	// Flattening argv changes how quotes group the displayed text. Redact
	// that representation too, after protecting values with known argv
	// boundaries. The display has no NULs, so this cannot recurse again.
	if strings.IndexByte(s, 0) >= 0 {
		return RedactCommandLine(display)
	}
	return display
}

type cmdToken struct {
	start, end int
	text       string
	argv       bool
}

func splitTokens(s string) (string, []cmdToken) {
	if strings.IndexByte(s, 0) >= 0 {
		for strings.HasSuffix(s, "\x00") {
			s = strings.TrimSuffix(s, "\x00")
		}
		display := strings.ReplaceAll(s, "\x00", " ")
		var tokens []cmdToken
		start := 0
		for start <= len(s) {
			end := strings.IndexByte(s[start:], 0)
			if end < 0 {
				end = len(s)
			} else {
				end += start
			}
			if end > start {
				tokens = append(tokens, cmdToken{start: start, end: end, text: display[start:end], argv: true})
			}
			if end == len(s) {
				break
			}
			start = end + 1
		}
		return display, tokens
	}

	var tokens []cmdToken
	start := -1
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			if start < 0 {
				start = i
			}
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			if start < 0 {
				start = i
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' {
			if start >= 0 {
				tokens = append(tokens, cmdToken{start: start, end: i, text: s[start:i]})
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		tokens = append(tokens, cmdToken{start: start, end: len(s), text: s[start:]})
	}
	return s, tokens
}

var mysqlFamily = map[string]bool{
	"mysql": true, "mysqldump": true, "mysqladmin": true, "mysqlimport": true,
	"mysqlcheck": true, "mysqlshow": true, "mysqlbinlog": true, "mysqlpump": true,
	"mysqlslap": true, "mariadb": true, "mariadb-dump": true, "mariadb-admin": true,
	"mariadb-import": true, "mariadb-check": true, "mariadb-show": true,
	"mariadb-binlog": true, "mydumper": true, "myloader": true,
}

// separatedSecretFlags take their secret as the following argument.
var separatedSecretFlags = map[string]bool{
	"--password": true, "--passwd": true, "--pass": true, "--pw": true, "-pw": true,
	"--token": true, "--secret": true, "--api-key": true, "--apikey": true,
	"--access-token": true, "--auth-token": true, "--client-secret": true,
	"--oauth2-bearer": true, "--cookie": true,
}

// headerFlags take an HTTP header as the next argument or after '='. -H is
// matched case-sensitively: lowercase -h is a host or help flag elsewhere.
var headerFlags = map[string]bool{"--header": true, "--proxy-header": true}

// authSchemes stay readable in an Authorization value; the credential after
// them is masked. Basic and Token are ordinary words outside an auth header.
var authSchemes = map[string]bool{
	"bearer": true, "basic": true, "token": true, "digest": true, "negotiate": true,
}

type headerPending int

const (
	headerDone      headerPending = iota
	headerValueNext               // the header's value is the next token
	headerAuthNext                // an auth scheme or the credential is next
)

// redactHeaderArg masks the value of a credential-bearing HTTP header held
// in one token: the token after a header flag (flagged), a header attached
// to -H or --header=, or a free-standing Authorization or Cookie label. ok
// reports that the token is such a header; next says whether its value
// continues in the following token.
func redactHeaderArg(text string, flagged bool) (r string, next headerPending, ok bool) {
	prefix, header := "", text
	if !flagged {
		if strings.HasPrefix(text, "-H") && len(text) > 2 {
			prefix, header, flagged = "-H", text[2:], true
		} else if eq := strings.IndexByte(text, '='); eq > 0 && headerFlags[strings.ToLower(text[:eq])] {
			prefix, header, flagged = text[:eq+1], text[eq+1:], true
		}
	}
	r, next, ok = redactHeader(header, flagged)
	return prefix + r, next, ok
}

// redactHeader handles one "Name: value" header, optionally opened by a
// quote. Authorization, Proxy-Authorization and Cookie count anywhere; a
// secret-named header (PRIVATE-TOKEN, X-Api-Key) only after a header flag.
func redactHeader(h string, flagged bool) (string, headerPending, bool) {
	body := h
	if body != "" && (body[0] == '\'' || body[0] == '"') {
		body = body[1:]
	}
	colon := strings.IndexByte(body, ':')
	if colon <= 0 || !isHeaderName(body[:colon]) {
		return h, headerDone, false
	}
	name := strings.ToLower(body[:colon])
	auth := name == "authorization" || name == "proxy-authorization"
	if !auth && name != "cookie" && (!flagged || !sensitiveKey(name)) {
		return h, headerDone, false
	}
	start := skipQuotes(h, len(h)-len(body)+skipBlanks(body, colon+1))
	if start == len(h) {
		if auth {
			return h, headerAuthNext, true
		}
		return h, headerValueNext, true
	}
	if auth {
		word := start
		for word < len(h) && !isBlank(h[word]) && !isQuoteOrEscape(h[word]) {
			word++
		}
		if authSchemes[strings.ToLower(h[start:word])] {
			start = skipQuotes(h, skipBlanks(h, word))
			if start == len(h) {
				return h, headerValueNext, true
			}
		}
	}
	return maskSpan(h, start, isQuoteOrEscape), headerDone, true
}

// redactBearerWords masks the word after a Bearer scheme inside one quoted
// token, such as the value of a header with an ordinary name.
func redactBearerWords(text string) (string, bool) {
	out := text
	for _, scheme := range []string{"Bearer", "BEARER"} {
		for from := 0; ; {
			at := strings.Index(out[from:], scheme)
			if at < 0 {
				break
			}
			at += from
			from = at + len(scheme)
			if at > 0 && isAlnum(out[at-1]) {
				continue
			}
			start := skipBlanks(out, from)
			if start == from {
				continue
			}
			start = skipQuotes(out, start)
			out = maskSpan(out, start, func(c byte) bool { return isBlank(c) || isQuoteOrEscape(c) })
		}
	}
	return out, out != text
}

// maskSpan replaces s[start:] up to the first byte stop accepts. Quotes and
// escapes are never masked, so the token keeps its shape and a second pass
// finds the same span already redacted.
func maskSpan(s string, start int, stop func(byte) bool) string {
	end := start
	for end < len(s) && !stop(s[end]) {
		end++
	}
	if end == start || s[start:end] == redactedToken {
		return s
	}
	return s[:start] + redactedToken + s[end:]
}

func isHeaderName(name string) bool {
	for i := 0; i < len(name); i++ {
		if !isAlnum(name[i]) && name[i] != '-' && name[i] != '_' {
			return false
		}
	}
	return name != ""
}

func skipBlanks(s string, i int) int {
	for i < len(s) && isBlank(s[i]) {
		i++
	}
	return i
}

// skipQuotes steps over the quotes that open a value, so the value itself is
// masked and the quotes stay balanced.
func skipQuotes(s string, i int) int {
	for i < len(s) && (s[i] == '\'' || s[i] == '"') {
		i++
	}
	return i
}

func isBlank(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

func isQuoteOrEscape(c byte) bool { return c == '\'' || c == '"' || c == '\\' }

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// separatedPairFlags take a user:password (or user%password) pair next.
var separatedPairFlags = map[string]bool{
	"-u": true, "--user": true, "-U": true, "--username": true, "--credentials": true,
}

// redactAssignments applies the KEY=VALUE rules to a token, treating a
// form-encoded token (a=1&b=2) segment by segment so the other fields
// survive. An empty value is left alone.
func redactAssignments(text string) (string, bool) {
	segments := strings.Split(text, "&")
	changed := false
	for i, seg := range segments {
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 || eq == len(seg)-1 {
			continue
		}
		key := strings.TrimLeft(seg[:eq], "-")
		value := seg[eq+1:]
		if value == redactedToken {
			continue
		}
		if sensitiveKey(key) {
			segments[i] = seg[:eq+1] + redactedToken
			changed = true
			continue
		}
		if pairKey(key) {
			if r, ok := redactPair(value); ok {
				segments[i] = seg[:eq+1] + r
				changed = true
			}
		}
	}
	if !changed {
		return text, false
	}
	return strings.Join(segments, "&"), true
}

func pairKey(key string) bool {
	switch strings.ToLower(key) {
	case "u", "user", "username", "credentials", "creds", "userpwd", "auth":
		return true
	}
	return false
}

// redactPair masks the password half of user:password or user%password.
func redactPair(v string) (string, bool) {
	sep := strings.IndexAny(v, ":%")
	if sep <= 0 || sep == len(v)-1 {
		return v, false
	}
	return v[:sep+1] + redactedToken, true
}

// sensitiveKey reports whether an option or variable name denotes a secret.
func sensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	parts := strings.FieldsFunc(lower, func(r rune) bool { return r == '_' || r == '-' || r == '.' })
	hasKey := false
	hasKeyQualifier := false
	for i, p := range parts {
		switch {
		case p == "password", strings.HasSuffix(p, "password"),
			p == "passwd", strings.HasSuffix(p, "passwd"),
			p == "pass" && i == len(parts)-1, p == "pwd", strings.HasSuffix(p, "pwd"),
			p == "secret", strings.HasSuffix(p, "secret"),
			p == "token", strings.HasSuffix(p, "token"),
			p == "apikey", p == "credential", p == "credentials":
			return true
		case p == "key":
			hasKey = true
		case p == "api", p == "access", p == "private", p == "auth", p == "license", p == "signing":
			hasKeyQualifier = true
		}
	}
	return hasKey && hasKeyQualifier
}

// redactURLToken masks the password in userinfo and the values of sensitive
// query parameters inside a URL token.
func redactURLToken(tok string) string {
	schemeEnd := strings.Index(tok, "://")
	if schemeEnd < 0 {
		return tok
	}
	rest := tok[schemeEnd+3:]
	authorityEnd := strings.IndexAny(rest, "/?#")
	if authorityEnd < 0 {
		authorityEnd = len(rest)
	}
	authority := rest[:authorityEnd]
	tail := rest[authorityEnd:]
	if at := strings.LastIndexByte(authority, '@'); at > 0 {
		userinfo := authority[:at]
		if colon := strings.IndexByte(userinfo, ':'); colon >= 0 && colon < len(userinfo)-1 {
			authority = userinfo[:colon+1] + redactedToken + authority[at:]
		}
	}
	if q := strings.IndexByte(tail, '?'); q >= 0 {
		query := tail[q+1:]
		fragment := ""
		if h := strings.IndexByte(query, '#'); h >= 0 {
			fragment = query[h:]
			query = query[:h]
		}
		params := strings.Split(query, "&")
		for i, p := range params {
			eq := strings.IndexByte(p, '=')
			if eq <= 0 || eq == len(p)-1 {
				continue
			}
			if sensitiveKey(p[:eq]) {
				params[i] = p[:eq+1] + redactedToken
			}
		}
		tail = tail[:q+1] + strings.Join(params, "&") + fragment
	}
	return tok[:schemeEnd+3] + authority + tail
}
