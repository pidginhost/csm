// Package redact masks credentials in process command lines.
package redact

import (
	"path"
	"strings"
)

// Token replaces every masked credential.
const Token = "[REDACTED]"

// CommandLine masks credential-bearing arguments in a command line
// (or any text quoting one): the MySQL family's attached -pSECRET, KEY=VALUE
// tokens whose key names a password, token, secret or API key (on options
// and on environment assignments alike), separated --password VALUE forms,
// curl-style user:password pairs, HTTP authorization, cookie and token
// headers, bearer tokens, and URL userinfo or query credentials.
// Whitespace is preserved so the rest of the line stays readable.
func CommandLine(s string) string {
	return redactCommandLine(s, 0)
}

func redactCommandLine(s string, depth int) string {
	// Nested shell strings can quote further commands. Omit the innermost
	// text if its nesting exceeds what we can safely inspect.
	if depth > 8 {
		return Token
	}
	if s == "" {
		return s
	}
	display, tokens, _ := splitTokens(s)
	if redactTokens(tokens, depth) {
		var b strings.Builder
		b.Grow(len(display))
		last := 0
		for _, tok := range tokens {
			b.WriteString(display[last:tok.start])
			b.WriteString(tok.text)
			// A masked value may have included the closing quote. Leaving
			// it open would absorb later arguments on the next pass.
			if !tok.argv && tok.text != display[tok.start:tok.end] && strings.ContainsAny(tok.text, "'\"") {
				if _, _, quote := splitTokens(tok.text); quote != 0 {
					b.WriteByte(quote)
				}
			}
			last = tok.end
		}
		b.WriteString(display[last:])
		display = b.String()
	}
	// Flattening argv changes how quotes group the displayed text. Redact
	// that representation too, after protecting values with known argv
	// boundaries. The display has no NULs, so this cannot recurse again.
	if strings.IndexByte(s, 0) >= 0 {
		return redactCommandLine(display, depth+1)
	}
	return display
}

// Args applies the same rules to an argument vector, keeping its boundaries.
func Args(args []string) []string {
	tokens := make([]cmdToken, len(args))
	for i, arg := range args {
		tokens[i] = cmdToken{text: arg, argv: true}
	}
	redactTokens(tokens, 0)
	out := make([]string, len(args))
	for i, tok := range tokens {
		out[i] = tok.text
	}
	return out
}

// redactTokens masks credentials in place and reports whether it changed any.
func redactTokens(tokens []cmdToken, depth int) bool {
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
	pendingHeader := headerDone
	for i := range tokens {
		tok := &tokens[i]
		text := tok.text

		if redactNext {
			// A value can itself introduce another credential. Run the same
			// option logic on a copy so it cannot undo the mask.
			redactNext = false
			value := *tok
			tok.text = Token
			changed = changed || tok.text != text
			tok = &value
		}
		switch {
		case redactNextPair:
			redactNextPair = false
			if r, ok := redactPair(text); ok {
				tok.text = r
				changed = true
				continue
			}
		case pendingHeader != headerDone:
			pending := pendingHeader
			pendingHeader = headerDone
			// A bare header label can precede another option. Let that
			// option protect its value even in the flattened display.
			if credentialFlag(text) {
				break
			}
			if pending == headerAuthNext && authSchemes[strings.ToLower(text)] {
				pendingHeader = headerValueNext
				continue
			}
			tok.text = Token
			changed = changed || tok.text != text
			continue
		}

		flagged := headerNext
		headerNext = false
		if r, next, ok := redactHeaderArg(text, flagged); ok {
			tok.text = r
			changed = changed || r != text
			pendingHeader = next
			continue
		}
		if text == "-H" || headerFlags[strings.ToLower(text)] {
			headerNext = true
			continue
		}
		if text == "Bearer" || text == "BEARER" {
			redactNext = true
			continue
		}

		if curlAt >= 0 && i > curlAt && len(text) > 2 && (strings.HasPrefix(text, "-u") || strings.HasPrefix(text, "-U")) {
			if pair, ok := redactPair(text[2:]); ok {
				tok.text = text[:2] + pair
				changed = true
				continue
			}
		}

		// curl reads a cookie file when -b has no name=value pair.
		if curlAt >= 0 && i > curlAt && strings.HasPrefix(text, "-b") {
			switch {
			case text == "-b" && i+1 < len(tokens) && strings.Contains(tokens[i+1].text, "="):
				redactNext = true
				continue
			case strings.Contains(text[2:], "="):
				tok.text = "-b" + Token
				changed = true
				continue
			}
		}

		if mysqlAt >= 0 && i > mysqlAt && len(text) > 2 && strings.HasPrefix(text, "-p") {
			tok.text = "-p" + Token
			changed = true
			continue
		}
		if sshpassAt >= 0 && i == sshpassAt {
			sshpassPending = true
		}
		if sshpassPending && i > sshpassAt && len(text) > 2 && strings.HasPrefix(text, "-p") {
			sshpassPending = false
			tok.text = "-p" + Token
			changed = true
			continue
		}
		if sshpassPending && i > sshpassAt && text == "-p" {
			sshpassPending = false
			redactNext = true
			continue
		}
		if isSeparatedSecretFlag(text) {
			redactNext = true
			continue
		}
		if eq := strings.IndexByte(text, '='); eq > 0 && eq < len(text)-1 &&
			isSeparatedSecretFlag(text[:eq]) && text[eq+1:] != Token {
			tok.text = text[:eq+1] + Token
			changed = true
			continue
		}
		if separatedPairFlags[strings.ToLower(text)] {
			redactNextPair = true
			continue
		}
		// An environment value can contain spaces, ampersands or a URL.
		// Protect it as a unit. A command string containing an assignment
		// later on must still be inspected for earlier credentials.
		form := curlAt >= 0 && i > curlAt && isFormFlag(tokens[i-1].text)
		if key, value, ok := strings.Cut(text, "="); !form && ok && value != "" &&
			!strings.ContainsAny(key, " \t\n\r\v\f:/?&") && sensitiveKey(key) &&
			(tok.argv || strings.ToUpper(key) == key || strings.Contains(value, "://") || isQuote(value[0])) {
			tok.text = key + "=" + Token
			changed = changed || tok.text != text
			continue
		}
		if !tok.argv && len(text) > 2 && isQuote(text[0]) && text[len(text)-1] == text[0] && i > 0 {
			prev := tokens[i-1].text
			if strings.HasPrefix(prev, "-") && strings.Contains(prev, "c") {
				inner := text[1 : len(text)-1]
				if r := redactCommandLine(inner, depth+1); r != inner {
					text = text[:1] + r + text[len(text)-1:]
					tok.text, changed = text, true
				}
			}
		}
		if !tok.argv {
			if r, ok := redactBearerWords(text); ok {
				tok.text, text = r, r
				changed = true
			}
		}
		if tok.argv && !form && strings.ContainsAny(text, " \t\n\r\v\f") {
			if r := redactCommandLine(text, depth+1); r != text {
				tok.text = r
				changed = true
				continue
			}
		}
		if scheme := strings.Index(text, "://"); scheme >= 0 {
			// A form value may itself be a URL. Protect its authority
			// before inspecting other fields in the same argument.
			assignment := strings.Contains(text[:scheme], "=")
			if r := redactURLToken(text); r != text {
				tok.text, text = r, r
				changed = true
			}
			if !assignment {
				continue
			}
		}
		if r, ok := redactAssignments(text); ok {
			tok.text = r
			changed = true
		}
	}
	return changed
}

type cmdToken struct {
	start, end int
	text       string
	argv       bool
}

func splitTokens(s string) (string, []cmdToken, byte) {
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
		return display, tokens, 0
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
	return s, tokens, quote
}

var mysqlFamily = map[string]bool{
	"mysql": true, "mysqldump": true, "mysqladmin": true, "mysqlimport": true,
	"mysqlcheck": true, "mysqlshow": true, "mysqlbinlog": true, "mysqlpump": true,
	"mysqlslap": true, "mariadb": true, "mariadb-dump": true, "mariadb-admin": true,
	"mariadb-import": true, "mariadb-check": true, "mariadb-show": true,
	"mariadb-binlog": true, "mydumper": true, "myloader": true,
}

const digits = "0123456789"

// Only value-taking flags belong here. --no-password and --ask-pass,
// for example, must leave the following argument visible.
var separatedSecretFlags = map[string]bool{
	"password": true, "passwd": true, "pass": true, "pw": true,
	"token": true, "secret": true, "apikey": true, "accesstoken": true,
	"authtoken": true, "clientsecret": true, "oauth2bearer": true,
	"cookie": true, "passphrase": true, "dbpass": true, "dbpassword": true,
	"ftppassword": true, "httppassword": true, "proxypassword": true,
	"adminpassword": true,
}

func credentialFlag(text string) bool {
	lower := strings.ToLower(text)
	return isSeparatedSecretFlag(text) || separatedPairFlags[lower] || headerFlags[lower] || text == "-H" || text == "-b"
}

var shellQuoting = strings.NewReplacer("'", "", "\"", "", "\\", "")

// Shell quotes, word separators and mailbox numbers do not change the
// sensitivity of an option. Keep the original spelling in the output.
func isSeparatedSecretFlag(flag string) bool {
	name, long := strings.CutPrefix(shellQuoting.Replace(flag), "--")
	if !long {
		return strings.EqualFold(strings.TrimRight(name, digits), "-pw")
	}
	name = strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' {
			return -1
		}
		return r
	}, name)
	return separatedSecretFlags[strings.TrimRight(strings.ToLower(name), digits)]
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
	end := len(h)
	body := h
	var outer string
	if body != "" && isQuote(body[0]) {
		outer = body[:1]
		body = body[1:]
		if strings.HasSuffix(body, outer) {
			body = body[:len(body)-1]
			end--
		}
	}
	label, _, ok := strings.Cut(body, ":")
	if !ok {
		return h, headerDone, false
	}
	name := strings.ToLower(shellQuoting.Replace(label))
	auth := name == "authorization" || name == "proxy-authorization"
	if !auth && name != "cookie" && (!flagged || !isHeaderName(name) || !sensitiveKey(name)) {
		return h, headerDone, false
	}
	start := skipBlanks(h[:end], len(outer)+len(label)+1)
	if start == end {
		if outer != "" {
			return h, headerDone, true
		}
		if auth {
			return h, headerAuthNext, true
		}
		return h, headerValueNext, true
	}
	if auth {
		word := start
		for word < end && !isBlank(h[word]) && h[word] != '\\' {
			word++
		}
		if authSchemes[strings.ToLower(h[start:word])] {
			start = skipBlanks(h[:end], word)
			if start == end {
				if outer != "" {
					return h, headerDone, true
				}
				return h, headerValueNext, true
			}
		}
	}
	// The entire remainder is one header value. Interior quotes and escapes
	// can be part of a cookie or split a credential into shell fragments.
	value := Token
	if end-start >= 2 && isQuote(h[start]) && h[end-1] == h[start] {
		value = h[start:start+1] + value + h[end-1:end]
	}
	return h[:start] + value + outer, headerDone, true
}

// redactBearerWords masks the word after a Bearer scheme inside one quoted
// token, such as the value of a header with an ordinary name.
func redactBearerWords(text string) (string, bool) {
	var out strings.Builder
	last := 0
	for i := 0; i+len("Bearer") < len(text); i++ {
		if (i > 0 && isAlnum(text[i-1])) || (text[i:i+6] != "Bearer" && text[i:i+6] != "BEARER") {
			continue
		}
		start := skipBlanks(text, i+6)
		if start == i+6 {
			continue
		}
		for start < len(text) && isQuote(text[start]) {
			start++
		}
		end := start
		for end < len(text) && !isBlank(text[end]) {
			if text[end] == '\\' && end+1 < len(text) {
				end++
			}
			end++
		}
		for end > start && isQuote(text[end-1]) {
			end--
		}
		if end > start && text[start:end] != Token {
			out.WriteString(text[last:start])
			out.WriteString(Token)
			last = end
		}
		i = end - 1
	}
	if last == 0 {
		return text, false
	}
	out.WriteString(text[last:])
	return out.String(), true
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
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) && isBlank(s[i+1]) {
			i++
		}
		if !isBlank(s[i]) {
			break
		}
		i++
	}
	return i
}

func isBlank(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

func isQuote(c byte) bool { return c == '\'' || c == '"' }

func isFormFlag(flag string) bool {
	switch flag {
	case "-d", "--data", "--data-raw", "--data-binary":
		return true
	}
	return false
}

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
	if !strings.Contains(text, "=") {
		return text, false
	}
	segments := strings.Split(text, "&")
	changed := false
	for i, seg := range segments {
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 || eq == len(seg)-1 {
			continue
		}
		key := strings.TrimLeft(seg[:eq], "-")
		value := seg[eq+1:]
		if value == Token {
			continue
		}
		if sensitiveKey(key) {
			segments[i] = seg[:eq+1] + Token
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
	if sep < 0 || sep == len(v)-1 {
		return v, false
	}
	return v[:sep+1] + Token, true
}

// sensitiveKey reports whether an option or variable name denotes a secret.
func sensitiveKey(key string) bool {
	// A number only tells several secrets of one kind apart (password2, db_pass_1).
	lower := strings.TrimRight(strings.ToLower(key), digits+"_-.")
	parts := strings.FieldsFunc(lower, func(r rune) bool { return r == '_' || r == '-' || r == '.' })
	hasKey := false
	hasKeyQualifier := false
	for i, p := range parts {
		p = strings.TrimRight(p, digits)
		switch {
		case p == "password", strings.HasSuffix(p, "password"),
			p == "passwd", strings.HasSuffix(p, "passwd"),
			i == len(parts)-1 && passSuffix(p), p == "pwd", strings.HasSuffix(p, "pwd"),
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

// passSuffix reports a name such as dbpass or passphrase. Ordinary words
// ending in "pass" are not credentials.
func passSuffix(p string) bool {
	if strings.HasSuffix(p, "passphrase") {
		return true
	}
	if !strings.HasSuffix(p, "pass") {
		return false
	}
	for _, word := range []string{"bypass", "compass", "trespass", "surpass", "overpass", "underpass"} {
		if strings.HasSuffix(p, word) {
			return false
		}
	}
	return true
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
			authority = userinfo[:colon+1] + Token + authority[at:]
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
				params[i] = p[:eq+1] + Token
			}
		}
		tail = tail[:q+1] + strings.Join(params, "&") + fragment
	}
	return tok[:schemeEnd+3] + authority + tail
}
