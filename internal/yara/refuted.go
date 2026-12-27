package yara

import (
	"bytes"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// MatchRefuted reports whether a rule match on content is disproved. A few
// rules only select candidates, because patterns cannot express the verdict or
// take too long to reach it. Both engines call this, so they give the same
// verdict.
func MatchRefuted(rule string, content []byte) bool {
	switch rule {
	case "phishing_workers_dev_exfil", "phishing_credential_exfil":
		// Scripts and YARA count \v as white space, Go patterns and addresses do
		// not. Pages do not need one, so a page that has one is never cleared.
		return bytes.IndexByte(content, '\v') < 0 && workersOwnAPI(content)
	case "backdoor_systemd_service", "backdoor_systemd_service_malicious":
		return !suspiciousUnit(content)
	}
	return false
}

const (
	// \v is named because YARA counts it as \s and Go does not.
	unitEvidence = "(?:/tmp/|" + unitOther + ")"
	unitOther    = "(?:/shm/|%[TV]/|\\b(?:curl|wget|ncat|netcat|nc(?:\\.(?:traditional|openbsd))?)(?:[\\s\\v;\"'`|&<>$)\\\\]|$))"
	unitBin      = `(?:(?:/usr)?/s?bin/)?`
	unitPrepare  = `(?:` + unitBin + `flock +-n +[\w./][\w./-]* +)?` + unitBin + `(?:mkdir|rmdir|rm|touch|chown|chgrp|chmod|test|\[|true|install +-d)`
	// % is out because an instance name can hold shell code.
	unitShellArg = "(?: [^;&|<>()$%`\\\\\\x00]*)?"
	// Addresses on this machine, and options that neither reach another one nor
	// name a file. Quotes must pair, or the words are not the ones matched here.
	unitOctet     = `(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])`
	unitLocalURL  = `(?:https?://)?(?:127(?:\.` + unitOctet + `){3}|localhost|\[::1\])(?::\d+)?(?:[/?][\w./?&=-]*)?`
	unitLocalArg  = `[ \t]+(?:` + unitLocalURL + `|"` + unitLocalURL + `"|'` + unitLocalURL + `'|`
	unitHeaderArg = `[ \t]+(?:"[\w:./ -]*"|'[\w:./ -]*')`
	unitCurlArg   = unitLocalArg + `-[46fikIsSv]*(?:[46fikIsSv]|o[ \t]*/dev/null|m[ \t]*[\d.]+|X[ \t]*[A-Z]+|H` + unitHeaderArg + `)` +
		`|--(?:silent|show-error|fail|insecure|head|verbose|retry-connrefused|retry-all-errors|output[ \t]+/dev/null|request[ \t]+[A-Z]+|header` + unitHeaderArg +
		`|(?:max-time|connect-timeout|retry|retry-delay|retry-max-time)[ \t]+[\d.]+))`
	// wget writes a file unless told not to.
	unitWgetNoFile = `(?:--spider|-q?O[ \t]*(?:-|/dev/null)|--output-document=(?:-|/dev/null))`
	unitWgetArg    = unitLocalArg + unitWgetNoFile + `|-(?:q|nv|S|[tT][ \t]*\d+)|--(?:quiet|no-verbose|no-check-certificate|retry-connrefused|(?:tries|timeout|waitretry)=\d+))`
)

var (
	unitStart   = regexp.MustCompile(`ExecStart\s*=`)
	unitSuspect = regexp.MustCompile(unitEvidence)
	unitElse    = regexp.MustCompile(unitOther)
	unitComment = regexp.MustCompile(`^[ \t]*[#;]`)
	unitEscape  = regexp.MustCompile(`\\+(?:x[0-9A-Fa-f]{2}|[0-7]{3}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|[abfnrstv])?`)
	unitNewline = regexp.MustCompile(`(?:\r\n?|\n\r?)\x00?|\x00`)
	// Only commands that prepare or remove files and can start nothing.
	unitPrepares = regexp.MustCompile(`^\s*[-@:+!]*(?:` + unitPrepare + `(?: [^;\x00]*)?|` + unitBin + `(?:ba|da)?sh +-[a-z]*c +["']\s*` +
		unitPrepare + unitShellArg + `(?:(?:;|&&|\|\|)\s*` + unitPrepare + unitShellArg + `)*["']\s*)$`)
	// A health check or a reload request that stays on this machine.
	unitLocalCall = regexp.MustCompile(`^\s*[-:+!]*` + unitBin + `(?:curl(?:` + unitCurlArg + `)+|wget(?:` + unitWgetArg + `)*[ \t]+` + unitWgetNoFile + `(?:` + unitWgetArg + `)*)\s*$`)
)

// suspiciousUnit reports whether a unit command names a temporary directory or
// a network tool. Outside ExecStart, preparing files, one plain curl or wget
// call to this machine and a tmp directory that belongs to an application are
// no evidence. The host's systemd version is not known here, so either reading
// counts.
func suspiciousUnit(content []byte) bool {
	newer := content
	if bytes.ContainsAny(content, "\r\x00") {
		newer = unitNewline.ReplaceAll(content, []byte("\n"))
	}
	// Only these characters are read differently.
	return suspiciousLines(newer, true) || bytes.ContainsAny(content, "\r\x00#;") && suspiciousLines(content, false)
}

// suspiciousLines reads lines as systemd does: a backslash at the end joins the
// next line. Since version 240 comment lines are skipped before that, and more
// characters end a line.
func suspiciousLines(content []byte, skipComments bool) bool {
	var line []byte
	for part := range bytes.SplitSeq(content, []byte("\n")) {
		if skipComments && unitComment.Match(part) {
			continue
		}
		line = append(line, bytes.TrimPrefix(part, []byte("\ufeff"))...)
		if end := len(line); (end-len(bytes.TrimRight(line, `\`)))%2 == 1 {
			line[end-1] = ' '
			continue
		}
		if suspiciousLine(line) {
			return true
		}
		line = line[:0]
	}
	// A continuation may have reached the end of the file.
	return len(line) != 0 && suspiciousLine(line)
}

func suspiciousLine(line []byte) bool {
	// Anywhere on the line, as in a script that writes a unit.
	if start := unitStart.FindIndex(line); start != nil {
		command := line[start[1]:]
		if unitSuspect.Match(command) || unitSuspect.Match(unquoted(command)) {
			return true
		}
	}
	// YARA also scans unrelated configuration files with Exec keys.
	name, command, _ := bytes.Cut(line, []byte("="))
	switch string(bytes.Trim(name, " \t\r\x00")) {
	case "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "ExecCondition", "ExecSearchPath":
		return suspiciousCommand(command)
	}
	return false
}

// suspiciousCommand judges a command outside ExecStart.
func suspiciousCommand(command []byte) bool {
	// Only normalize separators and a fully quoted executable. Removing
	// quotes from arguments could turn a single argument into several.
	plain := bytes.Trim(command, " \t\r\n")
	if bytes.IndexByte(plain, '\t') >= 0 {
		plain = bytes.ReplaceAll(plain, []byte{'\t'}, []byte{' '})
	}
	if len(plain) > 1 && (plain[0] == '"' || plain[0] == '\'') {
		program, args, _ := bytes.Cut(plain, []byte(" "))
		if len(program) > 1 && program[len(program)-1] == program[0] {
			plain = bytes.Join([][]byte{program[1 : len(program)-1], args}, []byte(" "))
		}
	}
	if unitPrepares.Match(plain) || unitLocalCall.Match(plain) {
		return false
	}
	return suspiciousWords(command) || suspiciousWords(unquoted(command))
}

func suspiciousWords(command []byte) bool {
	// Examine each path in place. A long command can contain thousands
	// of temporary names, and the first one can already decide the result.
	for rest := command; ; {
		before, after, found := bytes.Cut(rest, []byte("/tmp/"))
		if !found {
			break
		}
		dir := before[bytes.LastIndexAny(before, " \t\r\n\f")+1:]
		if !unitOwnDir(dir) {
			return true
		}
		rest = after
	}
	return unitElse.Match(command)
}

// A plain application path has at least two components. Check it in
// place so repeated names do not allocate a match object per argument.
func unitOwnDir(dir []byte) bool {
	if key, value, ok := bytes.Cut(dir, []byte("=")); ok {
		if len(key) == 0 {
			return false
		}
		for _, c := range key {
			if !unitWordByte(c) && c != '-' {
				return false
			}
		}
		dir = value
	}
	if len(dir) > 0 && (dir[0] == '"' || dir[0] == '\'') {
		dir = dir[1:]
	}
	if bytes.Contains(dir, []byte("/proc/")) || bytes.Contains(dir, []byte("/dev/")) {
		return false
	}
	if rest, ok := bytes.CutPrefix(dir, []byte("%h/")); ok {
		dir = rest
	} else if len(dir) > 0 && dir[0] == '/' && bytes.IndexByte(dir[1:], '/') >= 0 {
		dir = dir[1:]
	} else {
		return false
	}
	for part := range bytes.SplitSeq(dir, []byte("/")) {
		if len(part) == 0 || !unitWordByte(part[0]) {
			return false
		}
		for _, c := range part[1:] {
			if !unitWordByte(c) && c != '-' && c != '.' && c != '@' {
				return false
			}
		}
	}
	return true
}

func unitWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// unquoted is the command with its escapes decoded and without the quotes and
// backslashes that can split a word.
func unquoted(command []byte) []byte {
	decoded := unitEscape.ReplaceAllFunc(command, func(escape []byte) []byte {
		code := bytes.TrimLeft(escape, `\`)
		// An even number of backslashes leaves a letter as it is.
		if len(code) == 0 || len(code) == 1 && len(escape)%2 == 1 {
			return code
		}
		// What Go cannot decode is a space.
		char, _, _, err := strconv.UnquoteChar(`\`+string(code), 0)
		if err != nil {
			char = ' '
		}
		return utf8.AppendRune(nil, char)
	})
	return bytes.Map(func(char rune) rune {
		if char == '"' || char == '\'' || char == '\\' {
			return -1
		}
		return char
	}, decoded)
}

const workersURL = "(?:https?:)?//[^\"'`<>\\s]{1,200}\\.workers\\.dev"

const fixedText = `(?:"[^"\\]*"|'[^'\\]*')`

var (
	workersAddress = regexp.MustCompile(`(?i)\.workers\.dev`)
	// A call that has the whole address as its text. Its reply can name an address
	// too, but so can the reply of any other host.
	workersCall  = regexp.MustCompile("(?i)" + `(?:(?:\b(?:fetch|axios)|\.\s*(?:get|post|ajax|getJSON))\s*\(|\.\s*open\s*\(\s*["'](?:get|post)["']\s*,)\s*(?:"https?://[^"<>\s]*\.workers\.dev[^"<>\s]*"|'https?://[^'<>\s]*\.workers\.dev[^'<>\s]*')\s*[,)]`)
	workersField = regexp.MustCompile(`(?i)(?:^|[^\[\w-])(?:type|name|id|autocomplete)\s*=\s*["']?(?:e-?mail|(?:current-)?password|passwd|pwd|pass)\b`)
	// A script can write where a form goes in many ways, so each time it names
	// the action it has to be a fixed value of its own or a comparison.
	scriptAction = regexp.MustCompile(`(?i)(?:^|[^\w-])(?:form)?action\b`)
	fixedAction  = regexp.MustCompile(`(?i)(?:^|[^\w-])(?:form)?action\s*[!=]==?` +
		`|[{,]\s*["']?(?:form)?action["']?\s*:\s*` + fixedText + `\s*[,}]` +
		`|\(\s*["'](?:form)?action["']\s*,\s*` + fixedText + `\s*\)`)
	// The login field and the redirect of the rules.
	workersLogin    = regexp.MustCompile("(?i)" + `(?:^|[^\[\w-])(?:type|name|id|autocomplete)\s*=\s*["']?(?:(?:current-)?password|passwd|pwd|pass)\b`)
	workersRedirect = regexp.MustCompile("(?i)" + `\blocation(?:\.href)?(?:\.(?:replace|assign)\s*\(|\s*=)\s*["'` + "`" + `](?:https?:)?//[^"'` + "`" + `<>\s]{1,200}\.workers\.dev[^"'` + "`" + `<>\s]{0,200}(?:["'` + "`" + `]\s*(?:\+|\.\s*concat)|\$\{)[^;\n]{0,120}(?:mail|pass|pwd|user|login|\.value|\bval\s*\()`)
	// What a script does to learn what the visitor typed. Where the text goes
	// from there cannot be followed.
	workersReads = regexp.MustCompile("(?i)" + `\.\s*(?:value|elements)\b|\[\s*["'` + "`" + `]value["'` + "`" + `]|\bFormData\b|\.serialize(?:Array)?\s*\(|\bval\s*\(|\bon(?:submit|input|change|paste|key(?:down|up|press))\s*=|\baddEventListener\s*\(\s*["'` + "`" + `](?:submit|input|change|paste|key)|\.\s*on\s*\(\s*["'` + "`" + `](?:submit|input|change|paste|key)|\{[^{}]{0,80}\bvalue\b[^{}]{0,80}\}\s*[=)]`)
	// A request that carries the password, the whole form or one field value,
	// or a form that a script points at the address.
	workersPassword = regexp.MustCompile("(?i)" +
		`(?:pass(?:word|wd|phrase|code)?|pwd)[\w\s\])"'-]{0,40}\.\s*(?:value\b|val\s*\()` +
		`|[{,(]\s*["']?(?:pass(?:word|wd|phrase|code)?|pwd|pw)["']?\s*[:,})]` +
		"|[?&](?:p|ps|pw|pwd|pass(?:word|wd|phrase|code)?)=[\"'`]?\\s*(?:\\+|\\$\\{|,|\\.\\s*concat)" +
		`|\bnew\s+FormData\b|\.serialize(?:Array)?\s*\(` +
		`|\b(?:body|data)["']?\s*:\s*[^,;{}\n]{1,80}\.(?:value\b|val\s*\()` +
		`|\bsend(?:Beacon)?\s*\([^;{}\n]{0,200}\.(?:value\b|val\s*\()` +
		"|\\baction[\"'`]?\\s*[=,:]\\s*[\"'`]?\\s*" + workersURL +
		"|\\blocation(?:\\.href)?(?:\\.(?:replace|assign)\\s*\\(|\\s*=)\\s*[\"'`]" + workersURL + "[^;\\n]{0,320}(?:mail|pass|pwd|user|login|\\.value|\\bval\\s*\\()")
)

// workersOwnAPI reports whether a page with a login only calls its own API on
// workers.dev: the browser posts every login form itself, no script reads what
// the visitor types, and none near the address sends a password.
func workersOwnAPI(content []byte) bool {
	// A redirect needs an actual login or email field. Its URL can also
	// match the request patterns, so the count alone cannot prove this.
	if workersRedirect.Match(content) && workersField.Match(content) {
		return false
	}
	if !workersLogin.Match(content) {
		return true
	}
	if workersReads.Match(content) || !fixedFormTargets(content) {
		return false
	}
	// An address in a variable, a tag or another text can become where the
	// login goes, in more ways than patterns can list.
	if len(workersCall.FindAllIndex(content, -1)) != len(workersAddress.FindAllIndex(content, -1)) {
		return false
	}
	return browserPostsLogin(content) && !near(content, workersAddress, workersPassword, 2000)
}

// fixedFormTargets reports whether no script changes where a form goes under a
// name that can be read. Only a plain page can tell: server code and scripts
// that write the page can put a script anywhere.
func fixedFormTargets(content []byte) bool {
	content = bytes.TrimPrefix(content, []byte("\ufeff"))
	if !bytes.HasPrefix(bytes.TrimSpace(content), []byte("<")) || bytes.Contains(content, []byte("<?")) || bytes.Contains(content, []byte("<%")) {
		return false
	}
	fixed := func(script string) bool {
		return len(scriptAction.FindAllStringIndex(script, -1)) == len(fixedAction.FindAllStringIndex(script, -1))
	}
	z := html.NewTokenizer(bytes.NewReader(content))
	for inScript := false; ; {
		if z.Next() == html.ErrorToken {
			return z.Err() == io.EOF
		}
		token := z.Token()
		if inScript && token.Type == html.TextToken && !fixed(token.Data) {
			return false
		}
		inScript = token.Data == "script" && (token.Type == html.StartTagToken || token.Type == html.SelfClosingTagToken)
		for _, attr := range token.Attr {
			// Browsers drop these from an address.
			val := strings.ToLower(strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(attr.Val))
			if inScript && strings.Contains(val, "data:") {
				return false
			}
			script := strings.HasPrefix(attr.Key, "on") || attr.Key == "srcdoc" || strings.Contains(val, "script:") || strings.Contains(val, "data:")
			if script && !fixed(attr.Val) {
				return false
			}
		}
	}
}

// A tag in a comment or script cannot own an input. Only clear a page when
// each login is inside a complete form with an unambiguous destination.
func browserPostsLogin(content []byte) bool {
	z := html.NewTokenizer(bytes.NewReader(content))
	var inForm, safe, login bool
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			return z.Err() == io.EOF && login && !inForm
		}
		field := workersLogin.Match(z.Raw())
		switch kind {
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := z.TagName()
			switch string(name) {
			case "base":
				return false // it decides where a relative form address leads
			case "form":
				if inForm || field {
					return false
				}
				inForm = true
				safe = browserForm(z, more)
			case "input", "textarea", "button":
				for more {
					var key, value []byte
					key, value, more = z.TagAttr()
					if string(key) == "formaction" && !browserDestination(value) || field && string(key) == "form" {
						return false
					}
				}
				if field {
					if !inForm || !safe {
						return false
					}
					login = true
				}
			default:
				if field {
					return false
				}
			}
		case html.EndTagToken:
			if name, _ := z.TagName(); string(name) == "form" {
				inForm = false
			}
		default:
			if field {
				return false
			}
		}
	}
}

func browserForm(z *html.Tokenizer, more bool) bool {
	var post, action bool
	for more {
		var key, value []byte
		key, value, more = z.TagAttr()
		if bytes.HasPrefix(key, []byte("on")) {
			return false
		}
		switch string(key) {
		case "method":
			post = bytes.EqualFold(value, []byte("post"))
		case "action":
			if action || !browserDestination(value) {
				return false
			}
			action = true
		}
	}
	return post || action
}

func browserDestination(value []byte) bool {
	dest := strings.ToLower(strings.TrimSpace(string(value)))
	if dest == "" || strings.ContainsAny(dest, "# \t\r\n") || strings.Contains(dest, ".workers.dev") {
		return false
	}
	return !strings.Contains(dest, ":") || strings.HasPrefix(dest, "https://") || strings.HasPrefix(dest, "http://")
}

// near reports whether a match of a starts within distance bytes of one of b.
func near(content []byte, a, b *regexp.Regexp, distance int) bool {
	first, second := a.FindAllIndex(content, -1), b.FindAllIndex(content, -1)
	for i, j := 0, 0; i < len(first) && j < len(second); {
		gap := first[i][0] - second[j][0]
		if gap >= -distance && gap <= distance {
			return true
		}
		if gap < 0 {
			i++
		} else {
			j++
		}
	}
	return false
}
