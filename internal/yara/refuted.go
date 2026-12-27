package yara

import (
	"bytes"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// MatchRefuted reports whether a rule match on content is disproved. A few
// rules only select candidates, because patterns cannot express the verdict or
// take too long to reach it. Both engines call this, so they give the same
// verdict.
func MatchRefuted(rule string, content []byte) bool {
	switch rule {
	case "phishing_workers_dev_exfil", "phishing_credential_exfil":
		// Scripts and YARA count \v as white space, Go patterns and addresses do
		// not. Both readings must be harmless.
		return workersOwnAPI(content) && (bytes.IndexByte(content, '\v') < 0 ||
			workersOwnAPI(bytes.ReplaceAll(content, []byte{'\v'}, []byte{' '})))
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
	unitLocalURL  = `(?:https?://)?(?:127(?:\.\d{1,3}){3}|localhost|\[::1\])(?::\d+)?(?:[/?][\w./?&=-]*)?`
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
	unitTmp     = regexp.MustCompile(`(\S*?)/tmp/`)
	// What leads to an application's own tmp directory: a plain path of at least
	// two parts. The system's have fewer, or go through a process.
	unitOwnDir  = regexp.MustCompile(`^(?:[\w-]+=)?["']?(?:/\w[\w@.-]*|%h)(?:/\w[\w@.-]*)+$`)
	unitProcess = regexp.MustCompile(`/(?:proc|dev)/`)
	unitElse    = regexp.MustCompile(unitOther)
	unitComment = regexp.MustCompile(`^[ \t]*[#;]`)
	unitEscape  = regexp.MustCompile(`\\+(?:x[0-9A-Fa-f]{2}|[0-7]{3}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|[abfnrstv])?`)
	unitNewline = regexp.MustCompile(`(?:\r\n?|\n\r?)\x00?|\x00`)
	// Only commands that prepare or remove files and can start nothing.
	unitPrepares = regexp.MustCompile(`^\s*[-@:+!]*(?:` + unitPrepare + `(?: [^;\x00]*)?|` + unitBin + `(?:ba|da)?sh +-[a-z]*c +["']\s*` +
		unitPrepare + unitShellArg + `(?:(?:;|&&|\|\|)\s*` + unitPrepare + unitShellArg + `)*["']\s*)$`)
	// A health check or a reload request that stays on this machine.
	unitLocalCall = regexp.MustCompile(`^\s*[-@:+!]*` + unitBin + `(?:curl(?:` + unitCurlArg + `)+|wget(?:` + unitWgetArg + `)*[ \t]+` + unitWgetNoFile + `(?:` + unitWgetArg + `)*)\s*$`)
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
	// The added line closes a last line that ends in a backslash.
	for _, part := range append(bytes.Split(content, []byte("\n")), nil) {
		if skipComments && unitComment.Match(part) {
			continue
		}
		line = append(line, bytes.TrimPrefix(part, []byte("\ufeff"))...)
		if end := len(line); (end-len(bytes.TrimRight(line, `\`)))%2 == 1 {
			line[end-1] = ' '
			continue
		}
		// Anywhere on the line, as in a script that writes a unit.
		if start := unitStart.FindIndex(line); start != nil && (unitSuspect.Match(line[start[1]:]) || unitSuspect.Match(unquoted(line[start[1]:]))) {
			return true
		}
		name, command, _ := bytes.Cut(line, []byte("="))
		name = bytes.Trim(name, " \t\r\x00")
		if bytes.HasPrefix(name, []byte("Exec")) && string(name) != "ExecStart" && suspiciousCommand(command) {
			return true
		}
		line = line[:0]
	}
	return false
}

// suspiciousCommand judges a command outside ExecStart.
func suspiciousCommand(command []byte) bool {
	if unitPrepares.Match(command) || unitLocalCall.Match(command) {
		return false
	}
	return suspiciousWords(command) || suspiciousWords(unquoted(command))
}

func suspiciousWords(command []byte) bool {
	for _, m := range unitTmp.FindAllSubmatch(command, -1) {
		if !unitOwnDir.Match(m[1]) || unitProcess.Match(m[1]) {
			return true
		}
	}
	return unitElse.Match(command)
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

const (
	workersURL      = "(?:https?:)?//[^\"'`<>\\s]{1,200}\\.workers\\.dev"
	workersFormAttr = `(?:\s+(?:[a-np-z]|o[a-mo-z])[\w:-]*(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?)`
	workersFormURL  = `(?:(?:https?:)?//[^\s"'<>]+|[^\s"'<>#:]+)`
)

var (
	workersAddress = regexp.MustCompile(`(?i)\.workers\.dev`)
	// The opening tag of a form that the browser submits: it has an address or
	// posts to its own page, and no script handler.
	workersFormTag = regexp.MustCompile(`(?i)<form` + workersFormAttr + `*?\s+(?:action\s*=\s*(?:"\s*` + workersFormURL + `\s*"|'\s*` + workersFormURL + `\s*'|` + workersFormURL + `)|method\s*=\s*["']?post["']?)` + workersFormAttr + `*\s*/?>`)
	workersFormEnd = regexp.MustCompile(`(?i)</form`)
	workersField   = regexp.MustCompile(`(?i)(?:^|[^\[\w-])type\s*=\s*["']?password\b|<(?:input|textarea)\b[^>]{0,500}\s(?:name|id|autocomplete)\s*=\s*["']?(?:(?:current-)?password|passwd|pwd|pass)\b`)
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
		`|\.action\s*=\s*[A-Za-z_$]` + "|[\"'`]action[\"'`]\\s*,\\s*[A-Za-z_$]" +
		"|\\baction[\"'`]?\\s*[=,:]\\s*[\"'`]?\\s*" + workersURL +
		"|\\blocation(?:\\.href)?(?:\\.(?:replace|assign)\\s*\\(|\\s*=)\\s*[\"'`]" + workersURL + "[^;\\n]{0,320}(?:mail|pass|pwd|user|login|\\.value|\\bval\\s*\\()")
)

// workersOwnAPI reports whether a page with a login only calls its own API on
// workers.dev: the browser posts every login form itself, no script reads what
// the visitor types, and none near the address sends a password.
func workersOwnAPI(content []byte) bool {
	// The rules match a page that reads any field, not only one with a login.
	if !workersLogin.Match(content) && !workersRedirect.Match(content) {
		return true
	}
	if workersLogin.Match(content) && workersReads.Match(content) {
		return false
	}
	rest := content
	for len(rest) > 0 {
		form := workersFormTag.FindIndex(rest)
		if form == nil {
			break
		}
		tag := bytes.ToLower(rest[form[0]:form[1]])
		if workersField.Match(rest[:form[0]]) || bytes.Contains(tag, []byte("javascript:")) {
			return false
		}
		end := workersFormEnd.FindIndex(rest[form[1]:])
		if end == nil {
			rest = nil
			break
		}
		rest = rest[form[1]+end[1]:]
	}
	return !workersField.Match(rest) && !near(content, workersAddress, workersPassword, 2000)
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
