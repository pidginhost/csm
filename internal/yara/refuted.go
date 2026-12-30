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
	case "phishing_credential_exfil":
		// Every way this rule matches needs a login, or a field and a redirect,
		// so nothing is left to disprove. Only a long s or a Kelvin sign before a
		// field name differs: Go's (?i)\w counts them as letters, YARA does not.
		if !bytes.ContainsAny(content, "\u017f\u212a") {
			return false
		}
		return workersCleared(content)
	case "phishing_workers_dev_exfil":
		return workersCleared(content)
	case "backdoor_systemd_service", "backdoor_systemd_service_malicious":
		return !suspiciousUnit(content)
	case "backdoor_ssh_key_injection":
		return keyRecipeOnly(content)
	case "spam_htaccess_redirect":
		return !crawlerRedirect(content)
	}
	return false
}

var (
	// One variable that the shell reads, added by a plain function call. The call
	// itself is kept, so its name can still be judged.
	keyRecipe = regexp.MustCompile(`([\s;{][A-Za-z_]\w*\()'echo "\$[A-Za-z_]\w*" >> [\w./~-]*authorized_keys'`)
	// Any other append or write, a local command, code that can define the called
	// function, and a key that this file brings along.
	keyAction = regexp.MustCompile(`(?i)>>|://|fwrite|file_put_contents|@openssh\.com|\bssh-(?:rsa|dss|ed25519)\s|\becdsa-sha2-` +
		`|\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|ssh2_exec|eval|assert|(?:include|require)(?:_once)?|base64_decode|hex2bin)\b` +
		`|\bfunction\s+&?\w+\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV)\b`)
)

// keyRecipeOnly reports whether a PHP file only hands the command that adds a key
// to a function from elsewhere, as a deploy recipe does for a new server. Such a
// file runs nothing here and holds no key.
func keyRecipeOnly(content []byte) bool {
	if !bytes.HasPrefix(content, []byte("<?php")) || !keyRecipe.Match(content) {
		return false
	}
	return !keyAction.Match(keyRecipe.ReplaceAll(content, []byte("${1}")))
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

// unitNames reports whether evidence matches. The text of every match holds one
// of these words, and looking for them first is many times faster.
func unitNames(evidence *regexp.Regexp, command []byte) bool {
	for _, word := range []string{"/tmp/", "/shm/", "%T/", "%V/", "curl", "wget", "netcat", "nc"} {
		if bytes.Contains(command, []byte(word)) {
			return evidence.Match(command)
		}
	}
	return false
}

func suspiciousLine(line []byte) bool {
	// Anywhere on the line, as in a script that writes a unit.
	if start := unitStart.FindIndex(line); start != nil {
		command := line[start[1]:]
		if unitNames(unitSuspect, command) || unitNames(unitSuspect, unquoted(command)) {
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
	return unitNames(unitElse, command)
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

var (
	workersField = regexp.MustCompile(`(?i)(?:^|[^\[\w-])(?:type|name|id|autocomplete)\s*=\s*["']?(?:e-?mail|(?:current-)?password|passwd|pwd|pass)\b`)
	// The login field and the redirect of the rules.
	workersLogin    = regexp.MustCompile("(?i)" + `(?:^|[^\[\w-])(?:type|name|id|autocomplete)\s*=\s*["']?(?:(?:current-)?password|passwd|pwd|pass)\b`)
	workersRedirect = regexp.MustCompile("(?i)" + `\blocation(?:\.href)?(?:\.(?:replace|assign)\s*\(|\s*=)\s*["'` + "`" + `](?:https?:)?//[^"'` + "`" + `<>\s]{1,200}\.workers\.dev[^"'` + "`" + `<>\s]{0,200}(?:["'` + "`" + `]\s*(?:\+|\.\s*concat)|\$\{)[^;\n]{0,120}(?:mail|pass|pwd|user|login|\.value|\bval\s*\()`)
)

// workersCleared reports whether a match of the Workers rules is disproved.
// Scripts and YARA count \v as white space, Go patterns and addresses do not.
// Pages do not need one, so a page that has one is never cleared.
func workersCleared(content []byte) bool {
	return bytes.IndexByte(content, '\v') < 0 && workersOwnAPI(content)
}

// workersOwnAPI reports whether a page only calls its own API on workers.dev. A
// page with a login is never cleared: what its scripts do with the password
// cannot be proven from the text.
func workersOwnAPI(content []byte) bool {
	// A redirect needs an actual login or email field. Its URL can also
	// match the request patterns, so the count alone cannot prove this.
	return !workersLogin.Match(content) && (!workersRedirect.Match(content) || !workersField.Match(content))
}
