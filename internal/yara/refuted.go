package yara

import (
	"bytes"
	"regexp"
)

// MatchRefuted reports whether a rule match on content is disproved. A few
// rules only select candidates, because patterns cannot express the verdict or
// take too long to reach it. Both engines call this, so they give the same
// verdict.
func MatchRefuted(rule string, content []byte) bool {
	switch rule {
	case "phishing_workers_dev_exfil", "phishing_credential_exfil":
		return workersOwnAPI(content)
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
	unitShellArg = "(?: [^;&|<>()$%`\\\\]*)?"
)

var (
	// The rest of a line counts wherever ExecStart= stands on it, as in a script
	// that writes a unit.
	unitStart   = regexp.MustCompile(`ExecStart=.*` + unitEvidence)
	unitSuspect = regexp.MustCompile(unitEvidence)
	unitTmp     = regexp.MustCompile(`(\S*?)/tmp/`)
	// What leads to an application's own tmp directory: a plain path of at least
	// two parts. The system's have fewer, or go through a process.
	unitOwnDir  = regexp.MustCompile(`^(?:[\w-]+=)?["']?(?:/\w[\w@.-]*|%h)(?:/\w[\w@.-]*)+$`)
	unitProcess = regexp.MustCompile(`/(?:proc|dev)/`)
	unitElse    = regexp.MustCompile(unitOther)
	unitCommand = regexp.MustCompile(`^\s*(Exec[A-Z][A-Za-z]*)\s*=(.*)`)
	unitComment = regexp.MustCompile(`^[ \t]*[#;]`)
	// Line ends of systemd 240 and newer, and of older versions.
	unitNewline    = regexp.MustCompile(`(?:\r\n?|\n\r?)\x00?|\x00`)
	unitOldNewline = regexp.MustCompile(`[\n\x00]`)
	// Only commands that prepare or remove files and can start nothing.
	unitPrepares = regexp.MustCompile(`^\s*[-@:+!]*(?:` + unitPrepare + `(?: [^;]*)?|` + unitBin + `(?:ba|da)?sh +-[a-z]*c +["']\s*` +
		unitPrepare + unitShellArg + `(?:(?:;|&&|\|\|)\s*` + unitPrepare + unitShellArg + `)*["']\s*)$`)
)

// suspiciousUnit reports whether a unit command names a temporary directory or
// a network tool. Outside ExecStart, preparing files is no evidence, and neither
// is a tmp directory that belongs to an application. The host's systemd version
// is not known here, so either reading counts.
func suspiciousUnit(content []byte) bool {
	return unitStart.Match(content) ||
		suspiciousDirective(content, unitNewline, true) ||
		suspiciousDirective(content, unitOldNewline, false)
}

// suspiciousDirective reads lines as systemd does: a backslash at the end joins
// the next line, and newer versions skip comment lines before joining.
func suspiciousDirective(content []byte, newline *regexp.Regexp, skipComments bool) bool {
	var line []byte
	// The added line end closes a last line that ends in a backslash.
	text := append(newline.ReplaceAll(content, []byte("\n")), '\n')
	for _, part := range bytes.Split(text, []byte("\n")) {
		if skipComments && unitComment.Match(part) {
			continue
		}
		line = append(line, bytes.TrimPrefix(part, []byte("\ufeff"))...)
		if end := len(line); (end-len(bytes.TrimRight(line, `\`)))%2 == 1 {
			line[end-1] = ' '
			continue
		}
		if m := unitCommand.FindSubmatch(line); m != nil && suspiciousCommand(string(m[1]), m[2]) {
			return true
		}
		line = line[:0]
	}
	return false
}

func suspiciousCommand(directive string, command []byte) bool {
	if directive == "ExecStart" {
		return unitSuspect.Match(command)
	}
	if unitPrepares.Match(command) {
		return false
	}
	for _, m := range unitTmp.FindAllSubmatch(command, -1) {
		if !unitOwnDir.Match(m[1]) || unitProcess.Match(m[1]) {
			return true
		}
	}
	return unitElse.Match(command)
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
// workers.dev: the browser posts every login form itself, and no script near
// the address sends a password.
func workersOwnAPI(content []byte) bool {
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
