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
	case "backdoor_systemd_service_malicious":
		return !unitCommand.Match(content)
	}
	return false
}

// unitCommand is the expression of the real-time rule backdoor_systemd_service.
// \v is named because YARA counts it as \s and Go does not.
var unitCommand = regexp.MustCompile(`ExecStart=.*(?:/tmp/|/dev/shm/|\b(?:curl|wget|ncat|netcat|nc(?:\.(?:traditional|openbsd))?)(?:[\s\v;"'|&<>$)]|$))`)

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
