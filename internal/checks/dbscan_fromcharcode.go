package checks

import (
	"regexp"
	"strconv"
	"strings"
)

const (
	fromCharCodePattern = "String.fromCharCode" // Also the identity in stored findings.
	fromCharCodeToken   = "fromcharcode"

	jsLineComment  = `//[^\r\n\x{2028}\x{2029}]*[\r\n\x{2028}\x{2029}]`
	jsBlockComment = `/\*[^*]*\*+(?:[^*/][^*]*\*+)*/`
	jsTrivia       = `(?:[\s\v\p{Z}\x{feff}]|` + jsLineComment + `|` + jsBlockComment + `)*`

	jsNameSeparator = `[^$\pL\pN\pM\p{Pc}\x{200c}\x{200d}]`
	jsDotMember     = `\.` + jsTrivia + fromCharCodeToken
	jsQuotedMember  = `(?:"fromcharcode"|'fromcharcode'|\x60fromcharcode\x60)`
	jsIndexMember   = `\[` + jsTrivia + jsQuotedMember + jsTrivia + `\]`
	jsBareName      = `(?:^|` + jsNameSeparator + `)` + fromCharCodeToken
	jsNamedCall     = `(?:` + jsDotMember + `|` + jsIndexMember + `|` + jsBareName + `)` + jsTrivia + `\(`
	jsMemberRef     = jsDotMember + `(?:$|` + jsNameSeparator + `)|` + jsIndexMember
)

// The receiver can be an alias. Match calls first, then property references
// whose eventual arguments are unknown. A bare mention in prose is neither.
var fromCharCodeUse = regexp.MustCompile(jsNamedCall + `|` + jsMemberRef)

// fromCharCodeBenign holds the characters WordPress rewrites in post content
// (quotes, ampersands, line breaks), which a site's own inline script may
// spell out to survive the editor.
var fromCharCodeBenign = map[int64]bool{'\n': true, '\r': true, '"': true, '&': true, '\'': true}

// fromCharCodeHidesText reports whether any String.fromCharCode in content
// can produce text other than those characters. Anything it cannot decode
// statically counts as hidden text.
func fromCharCodeHidesText(content string) bool {
	for rest := strings.ToLower(content); strings.Contains(rest, fromCharCodeToken); {
		match := fromCharCodeUse.FindStringIndex(rest)
		if match == nil {
			return false
		}
		// Posts mix markup and scripts. Text resembling a comment in one
		// match must not consume a second reference without checking it.
		use := rest[match[0]:match[1]]
		if !strings.HasSuffix(use, "(") || strings.Count(use, fromCharCodeToken) > 1 {
			return true
		}
		rest = rest[match[1]:]
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return true
		}
		for arg := range strings.SplitSeq(rest[:end], ",") {
			if code, ok := fromCharCodeLiteral(strings.TrimSpace(arg)); !ok || !fromCharCodeBenign[code] {
				return true
			}
		}
		rest = rest[end+1:]
	}
	return false
}

// fromCharCodeLiteral parses a decimal or 0x hex literal, the forms whose
// value JavaScript and Go agree on.
func fromCharCodeLiteral(arg string) (int64, bool) {
	digits, base := arg, 10
	if hex, ok := strings.CutPrefix(arg, "0x"); ok {
		digits, base = hex, 16
	} else if strings.HasPrefix(arg, "0") {
		return 0, false
	}
	if digits == "" || strings.Trim(digits, "0123456789abcdef"[:base]) != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(digits, base, 32)
	return n, err == nil
}
