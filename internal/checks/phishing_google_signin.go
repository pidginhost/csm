package checks

import (
	"net/url"
	"regexp"
	"strings"
)

// Match the start of a URL value, including unquoted HTML attributes.
// Consume the whole value before looking for another URL: a URL in the
// path or query of another origin is not a reference to Google's service.
var brandURLStart = regexp.MustCompile(`(?:^|[[:space:]<>"'\x60])(?:(?i:src|href|action)=)?((?:[a-zA-Z][a-zA-Z0-9+.\-]*:)?//)`)

// PhishingBrandText folds page content for body-pattern matching. In an
// official sign-in URL, mask only the hostname. The path, query and the rest
// of the page can still contain independent evidence.
func PhishingBrandText(raw string) string {
	lower := strings.ToLower(raw)
	if !strings.Contains(lower, "accounts.google.com") {
		return lower
	}

	var body strings.Builder
	copied := 0
	for offset := 0; offset < len(raw); {
		m := brandURLStart.FindStringSubmatchIndex(raw[offset:])
		if m == nil {
			break
		}
		start, host := offset+m[2], offset+m[3]
		delimiters := " \f\t\r\n<>\"'`"
		if start > 0 && strings.ContainsRune("\"'`", rune(raw[start-1])) {
			delimiters = raw[start-1 : start]
		}
		end := len(raw)
		if i := strings.IndexAny(raw[host:], delimiters); i >= 0 {
			end = host + i
		}
		if officialGoogleSignInURL(raw[start:host], raw[host:end]) {
			body.WriteString(raw[copied:host])
			// A non-whitespace replacement preserves unquoted HTML attributes.
			body.WriteByte('_')
			copied = host + len("accounts.google.com")
		}
		offset = end
	}
	if copied == 0 {
		return lower
	}
	body.WriteString(raw[copied:])
	return strings.ToLower(body.String())
}

func officialGoogleSignInURL(prefix, address string) bool {
	if prefix != "//" && !strings.EqualFold(prefix, "https://") {
		return false
	}
	host, path, _ := strings.Cut(address, "/")
	if !strings.EqualFold(host, "accounts.google.com") && !strings.EqualFold(host, "accounts.google.com:443") {
		return false
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	tail, ok := strings.CutPrefix(path, "gsi/")
	if !ok {
		tail, ok = strings.CutPrefix(path, "o/oauth2/")
		if !ok {
			return false
		}
	}
	// A literal slash separates path segments. Decoding the entire path
	// first would turn an escaped slash into an extra directory.
	depth := 0
	for segment := range strings.SplitSeq(tail, "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || strings.ContainsAny(decoded, "\\&\t\r\n") {
			return false
		}
		switch decoded {
		case "..":
			if depth == 0 {
				return false
			}
			depth--
		case ".":
		default:
			depth++
		}
	}
	return true
}

// GooglePhishingTitle applies the scheduled scanner's title evidence to a
// realtime page. Button labels and provider names in scripts are body text.
func GooglePhishingTitle(contentLower string) bool {
	title := extractTitle(contentLower)
	if title == "" {
		return false
	}
	password := hasHTMLPasswordInput(contentLower)
	for _, pattern := range googlePhishingTitles {
		if titleNamesBrand(title, pattern, password) {
			return true
		}
	}
	return false
}
