package mime

import (
	"mime"
	"strings"
)

// parseMediaHeader is mime.ParseMediaType for headers the sender controls. A
// mail client shows the attachments behind a malformed parameter, so the well
// formed ones are kept instead of failing the whole header.
func parseMediaHeader(v string, result *ExtractionResult) (string, map[string]string) {
	mediaType, params, err := mime.ParseMediaType(v)
	if err == nil {
		return mediaType, params
	}

	v = strings.TrimSpace(v)
	end := strings.IndexAny(v, " \t\r\n;,()<>@:\\\"[]?=")
	if end < 0 {
		end = len(v)
	}
	mediaType = strings.ToLower(v[:end])

	seen := map[string]string{}
	kept := []string{"a/b"}
	for _, segment := range splitMediaParams(v[end:]) {
		key, value, ok := strings.Cut(segment, "=")
		if !ok {
			continue
		}
		if _, _, err := mime.ParseMediaType("a/b;" + segment); err != nil {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.Trim(value, "\" \t")
		if first, dup := seen[key]; dup {
			base, _, _ := strings.Cut(key, "*")
			if first != value && (base == "boundary" || base == "name" || base == "filename") {
				// Clients disagree on which one counts.
				markPartial(result, "message header repeats "+base+" with different values")
			}
			continue
		}
		seen[key] = value
		kept = append(kept, segment)
	}
	_, params, _ = mime.ParseMediaType(strings.Join(kept, ";"))
	return mediaType, params
}

// parseContentType reads a Content-Type header. The type is empty, and the
// message incompletely scanned, when no type can be read from it.
func parseContentType(v string, result *ExtractionResult) (string, map[string]string) {
	mediaType, params := parseMediaHeader(v, result)
	if strings.Contains(mediaType, "/") {
		return mediaType, params
	}
	// A bare word such as "text" is accepted when nothing malformed follows.
	if _, _, err := mime.ParseMediaType(v); err != nil {
		markPartial(result, "message content type cannot be read")
		return "", params
	}
	return mediaType, params
}

// splitMediaParams splits at semicolons outside quoted strings.
func splitMediaParams(v string) []string {
	var segments []string
	start, quoted := 0, false
	for i := 0; i < len(v); i++ {
		switch {
		case quoted && v[i] == '\\':
			i++
		case v[i] == '"':
			quoted = !quoted
		case v[i] == ';' && !quoted:
			segments = append(segments, v[start:i])
			start = i + 1
		}
	}
	return append(segments, v[start:])
}
