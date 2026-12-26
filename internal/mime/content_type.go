package mime

import (
	"errors"
	"io"
	"mime"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
)

// mediaHeader is a Content-Type or Content-Disposition header, read the way
// mail clients read it.
type mediaHeader struct {
	mediaType string
	boundary  string
	// names holds every reading of the name parameters, the usual one first.
	// Clients disagree on unusual ones, and any reading can name an archive.
	names []string
}

const (
	mediaTokenBreaks = " \t\r\n;,()<>@:\\\"[]?="
	paramValueBreaks = " \t\r\n,()\\\""
	mediaTokenChars  = "!#-'*+.0-9A-Z^-~-"
)

var (
	// A comment may stand on either side of the parameter name.
	mediaParamKey = regexp.MustCompile(`(?i)(?:^|[^` + mediaTokenChars + `])(boundary|filename|name)(\*[` + mediaTokenChars + `]*)?(?:[^` + mediaTokenChars + `]|$)`)
	// strayMediaParam finds a parameter behind a missing semicolon.
	strayMediaParam = regexp.MustCompile(`(?i)(?:boundary|name)[^;=]*=`)
)

// parseMediaHeader reads a header the sender controls. A mail client shows the
// attachments behind a malformed parameter, so none fails the whole header.
// What cannot be read marks the message incompletely scanned.
func parseMediaHeader(v string, result *ExtractionResult) mediaHeader {
	v = strings.TrimSpace(v)
	end := strings.IndexAny(v, mediaTokenBreaks)
	if end < 0 {
		end = len(v)
	}
	h := mediaHeader{mediaType: strings.ToLower(strings.TrimSpace(v[:end]))}

	// Raw values by parameter and by what follows its name: "", "*", "*0", "*0*".
	forms := map[string]map[string]string{"boundary": {}, "filename": {}, "name": {}}
	extended, plain := map[string][]string{}, map[string][]string{}
	for _, segment := range splitMediaParams(v[end:]) {
		key, raw, ok := strings.Cut(segment, "=")
		if !ok {
			continue
		}
		raw = strings.TrimSpace(raw)
		value, rest, clean := readParamValue(raw)
		if strayMediaParam.MatchString(rest) {
			markPartial(result, "message header parameter cannot be read")
		}
		match := mediaParamKey.FindStringSubmatch(key)
		if match == nil {
			continue
		}
		base, form := strings.ToLower(match[1]), match[2]
		readings := []string{value}
		if base != "boundary" {
			readings = nameReadings(raw, value)
		}
		if first, dup := forms[base][form]; dup {
			if first != readings[0] {
				// Clients disagree on which one counts.
				markPartial(result, "message header repeats "+base+" with different values")
			}
			continue
		}
		forms[base][form] = readings[0]
		switch form {
		case "":
			plain[base] = readings
		case "*":
			for _, reading := range readings {
				extended[base] = append(extended[base], decodeExtendedValue(reading, base, result))
			}
		}
		if !clean && (base == "boundary" || form != "" && form != "*") {
			markPartial(result, "message "+base+" cannot be read")
		}
	}

	values := func(base string) []string {
		list := extended[base]
		if joined, ok := joinParamPieces(forms[base], base, result); ok {
			list = append(list, joined)
		}
		return append(list, plain[base]...)
	}
	for i, value := range values("boundary") {
		if i == 0 {
			h.boundary = value
		} else if value != h.boundary {
			markPartial(result, "message header repeats boundary with different values")
		}
	}
	h.names = append(values("filename"), values("name")...)
	for _, name := range h.names {
		if strings.Contains(name, "=?") {
			h.names = append(h.names, decodeNameWords(name, result))
		}
	}
	return h
}

// firstHeader returns the first value of a header. Mail clients disagree on
// which one counts when it repeats, so another value that would be handled
// differently makes the scan incomplete.
func firstHeader(hdrs textproto.MIMEHeader, key string, result *ExtractionResult) string {
	values := hdrs.Values(key)
	if len(values) == 0 {
		return ""
	}
	if len(values) > 1 {
		first := headerEffect(key, values[0])
		for _, value := range values[1:] {
			if headerEffect(key, value) != first {
				markPartial(result, "message repeats its "+key+" header with different values")
				break
			}
		}
	}
	return values[0]
}

// headerEffect reduces a header value to what decides how a part is handled.
func headerEffect(key, value string) string {
	switch key {
	case "Content-Type":
		h := parseMediaHeader(value, &ExtractionResult{})
		if value == "" || strings.HasPrefix(h.mediaType, "text/") && len(h.names) == 0 {
			return "text" // message text of any kind
		}
	case "Content-Transfer-Encoding":
		value = strings.ToLower(value)
		if value != "base64" && value != "quoted-printable" {
			return ""
		}
	}
	return value
}

func transferEncoding(hdrs textproto.MIMEHeader, result *ExtractionResult) string {
	return strings.ToLower(firstHeader(hdrs, "Content-Transfer-Encoding", result))
}

// ParseContentType returns the media type and the multipart boundary of a
// Content-Type header, read as leniently as attachment extraction reads it.
func ParseContentType(v string) (mediaType, boundary string) {
	h := parseContentType(v, &ExtractionResult{})
	return h.mediaType, h.boundary
}

// parseContentType reads a Content-Type header. The type is empty, and the
// message incompletely scanned, when no type can be read from it.
func parseContentType(v string, result *ExtractionResult) mediaHeader {
	h := parseMediaHeader(v, result)
	if strings.Contains(h.mediaType, "/") {
		return h
	}
	// A bare word such as "text" is accepted when nothing malformed follows.
	if _, _, err := mime.ParseMediaType(v); err != nil {
		markPartial(result, "message content type cannot be read")
		h.mediaType = ""
	}
	return h
}

// splitMediaParams splits at semicolons outside quoted values. A quote counts
// only at the start of a value. One that never closes gives two readings: the
// value ends at the next semicolon, or takes the rest of the header.
func splitMediaParams(v string) []string {
	var segments []string
	for {
		end := strings.IndexByte(v, ';')
		if end < 0 {
			end = len(v)
		}
		unclosed := false
		if eq := strings.IndexByte(v[:end], '='); eq >= 0 {
			value := strings.TrimLeft(v[eq+1:], " \t\r\n")
			if strings.HasPrefix(value, `"`) {
				if n := closingQuote(value); n < 0 {
					unclosed = end < len(v)
				} else {
					end = len(v) - len(value) + n
					if next := strings.IndexByte(v[end:], ';'); next >= 0 {
						end += next
					} else {
						end = len(v)
					}
				}
			}
		}
		segments = append(segments, v[:end])
		if unclosed {
			segments = append(segments, v)
		}
		if end == len(v) {
			return segments
		}
		v = v[end+1:]
	}
}

// closingQuote returns the offset of the quote that ends the quoted string v
// starts with, or -1.
func closingQuote(v string) int {
	for i := 1; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// readParamValue returns the value a trimmed raw parameter starts with, the
// text after it, and whether every client reads the same value.
func readParamValue(raw string) (value, rest string, clean bool) {
	if !strings.HasPrefix(raw, `"`) {
		end := strings.IndexAny(raw, paramValueBreaks)
		if end < 0 {
			return raw, "", true
		}
		return raw[:end], raw[end:], false
	}
	value, rest, clean = raw[1:], "", false
	if end := closingQuote(raw); end >= 0 {
		value, rest = raw[1:end], raw[end+1:]
		clean = rest == "" && !strings.Contains(value, `\`)
	}
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		// As in mime.ParseMediaType, other backslashes belong to a Windows path.
		if value[i] == '\\' && i+1 < len(value) && strings.IndexByte(mediaTokenBreaks+"/", value[i+1]) >= 0 {
			i++
		}
		out.WriteByte(value[i])
	}
	return out.String(), rest, clean
}

// nameReadings returns what clients make of a file name parameter, given its
// raw text and the value readParamValue found, the usual reading first.
func nameReadings(raw, value string) []string {
	unquoted := strings.ReplaceAll(raw, `"`, "")
	unescaped := strings.ReplaceAll(unquoted, `\`, "")
	if strings.HasPrefix(raw, `"`) {
		return []string{value, unquoted, unescaped}
	}
	token := raw
	if end := strings.IndexAny(raw, mediaTokenBreaks+"/"); end >= 0 {
		token = raw[:end]
	}
	return []string{unquoted, value, unescaped, token}
}

// joinParamPieces joins a value split into numbered pieces (RFC 2231).
func joinParamPieces(forms map[string]string, base string, result *ExtractionResult) (string, bool) {
	pieces := len(forms)
	for _, whole := range []string{"", "*"} {
		if _, ok := forms[whole]; ok {
			pieces--
		}
	}
	if pieces == 0 {
		return "", false
	}
	var joined strings.Builder
	n, extended := 0, false
	for ; ; n++ {
		form := "*" + strconv.Itoa(n)
		piece, ok := forms[form]
		if !ok {
			if piece, ok = forms[form+"*"]; !ok {
				break
			}
			piece = percentDecode(piece)
			extended = extended || n == 0
		}
		joined.WriteString(piece)
	}
	if n != pieces {
		markPartial(result, "message "+base+" has missing or repeated pieces")
	}
	if extended {
		return trimValueCharset(joined.String(), base, result), true
	}
	return joined.String(), true
}

// decodeExtendedValue decodes a charset'language'value parameter (RFC 2231).
func decodeExtendedValue(v, base string, result *ExtractionResult) string {
	return trimValueCharset(percentDecode(v), base, result)
}

func trimValueCharset(v, base string, result *ExtractionResult) string {
	parts := strings.SplitN(v, "'", 3)
	if len(parts) < 3 {
		return v
	}
	if !keepsASCII(parts[0]) {
		markPartial(result, "message "+base+" cannot be decoded")
	}
	return parts[2]
}

// percentDecode keeps a percent sign that starts no valid escape.
func percentDecode(v string) string {
	var out strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '%' && i+2 < len(v) && isHexDigit(v[i+1]) && isHexDigit(v[i+2]) {
			out.WriteByte(hexValue(v[i+1])<<4 | hexValue(v[i+2]))
			i += 2
			continue
		}
		out.WriteByte(v[i])
	}
	return out.String()
}

// decodeNameWords decodes the encoded words (RFC 2047) many clients put in
// file names.
func decodeNameWords(name string, result *ExtractionResult) string {
	dec := mime.WordDecoder{CharsetReader: func(charset string, r io.Reader) (io.Reader, error) {
		if !keepsASCII(charset) {
			return nil, errors.New("unsupported charset")
		}
		return r, nil
	}}
	decoded, err := dec.DecodeHeader(name)
	if err != nil || strings.Contains(decoded, "=?") && strings.Contains(decoded, "?=") {
		markPartial(result, "attachment name cannot be decoded")
		return name
	}
	return decoded
}

// keepsASCII reports whether ASCII text has the same bytes in charset. Only
// the extension of a name decides how a part is scanned, so such a name needs
// no further decoding.
func keepsASCII(charset string) bool {
	charset = strings.ToLower(strings.TrimSpace(charset))
	for _, prefix := range []string{
		"utf-8", "utf8", "us-ascii", "ascii", "iso-8859-", "iso-2022-", "windows-", "koi8-", "gb", "big5",
		"euc-", "shift", "cp125", "cp932", "cp936", "cp949", "cp950", "ks_c_5601", "tis-620", "macintosh",
	} {
		if strings.HasPrefix(charset, prefix) {
			return true
		}
	}
	return charset == ""
}
