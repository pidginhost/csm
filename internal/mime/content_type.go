package mime

import (
	"errors"
	"io"
	"iter"
	"mime"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
)

// mediaHeader is a Content-Type or Content-Disposition header, read the way
// mail clients read it.
type mediaHeader struct {
	mediaType       string
	boundary        string
	otherBoundaries []string
	// names holds every reading of the name parameters, the usual one first.
	// Clients disagree on unusual ones, and any reading can name an archive.
	names []string
	// unclear means clients can split the message in a way not listed here.
	unclear bool
}

const (
	// MaxMediaParameters bounds the parameter list before parsing or splitting it.
	MaxMediaParameters = 4096
	mediaTypeBreaks    = " \t\r\n;,()<>@:\\\"[]?="
	paramValueBreaks   = " \t\r\n,()\\\""
	paramNameChars     = "!#-'*+.0-9A-Z^-~-"
)

var (
	// A comment may stand on either side of the parameter name.
	mediaParamKey = regexp.MustCompile(`(?i)(?:^|[^` + paramNameChars + `])(boundary|filename|name)(\*[` + paramNameChars + `]*)?(?:[^` + paramNameChars + `]|$)`)
	// strayMediaParam finds a parameter behind a missing semicolon.
	strayMediaParam = regexp.MustCompile(`(?i)(?:boundary|name)[^;=]*=`)
	strayMediaType  = regexp.MustCompile(`(?i)(?:^|[,\s])[a-z][a-z0-9.+-]*/`)
	containerType   = regexp.MustCompile(`(?i)(?:^|[,;\s])(?:multipart|message)\s*/`)
	strayAttachment = regexp.MustCompile(`(?i),\s*attachment(?:\s|,|$)`)
)

// parseMediaHeader reads a header the sender controls. A mail client shows the
// attachments behind a malformed parameter, so none fails the whole header.
// What cannot be read marks the message incompletely scanned.
func parseMediaHeader(v string, result *ExtractionResult) mediaHeader {
	v = strings.TrimSpace(v)
	// The spool header byte limit alone allows millions of empty segments
	// and continuation map entries. Bound both before splitting.
	if strings.Count(v, ";") > MaxMediaParameters {
		markPartial(result, "message header has too many parameters")
		v, _, _ = strings.Cut(v, ";")
	}
	h := readMediaHeader(v, result)
	if strings.Contains(v, "(") {
		// Readers can replace a comment with whitespace or remove it
		// entirely, joining the tokens on either side.
		for stripped := range CommentReadings([]string{v}) {
			stripped = strings.TrimSpace(stripped)
			if stripped == v {
				continue
			}
			other := readMediaHeader(stripped, result)
			if other.mediaType != h.mediaType || other.boundary != h.boundary {
				markPartial(result, "message header comment changes its meaning")
			}
			h.names = append(h.names, other.names...)
		}
	}
	return h
}

func readMediaHeader(v string, result *ExtractionResult) mediaHeader {
	end := strings.IndexAny(v, mediaTypeBreaks)
	if end < 0 {
		end = len(v)
	}
	h := mediaHeader{mediaType: strings.ToLower(strings.TrimSpace(v[:end]))}

	multipart := strings.HasPrefix(h.mediaType, "multipart/")
	// Raw values by parameter and by what follows its name: "", "*", "*0", "*0*".
	forms := map[string]map[string]string{"boundary": {}, "filename": {}, "name": {}}
	extended, plain := map[string][]string{}, map[string][]string{}
	// Names and boundaries share one reader, but only a boundary decides
	// where the parts are.
	var boundaryProblems ExtractionResult
	problems := func(base string) *ExtractionResult {
		if base == "boundary" {
			return &boundaryProblems
		}
		return result
	}
	for _, segment := range splitMediaParams(v[end:]) {
		key, raw, ok := strings.Cut(segment, "=")
		if containerType.MatchString(key) {
			markPartial(result, "message header has another content type")
			h.unclear = true
		}
		if !ok {
			continue
		}
		raw = strings.TrimSpace(raw)
		value, rest, clean := readParamValue(raw)
		if strayMediaType.MatchString(rest) || containerType.MatchString(rest) || h.mediaType == "inline" && strayAttachment.MatchString(rest) {
			markPartial(result, "message header has another type or disposition")
			h.unclear = h.unclear || containerType.MatchString(rest)
		}
		if strayMediaParam.MatchString(rest) || rest != "" && strings.Contains(value, ";") && strayMediaParam.MatchString(value) {
			markPartial(result, "message header parameter cannot be read")
			h.unclear = h.unclear || multipart && strings.Contains(strings.ToLower(raw), "boundary")
		}
		match := mediaParamKey.FindStringSubmatch(key)
		if match == nil {
			continue
		}
		base, form := strings.ToLower(match[1]), match[2]
		readings := []string{value}
		if base == "boundary" && multipart {
			// A single quote is legal boundary text, but some readers
			// also accept a pair as delimiters.
			if strings.HasPrefix(raw, "'") {
				if quoted, _, closed := strings.Cut(raw[1:], "'"); closed && quoted != "" {
					if form == "" {
						h.otherBoundaries = append(h.otherBoundaries, quoted)
					} else {
						h.unclear = true
					}
				}
			}
			if form == "" && rest != "" && strings.Contains(value, `\`) {
				h.otherBoundaries = append(h.otherBoundaries, strings.ReplaceAll(value, `\`, ""))
			}
			// Some readers stop an unquoted value at a MIME special,
			// others keep it. Avoid multiplying readings across pieces.
			if end := strings.IndexAny(raw, mediaTypeBreaks+"/"); end > 0 && end < len(value) {
				switch form {
				case "":
					h.otherBoundaries = append(h.otherBoundaries, raw[:end])
				case "*":
					h.otherBoundaries = append(h.otherBoundaries, decodeExtendedValue(raw[:end], base, &boundaryProblems))
				default:
					h.unclear = true
				}
			}
		} else if base != "boundary" {
			readings = nameReadings(raw, value)
			// Joining all interpretations of numbered pieces would
			// multiply the work at each ambiguous piece.
			if form != "" && form != "*" {
				for _, reading := range readings[1:] {
					if reading != readings[0] {
						markPartial(result, "message "+base+" has an ambiguous continuation")
						break
					}
				}
			}
		}
		if first, dup := forms[base][form]; dup {
			// A repeated unquoted name can have a shorter token reading
			// even when its full text matches an earlier quoted name.
			if first != readings[0] || !clean {
				if base == "boundary" {
					switch form {
					case "":
						h.otherBoundaries = append(h.otherBoundaries, nameReadings(raw, value)...)
					case "*":
						h.otherBoundaries = append(h.otherBoundaries, decodeExtendedValue(value, base, problems(base)))
					}
				}
				// Clients disagree on which one counts.
				markPartial(result, "message header repeats "+base+" with different values")
				h.unclear = h.unclear || multipart && base == "boundary" && form != "" && (form != "*" || !clean)
			}
			if base == "boundary" || form != "" && form != "*" {
				continue
			}
		} else {
			forms[base][form] = readings[0]
		}
		switch form {
		case "":
			plain[base] = append(plain[base], readings...)
		case "*":
			for _, reading := range readings {
				extended[base] = append(extended[base], decodeExtendedValue(reading, base, problems(base)))
			}
		}
		if !clean && (base == "boundary" || form != "" && form != "*") {
			markPartial(result, "message "+base+" cannot be read")
			if base == "boundary" && form == "" {
				h.otherBoundaries = append(h.otherBoundaries, nameReadings(raw, value)...)
			} else {
				h.unclear = h.unclear || multipart && base == "boundary"
			}
		}
	}

	values := func(base string) []string {
		list := extended[base]
		if joined, ok := joinParamPieces(forms[base], base, problems(base)); ok {
			list = append(list, joined)
		}
		return append(list, plain[base]...)
	}
	for i, value := range values("boundary") {
		if i == 0 {
			h.boundary = value
		} else if value != h.boundary {
			h.otherBoundaries = append(h.otherBoundaries, value)
			markPartial(result, "message header repeats boundary with different values")
		}
	}
	for _, value := range append(h.otherBoundaries, h.boundary) {
		// Some readers drop spaces at the end, others look for them.
		if strings.TrimRight(value, " \t\r\n") != value {
			markPartial(&boundaryProblems, "message boundary ends in a space")
		}
	}
	if boundaryProblems.Partial {
		markPartial(result, boundaryProblems.PartialReason)
		h.unclear = h.unclear || multipart
	}
	h.names = append(values("filename"), values("name")...)
	for _, name := range h.names {
		if strings.Contains(name, "=?") {
			h.names = append(h.names, decodeNameWords(name, result))
		}
	}
	return h
}

// NormalizeContentHeaders recovers content fields with whitespace before
// the colon. Some readers ignore them, so report the ambiguity as well.
func NormalizeContentHeaders(headers textproto.MIMEHeader) bool {
	changed := false
	for name, values := range headers {
		trimmed := strings.TrimRight(name, " \t")
		if trimmed == name {
			continue
		}
		key := textproto.CanonicalMIMEHeaderKey(trimmed)
		switch key {
		case "Content-Type", "Content-Disposition", "Content-Transfer-Encoding":
			headers[key] = append(headers[key], values...)
			delete(headers, name)
			changed = true
		}
	}
	return changed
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
		first := headerEffect(key, values[0], result)
		for _, value := range values[1:] {
			if headerEffect(key, value, result) != first {
				markPartial(result, "message repeats its "+key+" header with different values")
				break
			}
		}
	}
	return values[0]
}

// headerEffect reduces a header value to what decides how a part is handled.
func headerEffect(key, value string, result *ExtractionResult) string {
	switch key {
	case "Content-Type":
		h := parseContentType(value, result)
		if strings.HasPrefix(h.mediaType, "text/") && len(h.names) == 0 {
			return "text/" // message text of any kind
		}
	case "Content-Transfer-Encoding":
		value = ParseTransferEncoding(value)
		if value != "base64" && value != "quoted-printable" {
			return ""
		}
	}
	return value
}

// transferEncoding returns how a part is encoded. Clients disagree on a value
// that names no known encoding, or that has more text behind it, so the part
// may open as something else than what is scanned. They also disagree on which
// of several headers counts, so every value has to be readable.
func transferEncoding(hdrs textproto.MIMEHeader, result *ExtractionResult) string {
	const key = "Content-Transfer-Encoding"
	for _, value := range hdrs.Values(key) {
		cte := ParseTransferEncoding(value)
		whole, params, hasParams := strings.Cut(WithoutComments(value), ";")
		if hasParams {
			// A second encoding after a semicolon is not a parameter.
			if strings.Count(params, ";") >= MaxMediaParameters {
				markPartial(result, "message transfer encoding has too many parameters")
			} else if _, _, err := mime.ParseMediaType("binary;" + params); err != nil {
				markPartial(result, "message transfer encoding parameters cannot be read")
			}
		}
		if len(strings.TrimSpace(whole)) != len(cte) || strings.TrimSpace(value) != "" && !knownTransferEncoding(cte) {
			markPartial(result, "message transfer encoding cannot be read")
		}
	}
	return ParseTransferEncoding(firstHeader(hdrs, key, result))
}

// knownTransferEncoding also accepts what broken mailers write for a part
// they did not encode: a misspelled bit count or the name of a charset.
func knownTransferEncoding(cte string) bool {
	switch strings.TrimSuffix(strings.Replace(cte, "-", "", 1), "s") {
	case "":
		return false
	case "7bit", "8bit", "binary":
		return true
	}
	return cte == "base64" || cte == "quoted-printable" || keepsASCII(cte)
}

// ParseTransferEncoding returns the encoding a Content-Transfer-Encoding
// value names, in lower case. Like mail clients it reads the first word and
// ignores comments and parameters.
func ParseTransferEncoding(v string) string {
	v = strings.TrimSpace(WithoutComments(v))
	if end := strings.IndexAny(v, mediaTypeBreaks); end >= 0 {
		v = v[:end]
	}
	return strings.ToLower(v)
}

// CommentReadings yields both ways clients remove comments, followed by
// the literal text for readers that keep parentheses in unquoted values.
func CommentReadings(values []string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, value := range values {
			spaced := WithoutComments(value)
			if !yield(spaced) {
				return
			}
			if spaced != value && (!yield(removeComments(value, "")) || !yield(value)) {
				return
			}
		}
	}
}

// WithoutComments removes the comments from a MIME header value. They are
// allowed around tokens, but parentheses inside quoted
// parameters (notably boundary values) are literal. Keep a space where a
// comment was removed so separate tokens cannot be joined accidentally.
// An unclosed comment stays, so it cannot hide the text behind it.
func WithoutComments(value string) string {
	if !strings.Contains(value, "(") {
		return value
	}
	return removeComments(value, " ")
}

func removeComments(value, replacement string) string {
	var out strings.Builder
	quoted := false
	for i := 0; i < len(value); i++ {
		b := value[i]
		if quoted {
			out.WriteByte(b)
			if b == '\\' && i+1 < len(value) {
				i++
				out.WriteByte(value[i])
			} else if b == '"' {
				quoted = false
			}
			continue
		}
		switch b {
		case '(':
			end := closingParen(value[i:])
			if end < 0 {
				out.WriteString(value[i:])
				return out.String()
			}
			i += end
			out.WriteString(replacement)
		case '"':
			quoted = true
			out.WriteByte(b)
		default:
			out.WriteByte(b)
		}
	}
	return out.String()
}

// closingParen returns the offset of the parenthesis that ends the comment v
// starts with, or -1.
func closingParen(v string) int {
	depth := 0
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// ParseContentType returns the preferred reading first. The outbound
// content check follows conflicting boundaries within its walk budget.
// complete is false when a client can find parts that these readings miss.
func ParseContentType(v string) (mediaType string, boundaries []string, complete bool) {
	h := parseContentType(v, &ExtractionResult{})
	if strings.HasPrefix(h.mediaType, "multipart/") && h.boundary == "" && len(h.otherBoundaries) == 0 {
		h.unclear = true
	}
	return h.mediaType, append([]string{h.boundary}, h.otherBoundaries...), !h.unclear
}

// parseContentType reads a Content-Type header. The type is empty, and the
// message incompletely scanned, when no type can be read from it.
func parseContentType(v string, result *ExtractionResult) mediaHeader {
	h := parseMediaHeader(v, result)
	if main, sub, ok := strings.Cut(h.mediaType, "/"); ok {
		beforeParams, _, _ := strings.Cut(WithoutComments(v), ";")
		// A second type can follow a space instead of a comma. A missing
		// semicolon before an ordinary parameter is still recoverable.
		typeText, _, assignment := strings.Cut(beforeParams, "=")
		if main == "" || sub == "" || strings.Count(typeText, "/") != 1 || strings.Contains(beforeParams, ",") ||
			!assignment && !strings.EqualFold(strings.TrimSpace(typeText), h.mediaType) {
			markPartial(result, "message content type is ambiguous")
			h.unclear = h.unclear || containerType.MatchString(v)
		}
		return h
	}
	// A bare word such as "text" is accepted when nothing malformed follows.
	if strings.Count(v, ";") > MaxMediaParameters {
		return h
	}
	if _, _, err := mime.ParseMediaType(v); err != nil {
		markPartial(result, "message content type cannot be read")
		h.mediaType = ""
		h.unclear = h.unclear || containerType.MatchString(v)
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
		if value[i] == '\\' && i+1 < len(value) && strings.IndexByte(mediaTypeBreaks+"/", value[i+1]) >= 0 {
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
	if end := strings.IndexAny(raw, mediaTypeBreaks+"/"); end >= 0 {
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
			// Some clients join the pieces before decoding escapes.
			if strings.HasSuffix(piece, "%") || len(piece) >= 2 && piece[len(piece)-2] == '%' && isHexDigit(piece[len(piece)-1]) {
				markPartial(result, "message "+base+" has an unfinished escape")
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
