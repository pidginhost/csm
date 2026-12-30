package emailspool

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// ExtractDomain returns the lowercased, IDN-normalised domain portion of an
// RFC 5322 address or display-name form. Returns "" on parse failure.
//
// Quoted local parts ("a@b"@example.com) are handled by treating the address
// as the substring after the LAST unquoted '@'.
func ExtractDomain(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if i := strings.LastIndex(s, "<"); i >= 0 {
		if j := strings.LastIndex(s, ">"); j > i {
			s = s[i+1 : j]
		}
	}
	at := lastUnquotedAt(s)
	if at < 0 {
		return ""
	}
	domain := strings.TrimSpace(s[at+1:])
	domain = strings.ToLower(domain)
	// On IDNA failure keep the raw lowercased domain rather than returning "".
	// Callers gate mismatch checks on a non-empty domain, so an empty return
	// would let a malformed attacker-controlled label bypass those checks.
	if ascii, err := idna.ToASCII(domain); err == nil {
		domain = ascii
	}
	return domain
}

// lastUnquotedAt returns the index of the rightmost '@' character that is not
// inside a double-quoted segment, or -1 if none.
func lastUnquotedAt(s string) int {
	inQuote := false
	last := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			i++ // skip the next byte (quoted-pair)
		case '"':
			inQuote = !inQuote
		case '@':
			if !inQuote {
				last = i
			}
		}
	}
	return last
}

// IsSubdomainOrEqual reports whether candidate is base or a subdomain of base.
// Both inputs are case-insensitive. Empty inputs return false.
func IsSubdomainOrEqual(candidate, base string) bool {
	if candidate == "" || base == "" {
		return false
	}
	c := strings.ToLower(strings.TrimSuffix(candidate, "."))
	b := strings.ToLower(strings.TrimSuffix(base, "."))
	if c == b {
		return true
	}
	return strings.HasSuffix(c, "."+b)
}

// MaxSpoolFileBytes bounds both the live watcher and the scheduled scan.
const MaxSpoolFileBytes = 16 << 20

// MaxSpoolHeaderBytes bounds a single line in an Exim -H file. Exim puts no
// limit of its own on a line, so one may fill the whole header allowance; the
// extra bytes are for the length and flag Exim writes before it.
const MaxSpoolHeaderBytes = maxFoldedHeaderBytes + 64

// maxFoldedHeaderBytes bounds the folded lines of one header. Exim refuses a
// message whose headers together are larger, unless header_maxsize is raised.
const maxFoldedHeaderBytes = 1 << 20

// Headers is the parsed envelope + interesting RFC 5322 fields from a
// cPanel-Exim spool -H file. EnvelopeUser comes from the file's line 2
// (the local UID under which Exim accepted the message); the RFC 5322
// fields come from the message's mail headers section. Empty string means
// "header absent" -- callers should not synthesise defaults from absence.
type Headers struct {
	// Incomplete means at least one folded value exceeded the field limit.
	Incomplete   bool
	EnvelopeUser string
	EnvelopeUID  int
	// Frozen is Exim's mark for a message it will not deliver, ManualThaw its
	// mark for one an administrator released again.
	Frozen     bool
	ManualThaw bool
	// FromNetwork means Exim received the message over a connection, a local
	// one included. EnvelopeUser is then Exim's own user, not the sender.
	// HostIP is the other end, "" when it cannot be read.
	FromNetwork bool
	HostIP      string
	// ReceivedAt is when Exim accepted the message. It survives a rewrite of
	// the file; zero when the line is absent or malformed.
	ReceivedAt time.Time
	From       string
	ReplyTo    string
	Subject    string
	XPHPScript string // the first one; see RepeatedPHPScript
	// RepeatedPHPScript means more than one X-PHP-Script header. Nothing
	// tells the one PHP wrote from one the script added.
	RepeatedPHPScript bool

	XMailer   string
	UserAgent string
	MessageID string
	// Recipients holds the envelope recipient addresses when the Exim -H
	// recipient block can be unambiguously located; empty when the block is
	// absent or its shape cannot be validated. Consumers that gate on
	// recipient diversity must treat empty as "unknown" and fail open.
	Recipients []string
}

// ParseHeaders reads the given Exim -H file and returns a Headers.
// Returns the parse error if the file cannot be opened or is structurally
// invalid; otherwise missing individual headers leave the corresponding
// Headers field empty.
func ParseHeaders(path string) (Headers, error) {
	// #nosec G304 -- path is supplied by the daemon's Exim spool
	// watcher and resolved from /var/spool/exim/input/, an
	// operator-trusted directory enumerated by the spool walker.
	f, err := os.Open(path)
	if err != nil {
		return Headers{}, err
	}
	defer f.Close()
	h, err := ParseHeadersReader(f)
	if err != nil {
		return Headers{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return h, nil
}

// ParseHeadersReader is the io.Reader form of ParseHeaders for callers that
// already have the spool bytes in memory or behind a custom seam (e.g. the
// checks package's osFS abstraction). It applies the same Exim -H parsing
// rules as ParseHeaders -- envelope preamble, blank-line separator,
// "NNNX " prefixed RFC 5322 headers -- and is bounded by MaxSpoolHeaderBytes
// per token; oversize input returns bufio.ErrTooLong.
func ParseHeadersReader(r io.Reader) (Headers, error) {
	var h Headers
	// Probe past the limit. A scanner treats EOF mid-line as a valid token.
	limited := &io.LimitedReader{R: r, N: MaxSpoolFileBytes + 1}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 0, 8192), MaxSpoolHeaderBytes)
	lineBytes := 0 // of the current line in the file, its line ending included
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		n, line, err := bufio.ScanLines(data, atEOF)
		lineBytes = n
		return n, line, err
	})

	// Line 1: msgID-H (we ignore the value; presence is enough)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return Headers{}, fmt.Errorf("scan spool: %w", err)
		}
		return Headers{}, errors.New("empty spool file")
	}

	// Line 2: "<user> <uid> <gid>"
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return Headers{}, fmt.Errorf("scan spool: %w", err)
		}
		return Headers{}, errors.New("missing envelope user line")
	}
	fields := splitFields(sc.Text())
	if len(fields) < 2 {
		return Headers{}, fmt.Errorf("malformed envelope user line: %q", sc.Text())
	}
	h.EnvelopeUser = fields[0]
	if uid, err := strconv.Atoi(fields[1]); err == nil {
		h.EnvelopeUID = uid
	}

	// Skip remaining envelope metadata until the blank line that separates
	// it from the RFC 5322 header section. Exim's -H format places mail
	// headers AFTER a blank line that follows the recipient list; recipients
	// are preceded by a numeric count line.
	inHeaders := false
	variableBytes := 0 // left of an ACL variable's value and its newline
	var preamble []string
	var current *string
	scriptSeen := false
	var valueBuf strings.Builder
	for sc.Scan() {
		line := sc.Text()
		if !inHeaders {
			// The value may hold any text, blank and option lines included.
			if variableBytes > 0 {
				variableBytes -= lineBytes
				continue
			}
			if line == "" {
				inHeaders = true
				continue
			}
			if n, ok := ACLValueLength(line); ok {
				variableBytes = n + 1
				continue
			}
			preamble = append(preamble, line)
			continue
		}
		// RFC 5322 header section. Each header line in Exim's -H format
		// starts with "<count><flag> <name>: <value>" where count is a
		// variable-width decimal byte count for the full stored header
		// (including folded continuation lines) and flag is a single Exim
		// marker ('T', 'F', 'R', '*', space, etc.).
		var value string
		if isFoldedHeaderLine(line) {
			value = trimLeadingSpace(line)
			if current == nil || value == "" {
				continue
			}
		} else {
			current = nil
			name, first, deleted, ok := parseEximHeaderLine(line)
			if !ok || deleted {
				continue
			}
			current = eximHeaderField(&h, name)
			if current == nil {
				continue
			}
			if current == &h.XPHPScript {
				if scriptSeen {
					h.RepeatedPHPScript = true
					current = nil
					continue
				}
				scriptSeen = true
			}
			valueBuf.Reset()
			value = first
		}
		// The scanner allows room for Exim's prefix. Only the field
		// budget applies to the value, including its first line.
		if valueBuf.Len() > 0 {
			if valueBuf.Len()+1+len(value) > maxFoldedHeaderBytes {
				h.Incomplete = true
				current = nil
				continue
			}
			valueBuf.WriteByte(' ')
		} else if len(value) > maxFoldedHeaderBytes {
			*current = value[:maxFoldedHeaderBytes]
			h.Incomplete = true
			current = nil
			continue
		}
		valueBuf.WriteString(value)
		*current = valueBuf.String()
	}
	if limited.N == 0 {
		return Headers{}, bufio.ErrTooLong
	}
	if err := sc.Err(); err != nil {
		return Headers{}, fmt.Errorf("scan spool: %w", err)
	}
	if !inHeaders {
		return Headers{}, errors.New("missing header section separator")
	}
	h.ReceivedAt = eximReceivedAt(preamble)
	h.readOptions(preamble)
	h.Recipients = extractEximRecipients(preamble)
	return h, nil
}

// eximReceivedAt reads "<unix time> <warning count>", the line after the sender.
func eximReceivedAt(preamble []string) time.Time {
	if len(preamble) < 2 {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(firstField(preamble[1]), 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// readOptions sets the fields that Exim's "-name [value]" lines give.
func (h *Headers) readOptions(preamble []string) {
	for _, line := range preamble {
		switch name, value, _ := sourceOption(line); name {
		case "frozen":
			h.Frozen = true
		case "manual_thaw":
			h.ManualThaw = true
		case "host_address":
			h.FromNetwork = true
			if addr := hostAddress(value); addr.IsValid() {
				h.HostIP = addr.String()
			}
		}
	}
}

// extractEximRecipients recovers the envelope recipient addresses from the
// Exim -H preamble (the lines between the envelope-user line and the blank
// header separator). Exim writes the recipient block last: a line holding only
// the recipient count N, then exactly N recipient lines that run to the end of
// the preamble. Anchoring on "index + 1 + N == len(preamble)" plus an
// address-shape check on every claimed recipient locates the block without a
// full grammar and tolerates option/ACL lines above it. Any ambiguity, including
// a malformed anchored candidate, returns nil so callers treat recipients as
// unknown and fail open.
func extractEximRecipients(preamble []string) []string {
	var candidate []string
	ambiguous := false
	for i, line := range preamble {
		n, ok := parseBareUint(line)
		if !ok || n < 1 || i+1+n != len(preamble) {
			continue
		}
		rcpts := make([]string, 0, n)
		valid := true
		for _, r := range preamble[i+1:] {
			addr := firstField(r)
			if addr == "" || !strings.Contains(addr, "@") {
				valid = false
				break
			}
			rcpts = append(rcpts, addr)
		}
		if !valid {
			ambiguous = true
			continue
		}
		if candidate != nil {
			ambiguous = true
			continue
		}
		candidate = rcpts
	}
	if ambiguous {
		return nil
	}
	return candidate
}

// parseBareUint reports whether s is a single non-negative integer token with
// no other characters. The length cap rejects timestamps and other long
// numeric option values that are not recipient counts.
func parseBareUint(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 9 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
}

func firstField(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		s = s[:i]
	}
	return s
}

// parseEximHeaderLine returns the header name, value, deletion marker, and
// prefix-valid marker for an Exim -H header line of the form
// "NNNF Header-Name: value". The prefix is a variable-width decimal length
// (Exim writes the byte count of the full stored header, including folded
// continuation lines), followed by a flag byte ('T', 'F', 'R', '*', space,
// etc.) and a space separator; the whole prefix is stripped before splitting
// on the colon.
func parseEximHeaderLine(line string) (name string, value string, deleted bool, ok bool) {
	i := 0
	for i < len(line) && isDigit(line[i]) {
		i++
	}
	if i == 0 || i+1 >= len(line) {
		return "", "", false, false
	}
	// After the digit run: a flag byte (letter, or space for unflagged
	// headers such as X-PHP-Script in real cPanel-Exim spool output) then a
	// single space separator.
	if !isEximHeaderFlag(line[i]) || line[i+1] != ' ' {
		return "", "", false, false
	}
	if line[i] == '*' {
		return "", "", true, true
	}
	rest := line[i+2:]
	colon := indexByte(rest, ':')
	if colon < 0 {
		return "", "", false, true
	}
	name = rest[:colon]
	if colon+1 < len(rest) {
		value = trimLeadingSpace(rest[colon+1:])
	}
	return name, value, false, true
}

func isFoldedHeaderLine(line string) bool {
	return len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
}

func isEximHeaderFlag(b byte) bool {
	return b == ' ' || b == '*' || isLetter(b)
}

func eximHeaderField(h *Headers, name string) *string {
	switch strings.ToLower(name) {
	case "from":
		return &h.From
	case "reply-to":
		return &h.ReplyTo
	case "subject":
		return &h.Subject
	case "x-php-script":
		return &h.XPHPScript
	case "x-mailer":
		return &h.XMailer
	case "user-agent":
		return &h.UserAgent
	case "message-id":
		return &h.MessageID
	default:
		return nil
	}
}

func isDigit(b byte) bool  { return b >= '0' && b <= '9' }
func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}
func trimLeadingSpace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[i:]
}
func splitFields(s string) []string {
	var out []string
	start := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}
