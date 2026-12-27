package checks

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/emailspool"
	"github.com/pidginhost/csm/internal/eximlog"
	emime "github.com/pidginhost/csm/internal/mime"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

const emailBodySampleSize = 65536 // Analyze the first 64KB of email body

// maxSpoolHeaderBytes bounds the -H file read into memory. Exim's own header
// size limit keeps real mail far below it.
const maxSpoolHeaderBytes = emailspool.MaxSpoolFileBytes

// Suspicious mailer headers that indicate mass mailing scripts. PHPMailer is
// deliberately absent: it is the default WordPress transport and appears on
// essentially all legitimate WordPress mail, so it carries no signal. The
// "phpmail" substring is excluded for the same reason (it matches PHPMailer).
var suspiciousMailers = []string{
	"swiftmailer", "mass mailer", "bulk mailer",
	"leaf phpmailer", "mail.php",
}

// Known safe mailers that should not be flagged.
var safeMailers = []string{
	"wordpress", "woocommerce", "roundcube", "squirrelmail",
	"thunderbird", "outlook", "apple mail", "cpanel",
	"postfix", "exim", "dovecot",
}

// Phishing URL patterns in email body.
var emailPhishPatterns = []string{
	".workers.dev",
	"//bit.ly/", "//tinyurl.com/", "//is.gd/", "//rb.gy/",
	"//t.co/",
	"/redir?url=", "/redirect?url=", "link?url=",
	"effi.redir",
}

// Phishing language in email body.
var emailPhishLanguage = []string{
	"verify your account",
	"confirm your identity",
	"unusual activity",
	"your account will be",
	"suspended unless",
	"click here to verify",
	"update your payment",
	"confirm your email address",
	"security alert",
	"unauthorized access",
}

// Brand impersonation in email body (when sender doesn't match).
var emailBrandNames = []string{
	"paypal", "microsoft", "apple", "google", "amazon",
	"netflix", "facebook", "instagram", "bank of",
	"wells fargo", "chase", "citibank",
}

// emailBrandInWords matches the brands whose letters also occur in ordinary
// words and names, such as "purchase". Each must stand alone, or start a word
// that impersonation glues to it.
var emailBrandInWords = regexp.MustCompile(`(?:^|\PL)(apple|amazon|chase|bank of)` +
	`(?:id|(?:pay|support|secur|service|account|billing|online|bank|help|care|alert|verif|team|prime|store)\pL*)?(?:$|\PL)`)

// namesEmailBrand reports whether a lowercase From header names the brand.
func namesEmailBrand(fromLower, brand string) bool {
	switch brand {
	case "apple", "amazon", "chase", "bank of":
		// Adjacent matches share the separating character.
		for {
			m := emailBrandInWords.FindStringSubmatchIndex(fromLower)
			if m == nil {
				return false
			}
			if fromLower[m[2]:m[3]] == brand {
				return true
			}
			fromLower = fromLower[m[3]:]
		}
	}
	return strings.Contains(fromLower, brand)
}

// CheckOutboundEmailContent samples outbound email content from Exim spool
// for phishing URLs, credential harvesting language, suspicious mailers,
// and Reply-To mismatches.
func CheckOutboundEmailContent(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	// Read recent outbound messages from the Exim main log
	lines := tailCheckedLog(ctx, "email_content", platform.EximMainLog, 200)
	if len(lines) == 0 {
		return nil
	}

	scanned := make(map[string]bool) // avoid scanning same message twice

	for _, line := range lines {
		msgID, sender, ok := eximlog.Arrival(line)
		if !ok || sender == "<>" {
			continue // not an arrival, or a bounce
		}
		// Outbound means submitted here: an authenticated mailbox or a local
		// caller. Inbound mail from other servers is not this check's job.
		if !eximlog.IsSubmission(line) {
			continue
		}
		if scanned[msgID] {
			continue
		}
		scanned[msgID] = true

		// Scan the message
		result := scanEximMessage(ctx, msgID, sender)
		if result != nil {
			findings = append(findings, *result)
		}
	}

	return findings
}

// scanEximMessage reads an Exim spool message and checks for suspicious content.
func scanEximMessage(ctx context.Context, msgID, sender string) *alert.Finding {
	var headerPath, bodyPath string
	for _, dir := range eximSpoolMessageDirs(msgID) {
		h := filepath.Join(dir, msgID+"-H")
		b := filepath.Join(dir, msgID+"-D")
		_, err := osFS.Stat(h)
		if err == nil {
			headerPath = h
			bodyPath = b
			break
		}
		markScanReadError(ctx, "email_content", err)
	}

	if headerPath == "" {
		return nil // message already delivered/removed from spool
	}

	var indicators []string

	// Keep checks within the bounded prefix, even when padding exceeds the
	// field parser's per-line limit. The MIME parser already handles long
	// lines within this buffer and retains headers preceding a malformed tail.
	headerData, truncated, err := readRegularFileHead(headerPath, maxSpoolHeaderBytes)
	if err != nil {
		// Exim removes a message as soon as it is delivered.
		markScanReadError(ctx, "email_content", err)
		return nil
	}
	mimeHeaders := emime.ParseSpoolMIMEHeaders(headerData)
	parsed, err := emailspool.ParseHeadersReader(bytes.NewReader(headerData))
	if truncated || parsed.Incomplete || errors.Is(err, bufio.ErrTooLong) {
		markCheckIncomplete(ctx, "email_content")
	}
	if err != nil {
		parsed = emailspool.Headers{
			From:      mimeHeaders.Get("From"),
			ReplyTo:   mimeHeaders.Get("Reply-To"),
			XMailer:   mimeHeaders.Get("X-Mailer"),
			UserAgent: mimeHeaders.Get("User-Agent"),
		}
	}

	// Check 1: Reply-To mismatch
	if parsed.From != "" && parsed.ReplyTo != "" {
		fromDomain := emailspool.ExtractDomain(parsed.From)
		replyDomain := emailspool.ExtractDomain(parsed.ReplyTo)
		if fromDomain != "" && replyDomain != "" && fromDomain != replyDomain {
			indicators = append(indicators, fmt.Sprintf("Reply-To mismatch: From=%s, Reply-To=%s", fromDomain, replyDomain))
		}
	}

	// Check 2: Suspicious X-Mailer (fall back to User-Agent, which the
	// emailspool parser surfaces alongside the other RFC 5322 fields).
	mailer := parsed.XMailer
	if mailer == "" {
		mailer = parsed.UserAgent
	}
	if mailer != "" {
		mailerLower := strings.ToLower(mailer)
		isSafe := false
		for _, safe := range safeMailers {
			if strings.Contains(mailerLower, safe) {
				isSafe = true
				break
			}
		}
		if !isSafe {
			for _, suspicious := range suspiciousMailers {
				if strings.Contains(mailerLower, suspicious) {
					indicators = append(indicators, fmt.Sprintf("suspicious mailer: %s", strings.TrimSpace(mailer)))
					break
				}
			}
		}
	}

	// Check 3: Spoofed display name (brand name in From: but sender is not that brand)
	if parsed.From != "" {
		fromLower := strings.ToLower(parsed.From)
		senderDomain := emailspool.ExtractDomain(sender)
		for _, brand := range emailBrandNames {
			if namesEmailBrand(fromLower, brand) && !strings.Contains(strings.ToLower(senderDomain), brand) {
				indicators = append(indicators, fmt.Sprintf("spoofed brand in From: '%s' (actual sender: %s)", strings.TrimSpace(parsed.From), sender))
				break
			}
		}
	}

	// Read and analyze a bounded body sample; the rest of the body is never
	// read into memory.
	unreadable := false
	bodyData, _, err := readRegularFileHead(bodyPath, emailBodySampleSize)
	markScanReadError(ctx, "email_content", err)
	if len(bodyData) > 0 {
		// Only the exact Exim marker is framing; arbitrary body text ending
		// in -D must remain available to the transfer decoder.
		if marker, body, ok := bytes.Cut(bodyData, []byte("\n")); ok && string(bytes.TrimSuffix(marker, []byte("\r"))) == msgID+"-D" {
			bodyData = body
		}
		decoded, complete := decodeBase64Body(bodyData, mimeHeaders.Values("Content-Type"), mimeHeaders.Values("Content-Transfer-Encoding")...)
		if !complete {
			markCheckIncomplete(ctx, "email_content")
			unreadable = true
			indicators = append(indicators, "message parts nested too deeply or too complex to read completely")
		}
		// Count each indicator category once across all readings.
		text := strings.ToLower(string(bodyData) + "\n" + decoded)
		indicators = append(indicators, bodyContentIndicators(text)...)
	}

	// Require at least two independent indicators before alerting. A lone weak
	// signal (Reply-To mismatch, one brand word, one suspicious header) fires
	// on ordinary legitimate mail, so a single indicator is not enough. Only a
	// message built to exhaust the scan is unreadable.
	if len(indicators) < 2 && !unreadable {
		return nil
	}

	severity := alert.High
	if len(indicators) >= 3 {
		severity = alert.Critical
	}

	_, senderDomain := alert.SplitEmail(sender)
	// Action targets must survive redaction of attacker-controlled sender
	// text at persistence boundaries. Keep that text out of the ID message.
	return &alert.Finding{
		Severity: severity,
		Check:    "email_phishing_content",
		Message:  fmt.Sprintf("Suspicious outbound email (message: %s)", msgID),
		Details:  fmt.Sprintf("Envelope sender: %s\nIndicators:\n- %s", sender, strings.Join(indicators, "\n- ")),
		Domain:   senderDomain,
		Mailbox:  sender,
	}
}

// bodyContentIndicators runs the phishing-URL and credential-harvesting content
// checks over the lowercased raw and decoded body text.
func bodyContentIndicators(bodyLower string) []string {
	var indicators []string

	for _, pattern := range emailPhishPatterns {
		if strings.Contains(bodyLower, pattern) {
			indicators = append(indicators, fmt.Sprintf("phishing URL pattern: %s", pattern))
			break
		}
	}

	harvestCount := 0
	for _, phrase := range emailPhishLanguage {
		if strings.Contains(bodyLower, phrase) {
			harvestCount++
		}
	}
	if harvestCount >= 2 {
		indicators = append(indicators, fmt.Sprintf("credential harvesting language (%d phrases)", harvestCount))
	}

	return indicators
}

// maxMIMEWalkBytes bounds the body text one message can make the walk read.
// Nested parts with several types each would otherwise double it per level.
const maxMIMEWalkBytes = 64 * emailBodySampleSize

// decodeBase64Body walks actual MIME parts instead of searching body text for
// header names. Boundaries are case-sensitive and only delimit their enclosing
// multipart; other dash lines remain part of the lenient base64 input. Mail
// clients disagree on which of several types counts, so each one is followed.
// complete is false when those readings need more work than one message is
// allowed. The plain reading of every part comes first and is never cut off.
func decodeBase64Body(raw []byte, contentTypes []string, transferEncodings ...string) (decoded string, complete bool) {
	var decodedParts []string
	known := map[string]bool{}
	left := maxMIMEWalkBytes
	complete = true
	plain := true
	var walk func([]byte, []string, []string, int)
	walk = func(body []byte, types, encodings []string, depth int) {
		// Match attachment extraction's nesting bound for attacker-written MIME.
		if depth >= 16 && len(body) > 0 {
			complete = false
			return
		}
		if left < 0 {
			return
		}
		readings := [][]byte{body}
		// Clients can choose different copies of a repeated encoding.
		// Decode each supported one once, including on wrapper parts.
		used := make(map[string]bool)
		for rawEncoding := range emime.CommentReadings(encodings) {
			cte := emime.ParseTransferEncoding(rawEncoding)
			if used[cte] || cte != "base64" && cte != "quoted-printable" {
				continue
			}
			used[cte] = true
			for _, variant := range emime.DecodeTransferVariants(cte, body) {
				if len(variant) == 0 {
					continue
				}
				if !known[string(variant)] {
					known[string(variant)] = true
					decodedParts = append(decodedParts, string(variant))
				}
				if !plain && !bytes.Equal(variant, body) {
					left -= len(variant)
					readings = append(readings, variant)
				}
			}
		}
		seen := map[[2]string]bool{}
		for ct := range emime.CommentReadings(types) {
			// Only the budgeted pass may branch, including when a
			// single header has two readings of its comments.
			if plain && len(seen) != 0 {
				break
			}
			if strings.Count(ct, ";") > emime.MaxMediaParameters {
				complete = false
				continue
			}
			mediaType, boundaries, all := emime.ParseContentType(ct)
			complete = complete && all
			if plain {
				boundaries = boundaries[:1]
			}
			for _, boundary := range boundaries {
				multipart := strings.HasPrefix(mediaType, "multipart/") && boundary != ""
				key := [2]string{mediaType, boundary}
				if seen[key] || !multipart && mediaType != "message/rfc822" && mediaType != "message/global" {
					continue
				}
				seen[key] = true
				visit := func(part []byte) {
					if !multipart && (bytes.HasPrefix(part, []byte("From ")) || bytes.HasPrefix(part, []byte(">From "))) {
						_, part, _ = bytes.Cut(part, []byte("\n"))
					}
					reader := bufio.NewReader(bytes.NewReader(part))
					headers, err := textproto.NewReader(reader).ReadMIMEHeader()
					if err != nil {
						// A damaged part must not hide its siblings.
						return
					}
					data, _ := io.ReadAll(reader)
					emime.NormalizeContentHeaders(headers)
					partTypes := headers.Values("Content-Type")
					if mediaType == "multipart/digest" {
						if len(partTypes) == 0 {
							partTypes = []string{"message/rfc822"}
						}
						for i, typ := range partTypes {
							if typ == "" {
								partTypes[i] = "message/rfc822"
							}
						}
					}
					walk(data, partTypes, headers.Values("Content-Transfer-Encoding"), depth+1)
				}
				for _, reading := range readings {
					if !plain {
						if left -= len(reading) + 1; left < 0 {
							return
						}
					}
					if multipart {
						visitBase64MIMEParts(reading, boundary, visit)
					} else {
						visit(reading)
					}
				}
			}
		}
	}
	walk(raw, contentTypes, transferEncodings, 0)
	plain = false
	walk(raw, contentTypes, transferEncodings, 0)
	return strings.Join(decodedParts, "\n"), complete && left >= 0
}

// Frame parts before parsing their headers so malformed headers cannot stop
// iteration at the next sibling. A clipped final part is still worth scanning.
func visitBase64MIMEParts(body []byte, boundary string, visit func([]byte)) {
	// Readers drop spaces at the end of a delimiter line.
	delimiter := "--" + strings.TrimRight(boundary, "\r\n \t")
	closing := delimiter + "--"
	start := -1
	for offset := 0; offset < len(body); {
		end := bytes.IndexByte(body[offset:], '\n')
		next := len(body)
		if end >= 0 {
			next = offset + end + 1
		}
		line := strings.TrimRight(string(body[offset:next]), "\r\n \t")
		if line == delimiter || line == closing {
			if start >= 0 {
				visit(body[start:offset])
			}
			if line == closing {
				return
			}
			start = next
		}
		offset = next
	}
	if start >= 0 {
		visit(body[start:])
	}
}
