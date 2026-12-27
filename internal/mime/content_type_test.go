package mime

import (
	"encoding/base64"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func partNames(r *ExtractionResult) []string {
	var names []string
	for _, p := range r.Parts {
		names = append(names, p.Filename)
	}
	return names
}

// zipPart is one multipart/mixed body with boundary B holding x.zip.
func zipPart(t *testing.T) string {
	t.Helper()
	return buildMultipartBody("B", "x.zip", "application/zip", buildZipArchive(t, map[string][]byte{"run.exe": []byte("MZ-test")}))
}

func TestMalformedContentTypeStillScansAttachments(t *testing.T) {
	want := []string{"x.zip", "run.exe"}
	body := zipPart(t)
	for _, ct := range []string{
		`multipart/mixed; foo; boundary="B"`,
		`multipart/mixed; charset=a; charset=b; boundary="B"`,
		`multipart/mixed; boundary="B"; boundary="B"`,
		`multipart/mixed boundary="B"`,
		`multipart/mixed (note); boundary="B"`,
		`multipart/mixed; x="a;b\";c"; =; boundary="B"`,
		`Multipart/Mixed; foo; BOUNDARY=B`,
	} {
		result := parseWithLimits(t, ct, body, DefaultLimits())
		if got := partNames(result); !slices.Equal(got, want) || result.Partial {
			t.Errorf("top level %q: parts=%v partial=%v (%s)", ct, got, result.Partial, result.PartialReason)
		}
		nested := "--A\r\nContent-Type: " + ct + "\r\n\r\n" + body + "\r\n--A--\r\n"
		result = parseWithLimits(t, `multipart/mixed; boundary="A"`, nested, DefaultLimits())
		if got := partNames(result); !slices.Equal(got, want) || result.Partial {
			t.Errorf("nested %q: parts=%v partial=%v (%s)", ct, got, result.Partial, result.PartialReason)
		}
	}
}

func TestUnusableContentTypeIsIncompleteScan(t *testing.T) {
	body := zipPart(t)
	for _, ct := range []string{
		`multipart/mixed`,
		`multipart/mixed; boundary=""`,
		`multipart/mixed; boundary=B x`,
		`multipart/mixed; boundary="A"; boundary="B"`,
		`multipart / mixed; boundary="B"`,
	} {
		if result := parseWithLimits(t, ct, body, DefaultLimits()); !result.Partial {
			t.Errorf("top level %q: parts=%v reported as fully scanned", ct, partNames(result))
		}
		nested := "--A\r\nContent-Type: " + ct + "\r\n\r\n" + body + "\r\n--A--\r\n"
		if result := parseWithLimits(t, `multipart/mixed; boundary="A"`, nested, DefaultLimits()); !result.Partial {
			t.Errorf("nested %q: parts=%v reported as fully scanned", ct, partNames(result))
		}
	}
}

func TestMalformedTextContentTypeStaysComplete(t *testing.T) {
	for _, ct := range []string{
		`text/html charset=utf-8`,
		`text/plain; charset=a; charset=b`,
		`text/plain;; charset=utf-8`,
		`text/plain; charset="utf-8`,
	} {
		result := parseWithLimits(t, ct, "hello", DefaultLimits())
		if len(result.Parts) != 0 || result.Partial {
			t.Errorf("%q: parts=%v partial=%v (%s)", ct, partNames(result), result.Partial, result.PartialReason)
		}
	}
}

func TestMalformedDispositionStillNamesAttachment(t *testing.T) {
	want := []string{"x.zip", "run.exe"}
	archive := base64.StdEncoding.EncodeToString(buildZipArchive(t, map[string][]byte{"run.exe": []byte("MZ-test")}))
	for _, disp := range []string{
		`attachment; foo; filename="x.zip"`,
		`attachment; size=1; size=2; filename="x.zip"`,
	} {
		body := "--B\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: " + disp + "\r\n\r\n" + archive + "\r\n--B--\r\n"
		result := parseWithLimits(t, `multipart/mixed; boundary=B`, body, DefaultLimits())
		if got := partNames(result); !slices.Equal(got, want) {
			t.Errorf("%q: parts=%v", disp, got)
		}
	}
}

func TestConflictingAttachmentNamesAreIncompleteScan(t *testing.T) {
	body := "--B\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"a.txt\"; filename=\"b.zip\"\r\n\r\ndata\r\n--B--\r\n"
	result := parseWithLimits(t, `multipart/mixed; boundary=B`, body, DefaultLimits())
	if len(result.Parts) != 1 || !result.Partial {
		t.Errorf("parts=%v partial=%v", partNames(result), result.Partial)
	}
}

func TestSinglePartTextWithAttachmentNameIsScanned(t *testing.T) {
	archive := base64.StdEncoding.EncodeToString(buildZipArchive(t, map[string][]byte{"run.exe": []byte("MZ-test")}))
	for _, tc := range []struct{ ct, disp string }{
		{`text/plain; name="x.zip"`, ""},
		{`text/plain`, `attachment; filename="x.zip"`},
		{`text/plain; name="x.zip"`, `attachment; filename="x.zip"`},
	} {
		h, d := buildEximSpool(t, tc.ct, archive)
		f, err := os.OpenFile(h, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		extra := eximHdr(' ', "Content-Transfer-Encoding: base64")
		if tc.disp != "" {
			extra += eximHdr(' ', "Content-Disposition: "+tc.disp)
		}
		if _, err = f.WriteString(extra); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		result, err := ParseSpoolMessage(h, d, DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(result.Close)
		if got := partNames(result); !slices.Equal(got, []string{"x.zip", "run.exe"}) || result.Partial {
			t.Errorf("%q %q: parts=%v partial=%v", tc.ct, tc.disp, got, result.Partial)
		}
	}
}

// attachedMessage is a multipart body holding inner as a forwarded message.
func attachedMessage(headers, inner string) string {
	return "--A\r\nContent-Type: text/plain\r\n\r\nSee below.\r\n--A\r\n" + headers + "\r\n" + inner + "\r\n--A--\r\n"
}

func TestAttachedMessageAttachmentsAreScanned(t *testing.T) {
	const outer = `multipart/mixed; boundary="A"`
	want := []string{"unnamed_attachment", "x.zip", "run.exe"}
	msg := "Subject: fwd\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" + zipPart(t)
	single := "Subject: fwd\r\nContent-Type: application/zip; name=x.zip\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(buildZipArchive(t, map[string][]byte{"run.exe": []byte("MZ-test")}))
	for name, body := range map[string]string{
		"plain":       attachedMessage("Content-Type: message/rfc822\r\n", msg),
		"base64":      attachedMessage("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n", base64.StdEncoding.EncodeToString([]byte(msg))),
		"utf8 type":   attachedMessage("Content-Type: message/global\r\n", msg),
		"mbox line":   attachedMessage("Content-Type: message/rfc822\r\n", "From a@example.com Mon Jan  1 00:00:00 2026\r\n"+msg),
		"single part": attachedMessage("Content-Type: message/rfc822\r\n", single),
	} {
		result := parseWithLimits(t, outer, body, DefaultLimits())
		if got := partNames(result); !slices.Equal(got, want) || result.Partial {
			t.Errorf("%s: parts=%v partial=%v (%s)", name, got, result.Partial, result.PartialReason)
		}
	}

	twice := attachedMessage("Content-Type: message/rfc822\r\n", "Content-Type: message/rfc822\r\n\r\n"+msg)
	result := parseWithLimits(t, outer, twice, DefaultLimits())
	if got := partNames(result); !slices.Contains(got, "run.exe") || result.Partial {
		t.Errorf("message in message: parts=%v partial=%v (%s)", got, result.Partial, result.PartialReason)
	}
	result = parseWithLimits(t, "message/rfc822", msg, DefaultLimits())
	if got := partNames(result); !slices.Contains(got, "run.exe") || result.Partial {
		t.Errorf("top level message: parts=%v partial=%v (%s)", got, result.Partial, result.PartialReason)
	}
}

func TestAttachedMessageCompleteness(t *testing.T) {
	const outer = `multipart/mixed; boundary="A"`
	for name, tc := range map[string]struct {
		inner   string
		partial bool
	}{
		"bounce with headers only": {"Subject: undelivered\r\nFrom: a@example.com", false},
		"bounce with empty body":   {"Subject: undelivered\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n", false},
		"plain text message":       {"Subject: hi\r\n\r\nhello", false},
		"broken header":            {"Subject: hi\r\nnot a header\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" + zipPart(t), true},
		"oversized header":         {"Subject: " + strings.Repeat("x", 1<<20) + "\r\n\r\nhello", true},
	} {
		result := parseWithLimits(t, outer, attachedMessage("Content-Type: message/rfc822\r\n", tc.inner), DefaultLimits())
		if result.Partial != tc.partial || len(result.Parts) == 0 || result.Parts[0].Filename != "unnamed_attachment" {
			t.Errorf("%s: parts=%v partial=%v (%s)", name, partNames(result), result.Partial, result.PartialReason)
		}
	}
}

func TestAttachedMessageNestingIsBounded(t *testing.T) {
	msg := strings.Repeat("Content-Type: message/rfc822\r\n\r\n", 200) + "Subject: end\r\n\r\nx"
	limits := DefaultLimits()
	result := parseWithLimits(t, "message/rfc822", msg, limits)
	if !result.Partial || len(result.Parts) > maxMIMENestingDepth+1 {
		t.Errorf("parts=%d partial=%v", len(result.Parts), result.Partial)
	}
}

// parseSpoolHeaders parses a message with the given header lines, the way
// Exim spools them.
func parseSpoolHeaders(t *testing.T, headers []string, body string) *ExtractionResult {
	t.Helper()
	h, d := buildEximSpool(t, "", body)
	data := "id-H\nuser 1 1\n<a@example.com>\n0 0\n\n"
	for _, line := range headers {
		data += eximHdr(' ', line)
	}
	if err := os.WriteFile(h, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ParseSpoolMessage(h, d, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(result.Close)
	return result
}

// parseBothWays parses one part as a whole message and as a multipart part.
func parseBothWays(t *testing.T, headers []string, body string) map[string]*ExtractionResult {
	t.Helper()
	nested := "--A\r\n" + strings.Join(headers, "\r\n") + "\r\n\r\n" + body + "\r\n--A--\r\n"
	return map[string]*ExtractionResult{
		"message": parseSpoolHeaders(t, headers, body),
		"part":    parseWithLimits(t, `multipart/mixed; boundary="A"`, nested, DefaultLimits()),
	}
}

func encodedZip(t *testing.T) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(buildZipArchive(t, map[string][]byte{"run.exe": []byte("MZ-test")}))
}

func TestMalformedBoundaryIsRecoveredAndReported(t *testing.T) {
	body := zipPart(t)
	for _, tc := range []struct {
		ct        string
		recovered bool
	}{
		{`multipart/mixed; boundary=B x`, true},
		{`multipart/mixed; boundary=B (note)`, true},
		{`multipart/mixed; boundary="B`, true},
		{`multipart/mixed; boundary="B; charset=utf-8`, true},
		{`multipart/mixed; boundary="B" x`, true},
		{`multipart/mixed; boundary=B x; boundary="A"`, true},
		{`multipart/mixed; boundary=A x; boundary="B"`, false},
		{`multipart/mixed; boundary=" B"; boundary="B"`, false},
		{`multipart/mixed; boundary=A; boundary*=utf-8''B`, true},
		{`multipart/mixed; boundary*=utf-7''B`, true},
		{`multipart/mixed; foo=a boundary="B"`, false},
		{`multipart/mixed; foo="a" boundary="B"`, false},
	} {
		headers := []string{"Content-Type: " + tc.ct}
		for where, result := range parseBothWays(t, headers, body) {
			got := partNames(result)
			if !result.Partial || slices.Contains(got, "run.exe") != tc.recovered {
				t.Errorf("%s %q: parts=%v partial=%v (%s)", where, tc.ct, got, result.Partial, result.PartialReason)
			}
		}
	}
}

func TestUnquotedBoundaryWithSpecialsIsComplete(t *testing.T) {
	body := strings.ReplaceAll(zipPart(t), "--B", "------=_Part:1/2")
	headers := []string{"Content-Type: multipart/mixed; boundary=----=_Part:1/2"}
	for where, result := range parseBothWays(t, headers, body) {
		if got := partNames(result); !slices.Equal(got, []string{"x.zip", "run.exe"}) || result.Partial {
			t.Errorf("%s: parts=%v partial=%v (%s)", where, got, result.Partial, result.PartialReason)
		}
	}
}

func TestArchiveNameReadingsAreExpanded(t *testing.T) {
	archive := encodedZip(t)
	for _, tc := range []struct{ ct, disp string }{
		{`text/plain`, `attachment; filename=my file.zip`},
		{`text/plain`, `attachment; filename=x.zip (note)`},
		{`text/plain`, `attachment; filename=copy(1).zip`},
		{`text/plain`, `attachment; filename="x.zip`},
		{`application/octet-stream`, `attachment; filename="x.zip`},
		{`text/plain`, `attachment; filename="x".zip`},
		{`text/plain`, `attachment; filename="x.zi\p"`},
		{`text/plain`, `attachment; filename (note) = "x.zip"`},
		{`text/plain`, `attachment; foo=a"; filename="x.zip"`},
		{`text/plain`, `attachment; foo="a; filename=x.zip`},
		{`text/plain; name="x.zip`, ``},
		{`text/plain; name*=utf-8''x.zip`, ``},
		{`text/plain; name*=iso-8859-1''%72%e4.zip`, ``},
		{`text/plain; name*=x.zip`, ``},
		{`text/plain`, `attachment; filename*=iso-8859-1''x.zip`},
		{`text/plain`, `attachment; filename*="windows-1252''x%2Ezip"`},
		{`text/plain`, `attachment; filename*=utf-8''100%.zip`},
		{`text/plain`, `attachment; filename*=iso-2022-jp''%1B$B%46%7C%1B(B.zip`},
		{`text/plain`, `attachment; filename*0*=iso-8859-1''x; filename*1=".zip"`},
		{`text/plain`, `attachment; filename*1=".zip"; filename*0="x"`},
		{`text/plain`, `attachment; filename="a.txt"; filename*=utf-8''x.zip`},
		{`text/plain`, `attachment; filename="x.zip"; filename*=utf-8''a.txt`},
		{`text/plain; name="=?utf-8?B?eC56aXA=?="`, ``},
		{`text/plain; name="=?koi8-r?Q?=D0.zip?="`, ``},
		{`text/plain; name*0="=?utf-8?B?eC56"; name*1="aXA=?="`, ``},
		{`text/plain; name=a.txt`, `attachment; filename=x.zip`},
		{`text/plain; name=x.zip`, `attachment; filename=a.txt`},
		{`application/octet-stream; name=a.txt`, `attachment; filename=x.zip`},
		{`application/octet-stream; name=x.zip`, `inline; filename=a.txt`},
	} {
		headers := []string{"Content-Type: " + tc.ct, "Content-Transfer-Encoding: base64"}
		if tc.disp != "" {
			headers = append(headers, "Content-Disposition: "+tc.disp)
		}
		for where, result := range parseBothWays(t, headers, archive) {
			got := partNames(result)
			if len(got) != 2 || got[1] != "run.exe" || result.Partial {
				t.Errorf("%s %q %q: parts=%q partial=%v (%s)", where, tc.ct, tc.disp, got, result.Partial, result.PartialReason)
			}
		}
	}
}

func TestUnreadableArchiveNameIsIncompleteScan(t *testing.T) {
	archive := encodedZip(t)
	for _, disp := range []string{
		`attachment; filename*=utf-7''x+AC4AegBpAHA-`,
		`attachment; filename*0="x"; filename*2=".zip"`,
		`attachment; filename*0=x y; filename*1=".zip"`,
		`attachment; filename*z="x.zip"`,
		`attachment; filename="=?utf-7?Q?x+AC4AegBpAHA-?="`,
		`attachment; filename="=?utf-8?B?eC56aXA?="`,
		`attachment; size=1 filename="x.zip"`,
	} {
		headers := []string{"Content-Type: text/plain", "Content-Transfer-Encoding: base64", "Content-Disposition: " + disp}
		for where, result := range parseBothWays(t, headers, archive) {
			if len(result.Parts) == 0 || !result.Partial {
				t.Errorf("%s %q: parts=%q partial=%v", where, disp, partNames(result), result.Partial)
			}
		}
	}
}

func TestTextPartIsStagedOnlyAsAttachment(t *testing.T) {
	for _, tc := range []struct {
		headers []string
		staged  bool
	}{
		{[]string{"Content-Type: text/plain"}, false},
		{[]string{"Content-Type: text/html; charset=utf-8", "Content-Disposition: inline"}, false},
		{[]string{"Content-Type: text/plain", "Content-Disposition: attachment"}, true},
		{[]string{"Content-Type: text/plain", "Content-Disposition: ATTACHMENT; size=1"}, true},
		{[]string{"Content-Type: text/plain", "Content-Disposition: unknown"}, true},
		{[]string{"Content-Type: text/plain", "Content-Disposition: inline; filename=notes.txt"}, true},
		{[]string{"Content-Type: text/plain; name=\"\""}, true},
	} {
		for where, result := range parseBothWays(t, tc.headers, "hello") {
			if (len(result.Parts) == 1) != tc.staged || result.Partial {
				t.Errorf("%s %q: parts=%q partial=%v (%s)", where, tc.headers, partNames(result), result.Partial, result.PartialReason)
			}
		}
	}
}

func TestRepeatedHeadersAreIncompleteScan(t *testing.T) {
	const (
		base64Header = "Content-Transfer-Encoding: base64"
		octets       = "Content-Type: application/octet-stream; name=x.bin"
	)
	archive := encodedZip(t)
	for _, tc := range []struct {
		headers []string
		body    string
		partial bool
	}{
		{[]string{"Content-Type: text/plain", "Content-Type: multipart/mixed; boundary=B"}, zipPart(t), true},
		{[]string{"Content-Type: multipart/mixed; boundary=B", "Content-Type: text/plain"}, zipPart(t), true},
		{[]string{"Content-Type: multipart/mixed; boundary=b", "Content-Type: multipart/mixed; boundary=B"}, zipPart(t), true},
		{[]string{"Content-Type: multipart/mixed; boundary=B", "Content-Type: multipart/mixed; boundary=B"}, zipPart(t), false},
		{[]string{"Content-Type: text/plain", "Content-Type: text/plain; name=x.zip", base64Header}, archive, true},
		{[]string{"Content-Type: text/plain", "Content-Disposition: inline", "Content-Disposition: attachment; filename=x.zip", base64Header}, archive, true},
		{[]string{"Content-Type: application/octet-stream; name=x.bin", "Content-Transfer-Encoding: 7bit", base64Header}, archive, true},
		{[]string{"Content-Type: application/octet-stream; name=x.bin", "Content-Transfer-Encoding: 7bit", "Content-Transfer-Encoding: 8bit"}, "data", false},
		// Any value a client could read otherwise counts, not only the first.
		{[]string{octets, base64Header, base64Header + ", 7bit"}, archive, true},
		{[]string{octets, base64Header + ", 7bit", base64Header}, archive, true},
		{[]string{octets, base64Header, base64Header + " (unclosed, 7bit"}, archive, true},
		{[]string{octets, "Content-Transfer-Encoding: 7bit", "Content-Transfer-Encoding: x-uuencode"}, "data", true},
		{[]string{octets, "Content-Transfer-Encoding: x-uuencode", "Content-Transfer-Encoding: 7bit"}, "data", true},
		{[]string{octets, "Content-Transfer-Encoding: 7bit", "Content-Transfer-Encoding: 8bit", "Content-Transfer-Encoding: 7bit \"; base64"}, "data", true},
		{[]string{octets, base64Header, "Content-Transfer-Encoding: BASE64; x=y"}, archive, false},
		{[]string{"Content-Type: text/plain", `Content-Type: text/plain; a="b" name=x.zip`, base64Header}, archive, true},
		{[]string{`Content-Type: text/plain; a="b" name=x.zip`, "Content-Type: text/plain", base64Header}, archive, true},
		// Sloppy but harmless: a text body whichever header counts.
		{[]string{"Content-Type: text/plain; charset=utf-8", "Content-Type: text/html", "Content-Transfer-Encoding: 7bit", base64Header}, "hello", false},
	} {
		for where, result := range parseBothWays(t, tc.headers, tc.body) {
			if result.Partial != tc.partial {
				t.Errorf("%s %q: parts=%q partial=%v (%s)", where, tc.headers, partNames(result), result.Partial, result.PartialReason)
			}
		}
	}
}

func TestDigestPartsAreMessages(t *testing.T) {
	inner := "Subject: fwd\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" + zipPart(t)
	for _, headers := range []string{"", "Content-Type:\r\n", "Content-Description: one\r\n"} {
		digest := "--D\r\n" + headers + "\r\n" + inner + "\r\n--D\r\nContent-Type: text/plain\r\n\r\nnote\r\n--D--\r\n"
		for where, result := range parseBothWays(t, []string{"Content-Type: multipart/digest; boundary=D"}, digest) {
			if got := partNames(result); !slices.Equal(got, []string{"unnamed_attachment", "x.zip", "run.exe"}) || result.Partial {
				t.Errorf("%s %q: parts=%q partial=%v (%s)", where, headers, got, result.Partial, result.PartialReason)
			}
		}
	}
	// The default holds for direct parts only.
	nested := "--D\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n\r\nhello\r\n--M--\r\n--D--\r\n"
	for where, result := range parseBothWays(t, []string{"Content-Type: multipart/digest; boundary=D"}, nested) {
		if len(result.Parts) != 0 || result.Partial {
			t.Errorf("%s: parts=%q partial=%v (%s)", where, partNames(result), result.Partial, result.PartialReason)
		}
	}
}

// Mail clients read the encoding without comments and parameters. A value no
// client agrees on leaves the attachment scanned as it is, which may not be
// what the recipient opens.
func TestTransferEncodingReadAsClientsDo(t *testing.T) {
	const payload = "cGF5bG9hZA==" // "payload"
	for _, tc := range []struct {
		cte              string
		decoded, partial bool
	}{
		{"base64", true, false},
		{"BASE64;", true, false},
		{"base64 (note)", true, false},
		{"(a (nested) note) base64 ; x=y", true, false},
		{"base64 (unclosed", true, true},
		{"7bit (a (nested) note; base64", false, true},
		{"base64 trailing", true, true},
		{"base64, 7bit", true, true},
		{`"base64"`, false, true},
		{"x-uuencode", false, true},
		{"base-64", false, true},
		{"(base64)", false, true},
		{"", false, false},
		{"7bit", false, false},
		{"8BIT;", false, false},
		{"binary (raw)", false, false},
		// Broken mailers write these for text they did not encode.
		{"8bits", false, false},
		{"7-bit", false, false},
		{"utf-8", false, false},
	} {
		headers := []string{"Content-Type: application/octet-stream; name=x.bin", "Content-Transfer-Encoding: " + tc.cte}
		for where, result := range parseBothWays(t, headers, payload) {
			want := payload
			if tc.decoded {
				want = "payload"
			}
			if len(result.Parts) != 1 {
				t.Fatalf("%s %q: parts=%q", where, tc.cte, partNames(result))
			}
			got, err := io.ReadAll(io.NewSectionReader(result.Parts[0].File, 0, result.Parts[0].Size))
			if err != nil || strings.TrimSpace(string(got)) != want || result.Partial != tc.partial {
				t.Errorf("%s %q: scanned %q partial=%v (%s), error=%v", where, tc.cte, got, result.Partial, result.PartialReason, err)
			}
		}
	}
	// The same word with and without a note is no contradiction.
	headers := []string{"Content-Type: application/octet-stream; name=x.bin", "Content-Transfer-Encoding: base64", "Content-Transfer-Encoding: base64 (note)"}
	for where, result := range parseBothWays(t, headers, payload) {
		if result.Partial {
			t.Errorf("%s: %s", where, result.PartialReason)
		}
	}
}
