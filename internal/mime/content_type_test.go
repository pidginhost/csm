package mime

import (
	"encoding/base64"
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
