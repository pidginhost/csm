package mime

import (
	"encoding/base64"
	"os"
	"slices"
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
