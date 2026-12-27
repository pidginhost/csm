package mime

import (
	"slices"
	"strings"
	"testing"
)

func TestAmbiguousMailReadings(t *testing.T) {
	archive := encodedZip(t)
	inner := "Content-Type: multipart/mixed; boundary=B\r\n\r\n" + zipPart(t)
	for name, tc := range map[string]struct{ header, body string }{
		"comment before type":                 {"(note) multipart/mixed; boundary=B", zipPart(t)},
		"comment in type":                     {"message/(note)rfc822", inner},
		"space in type":                       {"message/ rfc822", inner},
		"second type":                         {"text/plain, multipart/mixed; boundary=B", zipPart(t)},
		"comment before quoted name":          {`text/plain; name=(note) "x.zip"`, archive},
		"comment in parameter":                {`text/plain; name (label=x) = "x.zip"`, archive},
		"comment hides parameter":             {`text/plain; (key=value) name="x.zip"`, archive},
		"repeated name with different suffix": {`text/plain; name="x"; name="x".zip`, archive},
		"continuation split escape":           {`text/plain; name*0*=utf-8''x%2; name*1*=Ezip`, archive},
	} {
		headers := []string{"Content-Type: " + tc.header}
		if tc.body == archive {
			headers = append(headers, "Content-Transfer-Encoding: base64")
		}
		for where, r := range parseBothWays(t, headers, tc.body) {
			if !r.Partial && !slices.Contains(partNames(r), "run.exe") {
				t.Errorf("%s %s: complete without archive contents: %v", where, name, partNames(r))
			}
		}
	}
}

func TestAmbiguousEncodingAndBoundary(t *testing.T) {
	for _, headers := range [][]string{
		{"Content-Type: application/octet-stream", "Content-Transfer-Encoding: 7bit; base64"},
		{"Content-Type: application/octet-stream", "Content-Transfer-Encoding: base64; x=(unfinished"},
		{"Content-Type: multipart/mixed; boundary=B; boundary=B other"},
		{"Content-Type: multipart/mixed; boundary=B; boundary*0=B; boundary*0=B other"},
	} {
		body := "cGF5bG9hZA=="
		if len(headers) == 1 {
			body = zipPart(t)
		}
		for where, r := range parseBothWays(t, headers, body) {
			if !r.Partial {
				t.Errorf("%s %v reported complete", where, headers)
			}
		}
	}
}

func TestDigestEmptyTypeConflictsWithText(t *testing.T) {
	body := "--D\r\nContent-Type: text/plain\r\nContent-Type:\r\n\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" + zipPart(t) + "\r\n--D--\r\n"
	r := parseWithLimits(t, "multipart/digest; boundary=D", body, DefaultLimits())
	if !r.Partial && !slices.Contains(partNames(r), "run.exe") {
		t.Error("empty type inside a digest can name a message")
	}
}

func TestMediaParameterWorkBound(t *testing.T) {
	var r ExtractionResult
	parseMediaHeader("text/plain"+strings.Repeat("; x=a", 1<<16)+"; name=x.zip", &r)
	if !r.Partial {
		t.Fatal("unbounded header parameter list read as complete")
	}
}

func TestSpaceBeforeMailHeaderColon(t *testing.T) {
	for _, headers := range [][]string{
		{"Content-Type : multipart/mixed; boundary=B"},
		{"Content-Type: text/plain", "Content-Type : multipart/mixed; boundary=B"},
	} {
		for where, r := range parseBothWays(t, headers, zipPart(t)) {
			if !r.Partial && !slices.Contains(partNames(r), "run.exe") {
				t.Errorf("%s %q complete without archive", where, headers)
			}
		}
	}
}

func TestAlternateMediaReadings(t *testing.T) {
	archive := encodedZip(t)
	msg := "Content-Type: multipart/mixed; boundary=B\r\n\r\n" + zipPart(t)
	for name, tc := range map[string]struct {
		headers []string
		body    string
	}{
		"comment inside subtype":   {[]string{"Content-Type: message/rfc(note)822"}, msg},
		"joined types":             {[]string{"Content-Type: text/plain multipart/mixed; boundary=B"}, zipPart(t)},
		"later malformed text":     {[]string{"Content-Type: text/plain", "Content-Type: text/plain, multipart/mixed; boundary=B"}, zipPart(t)},
		"quote closes inside name": {[]string{`Content-Type: text/plain; a="unfinished; name="x.zip"`, "Content-Transfer-Encoding: base64"}, archive},
		"same first reading":       {[]string{`Content-Type: text/plain; name="x.zip/a"; name=x.zip/a`, "Content-Transfer-Encoding: base64"}, archive},
		"split comment in key":     {[]string{`Content-Type: text/plain; na(note)me="x.zip"`, "Content-Transfer-Encoding: base64"}, archive},
		"invalid preceding value":  {[]string{"X-Note: bad\x00value", "Content-Type: multipart/mixed; boundary=B"}, zipPart(t)},
	} {
		for where, r := range parseBothWays(t, tc.headers, tc.body) {
			if !r.Partial && !slices.Contains(partNames(r), "run.exe") {
				t.Errorf("%s %s: complete without archive contents: %v", where, name, partNames(r))
			}
		}
	}
}

func TestTransferParameterWorkBound(t *testing.T) {
	cte := "Content-Transfer-Encoding: base64" + strings.Repeat("; x=a", 1<<14)
	for where, r := range parseBothWays(t, []string{"Content-Type: application/octet-stream", cte}, "YQ==") {
		if !r.Partial {
			t.Errorf("%s unbounded encoding parameter list reported complete", where)
		}
	}
}

func TestConflictingSubtypeAndNameSyntax(t *testing.T) {
	archive := encodedZip(t)
	msg := "Content-Type: multipart/mixed; boundary=B\r\n\r\n" + zipPart(t)
	for _, tc := range []struct{ header, body string }{
		{"Content-Type: message/rfc 822", msg},
		{"Content-Type: text/plain; charset=utf-8, multipart/mixed; boundary=B", zipPart(t)},
		{"Content-Type: text/plain; charset=utf-8 multipart/mixed; boundary=B", zipPart(t)},
		{`Content-Disposition: attachment; filename*="utf-8''x.zip/a"; filename*=utf-8''x.zip/a`, archive},
		{`Content-Disposition: attachment; filename*0=x.zip/a`, archive},
		{`Content-Disposition: attachment; filename*0="x.zip/a"; filename*0=x.zip/a`, archive},
	} {
		headers := []string{tc.header}
		if tc.body == archive {
			headers = append(headers, "Content-Transfer-Encoding: base64")
		}
		for where, r := range parseBothWays(t, headers, tc.body) {
			if !r.Partial && !slices.Contains(partNames(r), "run.exe") {
				t.Errorf("%s %q complete without archive", where, tc.header)
			}
		}
	}
	for _, disposition := range []string{"inline, attachment", "inline; size=5, attachment"} {
		for where, r := range parseBothWays(t, []string{"Content-Type: text/plain", "Content-Disposition: " + disposition}, "hello") {
			if !r.Partial && len(r.Parts) == 0 {
				t.Errorf("%s ignored alternate attachment disposition %q", where, disposition)
			}
		}
	}
}

func TestDispositionWordInFilename(t *testing.T) {
	headers := []string{"Content-Disposition: attachment; filename=my attachment.zip", "Content-Transfer-Encoding: base64"}
	for where, r := range parseBothWays(t, headers, encodedZip(t)) {
		if r.Partial || !slices.Contains(partNames(r), "run.exe") {
			t.Errorf("%s parts %v, unexpected incomplete scan %q", where, partNames(r), r.PartialReason)
		}
	}
}

// Readers disagree on spaces at the end of a boundary.
func TestBoundaryEndingInSpace(t *testing.T) {
	for _, header := range []string{`boundary="B "`, "boundary*=''B%20", "boundary*0=B; boundary*1=\" \"", `boundary=B; boundary="B "`} {
		for _, body := range []string{zipPart(t), "--B\r\n\r\nhello\r\n--B--\r\n" + zipPart(t), "--B \r\n\r\nhello\r\n" + zipPart(t) + "\r\n--B --\r\n"} {
			for where, r := range parseBothWays(t, []string{"Content-Type: multipart/mixed; " + header}, body) {
				if !r.Partial && !slices.Contains(partNames(r), "run.exe") {
					t.Errorf("%s %s: complete without archive contents: %v", where, header, partNames(r))
				}
			}
		}
	}
}
