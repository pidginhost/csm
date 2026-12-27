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
