package checks

import (
	"context"
	"strings"
	"testing"
)

func TestMailWalkDepthIsIncomplete(t *testing.T) {
	body := strings.Repeat("Content-Type: message/rfc822\n\n", 17) + "Content-Transfer-Encoding: base64\n\n" + base64Wrap(encodedPhishHTML)
	if _, complete := decodeBase64Body([]byte(body), []string{"message/rfc822"}, ""); complete {
		t.Fatal("unread attachment reported as completely read")
	}
}
func TestMailWalkDigestUsesEmptyTypeDefault(t *testing.T) {
	body := "--B\nContent-Type:\n\nContent-Transfer-Encoding: base64\n\n" + base64Wrap(encodedPhishHTML) + "\n--B--\n"
	decoded, complete := decodeBase64Body([]byte(body), []string{"multipart/digest; boundary=B"}, "")
	if !complete || !strings.Contains(decoded, encodedPhishHTML) {
		t.Fatalf("digest complete=%v decoded=%q", complete, decoded)
	}
}
func TestBrandAfterAnotherBrand(t *testing.T) {
	if !namesEmailBrand("apple amazon billing <sender@example.com>", "amazon") {
		t.Error("second brand was ignored")
	}
}

func TestMailWalkRepeatedBoundary(t *testing.T) {
	body := "--B\nContent-Transfer-Encoding: base64\n\n" + base64Wrap(encodedPhishHTML) + "\n--B--\n"
	for _, ct := range []string{"multipart/mixed; boundary=A; boundary=B", "multipart/mixed; boundary=B; boundary*=utf-8''A"} {
		decoded, complete := decodeBase64Body([]byte(body), []string{ct}, "")
		if complete && !strings.Contains(decoded, encodedPhishHTML) {
			t.Errorf("%s missed alternative boundary", ct)
		}
	}
}

func TestMailWalkEncodedAlternatives(t *testing.T) {
	id := "1aBcDe-000036-11"
	inner := "Content-Type: text/html\nContent-Transfer-Encoding: base64\n\n" + base64Wrap(encodedPhishHTML)
	for name, tc := range map[string]struct {
		headers []string
		body    string
	}{
		"quoted printable":   {[]string{"Content-Type: message/rfc822", "Content-Transfer-Encoding: quoted-printable"}, strings.ReplaceAll(inner, "base64", "base=36=34")},
		"both encodings":     {[]string{"Content-Type: message/rfc822", "Content-Transfer-Encoding: base64", "Content-Transfer-Encoding: quoted-printable"}, strings.ReplaceAll(inner, "base64", "base=36=34")},
		"mailbox separator":  {[]string{"Content-Type: message/rfc822"}, "From a@example.com Mon Jan  1 00:00:00 2026\n" + inner},
		"commented boundary": {[]string{"Content-Type: multipart/mixed; boundary=(note) B"}, "--B\n" + inner + "\n--B--\n"},
		"split boundary":     {[]string{"Content-Type: multipart/mixed; boundary=A(note)B"}, "--AB\n" + inner + "\n--AB--\n"},
		"split type":         {[]string{"Content-Type: message/rfc(note)822"}, inner},
		"split encoding":     {[]string{"Content-Type: message/rfc822"}, strings.ReplaceAll(inner, "base64", "base(note)64")},
	} {
		t.Run(name, func(t *testing.T) {
			requireDecodedPhishing(t, id, eximHeader(id, tc.headers...), id+"-D\n"+tc.body+"\n")
		})
	}
}

func TestMailWalkParameterLimit(t *testing.T) {
	body := "--B\nContent-Transfer-Encoding: base64\n\n" + base64Wrap(encodedPhishHTML) + "\n--B--\n"
	ct := "multipart/mixed" + strings.Repeat("; x=a", 5000) + "; boundary=B"
	if decoded, complete := decodeBase64Body([]byte(body), []string{ct}, ""); complete && !strings.Contains(decoded, encodedPhishHTML) {
		t.Error("discarded boundary reported complete")
	}
}

func TestMailWalkRequiresIndependentIndicators(t *testing.T) {
	id := "1aBcDe-000037-11"
	for _, tc := range []struct{ raw, encoded string }{
		{"verify your account and confirm your identity", "verify your account and confirm your identity. security alert"},
		{"https://bit.ly/example", "https://example.workers.dev/"},
	} {
		header := eximHeader(id, "Content-Type: multipart/mixed; boundary=B")
		body := id + "-D\n--B\n\n" + tc.raw + "\n--B\nContent-Transfer-Encoding: base64\n\n" + base64Wrap(tc.encoded) + "\n--B--\n"
		mockEximSpool(t, id, header, body)
		if got := scanEximMessage(context.Background(), id, "shop@example.com"); got != nil {
			t.Errorf("one type of indicator raised a finding: %s", got.Details)
		}
	}
}

// A type that clients can join or cut in different ways is either followed or
// reported, never passed over in silence.
func TestMailWalkUnclearBoundaryIsReported(t *testing.T) {
	part := "\nContent-Transfer-Encoding: base64\n\n" + base64Wrap(encodedPhishHTML) + "\n--"
	for name, tc := range map[string]struct{ ct, boundary string }{
		"escape before param":   {`multipart/mixed; boundary="A\B" charset=utf-8`, "AB"},
		"single quoted piece":   {"multipart/mixed; boundary*0='A'; boundary*1=B", "AB"},
		"single quoted space":   {"multipart/mixed; boundary='A B'", "A B"},
		"single quotes":         {"multipart/mixed; boundary='AB'", "AB"},
		"raw escaped piece":     {`multipart/mixed; boundary*0="A\B"; boundary*1=C`, "ABC"},
		"short token":           {"multipart/mixed; boundary=AB/C", "AB"},
		"short piece":           {"multipart/mixed; boundary*0=AB/C; boundary*1=D", "ABD"},
		"short extended":        {"multipart/mixed; boundary*=utf-8''AB/C", "AB"},
		"literal parentheses":   {"multipart/mixed; boundary=A(B)C", "A(B)C"},
		"later type":            {"text/plain; multipart/mixed; boundary=B", "B"},
		"missing value":         {"multipart/mixed; boundary=", "B"},
		"repeated first piece":  {"multipart/mixed; boundary*0=A; boundary*0=X; boundary*1=B", "XB"},
		"repeated second piece": {"multipart/mixed; boundary*0=A; boundary*1=B; boundary*1=Y", "AY"},
		"boundary behind value": {"multipart/mixed; charset=utf-8 boundary=B", "B"},
		"spaced boundary":       {"multipart/mixed; boundary=A B", "A B"},
		"escaped boundary":      {`multipart/mixed; boundary="A\B"`, "AB"},
		"mixed piece forms":     {"multipart/mixed; boundary*0=A; boundary*0*=X; boundary*1=B", "XB"},
		"missing piece":         {"multipart/mixed; boundary*0=A; boundary*2=B", "AB"},
		"split escape":          {"multipart/mixed; boundary*0*=A%4; boundary*1*=2", "AB"},
		"unknown charset":       {"multipart/mixed; boundary*=utf-16''AB", "A?B"},
		"repeated encoded":      {"multipart/mixed; boundary*=''A; boundary*=''A B", "A B"},
		"space at the end":      {`multipart/mixed; boundary="B "`, "B"},
		"encoded space":         {"multipart/mixed; boundary*=''B%20", "B"},
		"two types":             {"text/plain, multipart/mixed; boundary=B", "B"},
		"padded before":         {"multipart/mixed" + strings.Repeat("; x=a", 5000) + "; boundary=B", "B"},
		"padded behind":         {"multipart/mixed; boundary=B" + strings.Repeat(";", 5000), "B"},
	} {
		body := "--" + tc.boundary + part + tc.boundary + "--\n"
		decoded, complete := decodeBase64Body([]byte(body), []string{tc.ct})
		if complete && !strings.Contains(decoded, encodedPhishHTML) {
			t.Errorf("%s: unread part reported as complete", name)
		}
	}
	// One reader ends the message at the first closing line, another goes on.
	body := "--B\n\nhello\n--B--\n--B " + part + "B --\n"
	if decoded, complete := decodeBase64Body([]byte(body), []string{`multipart/mixed; boundary="B "`}); complete && !strings.Contains(decoded, encodedPhishHTML) {
		t.Error("part behind an early closing line reported as complete")
	}
	for _, ct := range []string{
		"multipart/mixed; boundary*0=A; boundary*1=B",
		`multipart/mixed; boundary="AB"; charset=utf-8`,
		`multipart/mixed; boundary="AB" charset=utf-8`,
		"multipart/mixed; boundary=AB charset=utf-8",
		"multipart/mixed; boundary*0*=us-ascii''%41; boundary*1=B",
		"text/plain; charset=us-ascii (plain)",
		"",
		"text/html UTF-8",
		"text/html UTF-8; name=message.html",
		"text/plain; boundary*1=A",
		`text/plain; boundary="B "`,
		"text/plain; charset=UTF-8 name=message.txt",
		"text/html charset=utf-8; name=message.html",
		"text/html; charset=utf-8, text/plain",
		"text/html charset=UTF-8",
		"html",
	} {
		decoded, complete := decodeBase64Body([]byte("--AB"+part+"AB--\n"), []string{ct})
		if !complete || strings.HasPrefix(ct, "multipart") != strings.Contains(decoded, encodedPhishHTML) {
			t.Errorf("ordinary type %q: complete=%t", ct, complete)
		}
	}
}
