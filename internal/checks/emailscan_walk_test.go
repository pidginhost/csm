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
