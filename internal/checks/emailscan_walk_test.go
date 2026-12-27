package checks

import (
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
