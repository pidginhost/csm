package webmfa

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCodeRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for _, tc := range []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	} {
		if got := Code(secret, Step(time.Unix(tc.unix, 0))); got != tc.want {
			t.Errorf("Code at %d = %q, want %q", tc.unix, got, tc.want)
		}
	}
}

func TestMatchStepSkew(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	cur := Step(now)
	for _, d := range []int64{-1, 0, 1} {
		step, ok := MatchStep(secret, Code(secret, cur+d), now)
		if !ok || step != cur+d {
			t.Errorf("offset %d: got step %d ok %v, want %d true", d, step, ok, cur+d)
		}
	}
	for _, d := range []int64{-2, 2} {
		if step, ok := MatchStep(secret, Code(secret, cur+d), now); ok {
			t.Errorf("offset %d matched step %d", d, step)
		}
	}
	if _, ok := MatchStep(secret, "12a456", now); ok {
		t.Error("malformed code matched")
	}
}

func TestMatchStepRefusesEmptySecret(t *testing.T) {
	now := time.Unix(1234567890, 0)
	for _, secret := range [][]byte{nil, {}} {
		if step, ok := MatchStep(secret, Code(secret, Step(now)), now); ok {
			t.Errorf("empty secret %#v matched step %d", secret, step)
		}
	}
}

func TestParseCode(t *testing.T) {
	for _, in := range []string{"123456", " 123 456 "} {
		if got, ok := ParseCode(in); !ok || got != "123456" {
			t.Errorf("ParseCode(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"12345", "1234567", "12a456", "", "１２３４５６"} {
		if got, ok := ParseCode(in); ok {
			t.Errorf("ParseCode(%q) accepted %q", in, got)
		}
	}
}

func TestSecretRoundTrip(t *testing.T) {
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 20 || len(b) != 20 {
		t.Fatalf("secret lengths %d %d, want 20", len(a), len(b))
	}
	if bytes.Equal(a, b) {
		t.Fatal("two secrets are equal")
	}
	enc := EncodeSecret(a)
	if strings.Contains(enc, "=") {
		t.Errorf("encoding %q has padding", enc)
	}
	dec, err := DecodeSecret(enc)
	if err != nil || !bytes.Equal(dec, a) {
		t.Errorf("round trip: %x %v, want %x", dec, err, a)
	}
}

func TestURIEscapesAccount(t *testing.T) {
	secret := []byte("12345678901234567890")
	raw := URI(secret, "ops admin@host")
	if strings.Contains(raw, "ops admin") {
		t.Fatalf("account not escaped: %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" {
		t.Errorf("scheme/host = %q/%q", u.Scheme, u.Host)
	}
	if u.Path != "/CSM:ops admin@host" {
		t.Errorf("path = %q", u.Path)
	}
	q := u.Query()
	if q.Get("issuer") != "CSM" || q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("query = %v", q)
	}
	if q.Get("secret") != EncodeSecret(secret) {
		t.Errorf("secret = %q", q.Get("secret"))
	}

	raw = URI(secret, "evil:ops")
	if !strings.HasPrefix(raw, "otpauth://totp/CSM:evil%3Aops?") {
		t.Errorf("colon not escaped: %q", raw)
	}
	u, err = url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/CSM:evil:ops" {
		t.Errorf("parsed path %q", u.Path)
	}
}
