package centralproto

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/centralproto/centralprototest"
)

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

var fakeSig = b64(strings.Repeat("x", 64))

func sigJSON(protected string) string {
	return `{"protected":"` + b64(protected) + `","signature":"` + fakeSig + `"}`
}

func fileJSON(payloadB64 string, sigs ...string) string {
	return `{"payload":"` + payloadB64 + `","signatures":[` + strings.Join(sigs, ",") + `]}`
}

const okProtected = `{"alg":"EdDSA","kid":"k","typ":"csm-list-snapshot"}`

// padObject returns a JSON object of exactly n bytes.
func padObject(n int) string {
	const head, tail = `{"alg":"EdDSA","x":"`, `"}`
	return head + strings.Repeat("a", n-len(head)-len(tail)) + tail
}

func TestParseFileAcceptsLimits(t *testing.T) {
	// 3072 bytes encode to exactly 4096 characters.
	ok := []string{
		fileJSON(b64("{}"), sigJSON(padObject(3072))),
		fileJSON(b64("{}"), `{"protected":"`+b64(okProtected)+`","header":{"x":"`+strings.Repeat("a", 16384-8)+`"},"signature":"`+fakeSig+`"}`),
		fileJSON(b64("{}"), sigJSON(okProtected), sigJSON(okProtected), sigJSON(okProtected), sigJSON(okProtected)),
	}
	for i, in := range ok {
		if _, err := parseFile([]byte(in)); err != nil {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestParseFileRefuses(t *testing.T) {
	sig := sigJSON(okProtected)
	surrogate := `{"alg":"EdDSA","typ":"` + "\\" + `ud800"}`
	cases := map[string]string{
		"deep unknown member":     `{"signatures":[` + sig + `],"payload":"e30","extra":` + nested(maxNesting) + `}`,
		"not an object":           `[]`,
		"payload missing":         `{"signatures":[` + sig + `]}`,
		"payload number":          `{"payload":1,"signatures":[` + sig + `]}`,
		"signatures missing":      `{"payload":"e30"}`,
		"signatures object":       `{"payload":"e30","signatures":{}}`,
		"signatures empty":        fileJSON("e30"),
		"five signatures":         fileJSON("e30", sig, sig, sig, sig, sig),
		"signature is a string":   fileJSON("e30", `"x"`),
		"signature missing":       fileJSON("e30", `{"protected":"`+b64(okProtected)+`"}`),
		"signature number":        fileJSON("e30", `{"protected":"`+b64(okProtected)+`","signature":1}`),
		"protected 4098 chars":    fileJSON("e30", sigJSON(padObject(3073))),
		"protected number":        fileJSON("e30", `{"protected":1,"signature":"`+fakeSig+`"}`),
		"protected null":          fileJSON("e30", `{"protected":null,"signature":"`+fakeSig+`"}`),
		"protected array":         fileJSON("e30", sigJSON(`[]`)),
		"protected not JSON":      fileJSON("e30", sigJSON(`{"alg":`)),
		"header null":             fileJSON("e30", `{"protected":"`+b64(okProtected)+`","header":null,"signature":"`+fakeSig+`"}`),
		"header array":            fileJSON("e30", `{"protected":"`+b64(okProtected)+`","header":[],"signature":"`+fakeSig+`"}`),
		"header 16385 bytes":      fileJSON("e30", `{"protected":"`+b64(okProtected)+`","header":{"x":"`+strings.Repeat("a", 16385-8)+`"},"signature":"`+fakeSig+`"}`),
		"padded payload":          fileJSON("e30=", sig),
		"payload bad alphabet":    fileJSON("e3+", sig),
		"signature padded":        fileJSON("e30", `{"protected":"`+b64(okProtected)+`","signature":"`+fakeSig+`="}`),
		"repeated payload":        `{"payload":"e30","payload":"e30","signatures":[` + sig + `]}`,
		"repeated kid":            fileJSON("e30", sigJSON(`{"alg":"EdDSA","kid":"a","kid":"b"}`)),
		"repeated sig member":     fileJSON("e30", `{"protected":"`+b64(okProtected)+`","signature":"`+fakeSig+`","signature":"`+fakeSig+`"}`),
		"surrogate in protected":  fileJSON("e30", sigJSON(surrogate)),
		"surrogate in sig member": fileJSON("e30", `{"`+"\\"+`udc00":1,"protected":"`+b64(okProtected)+`","signature":"`+fakeSig+`"}`),
		"payload not UTF-8":       fileJSON(base64.RawURLEncoding.EncodeToString([]byte{0xff}), sig),
		"file not UTF-8":          "{\"payload\":\"e30\",\"x\":\"\xff\",\"signatures\":[" + sig + "]}",
	}
	for name, in := range cases {
		if _, err := parseFile([]byte(in)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want malformed", name, err)
		}
	}
}

func TestUnusableSignatures(t *testing.T) {
	cases := map[string]string{
		"protected absent": `{"signature":"` + fakeSig + `"}`,
		"alg absent":       sigJSON(`{"kid":"k","typ":"t"}`),
		"alg null":         sigJSON(`{"alg":null}`),
		"alg none":         sigJSON(`{"alg":"none"}`),
		"alg HS256":        sigJSON(`{"alg":"HS256"}`),
		"alg lowercase":    sigJSON(`{"alg":"eddsa"}`),
		"alg number":       sigJSON(`{"alg":1}`),
		"crit null":        sigJSON(`{"alg":"EdDSA","crit":null}`),
		"crit empty":       sigJSON(`{"alg":"EdDSA","crit":[]}`),
		"crit listed":      sigJSON(`{"alg":"EdDSA","crit":["x"]}`),
		"kid number":       sigJSON(`{"alg":"EdDSA","kid":1}`),
		"typ object":       sigJSON(`{"alg":"EdDSA","typ":{}}`),
	}
	for name, sig := range cases {
		f, err := parseFile([]byte(fileJSON("e30", sig)))
		if err != nil {
			t.Errorf("%s: parse err %v", name, err)
			continue
		}
		if f.sigs[0].usable {
			t.Errorf("%s: signature usable", name)
		}
	}
	f, err := parseFile([]byte(fileJSON("e30", sigJSON(`{"alg":"EdDSA","kid":null,"typ":null}`))))
	if err != nil || !f.sigs[0].usable || f.sigs[0].kid != "" || f.sigs[0].typ != "" {
		t.Fatalf("null kid/typ: %+v, %v", f, err)
	}
	f, err = parseFile([]byte(fileJSON("e30", sigJSON(okProtected))))
	if err != nil || !f.sigs[0].usable || f.sigs[0].kid != "k" || f.sigs[0].typ != TypeSnapshot {
		t.Fatalf("ok signature: %+v, %v", f, err)
	}
	if string(f.payload) != "{}" || f.sigs[0].protected != b64(okProtected) || string(f.sigs[0].payload) != "e30" || len(f.sigs[0].sig) != 64 {
		t.Fatal("parsed signing input differs from wire values")
	}
}

func TestCertHeader(t *testing.T) {
	withHeader := func(h string) string {
		return fileJSON("e30", `{"protected":"`+b64(okProtected)+`","header":`+h+`,"signature":"`+fakeSig+`"}`)
	}
	for in, want := range map[string]string{
		withHeader(`{"csm_cert":null}`):          "",
		withHeader(`{"jwk":{"x":1}}`):            "",
		withHeader(`{"csm_cert":{"payload":1}}`): `{"payload":1}`,
	} {
		f, err := parseFile([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if string(f.sigs[0].cert) != want {
			t.Errorf("cert = %q, want %q", f.sigs[0].cert, want)
		}
	}
}

func sig1Verify(s jwsSig, _ string) (Provenance, bool) {
	pub := centralprototest.Key("sig-1").Public().(ed25519.PublicKey)
	return Provenance{SigningKeyID: s.kid}, s.verify(pub)
}

func TestShortSignatureDoesNotVerify(t *testing.T) {
	raw := centralprototest.File(map[string]any{}, centralprototest.Sig{Key: centralprototest.Key("sig-1"), Typ: TypeSnapshot, Signature: make([]byte, 63)})
	f, err := parseFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.selectType([]string{TypeSnapshot}, sig1Verify); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("err = %v, want untrusted", err)
	}
}

func TestSelectTypeListRule(t *testing.T) {
	key := centralprototest.Key("sig-1")
	good := func(typ string) centralprototest.Sig { return centralprototest.Sig{Key: key, Typ: typ} }
	bad := func(typ string) centralprototest.Sig {
		return centralprototest.Sig{Key: key, Typ: typ, Signature: make([]byte, 64)}
	}
	list := []string{TypeDiff, TypeSnapshot}
	payload := map[string]any{}
	cases := []struct {
		name    string
		sigs    []centralprototest.Sig
		want    string
		wantErr error
	}{
		{"snapshot then failing diff", []centralprototest.Sig{good(TypeSnapshot), bad(TypeDiff)}, TypeSnapshot, nil},
		{"failing diff then snapshot", []centralprototest.Sig{bad(TypeDiff), good(TypeSnapshot)}, TypeSnapshot, nil},
		{"both verify", []centralprototest.Sig{good(TypeSnapshot), good(TypeDiff)}, TypeDiff, nil},
		{"discovery only", []centralprototest.Sig{good(TypeDiscovery)}, "", ErrWrongType},
		{"no usable signature", []centralprototest.Sig{{Key: key, Protected: map[string]any{"alg": "none", "typ": TypeSnapshot}}}, "", ErrUntrusted},
		{"list signature fails", []centralprototest.Sig{bad(TypeSnapshot), good(TypeDiscovery)}, "", ErrUntrusted},
	}
	for _, c := range cases {
		f, err := parseFile(centralprototest.File(payload, c.sigs...))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, _, err := f.selectType(list, sig1Verify)
		if got != c.want || !errors.Is(err, c.wantErr) || (c.wantErr == nil && err != nil) {
			t.Errorf("%s: got %q, %v; want %q, %v", c.name, got, err, c.want, c.wantErr)
		}
	}
	f, _ := parseFile(centralprototest.File(payload, good(TypeDiscovery)))
	if !f.hasUsable(TypeDiscovery) || f.hasUsable(TypeSnapshot) {
		t.Error("hasUsable wrong")
	}
}

func TestSignatureLimitStopsBeforeFifthValue(t *testing.T) {
	sig := sigJSON(okProtected)
	// Even an unfinished fifth value is past the limit. Its contents cannot
	// change the reason for refusal.
	_, limitErr := parseFile([]byte(fileJSON("e30", sig, sig, sig, sig, sig)))
	_, err := parseFile([]byte(fileJSON("e30", sig, sig, sig, sig, "{")))
	if !errors.Is(limitErr, ErrMalformed) || !errors.Is(err, ErrMalformed) || err.Error() != limitErr.Error() {
		t.Fatalf("unfinished fifth signature: %v, want the same limit error as five complete signatures (%v)", err, limitErr)
	}
}
