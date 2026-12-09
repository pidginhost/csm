package centralproto

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	cpt "github.com/pidginhost/csm/internal/centralproto/centralprototest"
)

var testNow = time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)

func pubOf(label string) ed25519.PublicKey { return cpt.Key(label).Public().(ed25519.PublicKey) }

func idOf(label string) string { return KeyID(pubOf(label)) }

func testTrust() Trust {
	return Trust{Roots: Roots{Primary: pubOf("root-a"), Recovery: pubOf("root-b")}}
}

func certPayload(signing string, notBefore, notAfter time.Time) map[string]any {
	return map[string]any{
		"key_id":     idOf(signing),
		"public_key": base64.RawURLEncoding.EncodeToString(pubOf(signing)),
		"not_before": notBefore.Format(cpt.TimeLayout),
		"not_after":  notAfter.Format(cpt.TimeLayout),
	}
}

var (
	certFrom = testNow.Add(-time.Hour)
	certTo   = testNow.Add(time.Hour)
)

func TestOpenCert(t *testing.T) {
	trust := testTrust()
	valid := cpt.Cert(cpt.Key("root-a"), pubOf("sig-1"), certFrom, certTo)
	if c, ok := openCert(valid, trust, testNow); !ok || c.rootID != idOf("root-a") || c.keyID != idOf("sig-1") || !c.pub.Equal(pubOf("sig-1")) {
		t.Fatalf("valid root-a cert: %+v, %v", c, ok)
	}
	if c, ok := openCert(cpt.Cert(cpt.Key("root-b"), pubOf("sig-1"), certFrom, certTo), trust, testNow); !ok || c.rootID != idOf("root-b") {
		t.Fatalf("root-b cert: %+v, %v", c, ok)
	}
	if _, ok := openCert(cpt.Cert(cpt.Key("root-x"), pubOf("sig-1"), certFrom, certTo), trust, testNow); ok {
		t.Error("root-x cert accepted")
	}
	if _, ok := openCert(valid, trust, certTo.Add(time.Second)); ok {
		t.Error("cert accepted one second after not_after")
	}
	if _, ok := openCert(valid, trust, certFrom.Add(-time.Second)); ok {
		t.Error("cert accepted one second before not_before")
	}
	for _, at := range []time.Time{certTo, certFrom} {
		if _, ok := openCert(valid, trust, at); !ok {
			t.Errorf("cert refused at %v, a validity bound", at)
		}
	}
	wrongID := certPayload("sig-1", certFrom, certTo)
	wrongID["key_id"] = idOf("sig-2")
	if _, ok := openCert(cpt.File(wrongID, cpt.Sig{Key: cpt.Key("root-a"), Typ: TypeCert}), trust, testNow); ok {
		t.Error("cert with sig-2's id over sig-1's key accepted")
	}
	noEnd := certPayload("sig-1", certFrom, certTo)
	delete(noEnd, "not_after")
	if _, ok := openCert(cpt.File(noEnd, cpt.Sig{Key: cpt.Key("root-a"), Typ: TypeCert}), trust, testNow); ok {
		t.Error("cert without not_after accepted")
	}
	shortKey := certPayload("sig-1", certFrom, certTo)
	shortKey["public_key"] = base64.RawURLEncoding.EncodeToString(pubOf("sig-1")[:31])
	if _, ok := openCert(cpt.File(shortKey, cpt.Sig{Key: cpt.Key("root-a"), Typ: TypeCert}), trust, testNow); ok {
		t.Error("cert with a 31-byte key accepted")
	}
	if _, ok := openCert(cpt.File(certPayload("sig-1", certFrom, certTo), cpt.Sig{Key: cpt.Key("root-a"), Typ: TypeRevocation}), trust, testNow); ok {
		t.Error("cert with typ csm-revocation accepted")
	}

	// ed25519.Verify panics on a short key: an empty Trust must refuse, not crash.
	nilKid := cpt.File(certPayload("sig-1", certFrom, certTo), cpt.Sig{Key: cpt.Key("root-a"), Typ: TypeCert, Kid: KeyID(nil)})
	if _, ok := openCert(nilKid, Trust{}, testNow); ok {
		t.Error("cert accepted under empty roots")
	}

	revoked := testTrust()
	revoked.RevokedRoots = map[string]bool{idOf("root-a"): true}
	if _, ok := openCert(valid, revoked, testNow); ok {
		t.Error("root-a cert accepted while root-a is revoked")
	}
	both := cpt.File(certPayload("sig-1", certFrom, certTo),
		cpt.Sig{Key: cpt.Key("root-a"), Typ: TypeCert}, cpt.Sig{Key: cpt.Key("root-b"), Typ: TypeCert})
	if c, ok := openCert(both, revoked, testNow); !ok || c.rootID != idOf("root-b") {
		t.Fatalf("cert signed by both roots with root-a revoked: %+v, %v", c, ok)
	}
}

func listSig(t *testing.T, header map[string]any, kid string) jwsSig {
	t.Helper()
	raw := cpt.File(map[string]any{}, cpt.Sig{Key: cpt.Key("sig-1"), Typ: TypeSnapshot, Kid: kid, Header: header})
	f, err := parseFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f.sigs[0]
}

func TestVerifyListSig(t *testing.T) {
	trust := testTrust()
	cert := json.RawMessage(cpt.Cert(cpt.Key("root-a"), pubOf("sig-1"), certFrom, certTo))
	withCert := map[string]any{"csm_cert": cert}

	p, ok := verifyListSig(listSig(t, withCert, ""), TypeSnapshot, trust, testNow)
	if !ok || p != (Provenance{SigningKeyID: idOf("sig-1"), RootKeyID: idOf("root-a")}) {
		t.Fatalf("ok path: %+v, %v", p, ok)
	}
	if _, ok := verifyListSig(listSig(t, withCert, ""), TypeDiff, trust, testNow); ok {
		t.Error("snapshot signature verified as a diff")
	}
	if _, ok := verifyListSig(listSig(t, withCert, idOf("sig-2")), TypeSnapshot, trust, testNow); ok {
		t.Error("kid mismatch verified")
	}
	keyRevoked := testTrust()
	keyRevoked.RevokedKeys = map[string]bool{idOf("sig-1"): true}
	if _, ok := verifyListSig(listSig(t, withCert, ""), TypeSnapshot, keyRevoked, testNow); ok {
		t.Error("revoked signing key verified")
	}
	if _, ok := verifyListSig(listSig(t, nil, ""), TypeSnapshot, trust, testNow); ok {
		t.Error("signature without a cert verified")
	}
	if _, ok := verifyListSig(listSig(t, map[string]any{"csm_cert": nil}, ""), TypeSnapshot, trust, testNow); ok {
		t.Error("signature with csm_cert null verified")
	}
	otherCert := map[string]any{"csm_cert": json.RawMessage(cpt.Cert(cpt.Key("root-a"), pubOf("sig-2"), certFrom, certTo))}
	if _, ok := verifyListSig(listSig(t, otherCert, idOf("sig-2")), TypeSnapshot, trust, testNow); ok {
		t.Error("sig-1 signature verified under sig-2's cert")
	}
}

func revocation(signer string, kid, rootID string, withIssued bool) json.RawMessage {
	payload := map[string]any{"root_id": rootID}
	if withIssued {
		payload["issued_at"] = testNow.Format(cpt.TimeLayout)
	}
	return cpt.File(payload, cpt.Sig{Key: cpt.Key(signer), Typ: TypeRevocation, Kid: kid})
}

func TestValidRevocation(t *testing.T) {
	trust := testTrust()
	cases := []struct {
		name string
		raw  json.RawMessage
		want bool
	}{
		{"root-b revokes root-a", revocation("root-b", "", idOf("root-a"), true), true},
		{"root-b revokes root-b", revocation("root-b", "", idOf("root-b"), true), false},
		{"root-a revokes root-b", revocation("root-a", "", idOf("root-b"), true), false},
		{"root-a revokes root-a", revocation("root-a", "", idOf("root-a"), true), false},
		{"root-x under root-b's kid", revocation("root-x", idOf("root-b"), idOf("root-a"), true), false},
		{"missing issued_at", revocation("root-b", "", idOf("root-a"), false), false},
		{"not JSON", json.RawMessage(`not json`), false},
		{"cert typ", cpt.File(map[string]any{"root_id": idOf("root-a"), "issued_at": testNow.Format(cpt.TimeLayout)}, cpt.Sig{Key: cpt.Key("root-b"), Typ: TypeCert}), false},
	}
	for _, c := range cases {
		if got := validRevocation(c.raw, trust); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	trust.RevokedRoots = map[string]bool{idOf("root-b"): true}
	if validRevocation(revocation("root-b", "", idOf("root-a"), true), trust) {
		t.Error("accepted a revocation signed by the revoked recovery root")
	}
}

func TestParseRoots(t *testing.T) {
	a := base64.RawURLEncoding.EncodeToString(pubOf("root-a"))
	b := base64.RawURLEncoding.EncodeToString(pubOf("root-b"))
	r, err := ParseRoots(a, b)
	if err != nil || !r.Primary.Equal(pubOf("root-a")) || !r.Recovery.Equal(pubOf("root-b")) {
		t.Fatalf("ParseRoots = %+v, %v", r, err)
	}
	for name, pair := range map[string][2]string{
		"31-byte key": {base64.RawURLEncoding.EncodeToString(pubOf("root-a")[:31]), b},
		"padded key":  {base64.URLEncoding.EncodeToString(pubOf("root-a")), b},
		"equal keys":  {a, a},
		"empty":       {"", b},
	} {
		if _, err := ParseRoots(pair[0], pair[1]); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want malformed", name, err)
		}
	}
}

func TestRootTrusted(t *testing.T) {
	trust := testTrust()
	if !trust.RootTrusted(idOf("root-a")) || !trust.RootTrusted(idOf("root-b")) || trust.RootTrusted(idOf("root-x")) || trust.RootTrusted("") {
		t.Fatal("RootTrusted wrong for the unrevoked pair")
	}
	trust.RevokedRoots = map[string]bool{idOf("root-a"): true}
	if trust.RootTrusted(idOf("root-a")) || !trust.RootTrusted(idOf("root-b")) {
		t.Fatal("RootTrusted wrong after root A's revocation")
	}
}

// A revocation is permanent: an old primary a release later ships as the
// recovery root stays untrusted in that slot.
func TestRevokedRecoveryRootIsUntrusted(t *testing.T) {
	trust := testTrust()
	trust.RevokedRoots = map[string]bool{idOf("root-b"): true}
	if trust.RootTrusted(idOf("root-b")) || !trust.RootTrusted(idOf("root-a")) {
		t.Fatal("RootTrusted wrong with the recovery root revoked")
	}
	cert := cpt.Cert(cpt.Key("root-b"), pubOf("sig-1"), certFrom, certTo)
	if _, ok := openCert(cert, trust, testNow); ok {
		t.Error("accepted a certificate signed by the revoked recovery root")
	}
	if _, _, err := OpenDiscovery(signedDiscovery(discoveryPayload(), "root-b"), trust); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("discovery signed only by the revoked recovery root: %v", err)
	}
	// Nor can the revoked root revoke the current primary.
	p := discoveryPayload()
	p["root_revocations"] = []any{revocation("root-b", "", idOf("root-a"), true)}
	d, revoked, err := OpenDiscovery(signedDiscovery(p, "root-a"), trust)
	if err != nil || len(revoked) != 0 || d.Root.RootKeyID != idOf("root-a") {
		t.Fatalf("revocation by the revoked recovery root applied: %v, %v", revoked, err)
	}
}

func TestCertValidityAtFractionalSecond(t *testing.T) {
	raw := cpt.Cert(cpt.Key("root-a"), pubOf("sig-1"), certFrom, certTo)
	for _, now := range []time.Time{certFrom.Add(-time.Nanosecond), certTo.Add(time.Nanosecond)} {
		if _, ok := openCert(raw, testTrust(), now); ok {
			t.Errorf("accepted certificate outside its validity at %v", now)
		}
	}
}
