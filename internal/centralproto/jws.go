package centralproto

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"slices"
	"unicode/utf8"
)

// The typ of each signed file.
const (
	TypeSnapshot   = "csm-list-snapshot"
	TypeDiff       = "csm-list-diff"
	TypeDiscovery  = "csm-discovery"
	TypeCert       = "csm-signing-cert"
	TypeRevocation = "csm-revocation"
)

const (
	maxSignatures     = 4
	maxProtectedChars = 4096
	maxHeaderBytes    = 16384
)

// Provenance names the keys a file was accepted through: the signing key and
// the root that certified it. A root-signed file sets only RootKeyID.
type Provenance struct {
	SigningKeyID string
	RootKeyID    string
}

type jwsSig struct {
	usable   bool
	kid, typ string
	// All signatures share the encoded payload until one needs verification.
	protected string
	payload   []byte
	sig       []byte
	// cert is the csm_cert of the unprotected header; nil when absent or null.
	cert json.RawMessage
}

type jwsFile struct {
	payload []byte
	sigs    []jwsSig
}

// parseFile reads a General JSON Serialization JWS. Problems in the file are
// malformed; problems inside one signature only make it unusable. The
// payload's JSON is left to the type decoders, which read it before or after
// the signature as the type requires.
func parseFile(raw []byte) (*jwsFile, error) {
	o, err := fileFields(raw, "signatures", maxSignatures)
	if err != nil {
		return nil, err
	}
	// A list payload is most of the file: keep it as a slice of raw.
	payloadB64, err := strText("payload", o["payload"])
	if err != nil {
		return nil, err
	}
	sigsRaw, err := o.array("signatures")
	if err != nil {
		return nil, err
	}
	if len(sigsRaw) == 0 {
		return nil, malformed("signatures must hold 1 to 4 items")
	}
	payload, err := decodeB64Bytes(payloadB64)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(payload) {
		return nil, malformed("payload is not UTF-8")
	}
	f := &jwsFile{payload: payload}
	for _, item := range sigsRaw {
		s, err := parseSig(item, payloadB64)
		if err != nil {
			return nil, err
		}
		f.sigs = append(f.sigs, s)
	}
	return f, nil
}

func parseSig(raw json.RawMessage, payloadB64 []byte) (jwsSig, error) {
	o, err := fileFields(raw, "", 0)
	if err != nil {
		return jwsSig{}, malformed("signature is not an object")
	}
	sigB64, err := o.str("signature")
	if err != nil {
		return jwsSig{}, err
	}
	var s jwsSig
	if s.sig, err = decodeB64(sigB64); err != nil {
		return jwsSig{}, err
	}
	if h, present := o["header"]; present {
		if h[0] != '{' {
			return jwsSig{}, malformed("header is not an object")
		}
		if len(h) > maxHeaderBytes {
			return jwsSig{}, malformed("header too large")
		}
		header, herr := fileFields(h, "", 0)
		if herr != nil {
			return jwsSig{}, herr
		}
		if c, ok := header.get("csm_cert"); ok {
			s.cert = c
		}
	}
	protectedRaw, present := o["protected"]
	if !present {
		return s, nil
	}
	var protectedB64 string
	// A JSON escape takes at most six bytes per base64url character.
	if len(protectedRaw) > 6*maxProtectedChars+2 {
		return jwsSig{}, malformed("protected too long")
	}
	if protectedRaw[0] != '"' || json.Unmarshal(protectedRaw, &protectedB64) != nil {
		return jwsSig{}, malformed("protected is not a string")
	}
	if len(protectedB64) > maxProtectedChars {
		return jwsSig{}, malformed("protected too long")
	}
	decoded, err := decodeB64(protectedB64)
	if err != nil {
		return jwsSig{}, err
	}
	protected, err := decodeObject(decoded)
	if err != nil {
		return jwsSig{}, err
	}
	s.protected, s.payload = protectedB64, payloadB64
	s.usable = usableHeader(protected, &s)
	return s, nil
}

func (s jwsSig) verify(pub ed25519.PublicKey) bool {
	if len(s.sig) != ed25519.SignatureSize {
		return false
	}
	msg := make([]byte, 0, len(s.protected)+1+len(s.payload))
	msg = append(append(append(msg, s.protected...), '.'), s.payload...)
	return ed25519.Verify(pub, msg, s.sig)
}

// usableHeader applies the protected header rules that make one signature
// unusable without refusing the file, and fills kid and typ.
func usableHeader(p object, s *jwsSig) bool {
	if alg, err := p.str("alg"); err != nil || alg != "EdDSA" {
		return false
	}
	if _, present := p["crit"]; present {
		return false
	}
	var ok bool
	if s.kid, ok = nullableString(p, "kid"); !ok {
		return false
	}
	s.typ, ok = nullableString(p, "typ")
	return ok
}

// nullableString reads a member that may be absent, null or a string; absent
// and null read as "".
func nullableString(p object, name string) (string, bool) {
	if !p.has(name) {
		return "", true
	}
	v, err := p.str(name)
	return v, err == nil
}

// selectType returns the first type in types (in preference order) with a
// usable signature of that typ that verifies. A failing signature of one type
// never hides a valid one of another.
func (f *jwsFile) selectType(types []string, verify func(s jwsSig, typ string) (Provenance, bool)) (string, Provenance, error) {
	for _, typ := range types {
		for _, s := range f.sigs {
			if !s.usable || s.typ != typ {
				continue
			}
			if p, ok := verify(s, typ); ok {
				return typ, p, nil
			}
		}
	}
	return "", Provenance{}, f.typeError(types)
}

// typeError is wrong_type when there are usable signatures and none declares
// an expected type, untrusted otherwise.
func (f *jwsFile) typeError(types []string) error {
	anyUsable := false
	for _, s := range f.sigs {
		if !s.usable {
			continue
		}
		if slices.Contains(types, s.typ) {
			return fmt.Errorf("%w: no %v signature verifies", ErrUntrusted, types)
		}
		anyUsable = true
	}
	if anyUsable {
		return fmt.Errorf("%w: no signature of type %v", ErrWrongType, types)
	}
	return fmt.Errorf("%w: no usable signature", ErrUntrusted)
}

func (f *jwsFile) hasUsable(typ string) bool {
	return slices.ContainsFunc(f.sigs, func(s jwsSig) bool { return s.usable && s.typ == typ })
}
