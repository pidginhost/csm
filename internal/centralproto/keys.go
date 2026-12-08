package centralproto

import (
	"crypto/ed25519"
	"encoding/json"
	"time"
)

// Roots are the two root public keys a reader trusts: the primary, root A,
// and the recovery root, root B.
type Roots struct {
	Primary, Recovery ed25519.PublicKey
}

// ParseRoots reads two base64url Ed25519 public keys.
func ParseRoots(primary, recovery string) (Roots, error) {
	a, err := parseKey(primary)
	if err != nil {
		return Roots{}, err
	}
	b, err := parseKey(recovery)
	if err != nil {
		return Roots{}, err
	}
	if a.Equal(b) {
		return Roots{}, malformed("primary and recovery roots are the same key")
	}
	return Roots{Primary: a, Recovery: b}, nil
}

func parseKey(s string) (ed25519.PublicKey, error) {
	b, err := decodeB64(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, malformed("public key is not 32 bytes")
	}
	return ed25519.PublicKey(b), nil
}

// Trust is what a reader verifies against: its roots, the root ids revoked
// by a valid root B revocation, and the signing key ids its discovery
// document revokes.
type Trust struct {
	Roots        Roots
	RevokedRoots map[string]bool
	RevokedKeys  map[string]bool
}

// rootKey returns the root a kid names: root A unless revoked, root B always.
func (t Trust) rootKey(kid string) (ed25519.PublicKey, bool) {
	for _, k := range []ed25519.PublicKey{t.Roots.Primary, t.Roots.Recovery} {
		if len(k) != ed25519.PublicKeySize || KeyID(k) != kid {
			continue
		}
		if k.Equal(t.Roots.Primary) && t.RevokedRoots[kid] {
			return nil, false
		}
		return k, true
	}
	return nil, false
}

func verifyRoot(s jwsSig, typ string, t Trust) (Provenance, bool) {
	if !s.usable || s.typ != typ {
		return Provenance{}, false
	}
	key, ok := t.rootKey(s.kid)
	if !ok || !ed25519.Verify(key, s.input, s.sig) {
		return Provenance{}, false
	}
	return Provenance{RootKeyID: s.kid}, true
}

type cert struct {
	pub           ed25519.PublicKey
	keyID, rootID string
}

// openCert accepts a signing certificate at now. Any failure is false: a
// broken certificate only makes the signature carrying it fail.
func openCert(raw json.RawMessage, t Trust, now time.Time) (cert, bool) {
	f, err := parseFile(raw)
	if err != nil {
		return cert{}, false
	}
	_, prov, err := f.selectType([]string{TypeCert}, func(s jwsSig, typ string) (Provenance, bool) {
		return verifyRoot(s, typ, t)
	})
	if err != nil {
		return cert{}, false
	}
	p, err := decodeObject(f.payload)
	if err != nil {
		return cert{}, false
	}
	keyID, err1 := p.str("key_id")
	pubB64, err2 := p.str("public_key")
	notBefore, err3 := p.time("not_before")
	notAfter, err4 := p.time("not_after")
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return cert{}, false
	}
	pub, err := parseKey(pubB64)
	if err != nil || KeyID(pub) != keyID || !within(now, notBefore, notAfter) {
		return cert{}, false
	}
	return cert{pub: pub, keyID: keyID, rootID: prov.RootKeyID}, true
}

// within is from <= now <= to with both ends included, at whole seconds:
// the protocol's times name whole seconds, so to is valid until it ends.
func within(now, from, to time.Time) bool {
	now = now.Truncate(time.Second)
	return !now.Before(from) && !now.After(to)
}

// verifyListSig checks a list signature against the certificate in its
// unprotected header.
func verifyListSig(s jwsSig, typ string, t Trust, now time.Time) (Provenance, bool) {
	if !s.usable || s.typ != typ || s.cert == nil {
		return Provenance{}, false
	}
	c, ok := openCert(s.cert, t, now)
	if !ok || s.kid != c.keyID || t.RevokedKeys[c.keyID] || !ed25519.Verify(c.pub, s.input, s.sig) {
		return Provenance{}, false
	}
	return Provenance{SigningKeyID: c.keyID, RootKeyID: c.rootID}, true
}

// validRevocation reports whether raw is root B revoking root A. Every other
// revocation is ignored without error. It does not consult RevokedRoots:
// root B is never revoked.
func validRevocation(raw json.RawMessage, roots Roots) bool {
	if len(roots.Primary) != ed25519.PublicKeySize || len(roots.Recovery) != ed25519.PublicKeySize {
		return false
	}
	f, err := parseFile(raw)
	if err != nil {
		return false
	}
	recoveryID := KeyID(roots.Recovery)
	_, _, err = f.selectType([]string{TypeRevocation}, func(s jwsSig, _ string) (Provenance, bool) {
		ok := s.kid == recoveryID && ed25519.Verify(roots.Recovery, s.input, s.sig)
		return Provenance{RootKeyID: s.kid}, ok
	})
	if err != nil {
		return false
	}
	p, err := decodeObject(f.payload)
	if err != nil {
		return false
	}
	rootID, err := p.str("root_id")
	if err != nil {
		return false
	}
	if _, err := p.time("issued_at"); err != nil {
		return false
	}
	return rootID == KeyID(roots.Primary)
}
