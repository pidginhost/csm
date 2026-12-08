// Package centralprototest produces signed central protocol files for tests.
// It derives keys the way the published vectors do, and it does not import
// the reader, so the two cross-check each other.
package centralprototest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

// TimeLayout is the protocol's only time form.
const TimeLayout = "2006-01-02T15:04:05Z"

// Key returns the test key for label: its Ed25519 seed is the SHA-256 of
// "csm-vector " followed by the label. Never trust or enroll these keys.
func Key(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("csm-vector " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// KeyID is "ed25519-" and the lowercase hex of the first 8 bytes of the
// SHA-256 of the public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519-" + hex.EncodeToString(sum[:8])
}

// Sig describes one signature of a file.
type Sig struct {
	Key ed25519.PrivateKey
	Typ string
	// Kid defaults to the key id of Key.
	Kid string
	// Protected replaces the default {"alg":"EdDSA","kid":Kid,"typ":Typ}.
	Protected map[string]any
	// Header is the unprotected header; nil omits it.
	Header map[string]any
	// Signature replaces the computed signature bytes.
	Signature []byte
}

// File returns a General JSON Serialization JWS over payload. A []byte
// payload is used as is; anything else is JSON encoded.
func File(payload any, sigs ...Sig) []byte {
	body, ok := payload.([]byte)
	if !ok {
		body = mustJSON(payload)
	}
	enc := base64.RawURLEncoding
	payloadB64 := enc.EncodeToString(body)
	out := struct {
		Payload    string           `json:"payload"`
		Signatures []map[string]any `json:"signatures"`
	}{Payload: payloadB64}
	for _, s := range sigs {
		protected := s.Protected
		if protected == nil {
			kid := s.Kid
			if kid == "" {
				kid = KeyID(s.Key.Public().(ed25519.PublicKey))
			}
			protected = map[string]any{"alg": "EdDSA", "kid": kid, "typ": s.Typ}
		}
		protectedB64 := enc.EncodeToString(mustJSON(protected))
		sig := s.Signature
		if sig == nil {
			sig = ed25519.Sign(s.Key, []byte(protectedB64+"."+payloadB64))
		}
		obj := map[string]any{"protected": protectedB64, "signature": enc.EncodeToString(sig)}
		if s.Header != nil {
			obj["header"] = s.Header
		}
		out.Signatures = append(out.Signatures, obj)
	}
	return mustJSON(out)
}

// Cert returns a csm-signing-cert file for signing, signed by root.
func Cert(root ed25519.PrivateKey, signing ed25519.PublicKey, notBefore, notAfter time.Time) json.RawMessage {
	return File(map[string]any{
		"key_id":     KeyID(signing),
		"public_key": base64.RawURLEncoding.EncodeToString(signing),
		"not_before": notBefore.UTC().Format(TimeLayout),
		"not_after":  notAfter.UTC().Format(TimeLayout),
	}, Sig{Key: root, Typ: "csm-signing-cert"})
}

// Revocation returns a csm-revocation file naming rootID, signed by signer.
func Revocation(signer ed25519.PrivateKey, rootID string, issuedAt time.Time) json.RawMessage {
	return File(map[string]any{
		"root_id":   rootID,
		"issued_at": issuedAt.UTC().Format(TimeLayout),
	}, Sig{Key: signer, Typ: "csm-revocation"})
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
