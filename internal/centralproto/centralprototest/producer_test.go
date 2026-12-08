package centralprototest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestKeysMatchSpecTable(t *testing.T) {
	pub := Key("root-a").Public().(ed25519.PublicKey)
	if got := base64.RawURLEncoding.EncodeToString(pub); got != "2WJo4v_jWsepOeWpdKT6SqFIDIm1LMz9RGlw2QOuE3M" {
		t.Fatalf("root-a public key %s", got)
	}
	for label, id := range map[string]string{
		"root-a": "ed25519-b695a9348735850d",
		"root-b": "ed25519-4ea43ca510096b1e",
		"root-x": "ed25519-67e9a46fb081ba63",
		"sig-1":  "ed25519-eb0c22e1cb2683ad",
		"sig-2":  "ed25519-4d4aa76946692a1d",
	} {
		if got := KeyID(Key(label).Public().(ed25519.PublicKey)); got != id {
			t.Errorf("KeyID(%s) = %s, want %s", label, got, id)
		}
	}
}

func TestFileSignsProtectedDotPayload(t *testing.T) {
	key := Key("sig-1")
	raw := File(map[string]any{"a": 1}, Sig{Key: key, Typ: "csm-list-snapshot"})
	var f struct {
		Payload    string `json:"payload"`
		Signatures []struct {
			Protected string `json:"protected"`
			Signature string `json:"signature"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Signatures) != 1 {
		t.Fatalf("got %d signatures", len(f.Signatures))
	}
	sig, err := base64.RawURLEncoding.DecodeString(f.Signatures[0].Signature)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, []byte(f.Signatures[0].Protected+"."+f.Payload), sig) {
		t.Fatal("signature does not cover protected.payload")
	}
	header, err := base64.RawURLEncoding.DecodeString(f.Signatures[0].Protected)
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]string
	if err := json.Unmarshal(header, &h); err != nil {
		t.Fatal(err)
	}
	if h["alg"] != "EdDSA" || h["typ"] != "csm-list-snapshot" || h["kid"] != KeyID(pub) {
		t.Fatalf("protected header %v", h)
	}
}
