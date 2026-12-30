package centralproto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type envelopeVector struct {
	Host           string `json:"host"`
	NodeID         string `json:"node_id"`
	KeyID          string `json:"key_id"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	Nonce          string `json:"nonce"`
	Timestamp      int64  `json:"timestamp"`
	BodyHex        string `json:"body_hex"`
	PrivateSeedHex string `json:"private_seed_hex"`
	CanonicalHex   string `json:"canonical_hex"`
	SignatureHex   string `json:"signature_hex"`
}

func TestEnvelopeVectors(t *testing.T) {
	for _, name := range []string{"envelope-v2", "envelope-v2-list", "envelope-v2-register", "envelope-v2-key"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(vectorsDir, name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var v envelopeVector
			if err = json.Unmarshal(data, &v); err != nil {
				t.Fatal(err)
			}
			body, err := hex.DecodeString(v.BodyHex)
			if err != nil {
				t.Fatal(err)
			}
			seed, err := hex.DecodeString(v.PrivateSeedHex)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(body)
			e := Envelope{Host: v.Host, NodeID: v.NodeID, KeyID: v.KeyID, Method: v.Method, Path: v.Path,
				BodyHash: sum[:], Nonce: v.Nonce, Timestamp: v.Timestamp}
			canon, err := e.Canonical()
			if err != nil || hex.EncodeToString(canon) != v.CanonicalHex {
				t.Fatalf("canonical %x, %v\nwant %s", canon, err, v.CanonicalHex)
			}
			sig, err := e.Sign(ed25519.NewKeyFromSeed(seed))
			if err != nil || hex.EncodeToString(sig) != v.SignatureHex {
				t.Fatalf("signature %x, %v\nwant %s", sig, err, v.SignatureHex)
			}
		})
	}
}

func TestEnvelopeLimits(t *testing.T) {
	ok := func() Envelope {
		return Envelope{Host: "rep.pidginhost.net", NodeID: "n_1", KeyID: "k_1", Method: "GET", Path: "/v2/list",
			BodyHash: make([]byte, 32), Nonce: "00", Timestamp: 1}
	}
	cases := map[string]func(e *Envelope){
		"empty host":        func(e *Envelope) { e.Host = "" },
		"65537-byte path":   func(e *Envelope) { e.Path = strings.Repeat("a", 65537) },
		"empty nonce":       func(e *Envelope) { e.Nonce = "" },
		"non-UTF-8 nonce":   func(e *Envelope) { e.Nonce = "a\xff" },
		"control in nonce":  func(e *Envelope) { e.Nonce = "a\x00b" },
		"space at start":    func(e *Envelope) { e.Nonce = " a" },
		"tab at end":        func(e *Envelope) { e.Nonce = "a\t" },
		"65537-byte nonce":  func(e *Envelope) { e.Nonce = strings.Repeat("a", 65537) },
		"31-byte body hash": func(e *Envelope) { e.BodyHash = make([]byte, 31) },
	}
	for name, edit := range cases {
		e := ok()
		edit(&e)
		if _, err := e.Canonical(); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	e := ok()
	e.Path = strings.Repeat("a", 65536)
	if _, err := e.Canonical(); err != nil {
		t.Errorf("65536-byte path: %v", err)
	}
	e = ok()
	e.Nonce = "a b\t\u00e9"
	if _, err := e.Canonical(); err != nil {
		t.Errorf("UTF-8 nonce with internal whitespace: %v", err)
	}
	if _, err := ok().Sign(ed25519.PrivateKey(make([]byte, 10))); !errors.Is(err, ErrInvalidEnvelope) {
		t.Errorf("short key: err = %v", err)
	}
}
