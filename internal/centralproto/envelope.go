package centralproto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/textproto"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
)

// ErrInvalidEnvelope is returned for an envelope that cannot be encoded.
var ErrInvalidEnvelope = errors.New("centralproto: invalid envelope")

const (
	envelopeDomain   = "csm-envelope-v2"
	maxEnvelopeField = 65536
)

// Envelope holds the fields an envelope v2 signature covers.
type Envelope struct {
	Host, NodeID, KeyID, Method, Path string
	BodyHash                          []byte
	Nonce                             string
	Timestamp                         int64
}

// Canonical returns the bytes the node key signs: every field length
// prefixed with 4 big-endian bytes, then the timestamp as 8 big-endian bytes.
func (e Envelope) Canonical() ([]byte, error) {
	if e.Host == "" || len(e.BodyHash) != sha256.Size {
		return nil, ErrInvalidEnvelope
	}
	fields := [][]byte{
		[]byte(envelopeDomain),
		[]byte(e.Host),
		[]byte(e.NodeID),
		[]byte(e.KeyID),
		[]byte(e.Method),
		[]byte(e.Path),
		e.BodyHash,
		[]byte(e.Nonce),
	}
	size := 8
	for _, f := range fields {
		if len(f) > maxEnvelopeField {
			return nil, ErrInvalidEnvelope
		}
		size += 4 + len(f)
	}
	// The nonce must reach the verifier unchanged. HTTP trims outer whitespace.
	if e.Nonce == "" || !utf8.ValidString(e.Nonce) || !httpguts.ValidHeaderFieldValue(e.Nonce) ||
		textproto.TrimString(e.Nonce) != e.Nonce {
		return nil, ErrInvalidEnvelope
	}
	buf := make([]byte, 0, size)
	for _, f := range fields {
		// #nosec G115 -- length validated <= maxEnvelopeField (64 KiB) above.
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(f)))
		buf = append(buf, f...)
	}
	// #nosec G115 -- intentional bit-pattern reinterpret, not a narrowing cast.
	return binary.BigEndian.AppendUint64(buf, uint64(e.Timestamp)), nil
}

// Sign returns the Ed25519 signature of the canonical bytes.
func (e Envelope) Sign(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidEnvelope
	}
	msg, err := e.Canonical()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, msg), nil
}
