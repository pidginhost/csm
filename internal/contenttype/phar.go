package contenttype

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"regexp"
)

var pharStub = regexp.MustCompile(`(?i)<\?php[ \t\r\n]+__halt_compiler\s*\(\s*\)\s*;`)

// ParsePHARMetadata returns the global metadata of a native PHP archive
// with a matching SHA-256 or SHA-512 trailer. A member can contain samples,
// and a message or backup can end with an entire archive.
func ParsePHARMetadata(data []byte) []byte {
	if len(data) < 8 || !bytes.HasSuffix(data, []byte("GBMB")) {
		return nil
	}
	body := data[:len(data)-8]
	switch binary.LittleEndian.Uint32(data[len(data)-8:]) {
	case 3:
		if len(body) < sha256.Size {
			return nil
		}
		n := len(body) - sha256.Size
		sum := sha256.Sum256(body[:n])
		if !bytes.Equal(sum[:], body[n:]) {
			return nil
		}
		body = body[:n]
	case 4:
		if len(body) < sha512.Size {
			return nil
		}
		n := len(body) - sha512.Size
		sum := sha512.Sum512(body[:n])
		if !bytes.Equal(sum[:], body[n:]) {
			return nil
		}
		body = body[:n]
	default:
		return nil
	}
	stub := pharStub.FindIndex(body)
	if stub == nil {
		return nil
	}
	rest := body[stub[1]:]
	if after, ok := bytes.CutPrefix(rest, []byte(" ?>")); ok {
		rest = bytes.TrimPrefix(bytes.TrimPrefix(after, []byte("\r")), []byte("\n"))
	}
	// The manifest, alias and metadata each carry their own length.
	field := func(b []byte) ([]byte, []byte) {
		if len(b) < 4 {
			return nil, nil
		}
		n := binary.LittleEndian.Uint32(b)
		b = b[4:]
		if uint64(n) > uint64(len(b)) {
			return nil, nil
		}
		return b[:n], b[n:]
	}
	manifest, _ := field(rest)
	// File count, API version and flags precede the alias.
	if len(manifest) < 10 || binary.LittleEndian.Uint32(manifest) == 0 || binary.LittleEndian.Uint32(manifest[6:])&0x10000 == 0 {
		return nil
	}
	_, rest = field(manifest[10:])
	metadata, _ := field(rest)
	return metadata
}
