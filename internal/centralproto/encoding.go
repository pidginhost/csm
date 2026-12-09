package centralproto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

// The four categories a refused file falls in. Every refusal wraps exactly
// one of them.
var (
	ErrMalformed  = errors.New("malformed")
	ErrWrongType  = errors.New("wrong_type")
	ErrUntrusted  = errors.New("untrusted")
	ErrVersionGap = errors.New("version_gap")
)

const (
	maxNesting = 32
	maxInteger = 1<<53 - 1
	timeLayout = "2006-01-02T15:04:05Z"
)

func malformed(reason string) error { return fmt.Errorf("%w: %s", ErrMalformed, reason) }

// KeyID is "ed25519-" and the lowercase hex of the first 8 bytes of the
// SHA-256 of the public key. Readers compute it; they never trust an id a
// file claims.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519-" + hex.EncodeToString(sum[:8])
}

// The strict decoder checks trailing bits but skips CR and LF.
func decodeB64(s string) ([]byte, error) { return decodeB64Bytes([]byte(s)) }

func decodeB64Bytes(s []byte) ([]byte, error) {
	if bytes.ContainsAny(s, "\r\n") {
		return nil, malformed("bad base64url")
	}
	enc := base64.RawURLEncoding.Strict()
	b := make([]byte, enc.DecodedLen(len(s)))
	n, err := enc.Decode(b, s)
	if err != nil {
		return nil, malformed("bad base64url")
	}
	return b[:n], nil
}

func checkIJSON(raw []byte) error {
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw))
	for {
		if _, err := dec.ReadToken(); err != nil {
			return malformed("invalid I-JSON")
		}
		if dec.StackDepth() > maxNesting {
			return malformed("nested too deep")
		}
		if dec.StackDepth() == 0 {
			return checkEnd(raw, dec)
		}
	}
}

func checkEnd(raw []byte, dec *jsontext.Decoder) error {
	if len(bytes.Trim(raw[dec.InputOffset():], " \t\n\r")) != 0 {
		return malformed("data after JSON value")
	}
	return nil
}

// object is a decoded JSON object whose members stay raw until read. Missing
// and null read alike as missing.
type object map[string]json.RawMessage

// decodeObject checks raw as I-JSON and returns its members as slices of raw,
// so a large member costs no copy. The caller must not change raw.
func decodeObject(raw []byte) (object, error) {
	if err := checkIJSON(raw); err != nil {
		return nil, err
	}
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, malformed("not a JSON object")
	}
	return fileFields(raw, "", 0)
}

// present reports whether a member value is set: missing and null read alike.
func present(v json.RawMessage) bool { return len(v) != 0 && string(v) != "null" }

// fileFields checks the members of one object. Embedded JWS files are
// independent trust boundaries and are checked when opened. Retain their
// original bytes, including any duplicate names or escapes.
func fileFields(raw []byte, limitedArray string, limit int) (object, error) {
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return nil, malformed("not a JSON object")
	}
	fields := object{}
	for dec.PeekKind() != '}' {
		name, err := dec.ReadValue()
		var key string
		if err != nil || jsonv2.Unmarshal(name, &key) != nil {
			return nil, malformed("invalid member name")
		}
		if _, exists := fields[key]; exists {
			return nil, malformed("repeated member")
		}
		if limitedArray != "" && key == limitedArray {
			fields[key], err = limitedArrayValue(raw, dec, key, limit)
			if err != nil {
				return nil, err
			}
			continue
		}
		fields[key], err = fieldValue(raw, dec)
		if err != nil {
			return nil, err
		}
	}
	if _, err := dec.ReadToken(); err != nil || !utf8.Valid(raw) {
		return nil, malformed("invalid JSON object")
	}
	return fields, checkEnd(raw, dec)
}

// Keep slices of the input, since a decoder value expires at the next read.
func fieldValue(raw []byte, dec *jsontext.Decoder) (json.RawMessage, error) {
	if k := dec.PeekKind(); k != '{' && k != '[' {
		value, err := dec.ReadValue()
		if err != nil {
			return nil, malformed("invalid member value")
		}
		end := dec.InputOffset()
		return raw[end-int64(len(value)) : end], nil
	}
	depth := dec.StackDepth()
	if _, err := dec.ReadToken(); err != nil {
		return nil, malformed("invalid member value")
	}
	start := dec.InputOffset() - 1
	for dec.StackDepth() > depth {
		if dec.StackDepth() > maxNesting {
			return nil, malformed("nested too deep")
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, malformed("invalid member value")
		}
	}
	return raw[start:dec.InputOffset()], nil
}

func limitedArrayValue(raw []byte, dec *jsontext.Decoder, name string, limit int) (json.RawMessage, error) {
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
		return nil, malformed(name + " is not an array")
	}
	start := dec.InputOffset() - 1
	for i := 0; dec.PeekKind() != ']'; i++ {
		if i == limit {
			return nil, malformed("too many " + name)
		}
		if _, err := fieldValue(raw, dec); err != nil {
			return nil, err
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, malformed("invalid " + name)
	}
	return raw[start:dec.InputOffset()], nil
}

func (o object) get(name string) (json.RawMessage, bool) {
	v, ok := o[name]
	if !ok || string(v) == "null" {
		return nil, false
	}
	return v, true
}

func (o object) has(name string) bool {
	_, ok := o.get(name)
	return ok
}

func (o object) str(name string) (string, error) { return strValue(name, o[name]) }

// strValue reads a JSON string member value. An already checked string
// without escapes is its own text, so only escaped strings are decoded.
func strValue(name string, v json.RawMessage) (string, error) {
	text, err := strText(name, v)
	return string(text), err
}

// strText is strValue without the copy when v holds no escape.
func strText(name string, v json.RawMessage) ([]byte, error) {
	if !present(v) || v[0] != '"' {
		return nil, malformed(name + " is not a string")
	}
	if bytes.IndexByte(v, '\\') < 0 {
		return v[1 : len(v)-1], nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return nil, malformed(name + " is not a string")
	}
	return []byte(s), nil
}

func (o object) integer(name string, min, max int64) (int64, error) {
	return integerValue(name, o[name], min, max)
}

// integerValue reads a plain JSON integer: digits only, no leading zero, no
// sign, fraction or exponent, at most 2^53-1, then within [min, max].
func integerValue(name string, v json.RawMessage, min, max int64) (int64, error) {
	if !present(v) || len(v) > 16 || (len(v) > 1 && v[0] == '0') {
		return 0, malformed(name + " is not an integer")
	}
	var n int64
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, malformed(name + " is not an integer")
		}
		n = n*10 + int64(c-'0') // 16 digits cannot overflow
	}
	if n > maxInteger || n < min || n > max {
		return 0, malformed(name + " is out of range")
	}
	return n, nil
}

func (o object) time(name string) (time.Time, error) { return timeValue(name, o[name]) }

// timeValue reads YYYY-MM-DDTHH:MM:SSZ after JSON unescaping. The shape is
// checked first, then every field must survive time.Date unchanged, which
// refuses the same out-of-range fields time.Parse does.
func timeValue(name string, v json.RawMessage) (time.Time, error) {
	s, err := strText(name, v)
	if err != nil || len(s) != len(timeLayout) {
		return time.Time{}, malformed(name + " is not a time")
	}
	for i := range len(s) {
		want := timeLayout[i]
		isDigit := s[i] >= '0' && s[i] <= '9'
		if (want >= '0' && want <= '9') != isDigit || (!isDigit && s[i] != want) {
			return time.Time{}, malformed(name + " is not a time")
		}
	}
	num := func(at, n int) int {
		x := 0
		for _, c := range s[at : at+n] {
			x = x*10 + int(c-'0')
		}
		return x
	}
	y, mo, d, h, mi, sec := num(0, 4), num(5, 2), num(8, 2), num(11, 2), num(14, 2), num(17, 2)
	t := time.Date(y, time.Month(mo), d, h, mi, sec, 0, time.UTC)
	if t.Year() != y || int(t.Month()) != mo || t.Day() != d || t.Hour() != h || t.Minute() != mi || t.Second() != sec {
		return time.Time{}, malformed(name + " is not a time")
	}
	return t, nil
}

// eachRawString visits the items of a JSON array that already passed
// checkIJSON, each a raw string with its quotes. Any other item is refused.
func eachRawString(name string, v json.RawMessage, visit func(json.RawMessage)) error {
	if !present(v) || v[0] != '[' {
		return malformed(name + " is not an array")
	}
	for i := 1; ; {
		for v[i] == ' ' || v[i] == '\t' || v[i] == '\n' || v[i] == '\r' || v[i] == ',' {
			i++
		}
		switch v[i] {
		case ']':
			return nil
		case '"':
		default:
			return malformed(name + " item is not a string")
		}
		j := i + 1
		for v[j] != '"' {
			if v[j] == '\\' {
				j++
			}
			j++
		}
		visit(v[i : j+1])
		i = j + 1
	}
}

func (o object) array(name string) ([]json.RawMessage, error) {
	v, ok := o.get(name)
	if !ok || v[0] != '[' {
		return nil, malformed(name + " is not an array")
	}
	var a []json.RawMessage
	if err := json.Unmarshal(v, &a); err != nil {
		return nil, malformed(name + " is not an array")
	}
	return a, nil
}

// eachItem visits an already syntax-checked array without buffering its elements.
func (o object) eachItem(name string, visit func(json.RawMessage) error) error {
	raw, ok := o.get(name)
	if !ok || raw[0] != '[' {
		return malformed(name + " is not an array")
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	if _, err := dec.ReadToken(); err != nil {
		return malformed("invalid " + name)
	}
	for dec.PeekKind() != ']' {
		item, err := dec.ReadValue()
		if err != nil {
			return malformed("invalid " + name)
		}
		if err = visit(json.RawMessage(item)); err != nil {
			return err
		}
	}
	return nil
}

func (o object) eachString(name string, visit func(string) error) error {
	return o.eachItem(name, func(item json.RawMessage) error {
		var s string
		if item[0] != '"' || jsonv2.Unmarshal(item, &s) != nil {
			return malformed(name + " item is not a string")
		}
		return visit(s)
	})
}
