package centralproto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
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

// decodeB64 decodes unpadded base64url. Re-encoding must give s back, which
// refuses line breaks the decoder skips and non-zero trailing bits, so each
// byte string has exactly one encoding.
func decodeB64(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, malformed("bad base64url")
	}
	return b, nil
}

// checkIJSON refuses what encoding/json lets through silently: invalid
// UTF-8, repeated member names (it keeps the last) and escaped unpaired
// surrogates (it substitutes U+FFFD). The spec allows refusing these and
// deep nesting anywhere, so one check covers files and payloads.
func checkIJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return malformed("not UTF-8")
	}
	if !json.Valid(raw) {
		return malformed("not one JSON value")
	}
	if err := checkSurrogates(raw); err != nil {
		return err
	}
	type frame struct {
		keys    map[string]bool
		wantKey bool
	}
	var stack []*frame // nil keys marks an array
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].keys != nil {
			stack[n-1].wantKey = true
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return malformed("bad JSON")
		}
		if n := len(stack); n > 0 && stack[n-1].wantKey {
			if key, ok := tok.(string); ok {
				top := stack[n-1]
				if top.keys[key] {
					return malformed("repeated member " + strconv.Quote(key))
				}
				top.keys[key] = true
				top.wantKey = false
				continue
			}
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{keys: map[string]bool{}, wantKey: true})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
			valueDone()
		default:
			valueDone()
		}
		if len(stack) > maxNesting {
			return malformed("nested too deep")
		}
	}
}

// checkSurrogates scans the string literals of valid JSON for \u escapes in
// the surrogate range that do not form a high-low pair.
func checkSurrogates(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			inString = c == '"'
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if raw[i+1] != 'u' {
				i++
				continue
			}
			r := hexRune(raw[i+2 : i+6])
			i += 5
			switch {
			case r >= 0xDC00 && r <= 0xDFFF:
				return malformed("unpaired surrogate")
			case r >= 0xD800 && r <= 0xDBFF:
				if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
					return malformed("unpaired surrogate")
				}
				if low := hexRune(raw[i+3 : i+7]); low < 0xDC00 || low > 0xDFFF {
					return malformed("unpaired surrogate")
				}
				i += 6
			}
		}
	}
	return nil
}

// hexRune decodes four hex digits; json.Valid already checked them.
func hexRune(h []byte) rune {
	v, _ := strconv.ParseUint(string(h), 16, 32)
	return rune(v) // #nosec G115 -- four hex digits fit in a rune
}

// object is a decoded JSON object whose members stay raw until read. Missing
// and null read alike as missing.
type object map[string]json.RawMessage

func decodeObject(raw []byte) (object, error) {
	if err := checkIJSON(raw); err != nil {
		return nil, err
	}
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, malformed("not a JSON object")
	}
	var o object
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, malformed("not a JSON object")
	}
	return o, nil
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

func (o object) str(name string) (string, error) {
	v, ok := o.get(name)
	if !ok || v[0] != '"' {
		return "", malformed(name + " is not a string")
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", malformed(name + " is not a string")
	}
	return s, nil
}

// integer reads a plain JSON integer: digits only, no leading zero, no sign,
// fraction or exponent, at most 2^53-1, then within [min, max].
func (o object) integer(name string, min, max int64) (int64, error) {
	v, ok := o.get(name)
	if !ok || len(v) > 16 || (len(v) > 1 && v[0] == '0') {
		return 0, malformed(name + " is not an integer")
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, malformed(name + " is not an integer")
		}
	}
	n, err := strconv.ParseInt(string(v), 10, 64)
	if err != nil || n > maxInteger || n < min || n > max {
		return 0, malformed(name + " is out of range")
	}
	return n, nil
}

// time reads YYYY-MM-DDTHH:MM:SSZ after JSON unescaping. time.Parse alone
// accepts single-digit fields, so the shape is checked first.
func (o object) time(name string) (time.Time, error) {
	s, err := o.str(name)
	if err != nil {
		return time.Time{}, malformed(name + " is not a time")
	}
	if len(s) != len(timeLayout) {
		return time.Time{}, malformed(name + " is not a time")
	}
	for i := range len(s) {
		want := timeLayout[i]
		isDigit := s[i] >= '0' && s[i] <= '9'
		if (want >= '0' && want <= '9') != isDigit || (!isDigit && s[i] != want) {
			return time.Time{}, malformed(name + " is not a time")
		}
	}
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return time.Time{}, malformed(name + " is not a time")
	}
	return t, nil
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
