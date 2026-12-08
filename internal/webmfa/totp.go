// Package webmfa holds the TOTP second factor for Web UI browser logins.
package webmfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP uses HMAC-SHA1; authenticator apps expect it
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	StepSeconds = 30
	Digits      = 6
	secretBytes = 20
)

// codeModulus is 10^Digits, so Code and Digits cannot drift.
var codeModulus = func() uint32 {
	m := uint32(1)
	for range Digits {
		m *= 10
	}
	return m
}()

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Step returns the RFC 6238 time step for t.
func Step(t time.Time) int64 {
	return t.Unix() / StepSeconds
}

// Code returns the Digits-digit HOTP value (RFC 4226) for secret at step.
func Code(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) // #nosec G115 -- steps before 1970 are never asked for
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, v%codeModulus)
}

// ParseCode strips spaces and returns the code if it is exactly 6 ASCII digits.
func ParseCode(s string) (string, bool) {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) != Digits {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	return s, true
}

// MatchStep reports which of the steps now-1, now and now+1 code belongs to.
// All three candidates are compared in constant time.
func MatchStep(secret []byte, code string, now time.Time) (int64, bool) {
	code, ok := ParseCode(code)
	if !ok || len(secret) == 0 { // an HMAC with an empty key is public
		return 0, false
	}
	cur := Step(now)
	var matched, found int64
	for step := cur - 1; step <= cur+1; step++ {
		eq := int64(subtle.ConstantTimeCompare([]byte(Code(secret, step)), []byte(code)))
		mask := -(eq &^ found) // all ones on the first match only
		matched = matched&^mask | step&mask
		found |= eq
	}
	return matched, found == 1
}

// NewSecret returns 20 random bytes from crypto/rand.
func NewSecret() ([]byte, error) {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// EncodeSecret returns secret as unpadded base32.
func EncodeSecret(secret []byte) string {
	return b32.EncodeToString(secret)
}

// DecodeSecret parses unpadded base32.
func DecodeSecret(s string) ([]byte, error) {
	return b32.DecodeString(s)
}

// URI returns the otpauth:// enrollment URI for account.
func URI(secret []byte, account string) string {
	return "otpauth://totp/CSM:" + strings.ReplaceAll(url.PathEscape(account), ":", "%3A") +
		"?secret=" + EncodeSecret(secret) + "&issuer=CSM&algorithm=SHA1&digits=6&period=30"
}
