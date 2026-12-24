package verdict

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A reply can only take a block away, so what matters is when "allow" counts.
func FuzzCallbackReply(f *testing.F) {
	f.Add(`{"verdict":"allow","tenant_id":"t1","nonce":"NONCE","timestamp":NOW}`)
	f.Add(`{"verdict":"allow","nonce":"NONCE"}`)
	f.Add(`{"verdict":"allow","timestamp":NOW}`)
	f.Add(`{"verdict":"allow"}`)
	f.Add(`{"verdict":"allow","nonce":"0","timestamp":NOW}`)
	f.Add(`{"verdict":"allow","nonce":"NONCE","timestamp":1}`)
	f.Add(`{"verdict":"allow","timestamp":20000000000}`)
	f.Add(`{"verdict":"block","nonce":"NONCE","timestamp":NOW} {}`)
	f.Add(`{"verdict":"ALLOW"}`)
	f.Add(`{"verdict":"allow"`)
	f.Add("")
	f.Fuzz(func(t *testing.T, template string) {
		const secret = "fuzz-secret"
		optional := false
		for _, mode := range []struct {
			name   string
			cfg    Config
			signed bool
		}{
			{"signed", Config{HMACSecret: secret}, true},
			{"signature missing", Config{HMACSecret: secret}, false},
			{"signature optional", Config{HMACSecret: secret, RequireResponseSignature: &optional}, false},
			{"no secret", Config{}, false},
		} {
			var sent Request
			mode.cfg.URL = "https://panel.example/verdict"
			c := New(mode.cfg)
			c.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
					return nil, err
				}
				body := strings.NewReplacer("NONCE", sent.Nonce, "NOW", strconv.FormatInt(sent.Timestamp, 10)).Replace(template)
				header := http.Header{}
				if mode.signed {
					header.Set("X-CSM-Signature", signPayload(secret, []byte(body)))
				}
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})
			got, err := c.Ask(context.Background(), Request{IP: "192.0.2.1", Reason: "fuzz"})
			if err != nil {
				if got != (Response{}) || ClassOf(err) == "" {
					t.Fatalf("%s: answer %+v with error %v", mode.name, got, err)
				}
				continue
			}
			if mode.name == "signature missing" {
				t.Fatalf("unsigned answer %+v accepted", got)
			}
			if got.Verdict != "allow" {
				if got.Verdict != "" && got.Verdict != "block" {
					t.Fatalf("%s: verdict %q", mode.name, got.Verdict)
				}
				continue
			}
			slack := int64(verdictMaxResponseSkew/time.Second) + 2
			fresh := got.Timestamp >= sent.Timestamp-slack && got.Timestamp <= sent.Timestamp+slack
			sameNonce := got.Nonce == sent.Nonce
			switch {
			case mode.cfg.HMACSecret == "":
				t.Fatalf("allow accepted without a secret: %+v", got)
			case mode.signed && (!sameNonce || !fresh),
				!sameNonce && got.Nonce != "", !fresh && got.Timestamp != 0, !sameNonce && !fresh:
				t.Fatalf("%s: allow accepted for another request: %+v, sent %+v", mode.name, got, sent)
			}
		}
	})
}
