package challenge

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func FuzzCaptchaReply(f *testing.F) {
	f.Add(`{"success":true,"hostname":"site.example"}`)
	f.Add(`{"success":false,"error-codes":["invalid-input-response"]}`)
	f.Add(`{"success":"true"}`)
	f.Add(`{"success":tr`)
	f.Add("")
	f.Fuzz(func(t *testing.T, reply string) {
		verify := func(body string) (bool, error) {
			p := &captchaProvider{endpoint: "http://captcha.example/", client: &http.Client{Transport: replyTransport{io.NopCloser(strings.NewReader(body))}}}
			return p.Verify(t.Context(), "token", "192.0.2.1")
		}
		if ok, err := verify(reply); ok && (err != nil || !strings.Contains(reply, "true")) {
			t.Fatalf("passed on %q, error %v", reply, err)
		}
		if ok, _ := verify(`{"success":false}` + reply); ok {
			t.Fatalf("a refusal followed by %q passed", reply)
		}
	})
}

func FuzzSessionPayload(f *testing.F) {
	f.Add([]byte("\x01\x00\x00\x00\x00\x70\x00\x00\x00192.0.2.1"))
	f.Add([]byte("\x01\xff\xff\xff\xff\xff\xff\xff\xff2001:db8::1"))
	f.Add([]byte("\x02\x00\x00\x00\x00\x70\x00\x00\x00192.0.2.1"))
	f.Add([]byte("\x01\x00"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, payload []byte) {
		ip, exp, err := decodeSessionPayload(payload)
		if err != nil {
			if ip != "" || !exp.IsZero() {
				t.Fatalf("%q until %v with error %v", ip, exp, err)
			}
			return
		}
		if got := encodeSessionPayload(ip, exp); !bytes.Equal(got, payload) {
			t.Fatalf("%q encodes to %q", payload, got)
		}
	})
}
