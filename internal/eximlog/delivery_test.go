package eximlog

import (
	"testing"
	"time"
)

// A remote server chooses the reason text, so no byte in it may stop the
// reader from advancing.
func TestDeliveryFailureStrayLineBreaks(t *testing.T) {
	for _, tc := range []struct{ text, sender, reason string }{
		{"** user@example.net R=x: a\rb", "", "a\rb"},
		{"** user@example.net R=x: a\nb", "", "a\nb"},
		{"** user@example.net R=x a\rb", "", ""},
		{"** user@example.net R=x a\nb", "", ""},
		{"** user@example.net\r\nF=<real@example.org> R=x : a\rb", "real@example.org", "a\rb"},
		{"** \ruser@example.net F=<real@example.org>\r", "", ""},
	} {
		type result struct {
			sender, reason string
			ok             bool
		}
		done := make(chan result, 1)
		go func() {
			sender, reason, ok := DeliveryFailure(tc.text)
			done <- result{sender, reason, ok}
		}()
		select {
		case got := <-done:
			if want := (result{tc.sender, tc.reason, tc.reason != ""}); got != want {
				t.Errorf("DeliveryFailure(%q) = %+v, want %+v", tc.text, got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("DeliveryFailure(%q) did not return", tc.text)
		}
	}
}

// Exim joins the reason to the field before it, except after TLS fields. No
// address and no quoted value can start the reason.
func TestDeliveryFailureReasonAfterField(t *testing.T) {
	const want = "SMTP error from remote mail server after end of data: 550 5.7.26 SPF"
	for _, fields := range []string{
		`user@example.net F=<real@example.org> R=x T=y H=mx.example [203.0.113.5]: `,
		`user@example.net F=<real@example.org> R=x T=y H=mx.example [2001:db8::5]: `,
		`user@example.net F=<real@example.org> R=x T=y H=mx.example [203.0.113.5]:25: `,
		`user@example.net F=<real@example.org> R=x T=y H=mx.example [203.0.113.5] X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=yes : `,
		`user@example.net F=<real@example.org> R=x T=y H=mx.example [203.0.113.5] X=TLS1.3:TLS_AES_256_GCM_SHA384:256 DN="/O=a: b/CN=mx": `,
		`user@example.net F=<real@example.org> R=x T=y: `,
		`user@example.net F=<real@example.org> R=x: `,
		`"a: b R=z: c"@example.net (d:@example.net) <"e : f"@example.net> F=<real@example.org> R=x: `,
		`user:: user@[IPv6:: F=<real@example.org> R=x: `,
	} {
		sender, reason, ok := DeliveryFailure("** " + fields + want)
		if !ok || sender != "real@example.org" || reason != want {
			t.Errorf("%s: sender %q, reason %q, %v", fields, sender, reason, ok)
		}
	}
}
