package eximlog

import (
	"testing"
	"time"
)

// A remote server chooses the reason text, so no byte in it may stop the
// reader from advancing.
func TestDeliveryFailureStrayLineBreaks(t *testing.T) {
	for _, tc := range []struct{ text, sender, reason string }{
		{"** user@example.net R=x: a\rb", "", ""},
		{"** user@example.net R=x: a\nb", "", ""},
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
