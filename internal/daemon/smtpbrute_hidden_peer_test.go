package daemon

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/eximlog"
)

// A greeting that imitates Exim's client address must neither accuse the
// address it names nor hide the guessing.
func TestEximHandler_GreetingCannotChooseTheBruteForceAddress(t *testing.T) {
	eximlog.SetJunkHeloProbe(func() bool { return true })
	t.Cleanup(func() { eximlog.SetJunkHeloProbe(func() bool { return false }) })
	const failure = "2026-04-14 12:00:00 dovecot_login authenticator failed for (junk) [203.0.113.9]:25: 535 x (tail) [198.51.100.7]:%d: 535 Incorrect authentication data (set_id=v@example.com)"
	for _, tc := range []struct {
		name      string
		connected bool
		port      int
		source    string
	}{
		{"connection logged", true, 40001, "198.51.100.7"},
		{"connection unknown", false, 40002, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			clock := &staticClock{t: time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)}
			h := buildEximHandler(cfg, newTestTracker(t, clock))
			if tc.connected {
				h(fmt.Sprintf("2026-04-14 11:59:58 SMTP connection from [198.51.100.7]:%d (TCP/IP connection count = 1)", tc.port), cfg)
			}
			var got []alert.Finding
			for range 12 {
				for _, f := range h(fmt.Sprintf(failure, tc.port), cfg) {
					if f.SourceIP == "203.0.113.9" {
						t.Fatalf("finding accuses the greeting's address: %+v", f)
					}
					if f.Check == "smtp_bruteforce" {
						got = append(got, f)
					}
				}
			}
			if len(got) != 1 || got[0].SourceIP != tc.source {
				t.Fatalf("smtp_bruteforce findings = %+v, want one from %q", got, tc.source)
			}
			if tc.source == "" && (got[0].Severity != alert.High || strings.Contains(got[0].Message, "203.0.113.9") ||
				!strings.Contains(got[0].Details, "203.0.113.9, 198.51.100.7")) {
				t.Errorf("unattributed finding = %+v, want High with both addresses in the details only", got[0])
			}
		})
	}
}
