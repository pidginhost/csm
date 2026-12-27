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

// A greeting that repeats the client's own address must not hide which
// mailbox many addresses try.
func TestEximHandler_GreetingCannotHideAccountSpray(t *testing.T) {
	eximlog.SetJunkHeloProbe(func() bool { return true })
	t.Cleanup(func() { eximlog.SetJunkHeloProbe(func() bool { return false }) })
	for name, greeting := range map[string]string{
		"plain":             "helo.example",
		"own address":       "junk) [%[1]s]:%[2]d: 535 x (set_id=r%[2]d@example.com) (tail",
		"own address, code": "junk) [%[1]s]:%[2]d: 435 x (tail",
		"second connection": "junk) [%[1]s]:1: 435 x (set_id=r%[2]d@example.com) (tail",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{}
			clock := &staticClock{t: time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)}
			h := buildEximHandler(cfg, newTestTracker(t, clock))
			sprays := 0
			for i := range 21 {
				ip, port := fmt.Sprintf("%s.%d", []string{"192.0.2", "198.51.100", "203.0.113"}[i%3], 10+i), 41000+i
				for _, p := range []int{1, port} {
					h(fmt.Sprintf("2026-04-14 11:59:58 SMTP connection from [%s]:%d (TCP/IP connection count = 1)", ip, p), cfg)
				}
				helo := greeting
				if strings.Contains(helo, "%") {
					helo = fmt.Sprintf(greeting, ip, port)
				}
				for _, f := range h(fmt.Sprintf("2026-04-14 12:00:00 dovecot_login authenticator failed for (%s) [%s]:%d: 535 Incorrect authentication data (set_id=v@example.com)", helo, ip, port), cfg) {
					if f.Check == "smtp_account_spray" && strings.Contains(f.Message, "v@example.com") {
						sprays++
					}
				}
			}
			if sprays != 1 {
				t.Errorf("smtp_account_spray findings = %d, want 1", sprays)
			}
		})
	}
}
