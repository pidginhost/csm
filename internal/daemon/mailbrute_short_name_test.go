package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// shortNameTrackers builds both mail trackers with only the given thresholds
// on, so one test holds IMAP/POP and SMTP to the same rule.
func shortNameTrackers(perIP, subnet, account int) map[string]func(ip, name string) []alert.Finding {
	now := func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }
	mail := newMailAuthTracker(perIP, subnet, account, 10*time.Minute, time.Hour, 0, 0, 1000, now)
	smtp := newSMTPAuthTracker(perIP, subnet, account, 10*time.Minute, time.Hour, 0, 0, 1000, now)
	return map[string]func(ip, name string) []alert.Finding{"mail": mail.Record, "smtp": smtp.Record}
}

// The mail server logs the name as typed. Customers of different domains who
// leave the domain out all log the same short name, so it names no mailbox.
func TestAccountSprayNeedsADomain(t *testing.T) {
	for _, tt := range []struct {
		name string
		want int
	}{
		{"office", 0},
		{"Office", 0},
		{"office@", 0},
		{"office+newsletter", 0},
		{"office%newsletter", 0},
		{"office@example.com", 1},
		// cPanel accepts these in place of the @.
		{"office%example.com", 1},
		{"office+example.com", 1},
	} {
		for proto, record := range shortNameTrackers(0, 0, 12) {
			t.Run(proto+"/"+tt.name, func(t *testing.T) {
				var out []alert.Finding
				for i := 1; i <= 24; i++ {
					out = append(out, record(fmt.Sprintf("203.0.113.%d", i), tt.name)...)
				}
				if got := countChecks(out, proto+"_account_spray"); got != tt.want {
					t.Fatalf("%s_account_spray findings = %d, want %d: %+v", proto, got, tt.want, out)
				}
			})
		}
	}
}

func TestShortNameKeepsAddressAndSubnetDetection(t *testing.T) {
	for proto, record := range shortNameTrackers(5, 8, 12) {
		t.Run(proto, func(t *testing.T) {
			var out []alert.Finding
			for i := 0; i < 5; i++ {
				out = append(out, record("198.51.100.7", "office")...)
			}
			if got := countChecks(out, proto+"_bruteforce"); got != 1 {
				t.Errorf("%s_bruteforce findings = %d, want 1", proto, got)
			}
			out = nil
			for i := 1; i <= 8; i++ {
				out = append(out, record(fmt.Sprintf("203.0.113.%d", i), "office")...)
			}
			if got := countChecks(out, proto+"_subnet_spray"); got != 1 {
				t.Errorf("%s_subnet_spray findings = %d, want 1", proto, got)
			}
		})
	}
}

func TestMailHandlerShortNameIsNotOneMailbox(t *testing.T) {
	cfg := &config.Config{}
	clock := &staticClock{t: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	h := buildMailHandler(cfg, newTestMailTracker(t, clock))
	for _, tt := range []struct {
		name string
		want int
	}{{"office", 0}, {"office@example.com", 1}} {
		var out []alert.Finding
		for i := 1; i <= 12; i++ {
			out = append(out, h(makeDovecotFailLine("imap", fmt.Sprintf("203.0.%d.1", i), tt.name), cfg)...)
		}
		if got := countChecks(out, "mail_account_spray"); got != tt.want {
			t.Errorf("%s: mail_account_spray findings = %d, want %d", tt.name, got, tt.want)
		}
	}
}
