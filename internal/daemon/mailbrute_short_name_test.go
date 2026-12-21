package daemon

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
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
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, tt := range []struct {
		name string
		want int
	}{
		{"office", 0},
		{"Office", 0},
		{"office@", 0},
		{"office@.", 0},
		{"@example.com", 0},
		{"office+newsletter", 0},
		{"office%newsletter", 0},
		{"office+newsletter.", 0},
		{"office%example..com", 0},
		{"office+example.com..", 0},
		{"office@example.com", 1},
		{"\u00e9quipe@example.com", 1},
		// cPanel accepts these in place of the @.
		{"office%example.com", 1},
		{"office+example.com", 1},
		{"office%example.com.", 1},
		{"office+example.com.", 1},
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

func TestAccountSprayCountsMailboxSpellingsTogether(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for proto, record := range shortNameTrackers(0, 0, 4) {
		t.Run(proto, func(t *testing.T) {
			for i, name := range []string{
				" Desk+News@Example.COM. ", "desk+news@example.com",
				"desk+news+example.com", "DESK+NEWS%EXAMPLE.COM.",
			} {
				out := record(fmt.Sprintf("192.0.2.%d", i+1), name)
				if i < 3 {
					if len(out) != 0 {
						t.Fatalf("early alert for %q: %+v", name, out)
					}
					continue
				}
				f := onlyCheck(t, out, proto+"_account_spray")
				if f.Mailbox != "desk+news@example.com" || f.Domain != "example.com" {
					t.Fatalf("wrong spray target: %+v", f)
				}
			}
		})
	}
}

func TestAccountSprayKeepsDistinctTargets(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	long := strings.Repeat("x", maxSprayMailboxBytes)
	for proto, record := range shortNameTrackers(0, 0, 2) {
		t.Run(proto, func(t *testing.T) {
			for i, name := range []string{
				"desk@example.com", "desk%example.net", "desk+example.com@example.org",
				"desk+news@example.com", "desk%news@example.com",
				long + "@example.com", long + "@example.net",
			} {
				if out := record(fmt.Sprintf("192.0.2.%d", i+1), name); len(out) != 0 {
					t.Fatalf("merged %q with a different target: %+v", name, out)
				}
			}
			onlyCheck(t, record("192.0.2.20", long+"@example.net"), proto+"_account_spray")
		})
	}
}

func TestAccountSprayWithoutCPanelKeepsSeparatorsLiteral(t *testing.T) {
	useHost(t, platform.PanelNone, platform.MTAPostfix)
	for proto, record := range shortNameTrackers(0, 0, 2) {
		t.Run(proto, func(t *testing.T) {
			for i, name := range []string{"desk@example.com", "desk+example.com", "desk%example.com", "desk+example.com"} {
				if out := record(fmt.Sprintf("192.0.2.%d", i+1), name); len(out) != 0 {
					t.Fatalf("literal login %q counted as a mailbox: %+v", name, out)
				}
			}
			onlyCheck(t, record("192.0.2.5", "desk@example.com."), proto+"_account_spray")
		})
	}
}

func TestShortNameCompromiseCreatesSuppressionClock(t *testing.T) {
	clock := &staticClock{t: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	tr := newTestMailTracker(t, clock)
	const ip = "192.0.2.22"
	for range 2 {
		tr.RecordResolvedObserved(ip, "office", sprayMailbox{name: "office", exist: mailboxExists}, alert.Observation{})
	}
	if len(tr.accounts) != 0 {
		t.Fatal("short login allocated a spray entry")
	}
	onlyCheck(t, tr.RecordSuccess(ip, "office"), "mail_account_compromised")
	if got := tr.RecordSuccess(ip, "office"); len(got) != 0 {
		t.Fatalf("repeated compromise escaped suppression: %+v", got)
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
