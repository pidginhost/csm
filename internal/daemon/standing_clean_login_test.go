package daemon

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A login the mail trackers judge suspicious, a likely guessed password or a
// success after failures on other mailboxes, earns no customer standing: it
// cannot withhold a block or excuse a reputation listing. A clean login from
// the same service log still does.
func TestSuspiciousMailLoginEarnsNoStanding(t *testing.T) {
	const victim = "alice@example.net"
	imapFail := func(ip string, accounts ...string) []string {
		var out []string
		for _, a := range accounts {
			out = append(out, makeDovecotFailLine("imap", ip, a))
		}
		return out
	}
	smtpFail := func(ip string, accounts ...string) []string {
		var out []string
		for _, a := range accounts {
			// Postfix's failure counts once paired with Dovecot's verdict.
			out = append(out, "dovecot: auth: sql("+a+","+ip+"): Password mismatch", fmt.Sprintf(postfixFailFmt, ip, a))
		}
		return out
	}
	imapLogin := func(ip string) string { return makeDovecotSuccessLine("imap", ip, victim) }
	smtpLogin := func(ip string) string {
		return "postfix/smtpd[7]: A123: client=mx.example.net[" + ip + "], sasl_method=PLAIN, sasl_username=" + victim
	}
	for _, tc := range []struct {
		name, ip string
		before   func(ip string) []string
		login    func(ip string) string
		want     bool
	}{
		{"imap clean", "203.0.113.170", func(string) []string { return nil }, imapLogin, true},
		{"imap guessed password", "203.0.113.171", func(ip string) []string { return imapFail(ip, victim, victim) }, imapLogin, false},
		{"imap after other mailboxes", "203.0.113.172", func(ip string) []string { return imapFail(ip, "bob@example.net", "carol@example.net") }, imapLogin, false},
		{"smtp clean", "203.0.113.173", func(string) []string { return nil }, smtpLogin, true},
		{"smtp guessed password", "203.0.113.174", func(ip string) []string { return smtpFail(ip, victim, victim) }, smtpLogin, false},
		{"smtp after other mailboxes", "203.0.113.175", func(ip string) []string { return smtpFail(ip, "bob@example.net", "carol@example.net") }, smtpLogin, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
			d.smtpAuthTracker.SetKnownCustomers(d.knownCustomers)
			d.mailAuthTracker.SetKnownCustomers(d.knownCustomers)
			// The Dovecot fixtures carry a fixed date; a login dated outside
			// the 30-day window is not recorded at all.
			feed := func(line string) {
				clock.advance(time.Second)
				if strings.HasPrefix(line, "Apr 14 ") {
					line = clock.Now().Format(time.Stamp) + line[len(time.Stamp):]
				}
				d.handleMailLine(line, trustedMailObs, d.currentCfg())
			}
			for _, line := range tc.before(tc.ip) {
				feed(line)
			}
			feed(tc.login(tc.ip))
			account, standing := d.knownCustomers.Standing(netip.MustParseAddr(tc.ip))
			if standing != tc.want || (standing && account != victim) {
				t.Errorf("standing = %q %v, want %v", account, standing, tc.want)
			}
			if got := d.trustedMailLoginSince(tc.ip, clock.Now().Add(-24*time.Hour)); got != tc.want {
				t.Errorf("reputation exemption = %v, want %v", got, tc.want)
			}
			// The login is still a customer login for summaries.
			if _, known := d.knownCustomers.Lookup(tc.ip); !known {
				t.Error("login left no customer record")
			}
		})
	}
}
