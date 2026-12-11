package daemon

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

func TestStalwartAuthBanOnSMTPBlocks(t *testing.T) {
	cfg := stalwartBruteConfig()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	d, _ := newStalwartAuthDaemon(t, cfg)
	got := feedStalwart(d, stalwartLine(stalwartTestStart, "security.authentication-ban", 25, "203.0.113.30", ""))
	if len(got) != 1 {
		t.Fatalf("findings = %+v, want one", got)
	}
	f := got[0]
	if f.Check != "stalwart_ban" || f.SourceIP != "203.0.113.30" || f.Attribution != admission.AttributionPeer || f.Severity != alert.Critical {
		t.Fatalf("finding = %+v", f)
	}
	if !strings.Contains(f.Message, "repeated failed logins") || !strings.Contains(f.Message, "port 25") {
		t.Fatalf("message = %q", f.Message)
	}
	if !checks.BlockableFinding(cfg, f) {
		t.Fatal("a Stalwart ban on a mail listener must be blockable")
	}
}

func TestStalwartAbuseBanOnIMAPBlocks(t *testing.T) {
	d, _ := newStalwartAuthDaemon(t, stalwartBruteConfig())
	got := feedStalwart(d, stalwartLine(stalwartTestStart, "security.abuse-ban", 993, "203.0.113.31", ""))
	if len(got) != 1 || got[0].Check != "stalwart_ban" || !strings.Contains(got[0].Message, "abuse") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestStalwartScanBanNamesReason(t *testing.T) {
	d, _ := newStalwartAuthDaemon(t, stalwartBruteConfig())
	line := `2026-11-11T10:01:00Z INFO IP banned for port scanning (security.scan-ban) listenerId = "smtp", localPort = 25, remotePort = 41000, remoteIp = 198.51.100.20, reason = "scan"`
	got := feedStalwart(d, line)
	if len(got) != 1 || got[0].SourceIP != "198.51.100.20" || !strings.Contains(got[0].Message, "scanning: scan") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestStalwartBanOnHTTPOrUnknownPortNotFollowed(t *testing.T) {
	d, _ := newStalwartAuthDaemon(t, stalwartBruteConfig())
	for _, port := range []int{8080, 443, 2525} {
		for _, event := range []string{"security.authentication-ban", "security.abuse-ban", "security.scan-ban"} {
			if got := feedStalwart(d, stalwartLine(stalwartTestStart, event, port, "203.0.113.32", "")); len(got) != 0 {
				t.Fatalf("%s on port %d: findings = %+v, want none", event, port, got)
			}
		}
	}
}

func TestStalwartLoiterAndIPBlockedIgnored(t *testing.T) {
	d, _ := newStalwartAuthDaemon(t, stalwartBruteConfig())
	for _, event := range []string{"security.loiter-ban", "security.ip-blocked"} {
		if got := feedStalwart(d, stalwartLine(stalwartTestStart, event, 25, "203.0.113.33", "")); len(got) != 0 {
			t.Fatalf("%s: findings = %+v, want none", event, got)
		}
	}
}

func TestStalwartBanSkipsInfraAndPrivate(t *testing.T) {
	cfg := stalwartBruteConfig()
	cfg.InfraIPs = []string{"192.0.2.10"}
	d, _ := newStalwartAuthDaemon(t, cfg)
	for _, ip := range []string{"10.0.0.5", "192.0.2.10", "127.0.0.1"} {
		if got := feedStalwart(d, stalwartLine(stalwartTestStart, "security.authentication-ban", 587, ip, "")); len(got) != 0 {
			t.Fatalf("%s: findings = %+v, want none", ip, got)
		}
	}
}

// One device with a stale password can trigger a ban for an office network.
func TestStalwartBanOfKnownCustomerAlertsOnly(t *testing.T) {
	cfg := stalwartBruteConfig()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	d, _ := newStalwartAuthDaemon(t, cfg)
	d.knownCustomers.NoteTrusted("203.0.113.34", knownCustomerIMAP, "user@example.com", time.Now(), serviceLog)
	got := feedStalwart(d, stalwartLine(stalwartTestStart, "security.authentication-ban", 993, "203.0.113.34", ""))
	if len(got) != 1 || got[0].Check != "stalwart_ban" || got[0].Severity != alert.High {
		t.Fatalf("findings = %+v, want one High stalwart_ban", got)
	}
	if checks.BlockableFinding(cfg, got[0]) {
		t.Fatal("a known customer's address must not be blocked")
	}
	if !strings.Contains(got[0].Message, "not blocked") {
		t.Fatalf("message = %q, want it to say the address is not blocked", got[0].Message)
	}
}

// Only a failed-login ban can come from a customer's own stale password.
// Scanning and abuse bans block even an address a customer logged in from.
func TestStalwartScanAndAbuseBansIgnoreKnownCustomer(t *testing.T) {
	cfg := stalwartBruteConfig()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	d, _ := newStalwartAuthDaemon(t, cfg)
	d.knownCustomers.NoteTrusted("203.0.113.35", knownCustomerSMTP, "user@example.com", time.Now(), serviceLog)
	for _, event := range []string{"security.scan-ban", "security.abuse-ban"} {
		got := feedStalwart(d, stalwartLine(stalwartTestStart, event, 25, "203.0.113.35", ""))
		if len(got) != 1 || got[0].Severity != alert.Critical || !checks.BlockableFinding(cfg, got[0]) {
			t.Fatalf("%s from a known customer: findings = %+v, want a blocking Critical", event, got)
		}
	}
	got := feedStalwart(d, stalwartLine(stalwartTestStart, "security.authentication-ban", 25, "203.0.113.35", ""))
	if len(got) != 1 {
		t.Fatalf("findings = %+v, want one failed-login ban", got)
	}
	assertStalwartBan(t, cfg, got[0], alert.High)
}

func TestStalwartKnownCustomerSecondBanBlocks(t *testing.T) {
	cfg := stalwartBruteConfig()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	for _, tc := range []struct {
		name, loginIP, firstIP, secondIP string
	}{
		{"IPv4 and mapped IPv4", "203.0.113.36", "::ffff:203.0.113.36", "203.0.113.36"},
		{"IPv6 customer prefix", "2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, clock := newStalwartAuthDaemon(t, cfg)
			d.knownCustomers.now = clock.Now
			const account = "user@example.com"
			d.knownCustomers.NoteTrusted(tc.loginIP, knownCustomerIMAP, account, clock.Now(), serviceLog)
			for _, ip := range []string{tc.firstIP, tc.secondIP} {
				if hit := mustLookup(t, d.knownCustomers, ip); hit.Account != account {
					t.Fatalf("Lookup(%s) account = %q, want %q", ip, hit.Account, account)
				}
				mustStanding(t, d.knownCustomers, ip, account)
			}
			ban := func(ip string, want alert.Severity) {
				t.Helper()
				got := feedStalwart(d, stalwartLine(clock.Now(), "security.authentication-ban", 993, ip, ""))
				if len(got) != 1 || got[0].SourceIP != netip.MustParseAddr(ip).Unmap().String() {
					t.Fatalf("findings = %+v, want one ban of %s", got, ip)
				}
				assertStalwartBan(t, cfg, got[0], want)
			}
			ban(tc.firstIP, alert.High)
			clock.advance(2 * time.Hour)
			ban(tc.secondIP, alert.Critical)
			d.knownCustomers.NoteTrusted(tc.loginIP, knownCustomerIMAP, account, clock.Now(), serviceLog)
			clock.advance(knownCustomerTTL - 2*time.Hour)
			ban(tc.secondIP, alert.High)
		})
	}
}

// The excuse needs customer standing. A mail login after failed passwords
// or an FTP login is still a customer record, but its ban blocks.
func TestStalwartBanExcuseNeedsStanding(t *testing.T) {
	cfg := stalwartBruteConfig()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	for _, tc := range []struct {
		name     string
		note     func(k *knownCustomers, ip string)
		severity alert.Severity
	}{
		{"clean mail login", func(k *knownCustomers, ip string) {
			k.NoteTrusted(ip, knownCustomerIMAP, "user@example.com", time.Now(), serviceLog)
		}, alert.High},
		{"mail login after failed passwords", func(k *knownCustomers, ip string) {
			k.Note(ip, knownCustomerIMAP, "user@example.com", time.Now(), serviceLog)
		}, alert.Critical},
		{"ftp login", func(k *knownCustomers, ip string) {
			k.Note(ip, knownCustomerFTP, "user", time.Now(), syslogFed)
		}, alert.Critical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := newStalwartAuthDaemon(t, cfg)
			const ip = "203.0.113.37"
			tc.note(d.knownCustomers, ip)
			if _, known := d.knownCustomers.Lookup(ip); !known {
				t.Fatal("the login must still be a customer record")
			}
			got := feedStalwart(d, stalwartLine(stalwartTestStart, "security.authentication-ban", 993, ip, ""))
			if len(got) != 1 {
				t.Fatalf("findings = %+v, want one", got)
			}
			assertStalwartBan(t, cfg, got[0], tc.severity)
		})
	}
}

// A password guessed on Stalwart after failures is no customer login: the
// ban that follows blocks. A clean Stalwart login still excuses one ban.
func TestStalwartBanAfterGuessedPasswordBlocks(t *testing.T) {
	cfg := stalwartBruteConfig()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	for _, tc := range []struct {
		name     string
		failures int
		severity alert.Severity
	}{
		{"clean login", 0, alert.High},
		{"login after failed passwords", 2, alert.Critical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, clock := newStalwartAuthDaemon(t, cfg)
			d.knownCustomers.now = clock.Now
			wireTestMailLoginHistory(d, clock)
			const ip = "203.0.113.38"
			now := clock.Now()
			lines := repeatLine(stalwartLine(now, "auth.failed", 993, ip, stalwartAccount), tc.failures)
			feedStalwart(d, append(lines, stalwartLine(now, "auth.success", 993, ip, stalwartAccount+", accountId = 7"))...)
			if _, known := d.knownCustomers.Lookup(ip); !known {
				t.Fatal("the Stalwart login must be a customer record")
			}
			clock.advance(time.Minute)
			got := findingsOf(feedStalwart(d, stalwartLine(clock.t, "security.authentication-ban", 993, ip, "")), "stalwart_ban")
			if len(got) != 1 {
				t.Fatalf("findings = %+v, want one stalwart_ban", got)
			}
			assertStalwartBan(t, cfg, got[0], tc.severity)
		})
	}
}

func assertStalwartBan(t *testing.T, cfg *config.Config, f alert.Finding, want alert.Severity) {
	t.Helper()
	blockable := checks.BlockableFinding(cfg, f)
	if f.Check != "stalwart_ban" || f.Severity != want || blockable != (want == alert.Critical) {
		t.Fatalf("finding = %+v, blockable = %v, want severity %v and blockable = %v", f, blockable, want, want == alert.Critical)
	}
	if strings.Contains(f.Message, "not blocked") != (want == alert.High) {
		t.Fatalf("message %q disagrees with severity %v", f.Message, want)
	}
}

func TestExcusedBansBounded(t *testing.T) {
	var e excusedBans
	base := netip.MustParseAddr("2001:db8::").As16()
	for i := 0; i <= maxKnownCustomers; i++ {
		a := base
		a[4], a[5], a[6], a[7] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		if !e.first(netip.AddrFrom16(a), stalwartTestStart.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("address %d was not new", i)
		}
	}
	if n := e.size(); n > maxKnownCustomers {
		t.Fatalf("size = %d, want at most %d", n, maxKnownCustomers)
	}
}
