package daemon

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// compromiseOf is a Critical finding of check naming mailbox, read from a log
// only the mail service writes.
func compromiseOf(check, mailbox string) alert.Finding {
	return alert.Finding{Severity: alert.Critical, Check: check, SourceIP: "198.51.100.66", Mailbox: mailbox,
		Timestamp: time.Now(), Observation: alert.Observation{Producer: string(checks.ProducerMailJournal)}}
}

// standingFor gives alice@example.com standing on an IPv4 address and an
// IPv6 /64, and bob@example.com on one address.
func standingFor(d *Daemon) {
	now := time.Now()
	d.knownCustomers.NoteTrusted("203.0.113.10", knownCustomerIMAP, "alice@example.com", now, syslogFed)
	d.knownCustomers.NoteTrusted("2001:db8:1:2::10", knownCustomerWebmail, "alice@example.com", now, serviceLog)
	d.knownCustomers.NoteTrusted("203.0.113.20", knownCustomerIMAP, "bob@example.com", now, syslogFed)
}

func aliceKeepsStanding(t *testing.T, d *Daemon) {
	t.Helper()
	mustStanding(t, d.knownCustomers, "203.0.113.10", "alice@example.com")
	mustStanding(t, d.knownCustomers, "2001:db8:1:2::99", "alice@example.com")
}

func aliceLostStanding(t *testing.T, d *Daemon) {
	t.Helper()
	noStanding(t, d.knownCustomers, "203.0.113.10")
	noStanding(t, d.knownCustomers, "2001:db8:1:2::99")
	mustStanding(t, d.knownCustomers, "203.0.113.20", "bob@example.com")
}

// A confirmed compromise takes standing at once from every address whose
// last trusted login named the mailbox, so neither the addresses nor their
// ranges hold back blocks. Other accounts keep theirs, and the addresses
// stay known customers.
func TestCompromiseRevokesStanding(t *testing.T) {
	d := newTestDaemon(t)
	standingFor(d)
	// The tracker keeps the logged case of a local part.
	d.dispatchBatch([]alert.Finding{compromiseOf("mail_account_compromised", "Alice@example.com")})

	aliceLostStanding(t, d)
	k := d.knownCustomers
	if got, ok := k.StandingWithin(netip.MustParsePrefix("2001:db8:1::/48")); ok {
		t.Errorf("alice's /64 still holds back its range for %q", got)
	}
	if got, ok := k.StandingWithin(netip.MustParsePrefix("203.0.113.0/24")); !ok || got != "bob@example.com" {
		t.Errorf("range standing = %q, %v; want bob's", got, ok)
	}
	for _, ip := range []string{"203.0.113.10", "2001:db8:1:2::10", "203.0.113.20"} {
		mustLookup(t, k, ip)
	}
}

// cPanel takes alice+example.com as a login for alice@example.com. A
// compromise found on that form also clears the mailbox's own logins.
func TestRevokeCoversCPanelLoginForm(t *testing.T) {
	d := newTestDaemon(t)
	standingFor(d)
	d.knownCustomers.NoteTrusted("192.0.2.30", knownCustomerIMAP, "alice+example.com", time.Now(), syslogFed)
	d.dispatchBatch([]alert.Finding{compromiseOf("mail_account_compromised", "alice+example.com")})
	aliceLostStanding(t, d)
	noStanding(t, d.knownCustomers, "192.0.2.30")
}

func TestRevokeAllCPanelLoginForms(t *testing.T) {
	for _, name := range []string{"Alice@Example.com.", "alice+example.com", "alice%example.com"} {
		t.Run(name, func(t *testing.T) {
			withMailboxStore(t)
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			d := newTestDaemon(t)
			standingFor(d)
			k := d.knownCustomers
			k.NoteTrusted("192.0.2.30", knownCustomerIMAP, "alice+example.com", time.Now(), syslogFed)
			k.NoteTrusted("192.0.2.31", knownCustomerIMAP, "alice%example.com", time.Now(), syslogFed)
			k.NoteTrusted("192.0.2.32", knownCustomerIMAP, "alice+tag@example.com", time.Now(), syslogFed)
			k.NoteTrusted("192.0.2.33", knownCustomerIMAP, "alice+example.com.", time.Now(), syslogFed)
			mustStanding(t, k, "192.0.2.33", "alice+example.com.")
			d.persistKnownCustomers()
			d.dispatchBatch([]alert.Finding{compromiseOf("mail_account_compromised", name)})
			d.persistKnownCustomers()
			restored := newTestDaemon(t)
			restored.loadKnownCustomers()
			for _, daemon := range []*Daemon{d, restored} {
				aliceLostStanding(t, daemon)
				noStanding(t, daemon.knownCustomers, "192.0.2.30")
				noStanding(t, daemon.knownCustomers, "192.0.2.31")
				noStanding(t, daemon.knownCustomers, "192.0.2.33")
				mustStanding(t, daemon.knownCustomers, "192.0.2.32", "alice+tag@example.com")
			}
		})
	}
}

func TestRevokeStalwartKeepsLiteralLogin(t *testing.T) {
	d := newTestDaemon(t)
	withLifecycleBackend(t, lifecycleBackend{backend: "stalwart"})
	standingFor(d)
	d.knownCustomers.NoteTrusted("192.0.2.30", knownCustomerIMAP, "alice+example.com", time.Now(), syslogFed)
	d.dispatchBatch([]alert.Finding{compromiseOf("email_mailbox_compromise", "alice@example.com")})
	aliceLostStanding(t, d)
	mustStanding(t, d.knownCustomers, "192.0.2.30", "alice+example.com")
}

func TestRevokeIgnoresAlertSuppression(t *testing.T) {
	cfg, _, rec := suppressionResponseSetup(t)
	d := suppressionTestDaemon(t, cfg, nil)
	standingFor(d)
	f := compromiseOf("mail_account_compromised", "alice@example.com")
	f.Details = suppressedDetailsMarker
	if err := d.store.SaveSuppressions(checkWideSuppression(f.Check)); err != nil {
		t.Fatal(err)
	}
	d.dispatchBatch([]alert.Finding{f})
	aliceLostStanding(t, d)
	if rec.delivered(suppressedDetailsMarker) {
		t.Fatal("suppressed login notified the operator")
	}
	// The same observation must still revoke standing on a repeat.
	standingFor(d)
	aliceKeepsStanding(t, d)
	if err := d.store.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	d.dispatchBatch([]alert.Finding{f})
	aliceLostStanding(t, d)
}

func TestRevokeFromMailFilterIncident(t *testing.T) {
	evidenceCase(t)
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	d := newTestDaemon(t)
	f := exfilFinding(t, time.Now().Add(-time.Hour))
	d.knownCustomers.NoteTrusted("192.0.2.30", knownCustomerIMAP, f.Mailbox, time.Now(), syslogFed)
	if got := observeMailboxSignal(d.currentCfg(), f.Mailbox, newCountry("DE", time.Now())); len(got) != 0 {
		t.Fatalf("unexpected incident before redirect: %+v", got)
	}
	// A writable source must not gain trust through a derived incident.
	untrusted := f
	untrusted.Observation = fileMailObs
	d.dispatchBatch([]alert.Finding{untrusted})
	mustStanding(t, d.knownCustomers, "192.0.2.30", f.Mailbox)
	d.dispatchBatch([]alert.Finding{f})
	history, _ := d.store.ReadHistory(10, 0)
	onlyIncident(t, findingsOf(history, "email_mailbox_compromise"))
	noStanding(t, d.knownCustomers, "192.0.2.30")
}

// The first scan after a restart reads the mail filters again. A redirect
// that completes a compromise revokes standing; the scan's log findings do
// not.
func TestRevokeFromStartupMailFilterIncident(t *testing.T) {
	evidenceCase(t)
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	d := newTestDaemon(t)
	f := exfilFinding(t, time.Now().Add(-time.Hour))
	d.knownCustomers.NoteTrusted("192.0.2.30", knownCustomerIMAP, f.Mailbox, time.Now(), syslogFed)
	d.knownCustomers.NoteTrusted("203.0.113.20", knownCustomerIMAP, "bob@example.com", time.Now(), syslogFed)
	if got := observeMailboxSignal(d.currentCfg(), f.Mailbox, newCountry("DE", time.Now())); len(got) != 0 {
		t.Fatalf("unexpected incident before redirect: %+v", got)
	}
	found, _ := d.respondToInitialScan(d.currentCfg(), []alert.Finding{f, compromiseOf("mail_account_compromised", "bob@example.com")})
	onlyIncident(t, findingsOf(found, "email_mailbox_compromise"))
	noStanding(t, d.knownCustomers, "192.0.2.30")
	mustStanding(t, d.knownCustomers, "203.0.113.20", "bob@example.com")
}

// A second mailbox can take a minute to suspend. During that time the
// first incident must already have revoked standing, and a new login to
// the first mailbox must survive the end of the batch.
func TestRevokeBeforeNextMailboxResponse(t *testing.T) {
	for _, source := range []string{"login", "filter", "startup filter"} {
		t.Run(source, func(t *testing.T) {
			evidenceCase(t)
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			d := newTestDaemon(t)
			d.cfg = eximAutoHoldConfig()
			const first, second = "real@victim.example", "other@victim.example"
			const ip, fresh = "192.0.2.30", "192.0.2.31"
			var findings []alert.Finding
			for _, mailbox := range []string{first, second} {
				if source == "login" {
					f := stolenLogin(mailbox, alert.Critical)
					f.BruteForced = true
					findings = append(findings, f)
					continue
				}
				observeMailboxSignal(d.cfg, mailbox, newCountry("DE", time.Now()))
				f := exfilFinding(t, time.Now().Add(-time.Hour))
				f.Mailbox = mailbox
				f.Message = strings.ReplaceAll(f.Message, first, mailbox)
				f.Details = strings.ReplaceAll(f.Details, first, mailbox)
				findings = append(findings, f)
			}
			d.knownCustomers.NoteTrusted(ip, knownCustomerIMAP, first, time.Now(), syslogFed)
			calls := stubMailboxActions(t, func(args []string) ([]byte, error) {
				switch {
				case reflect.DeepEqual(args, uapiArgs("suspend_login")):
					if source == "login" {
						// The login finding acts before the blocks. Give
						// its resulting incident a new login to revoke.
						noStanding(t, d.knownCustomers, ip)
						d.knownCustomers.NoteTrusted(ip, knownCustomerIMAP, first, time.Now(), syslogFed)
					}
				case uapiFn(args) == "suspend_login":
					noStanding(t, d.knownCustomers, ip)
					d.knownCustomers.NoteTrusted(fresh, knownCustomerIMAP, first, time.Now(), syslogFed)
				}
				return uapiOK()
			})
			if source == "startup filter" {
				d.respondToInitialScan(d.cfg, findings)
			} else {
				d.dispatchBatch(findings)
			}
			if len(*calls) != 4 {
				t.Fatalf("want two mailbox suspensions, got %v", *calls)
			}
			noStanding(t, d.knownCustomers, ip)
			mustStanding(t, d.knownCustomers, fresh, first)
		})
	}
}

// A suppressed incident still affects IP protection as soon as the
// redirect confirms the compromise, including on the first scan.
func TestRevokeFromSuppressedEvidenceIncident(t *testing.T) {
	for _, startup := range []bool{false, true} {
		t.Run(map[bool]string{false: "batch", true: "startup"}[startup], func(t *testing.T) {
			db, _ := evidenceCase(t)
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			d := newTestDaemon(t)
			if err := d.store.SaveSuppressions(checkWideSuppression("email_mailbox_compromise")); err != nil {
				t.Fatal(err)
			}
			f := exfilFinding(t, time.Now().Add(-time.Hour))
			d.knownCustomers.NoteTrusted("192.0.2.30", knownCustomerIMAP, f.Mailbox, time.Now(), syslogFed)
			observeMailboxSignal(d.currentCfg(), f.Mailbox, newCountry("DE", time.Now()))
			if startup {
				d.respondToInitialScan(d.currentCfg(), []alert.Finding{f})
			} else {
				d.dispatchBatch([]alert.Finding{f})
			}
			if e, err := db.GetMailboxEvidence(f.Mailbox); err != nil || e.ReportedAt == nil {
				t.Fatalf("evidence = %+v (err %v), want the incident reported", e, err)
			}
			noStanding(t, d.knownCustomers, "192.0.2.30")
			history, _ := d.store.ReadHistory(10, 0)
			if got := findingsOf(history, "email_mailbox_compromise"); len(got) != 0 {
				t.Errorf("suppressed incident appeared in alert history: %+v", got)
			}
		})
	}
}

// orderedBlocker reports each block request as it happens.
type orderedBlocker struct {
	*customerTestBlocker
	record func(string)
}

func (b orderedBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	_, err := b.BlockIPOutcome(ip, reason, ttl)
	return err
}

func (b orderedBlocker) BlockIPOutcome(ip, reason string, ttl time.Duration) (firewall.BlockOutcome, error) {
	b.record("block " + ip)
	return b.customerTestBlocker.BlockIPOutcome(ip, reason, ttl)
}

// A mail server can take a minute to suspend a mailbox. The address that
// cracked it is blocked first, in the same batch.
func TestBlockBeforeMailboxSuspension(t *testing.T) {
	d, cfg, blocker, _ := customerBlockSetup(t)
	live := false
	cfg.AutoResponse.DryRun = &live
	evidenceCase(t)
	var mu sync.Mutex
	var order []string
	record := func(event string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, event)
	}
	stubMailboxActions(t, func(args []string) ([]byte, error) {
		record("suspend " + uapiFn(args))
		return uapiOK()
	})
	checks.SetIPBlocker(orderedBlocker{blocker, record})
	f := stolenLogin("real@victim.example", alert.Critical)
	f.BruteForced = true
	d.dispatchBatch([]alert.Finding{f})
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"block 203.0.113.7", "suspend suspend_login", "suspend suspend_outgoing"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("calls = %q, want %q", order, want)
	}
}

func TestRevokeSkipsStartupCloudRelay(t *testing.T) {
	for name, ending := range map[string]string{"complete": "\n", "unfinished": ""} {
		t.Run(name, func(t *testing.T) {
			withMailboxStore(t)
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			d := newTestDaemon(t)
			lines := retroSends(time.Now().Add(-2 * time.Hour))
			path := filepath.Join(t.TempDir(), "exim_mainlog")
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+ending), 0o600); err != nil {
				t.Fatal(err)
			}
			found := ScanEximHistoryForCloudRelay(d.currentCfg(), path, time.Now(), 24*time.Hour)
			if len(found) != 1 || found[0].Mailbox != "info@example.com" {
				t.Fatalf("startup findings = %+v", found)
			}
			d.knownCustomers.NoteTrusted("192.0.2.30", knownCustomerSMTP, "info@example.com", time.Now(), serviceLog)
			d.dispatchBatch(found)
			mustStanding(t, d.knownCustomers, "192.0.2.30", "info@example.com")
		})
	}
}

func TestRevokeIgnoresOtherChecks(t *testing.T) {
	d := newTestDaemon(t)
	standingFor(d)
	for _, check := range []string{"mail_bruteforce", "email_credential_leak", "email_spam_outbreak", "email_mailbox_response"} {
		d.dispatchBatch([]alert.Finding{compromiseOf(check, "alice@example.com")})
	}
	aliceKeepsStanding(t, d)
}

// Any local user can write a syslog file, so a compromise read there proves
// nothing about the mailbox.
func TestRevokeSkipsWritableLogFindings(t *testing.T) {
	d := newTestDaemon(t)
	standingFor(d)
	for _, check := range []string{"mail_account_compromised", "email_compromised_account", "email_mailbox_compromise", "email_cloud_relay_abuse"} {
		f := compromiseOf(check, "alice@example.com")
		f.LoginAccount = f.Mailbox
		f.Observation = alert.Observation{Producer: string(checks.ProducerMailLog)}
		d.dispatchBatch([]alert.Finding{f})
	}
	aliceKeepsStanding(t, d)
}

// Standing goes on the findings mail response acts on: Critical, or a login
// after a few failures marked as a sign of compromise.
func TestRevokeFollowsCompromisePredicate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		check    string
		severity alert.Severity
		sign     bool
		revokes  bool
	}{
		{"High login on a mailbox with standing", "mail_account_compromised", alert.High, false, false},
		{"High login after a few failures", "mail_account_compromised", alert.High, true, true},
		{"Critical login after brute force", "mail_account_compromised", alert.Critical, false, true},
		{"High sender history change", "email_compromised_account", alert.High, false, false},
		{"sign only applies to logins", "email_compromised_account", alert.High, true, false},
		{"Critical sender history change", "email_compromised_account", alert.Critical, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestDaemon(t)
			standingFor(d)
			f := compromiseOf(tc.check, "alice@example.com")
			// The sender-history producer names the login as well.
			f.LoginAccount = f.Mailbox
			f.Severity, f.CompromiseSign = tc.severity, tc.sign
			d.dispatchBatch([]alert.Finding{f})
			if tc.revokes {
				aliceLostStanding(t, d)
			} else {
				aliceKeepsStanding(t, d)
			}
		})
	}
}

// The router message follows the whole recipient address. Even a real
// hold names only a sender and leaves customer standing intact.
func TestRevokeSkipsMailHold(t *testing.T) {
	for name, tc := range map[string]struct{ line, sender string }{
		"router hold":             {`2026-11-09 10:00:00 1vOutA-000001-AB == rcpt@example.net R=enforce_mail_permissions defer (-1): "Sender alice@example.com has an outgoing mail hold"`, "alice@example.com"},
		"quoted recipient":        {`2026-11-09 10:00:00 1vOutB-000002-CD ** "first last"@example.org R=enforce_mail_permissions "Sender bob@example.com has an outgoing mail hold"`, "bob@example.com"},
		"forged quoted recipient": {`2026-11-09 10:00:00 1vInbB-000002-CD ** "x R=enforce_mail_permissions Sender bob@example.com has an outgoing mail hold"@example.org R=virtual_user: Unrouteable address`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			resetEmailRateState()
			t.Cleanup(resetEmailRateState)
			// The hold path dedups and records the hold through the global store.
			withMailboxStore(t)
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			d := newTestDaemon(t)
			standingFor(d)
			found := compromiseFindings(parseEximLogLine(tc.line, cloudRelayTestConfig()))
			switch {
			case tc.sender == "":
				if len(found) != 0 || recentOutgoingMailHold("example.com") || hasRecentCompromisedFinding("example.com") {
					t.Errorf("recipient text recorded a hold: %+v", found)
				}
			case len(found) != 1 || found[0].Severity != alert.Critical || found[0].Mailbox != tc.sender:
				t.Fatalf("hold line gave %+v; want one Critical finding naming %s", found, tc.sender)
			case revokesCustomerStanding(found[0]):
				t.Error("sender-only hold qualified for standing revocation")
			}
			d.dispatchBatch(found)
			aliceKeepsStanding(t, d)
			mustStanding(t, d.knownCustomers, "203.0.113.20", "bob@example.com")
		})
	}
}

func TestRevokeAuthenticatedMailboxAfterReplay(t *testing.T) {
	withMailboxStore(t)
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	for _, reset := range []func(){resetEmailRateState, resetSenderProfileState, resetCloudRelayState, authSends.reset} {
		reset()
		t.Cleanup(reset)
	}
	d := newTestDaemon(t)
	standingFor(d)
	d.knownCustomers.NoteTrusted("192.0.2.30", knownCustomerIMAP, "alice+example.com", time.Now(), syslogFed)
	line := `2026-11-09 10:00:00 1vOutA-000001-AB <= bob@example.com H=bulkmailer.example.org [203.0.113.43]:4000 P=esmtpsa A=dovecot_login:Alice@example.com S=1234 for rcpt@example.net`
	found := compromiseFindings(parseEximLogLine(line, cloudRelayTestConfig()))
	if len(found) != 1 || found[0].Mailbox != "Alice@example.com" || found[0].LoginAccount != found[0].Mailbox {
		t.Fatalf("expected the authenticated mailbox, got %+v", found)
	}
	if err := d.store.AppendPendingFindings(found); err != nil {
		t.Fatal(err)
	}
	if err := d.store.ReplayPendingFindings(d.dispatchBatch); err != nil {
		t.Fatal(err)
	}
	aliceLostStanding(t, d)
	noStanding(t, d.knownCustomers, "192.0.2.30")
}

// A bare cPanel account or Stalwart account name is no mailbox. Its
// compromise still clears the standing its own logins earned.
func TestRevokeBareAccount(t *testing.T) {
	sources := map[string]func(t *testing.T) []alert.Finding{
		"bulk mail service login": func(t *testing.T) []alert.Finding {
			line := `2026-11-09 10:00:00 1vOutA-000001-AB <= news@example.org H=relay.sendinblue.com [203.0.113.43]:4000 P=esmtpsa A=dovecot_login:alice S=1234 T="hello" for rcpt@example.net`
			return compromiseFindings(parseEximLogLine(line, cloudRelayTestConfig()))
		},
		"sender history": func(t *testing.T) []alert.Finding {
			stubGeo(t, map[string]string{"203.0.113.5": "LK", "198.51.100.7": "IN", "192.0.2.9": "NG"})
			var got []alert.Finding
			for i, ip := range []string{"203.0.113.5", "198.51.100.7", "192.0.2.9"} {
				got = senderProfileObserve(cloudRelayTestConfig(), "alice", ip, []string{"rcpt@example.net"}, senderTestNow.Add(time.Duration(i)*time.Minute))
			}
			return compromiseFindings(got)
		},
	}
	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			// Both lines also feed the rate, sender and cloud relay windows.
			for _, reset := range []func(){resetEmailRateState, resetSenderProfileState, resetCloudRelayState} {
				reset()
				t.Cleanup(reset)
			}
			withGlobalStore(t, func(_ *store.DB) {
				d := newTestDaemon(t)
				now := time.Now()
				d.knownCustomers.NoteTrusted("203.0.113.30", knownCustomerCpanel, "alice", now, serviceLog)
				d.knownCustomers.NoteTrusted("203.0.113.31", knownCustomerSMTP, "alice", now, serviceLog)
				d.knownCustomers.NoteTrusted("203.0.113.20", knownCustomerCpanel, "bob", now, serviceLog)
				found := source(t)
				if len(found) != 1 || found[0].Severity != alert.Critical || found[0].Mailbox != "" {
					t.Fatalf("producer gave %+v; want one Critical finding with no mailbox", found)
				}
				d.dispatchBatch(found)
				noStanding(t, d.knownCustomers, "203.0.113.30")
				noStanding(t, d.knownCustomers, "203.0.113.31")
				mustStanding(t, d.knownCustomers, "203.0.113.20", "bob")
			})
		})
	}
}

// Sends from several rented cloud addresses are answered as a compromise, for
// a mailbox and for a bare account login.
func TestRevokeCloudRelayAbuse(t *testing.T) {
	for _, user := range []string{"alice@example.com", "alice"} {
		t.Run(user, func(t *testing.T) {
			resetCloudRelayState()
			t.Cleanup(resetCloudRelayState)
			d := newTestDaemon(t)
			now := time.Now()
			d.knownCustomers.NoteTrusted("203.0.113.10", knownCustomerSMTP, user, now, serviceLog)
			d.knownCustomers.NoteTrusted("2001:db8:1:2::10", knownCustomerIMAP, user, now, syslogFed)
			d.knownCustomers.NoteTrusted("203.0.113.20", knownCustomerSMTP, "bob@example.com", now, serviceLog)
			var found []alert.Finding
			for _, ip := range []string{"198.51.100.5", "198.51.100.6", "198.51.100.5"} {
				found = cloudRelayObserve(cloudRelayTestConfig(), user, ip, "ec2-198-51-100-5.compute.amazonaws.com", senderTestNow)
			}
			if len(found) != 1 || found[0].Check != "email_cloud_relay_abuse" {
				t.Fatalf("cloud relay gave %+v; want one finding", found)
			}
			d.dispatchBatch(found)
			noStanding(t, d.knownCustomers, "203.0.113.10")
			noStanding(t, d.knownCustomers, "2001:db8:1:2::99")
			mustStanding(t, d.knownCustomers, "203.0.113.20", "bob@example.com")
		})
	}
}
