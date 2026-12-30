package daemon

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// The reputation excuse asks for a recent mail login the daemon recorded:
// only trusted logins reach the known-customer set.
func TestTrustedMailLoginSince(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	now := time.Now()
	d.knownCustomers.NoteTrusted("203.0.113.60", knownCustomerIMAP, "a@example.test", now.Add(-time.Hour), syslogFed)
	d.knownCustomers.NoteTrusted("203.0.113.61", knownCustomerFTP, "acct", now.Add(-time.Hour), syslogFed)
	d.knownCustomers.NoteTrusted("203.0.113.62", knownCustomerSMTP, "b@example.test", now.Add(-48*time.Hour), serviceLog)
	since := now.Add(-24 * time.Hour)
	for ip, want := range map[string]bool{"203.0.113.60": true, "203.0.113.61": false, "203.0.113.62": false, "203.0.113.63": false} {
		if got := d.trustedMailLoginSince(ip, since); got != want {
			t.Errorf("%s: trusted mail login %v, want %v", ip, got, want)
		}
	}
}

// A session can belong to a customer even when someone else opened it.
func TestTrustedCpanelLoginExcusesAddress(t *testing.T) {
	resetPurgeTrackerState()
	t.Cleanup(resetPurgeTrackerState)
	const ip = "203.0.113.67"
	at := time.Now().Truncate(time.Second).Add(-time.Hour)
	stamp := at.UTC().Format("2006-01-02 15:04:05 -0700")
	login := strings.Replace(sessionNewLine("cpaneld", ip, "alice"), "2026-11-05 09:00:00 +0000", stamp, 1)
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"198.51.100.8"}
	for _, tc := range []struct {
		name, line, peer string
		excused          bool
	}{
		{"direct", login, ip, true},
		{"cpsrvd", strings.Replace(login, "[cpaneld]", "[cpsrvd]", 1), ip, true},
		{"own account transfer", strings.Replace(login, "handle_form_login", "handle_auth_transfer", 1), ip, true},
		{"API session", strings.Replace(login, "handle_form_login", "create_user_session", 1), ip, false},
		{"possessed", strings.Replace(login, "possessed=0", "possessed=1", 1), ip, false},
		{"root creator", strings.Replace(login, "creator=alice", "creator=root", 1), ip, false},
		{"reseller creator", strings.Replace(login, "creator=alice", "creator=reseller", 1), ip, false},
		{"conflicting method", login + ",method=create_session", ip, false},
		{"conflicting app", login + ",app=whostmgrd", ip, false},
		{"undated", strings.Replace(login, stamp, "unknown time", 1), ip, false},
		{"future", strings.Replace(login, stamp, at.Add(2*time.Hour).UTC().Format("2006-01-02 15:04:05 -0700"), 1), ip, false},
		{"proxy", strings.ReplaceAll(login, ip, "198.51.100.8"), "198.51.100.8", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := New(cfg, nil, nil, "")
			d.hijackDetector = NewPasswordHijackDetector(cfg, d.alertCh, d.stopCh)
			d.staleSession401 = newStaleSession401s()
			d.cpanelSessionLogHandler(tc.line, cfg)
			hit := mustLookup(t, d.knownCustomers, tc.peer)
			if hit.Kind != knownCustomerCpanel || hit.Account != "alice" {
				t.Fatalf("customer summary = %+v", hit)
			}
			if got := d.trustedMailLoginSince(tc.peer, at); got != tc.excused {
				t.Errorf("reputation exemption = %v, want %v", got, tc.excused)
			}
			if d.trustedMailLoginSince(tc.peer, at.Add(time.Second)) {
				t.Error("exemption outlasted the recorded login")
			}
		})
	}
}

// A generic cpsrvd event on behalf of another account provides no new
// customer history. In particular it must not change block summaries.
func TestCpsrvdDelegatedSessionIsNotCustomerEvidence(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	d.hijackDetector = NewPasswordHijackDetector(cfg, d.alertCh, d.stopCh)
	d.staleSession401 = newStaleSession401s()
	const ip = "192.0.2.24"
	line := sessionNewLine("cpaneld", ip, "alice")
	d.knownCustomers.now = func() time.Time { return time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC) }
	line = strings.Replace(line, "[cpaneld]", "[cpsrvd]", 1)
	line = strings.Replace(line, "creator=alice", "creator=root", 1)
	d.cpanelSessionLogHandler(line, cfg)
	if _, ok := d.knownCustomers.Lookup(ip); ok {
		t.Error("delegated cpsrvd session identified its peer as a customer")
	}
	if d.trustedMailLoginSince(ip, d.knownCustomers.now().Add(-24*time.Hour)) {
		t.Error("delegated cpsrvd session excused its peer")
	}
}

// An FTP login read from the system log file is not a customer login; one
// pure-ftpd wrote to the journal is.
func TestFileFTPLoginIsNotACustomer(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	login := func(ip string, producer string) alert.Finding {
		return alert.Finding{Check: "ftp_login", SourceIP: ip, LoginAccount: "acct", Timestamp: time.Now(),
			Observation: alert.Observation{Producer: producer, Stream: "s", Cursor: "1"}}
	}
	d.noteFTPCustomers([]alert.Finding{
		login("203.0.113.64", string(checkpolicy.ProducerFTPLog)),
		login("203.0.113.65", string(checkpolicy.ProducerFTPScan)),
		login("203.0.113.66", string(checkpolicy.ProducerFTPJournal)),
	})
	for ip, want := range map[string]bool{"203.0.113.64": false, "203.0.113.65": false, "203.0.113.66": true} {
		if _, got := d.knownCustomers.Lookup(ip); got != want {
			t.Errorf("%s: known customer %v, want %v", ip, got, want)
		}
	}
}

// Other customer history cannot erase a real mail login, and only a cPanel
// login renews it.
func TestTrustedMailLoginKeepsIndependentTime(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for _, other := range []string{knownCustomerCpanel, knownCustomerFTP} {
		for _, mailFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/mailFirst=%v", other, mailFirst), func(t *testing.T) {
				k, clock := knownCustomersAt(now)
				d := &Daemon{knownCustomers: k}
				const ip = "203.0.113.79"
				mail := func() { k.NoteTrusted(ip, knownCustomerIMAP, "alice@example.test", now.Add(-time.Hour), syslogFed) }
				nonmail := func() { k.NoteTrusted(ip, other, "alice", now, serviceLog) }
				if mailFirst {
					mail()
					nonmail()
				} else {
					nonmail()
					mail()
				}
				if !d.trustedMailLoginSince(ip, now.Add(-24*time.Hour)) {
					t.Fatal("non-mail history hid recent mail login")
				}
				// Exercise the persisted representation as well as the live lookup.
				saved, _ := k.Changes()
				data, err := json.Marshal(saved)
				if err != nil {
					t.Fatal(err)
				}
				var decoded map[string]store.KnownCustomer
				if err := json.Unmarshal(data, &decoded); err != nil {
					t.Fatal(err)
				}
				restored := newKnownCustomers(clock.Now)
				restored.Load(decoded)
				d.knownCustomers = restored
				if !d.trustedMailLoginSince(ip, now.Add(-24*time.Hour)) {
					t.Fatal("restart lost mail login")
				}
				clock.advance(24*time.Hour + time.Second)
				since := clock.Now().Add(-24 * time.Hour)
				if d.trustedMailLoginSince(ip, since) {
					t.Fatal("previous login still qualifies before renewal")
				}
				restored.NoteTrusted(ip, other, "alice", clock.Now(), serviceLog)
				if renewed, want := d.trustedMailLoginSince(ip, since), other == knownCustomerCpanel; renewed != want {
					t.Fatalf("%s login renewed expired exemption: %v, want %v", other, renewed, want)
				}
			})
		}
	}
}

// Older saved summaries may contain forged syslog logins; they are not proof
// of a mail login observed through the trusted reader.
func TestTrustedMailLoginRejectsLegacySummary(t *testing.T) {
	now := time.Now()
	k := newKnownCustomers(func() time.Time { return now })
	k.Load(map[string]store.KnownCustomer{"203.0.113.80": {Kind: knownCustomerIMAP, Account: "alice@example.test", At: now, Syslog: true}})
	d := &Daemon{knownCustomers: k}
	if d.trustedMailLoginSince("203.0.113.80", now.Add(-24*time.Hour)) {
		t.Fatal("legacy syslog summary granted mail exemption")
	}
	k.NoteTrusted("203.0.113.80", knownCustomerIMAP, "alice@example.test", now, syslogFed)
	if !d.trustedMailLoginSince("203.0.113.80", now.Add(-24*time.Hour)) {
		t.Fatal("trusted login did not grant exemption")
	}
}

// A preferred cPanel summary can age out while mail logins remain current.
func TestTrustedMailLoginSurvivesSummaryExpiry(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	k, clock := knownCustomersAt(now)
	const ip = "203.0.113.82"
	k.NoteTrusted(ip, knownCustomerCpanel, "alice", now.Add(-knownCustomerTTL+12*time.Hour), serviceLog)
	k.NoteTrusted(ip, knownCustomerIMAP, "alice@example.test", now, syslogFed)
	clock.advance(20 * time.Hour)
	k.Purge()
	d := &Daemon{knownCustomers: k}
	since := clock.Now().Add(-24 * time.Hour)
	if !d.trustedMailLoginSince(ip, since) {
		t.Fatal("summary expiry removed current mail history")
	}
	saved, _ := k.Changes()
	restored := newKnownCustomers(clock.Now)
	restored.Load(saved)
	d.knownCustomers = restored
	if !d.trustedMailLoginSince(ip, since) {
		t.Fatal("load discarded current mail history")
	}
	clock.advance(knownCustomerTTL)
	restored.Purge()
	if len(restored.entries) != 0 {
		t.Fatal("expired history retained")
	}
}

func TestTrustedMailLoginRejectsFutureSavedTime(t *testing.T) {
	now := time.Now()
	k := newKnownCustomers(func() time.Time { return now })
	k.Load(map[string]store.KnownCustomer{"203.0.113.83": {Kind: knownCustomerIMAP, At: now, MailAt: now.Add(time.Hour), Syslog: true}})
	d := &Daemon{knownCustomers: k}
	if d.trustedMailLoginSince("203.0.113.83", now.Add(-24*time.Hour)) {
		t.Fatal("future saved time granted reputation exemption")
	}
}

// The customer set keys an IPv6 login by its /64, which can hold other
// tenants of a provider. An exemption names one address, so an IPv6 login
// excuses nothing, not even the address it came from.
func TestTrustedMailLoginSinceNeverWidensIPv6(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	now := time.Now()
	d.knownCustomers.NoteTrusted("2001:db8:1:2::10", knownCustomerIMAP, "a@example.test", now.Add(-time.Hour), syslogFed)
	for _, ip := range []string{"2001:db8:1:2::10", "2001:db8:1:2::99"} {
		if d.trustedMailLoginSince(ip, now.Add(-24*time.Hour)) {
			t.Errorf("%s excused by an IPv6 customer login", ip)
		}
	}
}
