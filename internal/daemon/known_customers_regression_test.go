package daemon

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

func TestKnownCustomersAccountRotationAtGlobalCap(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	// Separate accounts and networks fill the host budget legitimately.
	for i := 0; i < maxServiceCustomers; i++ {
		ip := fmt.Sprintf("2001:db8:%x::1", i)
		account := fmt.Sprintf("user%d", i)
		if i < maxKnownCustomerIPsPerAccount {
			account = "rotating"
		}
		k.Note(ip, knownCustomerCpanel, account, now.Add(-time.Hour), serviceLog)
	}
	k.Note("2001:db8:ffff::1", knownCustomerCpanel, "rotating", now, serviceLog)
	if len(k.entries) != maxServiceCustomers {
		t.Fatalf("one account rotation evicted unrelated customers: %d remain", len(k.entries))
	}
	if _, ok := k.Lookup("2001:db8:64::1"); !ok {
		t.Fatal("unrelated customer lost at the global cap")
	}
}

func TestKnownCustomersAccountlessLoginsAreBounded(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	for i := 0; i < 2*maxKnownCustomerIPsPerAccount; i++ {
		k.Note(fmt.Sprintf("2001:db8:%x::1", i), knownCustomerFTP, "", now, serviceLog)
	}
	if len(k.entries) != maxKnownCustomerIPsPerAccount {
		t.Fatalf("unnamed logins bypassed the account budget: %d", len(k.entries))
	}
}

// One IPv6 /64 is one host: rotating privacy addresses and accounts give one
// entry, and any address in the /64 is that customer.
func TestKnownCustomersIPv6NetworkIsOneEntry(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	for i := 0; i < 2*maxKnownCustomerIPsPerAccount; i++ {
		k.Note(fmt.Sprintf("2001:db8:1::%x", i), knownCustomerIMAP, fmt.Sprintf("user%d", i), now.Add(time.Duration(i)*time.Millisecond), serviceLog)
	}
	if len(k.entries) != 1 {
		t.Fatalf("one /64 holds %d entries, want 1", len(k.entries))
	}
	if hit := mustLookup(t, k, "2001:db8:1::ffff"); hit.IP != "2001:db8:1::/64" || hit.Account != fmt.Sprintf("user%d", 2*maxKnownCustomerIPsPerAccount-1) {
		t.Fatalf("Lookup = %+v, want the /64 with its newest login", hit)
	}
	if _, ok := k.Lookup("2001:db8:1:1::1"); ok {
		t.Fatal("a neighbouring /64 matched")
	}
}

func TestKnownCustomersUnsavedChurnNeedsNoDeletes(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	for i := 0; i < 4*maxKnownCustomerIPsPerAccount; i++ {
		k.Note(fmt.Sprintf("2001:db8:%x::1", i), knownCustomerIMAP, "alice", now, serviceLog)
	}
	upserts, deletes := k.Changes()
	if len(upserts) != maxKnownCustomerIPsPerAccount || len(deletes) != 0 {
		t.Fatalf("unsaved churn: upserts=%d deletes=%d", len(upserts), len(deletes))
	}
}

func TestKnownCustomersShutdownSavesLateLogin(t *testing.T) {
	d := newTestDaemon(t)
	db, restore := openTestBoltStore(t, t.TempDir())
	t.Cleanup(restore)
	d.persistKnownCustomers() // The periodic writer can finish before log readers.
	d.knownCustomers.Note("203.0.113.8", knownCustomerIMAP, "alice", time.Now(), serviceLog)
	d.flushPendingAlertsOnShutdown()
	saved, err := db.LoadKnownCustomers()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := saved["203.0.113.8"]; !ok {
		t.Fatal("shutdown lost a login read after the periodic writer stopped")
	}
}

func TestKnownCustomersFTPUsesAccountAndLogTime(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	k, _ := knownCustomersAt(now)
	d := &Daemon{knownCustomers: k}
	for i := 1; i <= maxKnownCustomerIPsPerAccount+1; i++ {
		line := fmt.Sprintf("%s host pure-ftpd[1]: (?@203.0.113.%d) [INFO] alice is now logged in", now.Add(-time.Hour).Format(time.RFC3339), i)
		d.noteFTPCustomers(parseFTPLogLine(line, &config.Config{}))
	}
	hit := mustLookup(t, k, "203.0.113.65")
	if hit.Account != "alice" || !hit.At.Equal(now.Add(-time.Hour)) {
		t.Fatalf("FTP lost its logged identity or time: %+v", hit)
	}
	if n, _ := k.Within(netip.MustParsePrefix("203.0.113.0/24"), 0, nil); n != maxKnownCustomerIPsPerAccount {
		t.Fatalf("FTP account holds %d addresses", n)
	}
	old := fmt.Sprintf("%s host pure-ftpd[1]: (?@198.51.100.1) [INFO] bob is now logged in", now.Add(-knownCustomerTTL-time.Hour).Format(time.RFC3339))
	d.noteFTPCustomers(parseFTPLogLine(old, &config.Config{}))
	if _, ok := k.Lookup("198.51.100.1"); ok {
		t.Fatal("old FTP history was renewed on read")
	}
}

func TestKnownCustomersRequeueRetainsStoredDeletion(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	k.Load(map[string]store.KnownCustomer{"203.0.113.1": {Kind: knownCustomerIMAP, Account: "alice", At: now.Add(-time.Hour)}})
	k.Note("203.0.113.1", knownCustomerIMAP, "alice", now, serviceLog)
	upserts, deletes := k.Changes()
	k.mu.Lock()
	k.removeLocked(netip.MustParseAddr("203.0.113.1"))
	k.mu.Unlock()
	k.requeue(upserts, deletes)
	upserts, deletes = k.Changes()
	if len(upserts) != 0 || len(deletes) != 1 || deletes[0] != "203.0.113.1" {
		t.Fatalf("failed save resurrected a removed customer: %v, %v", upserts, deletes)
	}
}

func TestKnownCustomersFailedDeletionSurvivesReadmission(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	const ip = "203.0.113.1"
	addr := netip.MustParseAddr(ip)
	k.Load(map[string]store.KnownCustomer{ip: {Kind: knownCustomerIMAP, Account: "alice", At: now.Add(-time.Hour)}})
	k.removeLocked(addr)
	upserts, deletes := k.Changes()
	k.requeue(upserts, deletes)
	k.Note(ip, knownCustomerIMAP, "alice", now, serviceLog)
	k.removeLocked(addr)
	upserts, deletes = k.Changes()
	if len(upserts) != 0 || len(deletes) != 1 || deletes[0] != ip {
		t.Fatalf("failed deletion was lost after another login and eviction: %v, %v", upserts, deletes)
	}
}

func TestKnownCustomersBufferedLoginsKeepEventTime(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	d := New(&config.Config{}, nil, nil, "")
	d.staleSession401 = newStaleSession401s()
	d.hijackDetector = NewPasswordHijackDetector(d.currentCfg(), d.alertCh, d.stopCh)
	for _, age := range []time.Duration{time.Hour, knownCustomerTTL + time.Hour} {
		at := now.Add(-age)
		for i, proto := range []string{"cpanel", "postfix", "imap", "exim"} {
			ip := fmt.Sprintf("203.0.113.%d", i+1)
			k, _ := knownCustomersAt(now)
			d.knownCustomers = k
			d.smtpAuthTracker.SetKnownCustomers(k)
			d.mailAuthTracker.SetKnownCustomers(k)
			switch proto {
			case "cpanel":
				line := strings.Replace(sessionNewLine("cpaneld", ip, "alice"), "2026-11-05 09:00:00 +0000", at.Format("2006-01-02 15:04:05 -0700"), 1)
				d.cpanelSessionLogHandler(line, d.currentCfg())
			case "postfix":
				line := at.Format(time.RFC3339) + " host postfix/smtpd[1]: 4ABC123: client=unknown[" + ip + "], sasl_method=PLAIN, sasl_username=alice@example.com"
				d.handleMailLine(line, trustedMailObs, d.currentCfg())
			case "imap":
				line := at.Format(time.RFC3339) + " host dovecot: imap-login: Logged in: user=<alice@example.com>, method=PLAIN, rip=" + ip + ", lip=192.0.2.1, mpid=1, TLS"
				d.handleMailLine(line, trustedMailObs, d.currentCfg())
			case "exim":
				line := at.Format("2006-01-02 15:04:05") + " 1abc23-000456-AB <= alice@example.com H=mail.example.com [" + ip + "] P=esmtpsa A=dovecot_login:alice@example.com S=100"
				d.handleEximLine(line, alert.Observation{}, d.currentCfg())
			}
			hit, ok := k.Lookup(ip)
			if age < knownCustomerTTL {
				if !ok || !hit.At.Equal(at) {
					t.Errorf("%s lost the login time: %+v, %v; want %v", proto, hit, ok, at)
				}
			} else if ok {
				t.Errorf("%s renewed an expired login: %+v", proto, hit)
			}
		}
	}
}

func TestKnownCustomersLoadPersistsGroupEvictions(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	saved := make(map[string]store.KnownCustomer)
	for i := 0; i < 2*maxKnownCustomerIPsPerAccount; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::", i)).String()
		saved[ip] = store.KnownCustomer{
			Kind: knownCustomerIMAP, Account: "alice", Syslog: true,
			At: now.Add(-time.Duration(i) * time.Minute),
		}
	}
	k.Load(saved)
	upserts, deletes := k.Changes()
	if len(upserts) != 0 || len(deletes) != maxKnownCustomerIPsPerAccount || len(k.entries) != maxKnownCustomerIPsPerAccount {
		t.Fatalf("loaded cap: entries=%d upserts=%d deletes=%d", len(k.entries), len(upserts), len(deletes))
	}
	for _, ip := range deletes {
		delete(saved, ip)
	}
	restarted, _ := knownCustomersAt(now)
	restarted.Load(saved)
	for i := 0; i < 2*maxKnownCustomerIPsPerAccount; i++ {
		_, ok := restarted.Lookup(fmt.Sprintf("2001:db8:%x::1", i))
		if ok != (i < maxKnownCustomerIPsPerAccount) {
			t.Errorf("restart kept wrong login %d: %v", i, ok)
		}
	}
}

func TestKnownCustomersConcurrentSaveAndLogin(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Go(func() {
			for i := 0; i < 100; i++ {
				ip := fmt.Sprintf("2001:db8:%x:%x::1", worker, i)
				k.Note(ip, knownCustomerSMTP, fmt.Sprintf("user%d", worker), now, serviceLog)
				k.Lookup(ip)
				k.Within(netip.MustParsePrefix("2001:db8::/32"), 2, nil)
				if worker == 0 {
					upserts, deletes := k.Changes()
					k.requeue(upserts, deletes)
					k.Purge()
				}
			}
		})
	}
	wg.Wait()
	upserts, _ := k.Changes()
	if len(k.entries) != 4*maxKnownCustomerIPsPerAccount || len(upserts) != len(k.entries) {
		t.Fatalf("concurrent save lost live entries: entries=%d upserts=%d", len(k.entries), len(upserts))
	}
	for raw, saved := range upserts {
		if got := mustLookup(t, k, raw); got.Account != saved.Account || !got.At.Equal(saved.At) {
			t.Errorf("save did not snapshot current login: %+v vs %+v", saved, got)
		}
	}
}

// Each trusted login counts against the account it named, so a forged login
// that relabels every entry under a new name cannot spread standing past the
// cap. The oldest login loses its standing and its reputation exemption; the
// entry stays a known customer.
func TestKnownCustomersStandingCapPerTrustedAccount(t *testing.T) {
	now := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
	k, _ := knownCustomersAt(now)
	d := &Daemon{knownCustomers: k}
	start := now.Add(-2 * time.Hour)
	ip := func(i int) string { return fmt.Sprintf("203.0.113.%d", i) }
	for i := 1; i <= maxKnownCustomerIPsPerAccount+1; i++ {
		at := start.Add(time.Duration(i) * time.Minute)
		k.NoteTrusted(ip(i), knownCustomerIMAP, "alice@example.com", at, syslogFed)
		// A name per address keeps the summary caps out of the way.
		k.Note(ip(i), knownCustomerFTP, fmt.Sprintf("mallory%d", i), at.Add(30*time.Second), syslogFed)
	}
	held := 0
	for i := 1; i <= maxKnownCustomerIPsPerAccount+1; i++ {
		if hit := mustLookup(t, k, ip(i)); hit.Account != fmt.Sprintf("mallory%d", i) {
			t.Fatalf("summary %d = %+v; the forged login should have relabelled it", i, hit)
		}
		if got, ok := k.Standing(netip.MustParseAddr(ip(i))); ok {
			held++
			if got != "alice@example.com" {
				t.Errorf("Standing(%s) = %q", ip(i), got)
			}
		}
	}
	if held != maxKnownCustomerIPsPerAccount {
		t.Errorf("%d addresses hold standing, want %d", held, maxKnownCustomerIPsPerAccount)
	}
	noStanding(t, k, ip(1))
	since := now.Add(-24 * time.Hour)
	if d.trustedMailLoginSince(ip(1), since) {
		t.Error("the capped login kept its reputation exemption")
	}
	if !d.trustedMailLoginSince(ip(2), since) {
		t.Error("a login under the cap lost its reputation exemption")
	}
	upserts, _ := k.Changes()
	if c := upserts[ip(1)]; c.Kind != knownCustomerFTP || !c.MailAt.IsZero() || c.MailAccount != "" || c.MailAccountKept {
		t.Errorf("saved capped entry = %+v; want the summary without the trusted login", c)
	}
	if c := upserts[ip(2)]; c.MailAccount != "alice@example.com" || !c.MailAccountKept {
		t.Errorf("saved entry = %+v; want the trusted account, marked kept", c)
	}
}

// Entries saved before the trusted account was kept take the summary account
// in its place, under the same cap. One without an account keeps its mail
// history but has no standing.
func TestKnownCustomersLegacyEntryUsesSavedAccount(t *testing.T) {
	now := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
	at := now.Add(-time.Hour)
	since := now.Add(-24 * time.Hour)
	k, _ := knownCustomersAt(now)
	d := &Daemon{knownCustomers: k}
	k.Load(map[string]store.KnownCustomer{
		"203.0.113.1": {Kind: knownCustomerIMAP, Account: "alice", At: at, Syslog: true, MailAt: at},
		"203.0.113.2": {Kind: knownCustomerIMAP, At: at, Syslog: true, MailAt: at},
		// Damaged: an account with no time, or with a time not yet reached.
		"203.0.113.3": {Kind: knownCustomerIMAP, Account: "bob", At: at, Syslog: true, MailAccount: "bob"},
		"203.0.113.4": {Kind: knownCustomerIMAP, Account: "bob", At: at, Syslog: true, MailAt: now.Add(time.Hour), MailAccount: "bob"},
	})
	mustStanding(t, k, "203.0.113.1", "alice")
	if !d.trustedMailLoginSince("203.0.113.1", since) {
		t.Error("legacy entry lost its reputation exemption")
	}
	noStanding(t, k, "203.0.113.2")
	if !d.trustedMailLoginSince("203.0.113.2", since) {
		t.Error("legacy entry without an account lost its reputation exemption")
	}
	noStanding(t, k, "203.0.113.3")
	noStanding(t, k, "203.0.113.4")
	// The next save writes the account, so no later relabel can move it.
	upserts, _ := k.Changes()
	if c := upserts["203.0.113.1"]; c.MailAccount != "alice" || !c.MailAccountKept {
		t.Errorf("saved legacy entry = %+v; want the account written, marked kept", c)
	}
	if c, ok := upserts["203.0.113.2"]; !ok || c.MailAccount != "" || !c.MailAccountKept {
		t.Errorf("saved legacy entry without an account = %+v, %v; want it marked kept", c, ok)
	}
	for _, ip := range []string{"203.0.113.3", "203.0.113.4"} {
		if c, ok := upserts[ip]; !ok || !c.MailAt.IsZero() || c.MailAccount != "" || c.MailAccountKept {
			t.Errorf("damaged entry %s saved as %+v, %v; want it rewritten without a trusted login", ip, c, ok)
		}
	}

	capped, _ := knownCustomersAt(now)
	d.knownCustomers = capped
	saved := make(map[string]store.KnownCustomer)
	// Split across both login sources so the summary caps stay out of the way.
	for i := 1; i <= maxKnownCustomerIPsPerAccount+1; i++ {
		c := store.KnownCustomer{Kind: knownCustomerIMAP, Account: "alice", Syslog: true}
		if i%2 == 0 {
			c = store.KnownCustomer{Kind: knownCustomerCpanel, Account: "ALICE"}
		}
		c.At = now.Add(-2*time.Hour + time.Duration(i)*time.Minute)
		c.MailAt = c.At
		saved[fmt.Sprintf("203.0.113.%d", i)] = c
	}
	capped.Load(saved)
	held := 0
	for i := 1; i <= maxKnownCustomerIPsPerAccount+1; i++ {
		if got, ok := capped.Standing(netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i))); ok && got == "alice" {
			held++
		}
	}
	if held != maxKnownCustomerIPsPerAccount {
		t.Errorf("%d legacy entries hold standing, want %d", held, maxKnownCustomerIPsPerAccount)
	}
	noStanding(t, capped, "203.0.113.1")
	if d.trustedMailLoginSince("203.0.113.1", since) {
		t.Error("the capped legacy entry kept its reputation exemption")
	}
	if len(capped.entries) != maxKnownCustomerIPsPerAccount+1 {
		t.Errorf("the cap dropped entries: %d left", len(capped.entries))
	}
}

// A trusted login that named no account earns no standing. A forged login
// that relabels the summary must not lend it one across a restart, where only
// records saved before the trusted account was kept take the summary account.
func TestKnownCustomersNamelessTrustedLoginStaysNameless(t *testing.T) {
	now := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	k, _ := knownCustomersAt(now)
	d := &Daemon{knownCustomers: k}
	const ip = "203.0.113.90"
	since := now.Add(-24 * time.Hour)
	k.NoteTrusted(ip, knownCustomerSMTP, "", now.Add(-time.Hour), syslogFed)
	k.Note(ip, knownCustomerFTP, "mallory", now.Add(-time.Minute), syslogFed)
	if hit := mustLookup(t, k, ip); hit.Account != "mallory" {
		t.Fatalf("summary = %+v; the forged login should have relabelled it", hit)
	}
	noStanding(t, k, ip)
	exempt := d.trustedMailLoginSince(ip, since)
	if !exempt {
		t.Fatal("the nameless trusted login gave no reputation exemption")
	}

	if err = db.SaveKnownCustomers(k.Changes()); err != nil {
		t.Fatal(err)
	}
	saved, err := db.LoadKnownCustomers()
	if err != nil {
		t.Fatal(err)
	}
	restored, _ := knownCustomersAt(now)
	restored.Load(saved)
	d.knownCustomers = restored
	noStanding(t, restored, ip)
	if got := d.trustedMailLoginSince(ip, since); got != exempt {
		t.Errorf("reputation exemption after restart = %v, want %v", got, exempt)
	}
}
