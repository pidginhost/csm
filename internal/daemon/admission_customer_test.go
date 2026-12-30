package daemon

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/reporting"
	"github.com/pidginhost/csm/internal/store"
)

func standingTarget(t *testing.T, raw string) admission.Target {
	t.Helper()
	caps := admission.Caps{IPv6: true}
	var target admission.Target
	var err error
	switch {
	case strings.HasPrefix(raw, "svc:"):
		target, err = admission.ParseTargetKey(raw, caps)
	case strings.Contains(raw, "/"):
		target, err = admission.CanonicalPrefix(raw, caps)
	default:
		target, err = admission.CanonicalAddress(raw, caps)
	}
	if err != nil {
		t.Fatalf("target %s: %v", raw, err)
	}
	return target
}

// The owner asks the known-customer set: an address by its own entry (IPv6
// by its /64), a prefix by any entry inside it. Only a trusted login that
// named an account earns standing; logins saved before the account was
// kept count under the account stored with them.
func TestAdmissionStandingFromKnownCustomers(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	k.Load(map[string]store.KnownCustomer{
		"198.51.100.5": {Kind: knownCustomerIMAP, Syslog: true, At: now, MailAt: now},
		"198.51.100.6": {Kind: knownCustomerIMAP, Account: "dave", Syslog: true, At: now, MailAt: now},
		"198.51.100.7": {Kind: knownCustomerIMAP, Account: "erin", Syslog: true, At: now},
	})
	k.NoteTrusted("192.0.2.10", knownCustomerIMAP, "alice", now, syslogFed)
	k.NoteTrusted("2001:db8:1:2::10", knownCustomerIMAP, "bob", now, syslogFed)
	k.Note("192.0.2.20", knownCustomerFTP, "carol", now, syslogFed)
	k.Note("192.0.2.21", knownCustomerIMAP, "frank", now, syslogFed)

	standing := (&Daemon{cfg: &config.Config{}, knownCustomers: k}).admissionOptions(nil).Standing
	if standing == nil {
		t.Fatal("the owner has no standing lookup")
	}
	for raw, want := range map[string]string{
		"192.0.2.10":            "alice",
		"svc:192.0.2.10/tcp/22": "alice",
		"192.0.2.0/24":          "alice",
		"2001:db8:1:2::99":      "bob",
		"2001:db8:1::/48":       "bob",
		"2001:db8:1:3::10":      "",
		"192.0.2.20":            "",
		"192.0.2.21":            "",
		"198.51.100.5":          "",
		"198.51.100.6":          "dave",
		"198.51.100.7":          "",
		"203.0.113.0/24":        "",
	} {
		if got, ok := standing(standingTarget(t, raw)); got != want || ok != (want != "") {
			t.Errorf("standing(%s) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	if got, ok := standing(admission.Target{}); ok || got != "" {
		t.Errorf("standing(zero target) = %q, %v", got, ok)
	}
	none := (&Daemon{cfg: &config.Config{}}).admissionOptions(nil).Standing
	if got, ok := none(standingTarget(t, "192.0.2.10")); ok || got != "" {
		t.Errorf("standing without a customer set = %q, %v", got, ok)
	}
}

// Each withheld block is one High alert naming the account. Its identity is
// the target and the account, so the alert state repeats it at most daily
// whatever check or entry asked for the block.
func TestWithheldCustomerFinding(t *testing.T) {
	d := &Daemon{cfg: &config.Config{}, alertCh: make(chan alert.Finding, 8), stopCh: make(chan struct{})}
	withheld := d.admissionOptions(nil).Withheld
	if withheld == nil {
		t.Fatal("the owner has no withheld callback")
	}
	addr := standingTarget(t, "192.0.2.10")
	withheld([]admissionowner.Withhold{{Target: addr, Account: "alice", Check: "reputation", Entry: admission.EntryCentral, FindingID: "0123456789abcdef"}})
	if len(d.alertCh) != 1 {
		t.Fatalf("one withhold queued %d alerts", len(d.alertCh))
	}
	f := <-d.alertCh
	if f.Check != "auto_block_withheld_customer" || f.Severity != alert.High || f.SourceIP != "192.0.2.10" ||
		f.Message != "Automatic block withheld for 192.0.2.10: recent customer login by alice" || f.DedupKey != "192.0.2.10|alice" || f.Timestamp.IsZero() {
		t.Errorf("finding = %+v", f)
	}
	for _, want := range []string{"alice", admission.EntryCentral.String(), "reputation", "request based only on outside intel"} {
		if !strings.Contains(f.Details, want) {
			t.Errorf("details %q do not name %q", f.Details, want)
		}
	}

	withheld([]admissionowner.Withhold{
		{Target: addr, Account: "alice", Check: "reputation", Entry: admission.EntryCentral},
		{Target: addr, Account: "alice", Check: "threat_feed", Entry: admission.EntryScan},
		{Target: addr, Account: "bob", Check: "reputation", Entry: admission.EntryCentral},
		{Target: standingTarget(t, "198.51.100.0/24"), Account: "alice", Check: "reputation", Entry: admission.EntryScan},
	})
	if len(d.alertCh) != 4 {
		t.Fatalf("four withholds queued %d alerts", len(d.alertCh))
	}
	first, second, other, prefix := <-d.alertCh, <-d.alertCh, <-d.alertCh, <-d.alertCh
	if first.Key() != second.Key() || first.Fingerprint() != second.Fingerprint() || first.Key() != f.Key() {
		t.Errorf("same target and account: keys %q, %q, %q; fingerprints %q, %q", f.Key(), first.Key(), second.Key(), first.Fingerprint(), second.Fingerprint())
	}
	if other.Key() == first.Key() || other.Fingerprint() == first.Fingerprint() {
		t.Errorf("another account shares the identity %q", other.Key())
	}
	if alert.FindingID(other) == alert.FindingID(first) {
		t.Error("different accounts share an audit finding ID")
	}
	if prefix.SourceIP != "" || prefix.Message != "Automatic block withheld for 198.51.100.0/24: recent customer login by alice" || prefix.DedupKey != "198.51.100.0/24|alice" {
		t.Errorf("prefix finding = %+v", prefix)
	}
	if !strings.Contains(prefix.Details, "Reason: range covers the customer's address") || strings.Contains(prefix.Details, "outside intel") {
		t.Errorf("range details %q, want the range reason", prefix.Details)
	}
}

func TestWithheldCustomerFindingIsNotificationOnly(t *testing.T) {
	f := withheldCustomerFindings([]admissionowner.Withhold{
		{Target: standingTarget(t, "192.0.2.10"), Account: "alice", Check: "ip_reputation"},
	}, time.Now())[0]
	cfg := &config.Config{}
	cfg.AutoResponse.BlockCpanelLogins = true
	cfg.Challenge.Enabled = true
	if checks.BlockableFinding(cfg, f) || checks.ChallengeRoutesFinding(cfg, f) || checkpolicy.AddressEvidence(f.Check, f.Severity) {
		t.Error("customer address qualifies for an automatic response")
	}
	if kind, ok := attackdb.AttackTypeFor(f.Check); ok {
		t.Errorf("customer address counts as attack type %s", kind)
	}
	if class, ok := reporting.Classify(f.Check); ok {
		t.Errorf("customer address qualifies for abuse class %s", class)
	}
	if checks.IsSummaryNotice(f) || checks.IPResponseAnswersFinding(cfg, f, true) || checks.IPResponseAnswersFinding(cfg, f, false) {
		t.Error("a block or challenge can hide the customer alert in a summary")
	}
}

func TestWithheldCustomerServiceTargetsStayDistinct(t *testing.T) {
	var withheld []admissionowner.Withhold
	targets := []string{"192.0.2.10", "svc:192.0.2.10/tcp/22", "svc:192.0.2.10/udp/22", "svc:192.0.2.10/tcp/25"}
	for _, raw := range targets {
		withheld = append(withheld, admissionowner.Withhold{Target: standingTarget(t, raw), Account: "alice"})
	}
	findings := withheldCustomerFindings(withheld, time.Now())
	if got := len(alert.Deduplicate(findings)); got != len(targets) {
		t.Errorf("distinct alerts = %d, want %d", got, len(targets))
	}
	for i, f := range findings {
		target := strings.TrimPrefix(targets[i], "svc:")
		if f.SourceIP != "192.0.2.10" || !strings.Contains(f.Message, target) {
			t.Errorf("target %s: source %q, message %q", target, f.SourceIP, f.Message)
		}
	}
}

// The owner goroutine runs the callback, so a full alert queue drops and
// counts the alerts at once instead of stalling admission.
func TestWithheldCustomerFindingNeverWaitsForTheQueue(t *testing.T) {
	d := queueLifecycleDaemon(t, 0)
	withheld := d.admissionOptions(nil).Withheld
	if withheld == nil {
		t.Fatal("the owner has no withheld callback")
	}
	target := standingTarget(t, "192.0.2.10")
	output := captureAppliedBlockStderr(t, func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			withheld([]admissionowner.Withhold{
				{Target: target, Account: "alice", Check: "reputation", Entry: admission.EntryCentral},
				{Target: target, Account: "bob", Check: "reputation", Entry: admission.EntryCentral},
			})
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the callback waited on a full alert queue")
		}
	})
	if output != "" {
		t.Errorf("owner wrote synchronously to stderr on a full queue: %q", output)
	}
	if n := atomic.LoadInt64(&d.droppedAlerts); n != 2 {
		t.Errorf("droppedAlerts = %d, want 2", n)
	}
	if got := d.alertQueue.Snapshot(time.Now()); got.DroppedTotal != 2 {
		t.Errorf("queue drops = %d, want 2", got.DroppedTotal)
	}
}

func TestWithheldRangeAlertsQueueEachRangeAndAccountOnce(t *testing.T) {
	d := queueLifecycleDaemon(t, 3)
	first := standingTarget(t, "198.51.100.0/24")
	second := standingTarget(t, "192.0.2.0/24")
	d.admissionOptions(nil).Withheld([]admissionowner.Withhold{
		{Target: first, Account: "alice", Check: "mail_subnet_spray"},
		{Target: first, Account: "alice", Check: "smtp_bruteforce"},
		{Target: first, Account: "bob", Check: "mail_subnet_spray"},
		{Target: second, Account: "alice", Check: "mail_subnet_spray"},
	})
	want := []string{"198.51.100.0/24|alice", "198.51.100.0/24|bob", "192.0.2.0/24|alice"}
	if len(d.alertCh) != len(want) || d.droppedAlerts != 0 {
		t.Fatalf("queued %d, dropped %d; want three distinct alerts", len(d.alertCh), d.droppedAlerts)
	}
	for _, key := range want {
		if f := <-d.alertCh; f.Severity != alert.High || f.DedupKey != key {
			t.Errorf("queued %+v, want High for %s", f, key)
		}
	}
}
