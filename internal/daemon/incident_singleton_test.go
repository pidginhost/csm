package daemon

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/incident"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/store"
)

func TestIncidentCorrelatorSingletonReturnsSameInstance(t *testing.T) {
	resetIncidentForTest()
	c1 := IncidentCorrelator()
	c2 := IncidentCorrelator()
	if c1 != c2 {
		t.Fatal("expected singleton")
	}
}

// The auto-close and retention goroutines write to bbolt. On shutdown the
// daemon must cancel them before closing the store, or they tick against a
// closed database. StopIncidentBackgroundLoops must stop both loops; we prove
// it by the cancels being cleared after the call.
func TestStopIncidentBackgroundLoopsCancelsBothLoops(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	SetIncidentConfigSource(func() *config.Config { return &config.Config{} })
	t.Cleanup(func() { SetIncidentConfigSource(nil) })

	_ = IncidentCorrelator()

	if incidentRetentionCancel == nil {
		t.Fatal("retention loop cancel not set after construction")
	}
	if incidentAutoCloseCancel == nil {
		t.Fatal("auto-close loop cancel not set after construction")
	}

	// The cancels wait for their goroutines to exit, so StopIncidentBackground
	// Loops must return promptly. A wrong wait (e.g. on a channel the goroutine
	// never closes) would hang here; the deadline turns that into a failure
	// instead of a stuck shutdown.
	done := make(chan struct{})
	go func() {
		StopIncidentBackgroundLoops()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("StopIncidentBackgroundLoops did not return; cancel wait hung")
	}

	if incidentRetentionCancel != nil || incidentAutoCloseCancel != nil {
		t.Fatal("StopIncidentBackgroundLoops did not clear both loop cancels")
	}
}

func TestStopIncidentBackgroundLoopsFlushesPendingIncidentPersists(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	var persisted []incident.Incident
	c := incident.NewCorrelator(incident.CorrelatorConfig{
		Persist: func(inc incident.Incident) error {
			persisted = append(persisted, inc)
			return nil
		},
	})
	incidentCorrelator = c

	f := alert.Finding{Check: "wp_login_bruteforce", Severity: alert.High, TenantID: "alice", Timestamp: time.Now()}
	if _, created, _ := c.OnFinding(f); !created {
		t.Fatal("first finding should open an incident")
	}
	_, _, _ = c.OnFinding(f) // debounced bookkeeping-only merge
	if got := len(persisted); got != 1 {
		t.Fatalf("before shutdown flush: want 1 write, got %d", got)
	}

	if q := (&Daemon{}).QueueStatuses()["incident.persist.deferred"]; q.Depth != 1 {
		t.Fatalf("pending shutdown bookkeeping missing: %+v", q)
	}
	StopIncidentBackgroundLoops()
	for name, q := range c.QueueStatuses(time.Now()) {
		if q.Depth != 0 || q.InFlight != 0 || q.DroppedTotal != 0 {
			t.Errorf("%s not drained by shutdown: %+v", name, q)
		}
	}
	if got := len(persisted); got != 2 {
		t.Fatalf("after shutdown flush: want 2 writes, got %d", got)
	}
	last := persisted[len(persisted)-1]
	if len(last.Findings) != 2 || len(last.Timeline) != 2 {
		t.Fatalf("shutdown flush missed debounced merge: findings=%d timeline=%d", len(last.Findings), len(last.Timeline))
	}
}

func TestIncidentCorrelatorIngestsDirectFindings(t *testing.T) {
	resetIncidentForTest()
	c := IncidentCorrelator()

	_, _, _ = c.OnFinding(alert.Finding{
		Check:     "wp_login_bruteforce",
		Severity:  alert.High,
		TenantID:  "alice",
		Timestamp: time.Now(),
	})

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if c.OpenCount() > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("incident not created within deadline")
}

// TestIncidentCorrelatorHonorsProductionThreshold proves the daemon
// wires the production OpenThreshold (>= 2) through to the correlator
// singleton, so an isolated High-severity finding does NOT open an
// incident on the first hit. This is the wiring contract that keeps
// scanner one-shots out of the /incident page on busy hosts.
func TestIncidentCorrelatorHonorsProductionThreshold(t *testing.T) {
	resetIncidentForTestWithThreshold(2)
	c := IncidentCorrelator()

	f := alert.Finding{
		Check:     "wp_login_bruteforce",
		Severity:  alert.High,
		TenantID:  "alice",
		Timestamp: time.Now(),
	}
	if _, created, _ := c.OnFinding(f); created {
		t.Fatalf("first non-Critical finding opened incident under production threshold")
	}
	if got := c.OpenCount(); got != 0 {
		t.Fatalf("OpenCount after first finding = %d, want 0", got)
	}
	if got := c.PendingCount(); got != 1 {
		t.Fatalf("PendingCount after first finding = %d, want 1", got)
	}

	// Second correlated finding inside the merge window must promote.
	if _, created, _ := c.OnFinding(f); !created {
		t.Fatalf("second finding did not open incident")
	}
	if got := c.OpenCount(); got != 1 {
		t.Fatalf("OpenCount after second finding = %d, want 1", got)
	}
}

// TestIncidentCorrelatorCriticalBypassesThreshold proves Critical
// findings page on first hit even under the production threshold.
// Account-compromise events must not be deferred to a second event.
func TestIncidentCorrelatorCriticalBypassesThreshold(t *testing.T) {
	resetIncidentForTestWithThreshold(2)
	c := IncidentCorrelator()

	if _, created, _ := c.OnFinding(alert.Finding{
		Check:     "email_compromised_account",
		Severity:  alert.Critical,
		Mailbox:   "alice@example.com",
		Domain:    "example.com",
		Timestamp: time.Now(),
	}); !created {
		t.Fatalf("Critical finding did not open incident on first hit")
	}
	if got := c.OpenCount(); got != 1 {
		t.Fatalf("OpenCount = %d, want 1", got)
	}
}

func TestIncidentCorrelatorSkipsPublishedCrawlerRemoteIP(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	cfg := &config.Config{}
	SetIncidentConfigSource(func() *config.Config { return cfg })

	c := IncidentCorrelator()
	id, created, err := c.OnFinding(alert.Finding{
		Check:     "http_request_flood",
		Severity:  alert.High,
		Domain:    "example.com",
		SourceIP:  "66.249.66.1",
		Timestamp: time.Now(),
	})
	if err != nil {
		t.Fatalf("OnFinding crawler: %v", err)
	}
	if created {
		t.Fatal("published crawler IP created an incident")
	}
	if id != "" {
		t.Fatalf("crawler incident id = %q, want empty", id)
	}
	if got := c.OpenCount(); got != 0 {
		t.Fatalf("OpenCount after crawler = %d, want 0", got)
	}

	if _, created, err := c.OnFinding(alert.Finding{
		Check:     "http_request_flood",
		Severity:  alert.High,
		Domain:    "example.net",
		SourceIP:  "203.0.113.7",
		Timestamp: time.Now(),
	}); err != nil {
		t.Fatalf("OnFinding non-crawler: %v", err)
	} else if !created {
		t.Fatal("non-crawler remote IP did not create an incident")
	}
}

// TestIncidentCorrelatorFollowsReloadedReputationWhitelist pins that
// reputation.whitelist, a hot-reload field, reaches the correlator on reload:
// a removed entry may anchor incidents again and an added one may not.
func TestIncidentCorrelatorFollowsReloadedReputationWhitelist(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	live := &config.Config{}
	live.Reputation.Whitelist = []string{"203.0.113.50", "2001:DB8::70"}
	SetIncidentConfigSource(func() *config.Config { return live })
	c := IncidentCorrelator()
	flood := func(ip, domain string) bool {
		t.Helper()
		_, created, err := c.OnFinding(alert.Finding{
			Check:     "http_request_flood",
			Severity:  alert.High,
			Domain:    domain,
			SourceIP:  ip,
			Timestamp: time.Now(),
		})
		if err != nil {
			t.Fatalf("OnFinding %s: %v", ip, err)
		}
		return created
	}

	if flood("203.0.113.50", "example.com") {
		t.Error("whitelisted address opened an incident")
	}
	if flood("2001:db8::70", "example.com") {
		t.Error("whitelisted address configured in another spelling opened an incident")
	}

	reloaded := &config.Config{}
	reloaded.Reputation.Whitelist = []string{"203.0.113.60", "2001:DB8::70"}
	live = reloaded

	if !flood("203.0.113.50", "example.net") {
		t.Error("address removed from reputation.whitelist by reload still cannot open an incident")
	}
	if flood("203.0.113.60", "example.org") {
		t.Error("address added to reputation.whitelist by reload opened an incident")
	}
}

func TestIncidentCorrelatorSprayBlockerHonorsLiveAutoResponseConfig(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	cfg := &config.Config{}
	cfg.AutoResponse.BlockIPs = true
	cfg.AutoResponse.BlockExpiry = "15m"
	cfg.Incidents.SpraySuppression.Enabled = true
	cfg.Incidents.SpraySuppression.DryRun = false
	cfg.Incidents.SpraySuppression.DistinctMailboxes = 3
	cfg.Incidents.SpraySuppression.SeverityEscalateAt = 6
	cfg.Incidents.SpraySuppression.PerCheck = []string{"pam_bruteforce"}
	cfg.Incidents.SpraySuppression.BlockAtSeverity = "high"
	SetIncidentConfigSource(func() *config.Config { return cfg })

	type blockCall struct {
		ip      string
		reason  string
		timeout time.Duration
	}
	var (
		mu    sync.Mutex
		calls []blockCall
	)
	SetIncidentSprayBlocker(func(ip, reason string, timeout time.Duration, _ string, _ incident.PreparedRoot, _ admission.Entry) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, blockCall{ip: ip, reason: reason, timeout: timeout})
		return true, nil
	})

	c := IncidentCorrelator()
	feedSpray(t, c, "192.0.2.80", 3)
	mu.Lock()
	gotDisabled := len(calls)
	mu.Unlock()
	if gotDisabled != 0 {
		t.Fatalf("spray blocker fired %d times while auto_response.enabled=false; want 0", gotDisabled)
	}

	cfg.AutoResponse.Enabled = true
	feedSpray(t, c, "192.0.2.81", 3)
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("spray blocker calls = %d, want 1 after auto_response enabled", len(calls))
	}
	if calls[0].ip != "192.0.2.81" {
		t.Errorf("spray block IP = %q, want 192.0.2.81", calls[0].ip)
	}
	if !strings.Contains(calls[0].reason, "CSM credential_spray: credential_spray: 3 distinct mailboxes") {
		t.Errorf("spray block reason = %q, want CSM credential_spray prefix and mailbox count", calls[0].reason)
	}
	if calls[0].timeout != 15*time.Minute {
		t.Errorf("spray block timeout = %s, want 15m", calls[0].timeout)
	}
}

func TestIncidentCorrelatorSprayBlockerRequiresLiveOutcome(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	cfg.Incidents.SpraySuppression.Enabled = true
	cfg.Incidents.SpraySuppression.DryRun = false
	cfg.Incidents.SpraySuppression.DistinctMailboxes = 3
	cfg.Incidents.SpraySuppression.SeverityEscalateAt = 6
	cfg.Incidents.SpraySuppression.PerCheck = []string{"pam_bruteforce"}
	cfg.Incidents.SpraySuppression.BlockAtSeverity = "high"
	SetIncidentConfigSource(func() *config.Config { return cfg })

	var calls int
	SetIncidentSprayBlocker(func(_, _ string, _ time.Duration, _ string, _ incident.PreparedRoot, _ admission.Entry) (bool, error) {
		calls++
		return false, nil
	})

	c := IncidentCorrelator()
	feedSpray(t, c, "192.0.2.82", 3)
	if calls != 1 {
		t.Fatalf("spray blocker calls = %d, want 1", calls)
	}
	for _, inc := range c.Snapshot() {
		if inc.Kind != incident.KindCredentialSpray {
			continue
		}
		for _, action := range inc.Actions {
			if action.Action == "credential_spray_block_requested" {
				t.Fatalf("non-live blocker outcome recorded block action: %+v", action)
			}
		}
	}
}

func TestIncidentCorrelatorSprayBlockerSuppressesProtectedIPError(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	cfg.Incidents.SpraySuppression.Enabled = true
	cfg.Incidents.SpraySuppression.DryRun = false
	cfg.Incidents.SpraySuppression.DistinctMailboxes = 3
	cfg.Incidents.SpraySuppression.SeverityEscalateAt = 6
	cfg.Incidents.SpraySuppression.PerCheck = []string{"pam_bruteforce"}
	cfg.Incidents.SpraySuppression.BlockAtSeverity = "high"
	SetIncidentConfigSource(func() *config.Config { return cfg })

	var calls int
	SetIncidentSprayBlocker(func(_, _ string, _ time.Duration, _ string, _ incident.PreparedRoot, _ admission.Entry) (bool, error) {
		calls++
		return false, firewall.ErrIPProtected
	})
	finishLog := captureCSMLog(t)
	t.Cleanup(func() { _ = finishLog() })

	c := IncidentCorrelator()
	feedSpray(t, c, "45.76.1.90", 3)

	if calls != 1 {
		t.Fatalf("spray blocker calls = %d, want 1", calls)
	}
	out := finishLog()
	if strings.Contains(out, "credential_spray block failed") {
		t.Fatalf("protected-IP spray refusal logged as block failure: %q", out)
	}
	if !snapshotHasIncidentKind(c.Snapshot(), incident.KindCredentialSpray) {
		t.Fatal("protected-IP spray refusal dropped the credential-spray incident")
	}
	for _, inc := range c.Snapshot() {
		if incidentHasAction(inc, "credential_spray_block_requested") {
			t.Fatalf("protected-IP spray refusal recorded live block action: %+v", inc.Actions)
		}
	}
}

func TestIncidentCorrelatorAutoBlockSuppressesProtectedIPError(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	cfg.AutoResponse.BlockExpiry = "15m"
	cfg.Incidents.AutoBlock.Enabled = true
	cfg.Incidents.AutoBlock.BlockAtSeverity = "critical"
	SetIncidentConfigSource(func() *config.Config { return cfg })

	var calls int
	SetIncidentSprayBlocker(func(_, _ string, _ time.Duration, _ string, _ incident.PreparedRoot, _ admission.Entry) (bool, error) {
		calls++
		return false, firewall.ErrIPProtected
	})
	finishLog := captureCSMLog(t)
	t.Cleanup(func() { _ = finishLog() })

	c := IncidentCorrelator()
	if _, created, err := c.OnFinding(alert.Finding{
		Check:     "modsec_csm_block_escalation",
		Severity:  alert.Critical,
		SourceIP:  "45.76.1.91",
		Timestamp: time.Now(),
	}); err != nil {
		t.Fatalf("OnFinding: %v", err)
	} else if !created {
		t.Fatal("Critical finding did not open incident")
	}

	if calls != 1 {
		t.Fatalf("incident blocker calls = %d, want 1", calls)
	}
	out := finishLog()
	if strings.Contains(out, "incident auto-block failed") {
		t.Fatalf("protected-IP incident refusal logged as block failure: %q", out)
	}
	if !snapshotHasIncidentKind(c.Snapshot(), incident.KindWebAttack) {
		t.Fatal("protected-IP refusal dropped the triggering incident")
	}
	for _, inc := range c.Snapshot() {
		if incidentHasAction(inc, "incident_block_requested") {
			t.Fatalf("protected-IP incident refusal recorded live block action: %+v", inc.Actions)
		}
	}
}

// The production correlator asks the check registry whether a finding's
// address is attacker evidence. An outbound check reports the remote end of
// a local connection; the incident still opens, but its address is never
// handed to the firewall.
func TestIncidentCorrelatorAutoBlockNeedsAddressEvidence(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)

	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	cfg.AutoResponse.BlockExpiry = "15m"
	cfg.Incidents.AutoBlock.Enabled = true
	cfg.Incidents.AutoBlock.BlockAtSeverity = "high"
	SetIncidentConfigSource(func() *config.Config { return cfg })

	var blocked []string
	SetIncidentSprayBlocker(func(ip, _ string, _ time.Duration, _ string, _ incident.PreparedRoot, _ admission.Entry) (bool, error) {
		blocked = append(blocked, ip)
		return true, nil
	})

	c := IncidentCorrelator()
	for _, f := range []alert.Finding{
		{Check: "backdoor_port_outbound", Severity: alert.Critical, SourceIP: "203.0.113.70"},
		{Check: "xmlrpc_abuse", Severity: alert.Critical, SourceIP: "198.51.100.71"},
	} {
		f.Timestamp = time.Now()
		if _, created, err := c.OnFinding(f); err != nil || !created {
			t.Fatalf("%s: created=%v err=%v", f.Check, created, err)
		}
	}
	if len(blocked) != 1 || blocked[0] != "198.51.100.71" {
		t.Fatalf("blocked = %v, want only the attested attacker address", blocked)
	}
}

func TestIncidentCorrelatorKeepsVerifiedContainmentWhenAuditPending(t *testing.T) {
	for _, route := range []string{"spray", "incident"} {
		for _, result := range []struct {
			name string
			live bool
			err  error
			want bool
		}{
			{name: "verified", live: true, err: firewall.ErrActionAuditPending, want: true},
			{name: "unknown", live: true, err: firewall.ErrActionUnknown},
			{name: "no_new_effect", err: firewall.ErrActionAuditPending},
		} {
			t.Run(route+"/"+result.name, func(t *testing.T) {
				resetIncidentForTest()
				t.Cleanup(resetIncidentForTest)
				cfg := &config.Config{}
				cfg.AutoResponse.Enabled = true
				cfg.AutoResponse.BlockIPs = true
				cfg.AutoResponse.BlockExpiry = "15m"
				action := "incident_block_requested"
				kind := incident.KindWebAttack
				if route == "spray" {
					cfg.Incidents.SpraySuppression.Enabled = true
					cfg.Incidents.SpraySuppression.DistinctMailboxes = 3
					cfg.Incidents.SpraySuppression.SeverityEscalateAt = 6
					cfg.Incidents.SpraySuppression.PerCheck = []string{"pam_bruteforce"}
					cfg.Incidents.SpraySuppression.BlockAtSeverity = "high"
					action, kind = "credential_spray_block_requested", incident.KindCredentialSpray
				} else {
					cfg.Incidents.AutoBlock.Enabled = true
					cfg.Incidents.AutoBlock.BlockAtSeverity = "critical"
				}
				SetIncidentConfigSource(func() *config.Config { return cfg })
				SetIncidentSprayBlocker(func(string, string, time.Duration, string, incident.PreparedRoot, admission.Entry) (bool, error) {
					return result.live, result.err
				})
				finishLog := captureCSMLog(t)
				t.Cleanup(func() { _ = finishLog() })
				c := IncidentCorrelator()
				if route == "spray" {
					feedSpray(t, c, "192.0.2.83", 3)
				} else {
					if _, _, err := c.OnFinding(alert.Finding{Check: "modsec_csm_block_escalation", Severity: alert.Critical, SourceIP: "192.0.2.84", Timestamp: time.Now()}); err != nil {
						t.Fatal(err)
					}
				}
				found := false
				for _, inc := range c.Snapshot() {
					if inc.Kind != kind {
						continue
					}
					found = true
					if got := incidentHasAction(inc, action); got != result.want {
						t.Fatalf("containment action recorded=%t, want %t: %+v", got, result.want, inc.Actions)
					}
				}
				if !found {
					t.Fatal("triggering incident missing")
				}
				out := finishLog()
				if strings.Count(out, result.err.Error()) != 1 || errors.Is(result.err, firewall.ErrActionAuditPending) &&
					(strings.Contains(out, "block failed") || strings.Count(out, "audit delivery pending") != 1) {
					t.Fatalf("outcome degradation was not reported accurately: %q", out)
				}
			})
		}
	}
}

func snapshotHasIncidentKind(snapshot []incident.Incident, kind incident.Kind) bool {
	for _, inc := range snapshot {
		if inc.Kind == kind {
			return true
		}
	}
	return false
}

func incidentHasAction(inc incident.Incident, action string) bool {
	for _, a := range inc.Actions {
		if a.Action == action {
			return true
		}
	}
	return false
}

func feedSpray(t *testing.T, c *incident.Correlator, ip string, count int) {
	t.Helper()
	now := time.Now().Add(-time.Duration(count) * time.Minute)
	for i := 0; i < count; i++ {
		_, _, err := c.OnFinding(alert.Finding{
			// Address evidence: a spray of raw failures alone never blocks.
			Check:     "pam_bruteforce",
			Severity:  alert.Critical,
			SourceIP:  ip,
			Mailbox:   "user" + strconv.Itoa(i) + "@example.com",
			Timestamp: now.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("OnFinding: %v", err)
		}
	}
}

func TestRunIncidentCompactionPrunesStoreAndMemory(t *testing.T) {
	resetIncidentForTest()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() {
		resetIncidentForTest()
		store.SetGlobal(prev)
		_ = db.Close()
	})

	old := time.Now().Add(-(incidentClosedRetention.Operator + time.Hour))
	inc := incident.Incident{
		ID:        "inc_old",
		Status:    incident.StatusResolved,
		Severity:  alert.High,
		Account:   "alice",
		CreatedAt: old,
		UpdatedAt: old,
	}
	if err := db.SaveIncident(inc); err != nil {
		t.Fatalf("SaveIncident: %v", err)
	}

	c := IncidentCorrelator()
	if _, ok := c.Get("inc_old"); !ok {
		t.Fatal("setup incident was not restored into memory")
	}

	runIncidentCompaction(c)
	if _, ok := c.Get("inc_old"); ok {
		t.Fatal("compacted incident still visible in memory")
	}
	if _, ok, err := db.GetIncident("inc_old"); err != nil {
		t.Fatalf("GetIncident: %v", err)
	} else if ok {
		t.Fatal("compacted incident still visible in store")
	}
}

func TestRunIncidentCompactionKeepsAutoClosedForShorterPeriod(t *testing.T) {
	resetIncidentForTest()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() {
		resetIncidentForTest()
		store.SetGlobal(prev)
		_ = db.Close()
	})

	past := time.Now().Add(-(incidentClosedRetention.Auto + time.Hour))
	for _, inc := range []incident.Incident{
		{ID: "inc_auto", Status: incident.StatusResolved, Severity: alert.High, Account: "alice", ClosedBy: "auto:stale", ClosedAt: past, CreatedAt: past, UpdatedAt: past},
		{ID: "inc_operator", Status: incident.StatusResolved, Severity: alert.High, Account: "bob", ClosedBy: "operator", ClosedAt: past, CreatedAt: past, UpdatedAt: past},
		{ID: "inc_legacy", Status: incident.StatusResolved, UpdatedAt: past},
		{ID: "inc_historical_operator", Status: incident.StatusDismissed, ClosedBy: "auto:stale", ClosedAt: past, UpdatedAt: past, Actions: []incident.IncidentAction{{Time: past, Action: "incident_status_changed"}}},
	} {
		if err := db.SaveIncident(inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}
	}

	c := IncidentCorrelator()
	runIncidentCompaction(c)

	if _, ok := c.Get("inc_auto"); ok {
		t.Error("auto-closed incident still in memory")
	}
	if _, ok, _ := db.GetIncident("inc_auto"); ok {
		t.Error("auto-closed incident still in store")
	}
	for _, id := range []string{"inc_operator", "inc_legacy", "inc_historical_operator"} {
		if _, ok := c.Get(id); !ok {
			t.Errorf("%s dropped from memory before 30 days", id)
		}
		if _, ok, err := db.GetIncident(id); err != nil || !ok {
			t.Errorf("%s dropped from store before 30 days: found=%v err=%v", id, ok, err)
		}
	}
}

func TestIncidentCompactionCountsCommittedBatchesOnFailure(t *testing.T) {
	c := incident.NewCorrelator(incident.CorrelatorConfig{})
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	c.Restore([]incident.Incident{{ID: "inc_auto", Status: incident.StatusResolved, ClosedBy: "auto:stale", UpdatedAt: old}})
	runIncidentCompactionWith(c, now, func(time.Time, incident.ClosedRetention) (int, error) {
		return 256, errors.New("later batch failed")
	})
	reg := metrics.NewRegistry()
	incident.RegisterMetrics(reg, c)
	var out bytes.Buffer
	if err := reg.WriteOpenMetrics(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "csm_incidents_compacted_total 256\n") {
		t.Errorf("committed deletions lost from metrics: %s", out.String())
	}
	if _, ok := c.Get("inc_auto"); !ok {
		t.Error("failed sweep pruned memory without completing store cleanup")
	}
}

func TestIncidentCorrelatorLogsRestoreFailure(t *testing.T) {
	resetIncidentForTest()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	if closeErr := db.Close(); closeErr != nil {
		t.Fatalf("db.Close: %v", closeErr)
	}
	finishLog := captureCSMLog(t)
	t.Cleanup(func() {
		_ = finishLog()
		resetIncidentForTest()
		store.SetGlobal(prev)
	})

	_ = IncidentCorrelator()

	out := finishLog()
	if !strings.Contains(out, "WARN: incident restore failed") {
		t.Fatalf("restore failure was not logged: %q", out)
	}
	if !strings.Contains(out, `err="database not open"`) {
		t.Fatalf("restore log did not include bbolt error: %q", out)
	}
}

func TestIncidentCorrelatorLogsPersistFailure(t *testing.T) {
	resetIncidentForTest()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	finishLog := captureCSMLog(t)
	t.Cleanup(func() {
		_ = finishLog()
		resetIncidentForTest()
		store.SetGlobal(prev)
		_ = db.Close()
	})

	c := IncidentCorrelator()
	if closeErr := db.Close(); closeErr != nil {
		t.Fatalf("db.Close: %v", closeErr)
	}
	_, created, err := c.OnFinding(alert.Finding{
		Check:     "wp_login_bruteforce",
		Severity:  alert.High,
		TenantID:  "alice",
		Timestamp: time.Now(),
	})
	if err != nil {
		t.Fatalf("OnFinding: %v", err)
	}
	if !created {
		t.Fatal("finding did not create an incident")
	}

	q := (&Daemon{}).QueueStatuses()["incident.persist.active"]
	if q.DroppedTotal != 1 || q.RecentDrops != 1 || q.InFlight != 0 {
		t.Fatalf("real closed-store failure missing from health: %+v", q)
	}
	out := finishLog()
	if !strings.Contains(out, "WARN: incident persist failed") {
		t.Fatalf("persist failure was not logged: %q", out)
	}
	if !strings.Contains(out, "id=inc_") {
		t.Fatalf("persist log did not include incident id: %q", out)
	}
	if !strings.Contains(out, "status=open") {
		t.Fatalf("persist log did not include incident status: %q", out)
	}
	if !strings.Contains(out, `err="database not open"`) {
		t.Fatalf("persist log did not include bbolt error: %q", out)
	}
}

func captureCSMLog(t *testing.T) func() string {
	t.Helper()
	t.Setenv("CSM_LOG_FORMAT", "text")
	t.Setenv("CSM_LOG_LEVEL", "debug")

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w
	csmlog.Init()

	var (
		once sync.Once
		out  string
	)
	return func() string {
		once.Do(func() {
			_ = w.Close()
			var buf bytes.Buffer
			_, _ = io.Copy(&buf, r)
			_ = r.Close()
			os.Stderr = oldStderr
			csmlog.Init()
			out = buf.String()
		})
		return out
	}
}

func TestIncidentCorrelatorSingletonIsIdempotent(t *testing.T) {
	resetIncidentForTest()
	first := IncidentCorrelator()
	if first == nil {
		t.Fatal("IncidentCorrelator returned nil")
	}
	// Every caller gets the one correlator. Building a second would also
	// register its metrics twice and panic: the metrics seam is pinned in
	// TestMain to a private NewRegistry.
	for i := 0; i < 2; i++ {
		if got := IncidentCorrelator(); got != first {
			t.Fatalf("call %d returned a different correlator", i+2)
		}
	}
}
