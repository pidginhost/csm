package incident_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/processctx"
)

// recorded is what a replay sees of f: its audit row, written as JSON and
// read back.
func recorded(t *testing.T, f alert.Finding) alert.Finding {
	t.Helper()
	data, err := json.Marshal(alert.NewAuditEvent("host.example", f))
	if err != nil {
		t.Fatal(err)
	}
	var row alert.AuditEvent
	if err = json.Unmarshal(data, &row); err != nil {
		t.Fatal(err)
	}
	out, err := row.Finding()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every registered check keeps its incident kind and key through its audit
// row, for every attribute a finding can be keyed on.
func TestAuditRowKeepsIncidentKeyAndKind(t *testing.T) {
	scenarios := []struct {
		name    string
		finding alert.Finding
	}{
		{"plain", alert.Finding{}},
		{"source", alert.Finding{SourceIP: "192.0.2.1"}},
		{"source_mailbox_tenant", alert.Finding{SourceIP: "192.0.2.1", Mailbox: "user@example.com", TenantID: "tenant"}},
		{"tenant", alert.Finding{TenantID: "tenant"}},
		{"source_process", alert.Finding{SourceIP: "192.0.2.1", Process: &processctx.ProcessContext{Exe: "/tmp/payload", PID: 123, UID: 1001}}},
		{"source_tenant", alert.Finding{SourceIP: "192.0.2.1", TenantID: "tenant"}},
		{"cpanel_user", alert.Finding{CPUser: "tenant"}},
		{"home_path", alert.Finding{FilePath: "/home2/tenant/public_html/x.php"}},
		{"mail_login_failure", alert.Finding{SourceIP: "192.0.2.1", MailLoginFailure: true}},
		{"subnet", alert.Finding{CIDRs: []string{"203.0.113.0/24"}}},
		{"domain", alert.Finding{Domain: "Example.COM"}},
	}
	checks := 0
	for _, group := range readIncidentCheckPolicy(t) {
		for _, check := range group.Checks {
			checks++
			for _, s := range scenarios {
				f := s.finding
				f.Check, f.Severity, f.Timestamp = check, alert.High, time.Unix(1_700_000_000, 0)
				r := recorded(t, f)
				if got, want := incident.ClassifyKind(r), incident.ClassifyKind(f); got != want {
					t.Errorf("%s/%s: recorded kind %s, want %s", check, s.name, got, want)
				}
				if got, want := incident.KeyFor(r), incident.KeyFor(f); !reflect.DeepEqual(got, want) {
					t.Errorf("%s/%s: recorded key %+v, want %+v", check, s.name, got, want)
				}
			}
		}
	}
	if checks == 0 {
		t.Fatal("the check policy lists no checks")
	}
}

// An aggregate login finding names the accounts it tried in SprayTargets.
// Its recorded row must still count them as distinct targets, or one source
// trying many accounts replays as a single attempt.
func TestAuditRowKeepsSprayTargets(t *testing.T) {
	spray := incident.SpraySuppressionConfig{Enabled: true, DistinctMailboxes: 3, PerCheck: map[string]bool{"pam_bruteforce": true}}
	f := alert.Finding{
		Check: "pam_bruteforce", Severity: alert.High, Message: "PAM brute force",
		SourceIP: "203.0.113.9", SprayTargets: []string{"alpha", "bravo", "charlie", "delta"},
		Timestamp: time.Unix(1_700_000_000, 0),
	}
	kinds := func(f alert.Finding) []incident.Kind {
		c := incident.NewCorrelator(incident.CorrelatorConfig{OpenThreshold: 2, SpraySuppression: spray})
		if _, _, err := c.OnFinding(f); err != nil {
			t.Fatal(err)
		}
		var out []incident.Kind
		for _, inc := range c.Snapshot() {
			out = append(out, inc.Kind)
		}
		return out
	}
	want := kinds(f)
	if !slices.Contains(want, incident.KindCredentialSpray) {
		t.Fatalf("live finding formed %v, want a credential spray", want)
	}
	if got := kinds(recorded(t, f)); !slices.Equal(got, want) {
		t.Errorf("recorded finding formed %v, want %v", got, want)
	}
}
