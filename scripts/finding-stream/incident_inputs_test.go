package main

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// The incident inputs an audit row records name an attacker, an account and
// the mailboxes it tried; each becomes the pseudonym the rest of the row uses.
func TestAnonymizerScrubsIncidentInputs(t *testing.T) {
	input := alert.AuditEvent{
		Check:            "mail_account_spray",
		Severity:         "HIGH",
		Message:          "203.0.113.7 tried bob@example.org and carol for alice",
		TenantID:         "alice",
		SourceIP:         "203.0.113.7",
		CPUser:           "alice",
		SprayTargets:     []string{"bob@example.org", "carol"},
		MailLoginFailure: true,
		Producer:         "maillog",
	}
	a := NewAnonymizer(testSalt())
	a.Learn([]alert.AuditEvent{input})
	out := a.Event(input)

	if out.SourceIP == input.SourceIP || !strings.HasPrefix(out.SourceIP, "198.1") || !strings.Contains(out.Message, out.SourceIP) {
		t.Errorf("source address = %q, want the pseudonym the message uses", out.SourceIP)
	}
	if out.CPUser != out.TenantID || !strings.HasPrefix(out.CPUser, "acct-") {
		t.Errorf("cPanel user = %q, want the account pseudonym %q", out.CPUser, out.TenantID)
	}
	if len(out.SprayTargets) != 2 || !strings.HasPrefix(out.SprayTargets[0], "user-") || !strings.HasPrefix(out.SprayTargets[1], "acct-") {
		t.Fatalf("spray targets = %v, want a mailbox and an account pseudonym", out.SprayTargets)
	}
	for _, target := range out.SprayTargets {
		if !strings.Contains(out.Message, target) {
			t.Errorf("spray target %q is not the pseudonym the message uses", target)
		}
	}
	if !out.MailLoginFailure || out.Producer != "maillog" {
		t.Errorf("non-identity inputs changed: failure %v, producer %q", out.MailLoginFailure, out.Producer)
	}
	if !slices.Equal(input.SprayTargets, []string{"bob@example.org", "carol"}) {
		t.Errorf("anonymization changed the input targets: %v", input.SprayTargets)
	}
	if leaks := a.Verify([]alert.AuditEvent{out}); len(leaks) != 0 {
		t.Errorf("anonymized row still leaks: %v", leaks)
	}
	// A transform that skipped a field must be caught before publication.
	for name, raw := range map[string]alert.AuditEvent{
		"source_ip":     {SourceIP: "203.0.113.7"},
		"cp_user":       {CPUser: "alice"},
		"spray_targets": {SprayTargets: []string{"bob@example.org"}},
		"producer":      {Producer: "alice"},
	} {
		if len(a.Verify([]alert.AuditEvent{raw})) == 0 {
			t.Errorf("leak check ignored a raw %s", name)
		}
	}
}

// Every audit field is either rewritten by Event or a closed vocabulary the
// anonymizer keeps. A field added to the audit row without a decision here
// would otherwise pass through to a published stream unscrubbed.
func TestAnonymizerCoversEveryAuditField(t *testing.T) {
	decided := map[string]string{
		"v": "kept", "ts": "kept", "severity": "kept", "check": "kept", "mail_login_failure": "kept",
		"finding_id": "scrubbed", "message": "scrubbed", "details": "scrubbed", "context": "scrubbed",
		"file_path": "scrubbed", "hostname": "scrubbed", "tenant_id": "scrubbed", "domain": "scrubbed",
		"mailbox": "scrubbed", "process": "scrubbed", "cidrs": "scrubbed", "source_ip": "scrubbed",
		"cp_user": "scrubbed", "spray_targets": "scrubbed", "producer": "leak-checked",
	}
	typ := reflect.TypeFor[alert.AuditEvent]()
	seen := map[string]bool{}
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		seen[name] = true
		if _, ok := decided[name]; !ok {
			t.Errorf("audit field %q has no anonymization decision", name)
		}
	}
	for name := range decided {
		if !seen[name] {
			t.Errorf("decision for %q, which the audit row no longer has", name)
		}
	}
}
