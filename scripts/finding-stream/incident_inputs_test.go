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
		Producer:         "mail_log",
		AttackTechniques: []string{"T1110", "T1110.003"},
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
	if !out.MailLoginFailure || out.Producer != "mail_log" {
		t.Errorf("non-identity inputs changed: failure %v, producer %q", out.MailLoginFailure, out.Producer)
	}
	if !slices.Equal(out.AttackTechniques, input.AttackTechniques) {
		t.Errorf("techniques = %v, want %v", out.AttackTechniques, input.AttackTechniques)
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
		"technique":     {AttackTechniques: []string{"T1110", "alice"}},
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
		"cp_user": "scrubbed", "spray_targets": "scrubbed", "producer": "registered reader",
		"attack_techniques": "identifier shape",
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

func TestVerifyIncidentMetadata(t *testing.T) {
	a := NewAnonymizer(testSalt())
	input := alert.AuditEvent{CPUser: "journal", Producer: "mail_journal"}
	a.Learn([]alert.AuditEvent{input})
	if got := a.Verify([]alert.AuditEvent{a.Event(input)}); len(got) != 0 {
		t.Error("valid reader rejected because its name contains an account")
	}
	for _, row := range []alert.AuditEvent{
		{Producer: "unregistered-reader"}, {SourceIP: "unlearned-name"},
		{SourceIP: "2001:db8::1%private-interface"}, {SourceIP: "2001:db8::2"},
	} {
		if len(a.Verify([]alert.AuditEvent{row})) == 0 {
			t.Error("unrecognized structured value accepted")
		}
	}
}

func TestAnonymizerLearnsSubmittedLoginNames(t *testing.T) {
	for _, raw := range []string{"staff.php", "staff.example", "team/login", "123456789", "staff/team@example.org"} {
		row := alert.AuditEvent{SprayTargets: []string{raw}, Details: "Users targeted: " + raw}
		a := NewAnonymizer(testSalt())
		a.Learn([]alert.AuditEvent{row})
		out := a.Event(row)
		if out.SprayTargets[0] == raw || out.Details != "Users targeted: "+out.SprayTargets[0] {
			t.Error("submitted login differs between structured and displayed targets")
		}
		if len(a.Verify([]alert.AuditEvent{{Details: raw}})) == 0 || len(a.Verify([]alert.AuditEvent{out})) != 0 {
			t.Error("verification did not distinguish the submitted login from its pseudonym")
		}
	}
}

func TestVerifyLoginNamesBesideMappedAddresses(t *testing.T) {
	a := NewAnonymizer(testSalt())
	row := alert.AuditEvent{
		SourceIP: "203.0.113.7", Message: "203.0.113.7 and 2001:db8::1",
		SprayTargets: []string{"198", "2001"},
	}
	a.Learn([]alert.AuditEvent{row})
	out := a.Event(row)
	if leaks := a.Verify([]alert.AuditEvent{out}); len(leaks) != 0 {
		t.Fatal("address pseudonyms mistaken for submitted numeric logins")
	}
	out.Message += " 198"
	if len(a.Verify([]alert.AuditEvent{out})) == 0 {
		t.Fatal("raw login next to a pseudonym was accepted")
	}
}

func TestNumericLoginKeepsRecordedSubnet(t *testing.T) {
	const subnet = "203.0.113.0/24"
	a := NewAnonymizer(testSalt())
	row := alert.AuditEvent{SourceIP: subnet, CIDRs: []string{subnet}, Details: "from " + subnet, SprayTargets: []string{"24"}}
	a.Learn([]alert.AuditEvent{row})
	out := a.Event(row)
	if !strings.HasSuffix(out.SourceIP, "/24") || out.CIDRs[0] != out.SourceIP || out.Details != "from "+out.SourceIP || len(a.Verify([]alert.AuditEvent{out})) > 0 {
		t.Fatal("numeric login changed the subnet or prevented publication")
	}
}

func TestFindingStreamTechniques(t *testing.T) {
	row, err := decodeFindingLine([]byte(`{"v":1,"ts":"2026-01-02T03:04:05Z","check":"webshell","attack_techniques":["T1505.003"]}`))
	if err != nil {
		t.Fatal(err)
	}
	a := NewAnonymizer(testSalt())
	out := a.Event(row)
	if !slices.Equal(out.AttackTechniques, []string{"T1505.003"}) || len(a.Verify([]alert.AuditEvent{out})) != 0 {
		t.Fatal("valid technique did not survive anonymization")
	}
	a.learnRawID("T1505.003")
	if len(a.Verify([]alert.AuditEvent{out})) == 0 {
		t.Error("a recorded identifier passed through as a technique")
	}
	out.AttackTechniques[0] = "T1110"
	if row.AttackTechniques[0] != "T1505.003" {
		t.Error("output aliases the original technique list")
	}
}
