package checks

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// verifiedTechniques lists the identifiers checked against the public ATT&CK
// Enterprise 20.2 STIX data: each exists and is neither revoked nor deprecated.
var verifiedTechniques = map[string]string{
	"T1005":     "Data from Local System",
	"T1027":     "Obfuscated Files or Information",
	"T1036":     "Masquerading",
	"T1036.008": "Masquerade File Type",
	"T1036.012": "Browser Fingerprint",
	"T1053.003": "Cron",
	"T1056.001": "Keylogging",
	"T1059":     "Command and Scripting Interpreter",
	"T1059.004": "Unix Shell",
	"T1068":     "Exploitation for Privilege Escalation",
	"T1070.004": "File Deletion",
	"T1074.001": "Local Data Staging",
	"T1078":     "Valid Accounts",
	"T1098":     "Account Manipulation",
	"T1098.004": "SSH Authorized Keys",
	"T1105":     "Ingress Tool Transfer",
	"T1110":     "Brute Force",
	"T1110.003": "Password Spraying",
	"T1110.004": "Credential Stuffing",
	"T1114.003": "Email Forwarding Rule",
	"T1136":     "Create Account",
	"T1136.001": "Local Account",
	"T1190":     "Exploit Public-Facing Application",
	"T1496":     "Resource Hijacking",
	"T1499.002": "Service Exhaustion Flood",
	"T1499.003": "Application Exhaustion Flood",
	"T1499.004": "Application or System Exploitation",
	"T1505":     "Server Software Component",
	"T1505.001": "SQL Stored Procedures",
	"T1505.003": "Web Shell",
	"T1546":     "Event Triggered Execution",
	"T1546.004": "Unix Shell Configuration Modification",
	"T1547.006": "Kernel Modules and Extensions",
	"T1548.001": "Setuid and Setgid",
	"T1554":     "Compromise Host Software Binary",
	"T1564.001": "Hidden Files and Directories",
	"T1564.008": "Email Hiding Rules",
	"T1566":     "Phishing",
	"T1567":     "Exfiltration Over Web Service",
	"T1571":     "Non-Standard Port",
	"T1589":     "Gather Victim Identity Information",
	"T1595":     "Active Scanning",
	"T1595.003": "Wordlist Scanning",
	"T1608.004": "Drive-by Target",
	"T1608.005": "Link Target",
	"T1608.006": "SEO Poisoning",
	"T1684.002": "Email Spoofing",
	"T1685":     "Disable or Modify Tools",
	"T1686":     "Disable or Modify System Firewall",
}

func TestEveryCheckHasATTACKDecision(t *testing.T) {
	for _, check := range checkRegistry {
		mapping, listed := attackTechniqueTable[check.Name]
		if noAttackReasons[check.CorrelationReason] {
			if listed {
				t.Errorf("%s: its %q correlation reason already says it is no attack; remove its table entry", check.Name, check.CorrelationReason)
			}
			continue
		}
		if !listed {
			t.Errorf("%s: map it to its ATT&CK techniques in attackTechniqueTable, or say why it has none", check.Name)
			continue
		}
		if (len(mapping.techniques) > 0) == (mapping.reason != "") {
			t.Errorf("%s: want techniques or a reason, got %v and %q", check.Name, mapping.techniques, mapping.reason)
		}
		if mapping.reason != "" && noTechniqueSentences[mapping.reason] == "" {
			t.Errorf("%s: unknown reason %q", check.Name, mapping.reason)
		}
	}
	for name := range attackTechniqueTable {
		if _, ok := LookupCheck(name); !ok {
			t.Errorf("attackTechniqueTable names %s, which is not a registered check", name)
		}
	}
}

func TestATTACKTechniquesAreVerified(t *testing.T) {
	used := map[string]bool{}
	for name, mapping := range attackTechniqueTable {
		if !slices.IsSorted(mapping.techniques) || len(slices.Compact(slices.Clone(mapping.techniques))) != len(mapping.techniques) {
			t.Errorf("%s: techniques must be sorted and unique: %v", name, mapping.techniques)
		}
		for _, id := range mapping.techniques {
			used[id] = true
			if verifiedTechniques[id] == "" {
				t.Errorf("%s: %s is not in verifiedTechniques; check it against the ATT&CK data first", name, id)
			}
		}
	}
	for id := range verifiedTechniques {
		if !used[id] {
			t.Errorf("verifiedTechniques lists %s, which no check uses", id)
		}
	}
}

func TestAuditEventCarriesATTACKTechniques(t *testing.T) {
	for check, want := range map[string][]string{
		"webshell_realtime":          {"T1505.003"},
		"ftp_login_after_bruteforce": {"T1078", "T1110"},
		"cpanel_login":               nil, // stated reason
		"outdated_plugins":           nil, // posture
		"not_a_check":                nil,
	} {
		event := alert.NewAuditEvent("host.example", alert.Finding{Check: check, Severity: alert.High})
		if !slices.Equal(event.AttackTechniques, want) {
			t.Errorf("%s: attack_techniques = %v, want %v", check, event.AttackTechniques, want)
		}
	}
}

func TestATTACKTechniquesReturnsACopy(t *testing.T) {
	AttackTechniques("webshell")[0] = "changed"
	if got := AttackTechniques("webshell"); got[0] != "T1505.003" {
		t.Fatalf("a caller changed the table: %v", got)
	}
}
