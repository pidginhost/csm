package checks

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
)

// verifiedTechniques lists the identifiers checked against the public ATT&CK
// Enterprise 20.2 STIX data: each exists and is neither revoked nor deprecated.
var verifiedTechniques = map[string]string{
	"T1027":     "Obfuscated Files or Information",
	"T1036":     "Masquerading",
	"T1036.008": "Masquerade File Type",
	"T1036.012": "Browser Fingerprint",
	"T1053":     "Scheduled Task/Job",
	"T1053.003": "Cron",
	"T1056.001": "Keylogging",
	"T1059":     "Command and Scripting Interpreter",
	"T1059.004": "Unix Shell",
	"T1070.004": "File Deletion",
	"T1074.001": "Local Data Staging",
	"T1078":     "Valid Accounts",
	"T1098":     "Account Manipulation",
	"T1098.004": "SSH Authorized Keys",
	"T1105":     "Ingress Tool Transfer",
	"T1110":     "Brute Force",
	"T1114.003": "Email Forwarding Rule",
	"T1136":     "Create Account",
	"T1190":     "Exploit Public-Facing Application",
	"T1496":     "Resource Hijacking",
	"T1499.002": "Service Exhaustion Flood",
	"T1499.003": "Application Exhaustion Flood",
	"T1505":     "Server Software Component",
	"T1505.001": "SQL Stored Procedures",
	"T1505.003": "Web Shell",
	"T1546":     "Event Triggered Execution",
	"T1546.004": "Unix Shell Configuration Modification",
	"T1548.001": "Setuid and Setgid",
	"T1554":     "Compromise Host Software Binary",
	"T1564.001": "Hidden Files and Directories",
	"T1564.008": "Email Hiding Rules",
	"T1566":     "Phishing",
	"T1589":     "Gather Victim Identity Information",
	"T1595":     "Active Scanning",
	"T1595.003": "Wordlist Scanning",
	"T1608.005": "Link Target",
	"T1608.006": "SEO Poisoning",
	"T1684.002": "Email Spoofing",
	"T1685":     "Disable or Modify Tools",
}

func TestEveryCheckHasATTACKDecision(t *testing.T) {
	for _, check := range checkpolicy.All() {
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
		if _, ok := checkpolicy.LookupCheck(name); !ok {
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

func TestATTACKTechniquesMatchEvidence(t *testing.T) {
	for check, want := range map[string][]string{
		"credential_stuffing":    {"T1110"}, // The login records do not reveal the passwords tried.
		"db_malicious_event":     {"T1053"},
		"db_malicious_trigger":   {"T1546"},
		"db_malicious_function":  {"T1505"},
		"db_malicious_procedure": {"T1505.001"},
		"rpm_integrity":          {"T1548.001", "T1554"},
		"dpkg_integrity":         {"T1548.001", "T1554"},
	} {
		if got := AttackTechniques(check); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", check, got, want)
		}
	}
}

func TestATTACKOmitsUnprovenTechniques(t *testing.T) {
	for _, check := range []string{
		"uid0_account", "db_suspicious_admin_email", "drupal_admin_injection",
		"http_distributed_flood", "xmlrpc_abuse", "stalwart_ban",
		"backdoor_binary", "webshell_caller", JavaSpawnedShellCheck, DetachedWebProcessCheck,
		"htaccess_spam_redirect", "symlink_attack", "db_options_injection", "db_post_injection",
		"db_stored_code_execution", "magento_settings_injection",
		"email_malware", "email_av_parse_worker_source", "email_compromised_account", "email_suspicious_forwarder",
		"phishing_kit_archive", "phishing_kit_realtime", "phishing_directory",
		"backdoor_port", "backdoor_port_outbound", "exfiltration_paste_site", "firewall",
		"af_alg_socket_use", "kernel_mitigation", "unexplained_root", "kernel_module",
		"modsec_block_escalation", "modsec_csm_block_escalation", "waf_attack_blocked",
	} {
		if _, ok := checkpolicy.LookupCheck(check); !ok {
			t.Errorf("unknown check %s", check)
		}
		if got := AttackTechniques(check); got != nil {
			t.Errorf("%s: unsupported techniques %v", check, got)
		}
	}
}

func TestAuditEventWithoutTechniquesKeepsWireBytes(t *testing.T) {
	f := alert.Finding{
		Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Check: "cpanel_login", Severity: alert.High,
		Message: "Login", Observation: alert.Observation{Producer: "panel"},
	}
	got, err := json.Marshal(alert.NewAuditEvent("host.example", f))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"v":1,"ts":"2026-01-02T03:04:05Z","finding_id":"0afa8f5a7b76961f","severity":"HIGH","check":"cpanel_login","message":"Login","hostname":"host.example","producer":"panel"}`
	if string(got) != want {
		t.Errorf("audit event = %s, want %s", got, want)
	}
}
