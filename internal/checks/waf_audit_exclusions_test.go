package checks

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestModSecAuditCrawlerExclusion(t *testing.T) {
	serial := serialTransaction("a1b2c3d4", "203.0.113.50", 403)
	for name, denial := range map[string]string{
		"serial": serial,
		"error":  auditErrorDenial + ` (phase 1). [id "930120"]` + "\n",
		"json":   `{"transaction":{"client_ip":"203.0.113.50","response":{"http_code":403},"messages":[{"details":{"ruleId":"930120"}}]}}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			db := withTestStore(t)
			cfg := &config.Config{}
			crawler := strings.Replace(denial, "930120", "9900137", 1)
			path := setupSerialAuditLog(t, strings.Repeat(denial, 19)+strings.Repeat(crawler, 25))
			if name == "error" {
				cfg.ModSecErrorLog = modsecAuditLogPaths()[0]
			}
			if got := CheckModSecAuditLog(t.Context(), cfg, nil); len(got) != 0 {
				t.Fatalf("excluded crawler triggered a firewall finding: %+v", got)
			}
			if err := db.RemoveModSecNoEscalateRule(9900137); err != nil {
				t.Fatal(err)
			}
			appendLines(t, path, strings.TrimSuffix(crawler, "\n"))
			got := oneScanFinding(t, CheckModSecAuditLog(t.Context(), cfg, nil), "waf_attack_blocked")
			if got.SourceIP != "203.0.113.50" || !strings.Contains(got.Message, "(20 blocked requests)") {
				t.Fatalf("want 19 ordinary denies and one newly enabled deny: %+v", got)
			}
			if err := db.AddModSecNoEscalateRule(9900137); err != nil {
				t.Fatal(err)
			}
			if got := CheckModSecAuditLog(t.Context(), cfg, nil); len(got) != 0 {
				t.Fatalf("retained crawler denial still counted: %+v", got)
			}
		})
	}
}

func TestModSecAuditAmbiguousDenialsStillCount(t *testing.T) {
	serial := serialTransaction("a1b2c3d4", "203.0.113.50", 403)
	for name, denial := range map[string]string{
		"multiple denies":   strings.Replace(serial, "Apache-Handler:", "Message: Access denied with code 403 [id \"9900137\"]\nApache-Handler:", 1),
		"ambiguous error":   auditErrorDenial + ` [id "930120"] [id "9900137"]` + "\n",
		"multiple messages": `{"transaction":{"client_ip":"203.0.113.50","response":{"http_code":403},"messages":[{"details":{"ruleId":"930120"}},{"details":{"ruleId":"9900137"}}]}}` + "\n",
		"invalid metadata":  `{"transaction":{"client_ip":"203.0.113.50","response":{"http_code":403},"messages":false}}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			withTestStore(t)
			setupSerialAuditLog(t, strings.Repeat(denial, 20))
			cfg := &config.Config{}
			if name == "ambiguous error" {
				cfg.ModSecErrorLog = modsecAuditLogPaths()[0]
			}
			got := oneScanFinding(t, CheckModSecAuditLog(t.Context(), cfg, nil), "waf_attack_blocked")
			if got.SourceIP != "203.0.113.50" {
				t.Fatalf("wrong client: %+v", got)
			}
		})
	}
}

func TestModSecAuditUnreadableExclusions(t *testing.T) {
	db := withTestStore(t)
	setupSerialAuditLog(t, strings.Repeat(serialTransaction("a1b2c3d4", "203.0.113.50", 403), 20))
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if got := CheckModSecAuditLog(t.Context(), &config.Config{}, nil); len(got) != 0 {
		t.Fatalf("unreadable exclusions authorized a firewall finding: %+v", got)
	}
}
