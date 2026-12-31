package alert

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

func TestLoadBlockedIPsSkipsUnverifiedFirewallRows(t *testing.T) {
	prev := BlockedIPsFunc
	BlockedIPsFunc = nil
	t.Cleanup(func() { BlockedIPsFunc = prev })
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "firewall"), 0700); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour).Format(time.RFC3339)
	data := `{"blocked":[
		{"ip":"203.0.113.1","expires_at":"` + future + `"},
		{"ip":"203.0.113.3","expires_at":"` + future + `","action_id":"act_unknown","unverified":true}
	]}`
	if err := os.WriteFile(filepath.Join(dir, "firewall", "state.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	ips := loadBlockedIPs(dir)
	if !ips["203.0.113.1"] || ips["203.0.113.3"] {
		t.Fatalf("ips = %v; an unverified row must not suppress alerts", ips)
	}
}

func TestUnverifiedFirewallRowsOverrideLegacyBlocks(t *testing.T) {
	for _, injected := range []bool{false, true} {
		name := "fallback"
		if injected {
			name = "injected"
		}
		t.Run(name, func(t *testing.T) {
			prev := BlockedIPsFunc
			BlockedIPsFunc = nil
			if injected {
				BlockedIPsFunc = func() map[string]bool { return map[string]bool{"203.0.113.1": true} }
			}
			t.Cleanup(func() { BlockedIPsFunc = prev })
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "firewall"), 0o700); err != nil {
				t.Fatal(err)
			}
			data := `{"blocked":[
				{"ip":"203.0.113.1"},
				{"ip":"203.0.113.3","expires_at":"2099-01-01T00:00:00Z","unverified":true},
				{"ip":"203.0.113.4","expires_at":"2000-01-01T00:00:00Z","unverified":true},
				{"ip":"203.0.113.5","unverified":true},
				{"ip":"2001:db8::3","unverified":true}
			]}`
			if err := os.WriteFile(filepath.Join(dir, "firewall", "state.json"), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			legacy := `{"ips":[
				{"ip":"203.0.113.2"},
				{"ip":"::ffff:203.0.113.3"},
				{"ip":"203.0.113.4"},
				{"ip":"203.0.113.5"},
				{"ip":"2001:db8:0:0:0:0:0:3"}
			]}`
			if err := os.WriteFile(filepath.Join(dir, "blocked_ips.json"), []byte(legacy), 0o600); err != nil {
				t.Fatal(err)
			}
			ips := loadBlockedIPs(dir)
			if len(ips) != 2 || !ips["203.0.113.1"] || !ips["203.0.113.2"] {
				t.Fatalf("blocks = %v; legacy rows must not override unverified state", ips)
			}
			cfg := &config.Config{StatePath: dir}
			var findings []Finding
			for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "2001:db8::3"} {
				findings = append(findings, Finding{Check: "ip_reputation", Message: "Known malicious IP " + ip, SourceIP: ip, Severity: Critical})
			}
			// Every unverified address stays immediate; only the two
			// verified blocks are handled.
			assertSplit(t, cfg, findings, findings[2:], findings[:2])
		})
	}
}

func TestUnreadableRowsDoNotMuteAlerts(t *testing.T) {
	prev := BlockedIPsFunc
	t.Cleanup(func() { BlockedIPsFunc = prev })
	BlockedIPsFunc = func() map[string]bool { return map[string]bool{"192.0.2.61": true} }
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "firewall"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"firewall/state.json": "{",
		"blocked_ips.json":    `{"ips":[{"ip":"192.0.2.62"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	findings := []Finding{{Check: "ip_reputation", SourceIP: "192.0.2.61", Severity: Critical}, {Check: "ip_reputation", SourceIP: "192.0.2.62", Severity: Critical}}
	assertSplit(t, &config.Config{StatePath: dir}, findings, findings, nil)
}
