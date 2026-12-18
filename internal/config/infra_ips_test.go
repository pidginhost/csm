package config

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
)

func infraIPResults(results []ValidationResult, field string) []ValidationResult {
	var out []ValidationResult
	for _, r := range results {
		if r.Field == field && strings.Contains(r.Message, "is not an IP address") {
			out = append(out, r)
		}
	}
	return out
}

// An entry CSM cannot use protects nobody, so the operator must hear about
// it. A config an earlier release accepted still starts: loading warns,
// Settings save refuses.
func TestInfraIPEntries(t *testing.T) {
	for entry, valid := range map[string]bool{
		"192.0.2.1": true, "192.0.2.0/24": true, " 192.0.2.1 ": true, "": true,
		"2001:db8::1": true, "2001:db8::/32": true, "::ffff:192.0.2.1": true,
		"panel.example.com": true, "panel.example.com.": true, "gateway": true, "a_b.example.com": true,
		"panel.42": true, "panel.42.": true, "192.0.2.1-9": false, "192.0.2.1.": false,
		"/32": false, "192.0.2.1/33": false, "192.0.2.1/": false, "192.0.2": false, "192.0.2.300": false,
		"192.0.2.1:22": false, "2001:db8::g": false, "192.0.2.1-192.0.2.9": false, "192.0.2.1, 192.0.2.2": false,
		"https://panel.example.com": false, "-a.example.com": false, "a..example.com": false, ".": false,
	} {
		want := 1
		if valid {
			want = 0
		}
		cfg := &Config{InfraIPs: []string{entry}, Firewall: &firewall.FirewallConfig{InfraIPs: []string{entry}}}
		for _, tc := range []struct {
			name, field, level string
			results            []ValidationResult
			want               int
		}{
			{"load", "infra_ips", "warn", Validate(cfg), want},
			{"load", "firewall.infra_ips", "warn", Validate(cfg), want},
			{"save", "infra_ips", "error", ValidateDeepSection(cfg, "infra_ips"), want},
			// The Settings page cannot edit this one, so it must not block a save.
			{"save", "firewall.infra_ips", "", ValidateDeepSection(cfg, "firewall"), 0},
		} {
			got := infraIPResults(tc.results, tc.field)
			if len(got) != tc.want || (len(got) == 1 && got[0].Level != tc.level) {
				t.Errorf("%s %s %q: %v, want %d %s", tc.name, tc.field, entry, got, tc.want, tc.level)
			}
		}
	}
}

func TestInfraIPValidationScope(t *testing.T) {
	cfg, err := LoadBytes([]byte("hostname: test.example\ninfra_ips: [/32]\nfirewall:\n  enabled: true\n  infra_ips: [192.0.2.1-9]\n"))
	if err != nil {
		t.Fatal(err)
	}
	for path, results := range map[string][]ValidationResult{
		"startup":       ValidateDaemonStartup(cfg),
		"reload":        Validate(cfg),
		"firewall save": append(Validate(cfg), ValidateDeepSection(cfg, "firewall")...),
	} {
		if countLevel(results, "error") != 0 {
			t.Errorf("%s refused a legacy configuration", path)
		}
		for _, field := range []string{"infra_ips", "firewall.infra_ips"} {
			if got := infraIPResults(results, field); len(got) != 1 || got[0].Level != "warn" {
				t.Errorf("%s %s: got %v, want one warning", path, field, got)
			}
		}
	}
	if got := ValidateDeepSection(cfg, "infra_ips"); len(got) != 1 || got[0].Level != "error" || got[0].Field != "infra_ips" {
		t.Errorf("infra save: got %v, want only the top-level error", got)
	}
}

func TestInfraIPLockoutWarnings(t *testing.T) {
	useSSHDConfig(t, "Port 22\n")
	for _, tc := range []struct {
		name, top, nested string
		wantLockout       bool
	}{
		{"unusable", "/32", "192.0.2.999", true},
		{"bad hostname", "a..example.com", "", true},
		{"valid address", "192.0.2.1", "/32", false},
		{"valid hostname", "/32", "panel.example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := lockoutTestConfig(&firewall.FirewallConfig{
				Enabled: true, TCPIn: []int{443}, RestrictedTCP: []int{22, 9443},
				InfraIPs: []string{tc.nested},
			})
			cfg.InfraIPs = []string{tc.top}
			for port, results := range map[string][]ValidationResult{
				"9443": ValidateDaemonStartup(cfg),
				"22":   ValidateDeepSection(cfg, "firewall"),
			} {
				r, found := findResult(results, "warn", "firewall.tcp_in")
				if found != tc.wantLockout || (found && !strings.Contains(r.Message, port)) {
					t.Errorf("port %s lockout warning = %v (%q), want %v", port, found, r.Message, tc.wantLockout)
				}
			}
		})
	}
}

// A catch-all entry protects every address of its family: nothing can be
// blocked and the firewall accepts it all on every port. An old config still
// starts; Settings save refuses.
func TestInfraIPCatchAllEntries(t *testing.T) {
	for entry, family := range map[string]string{
		"0.0.0.0/0": "IPv4", "192.0.2.1/0": "IPv4", "::ffff:0.0.0.0/96": "IPv4",
		"::/0": "IPv6", "2001:db8::/0": "IPv6",
		"0.0.0.0/1": "", "0.0.0.0": "", "::/1": "", "192.0.2.0/24": "", "panel.example.com": "", "/0": "",
	} {
		cfg := &Config{InfraIPs: []string{entry}, Firewall: &firewall.FirewallConfig{InfraIPs: []string{entry}}}
		for _, tc := range []struct {
			name, field, level string
			results            []ValidationResult
		}{
			{"load", "infra_ips", "warn", Validate(cfg)},
			{"load", "firewall.infra_ips", "warn", Validate(cfg)},
			{"save", "infra_ips", "error", ValidateDeepSection(cfg, "infra_ips")},
		} {
			var got []ValidationResult
			for _, r := range tc.results {
				if r.Field == tc.field && strings.Contains(r.Message, "covers every") {
					got = append(got, r)
				}
			}
			if family == "" {
				if len(got) != 0 {
					t.Errorf("%s %s %q: unexpected %v", tc.name, tc.field, entry, got)
				}
				continue
			}
			if len(got) != 1 || got[0].Level != tc.level || !strings.Contains(got[0].Message, "every "+family+" address") {
				t.Errorf("%s %s %q: got %v, want one %s naming %s", tc.name, tc.field, entry, got, tc.level, family)
			}
		}
	}
}
