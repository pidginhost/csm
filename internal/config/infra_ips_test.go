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
