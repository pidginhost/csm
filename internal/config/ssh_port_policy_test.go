package config

import (
	"slices"
	"strings"
	"testing"
)

func TestScopedSSHWithDefaultPublicPorts(t *testing.T) {
	const policy = "firewall:\n  enabled: true\n  tcp_in_allow: [{port: 22, sources: [2001:db8::10]}]\n"
	for _, tc := range []struct {
		name, settings string
		public, scoped bool
	}{
		{"inherited", "  ipv6: true\n", false, true},
		{"unusable source", "  ipv6: false\n", false, false},
		{"explicit public", "  ipv6: true\n  tcp_in: [22, 443]\n", true, true},
		{"explicit private", "  ipv6: true\n  tcp_in: [443]\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(policy + tc.settings))
			if err != nil {
				t.Fatal(err)
			}
			fw := EffectiveFirewallConfig(cfg)
			if slices.Contains(fw.TCPIn, 22) != tc.public || !slices.Contains(fw.TCPIn, 443) {
				t.Errorf("public TCP ports = %v, want HTTPS open and public SSH = %t", fw.TCPIn, tc.public)
			}
			if got := inAllowScoped(fw, 22); got != tc.scoped {
				t.Errorf("usable source for SSH = %t, want %t", got, tc.scoped)
			}
		})
	}
}

func TestRestrictedSSHInPublicPortLists(t *testing.T) {
	useSSHDConfig(t, "Port 22\n")
	const policy = "firewall:\n  enabled: true\n  ipv6: true\n  restricted_tcp: [22]\n"
	for _, tc := range []struct {
		name, settings string
		warnV4, warnV6 bool
	}{
		{"inherited public lists", "", true, false},
		{"explicit public lists", "  tcp_in: [22]\n  tcp6_in: [22]\n", true, true},
		{"infra access", "  infra_ips: [192.0.2.10]\n", false, false},
		{"scoped access", "  tcp_in_allow: [{port: 22, sources: [192.0.2.10]}]\n", false, false},
		{"open through passive range", "  passive_ftp_start: 20\n  passive_ftp_end: 23\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(policy + tc.settings))
			if err != nil {
				t.Fatal(err)
			}
			results := ValidateDeepSection(cfg, "firewall")
			for field, want := range map[string]bool{"firewall.tcp_in": tc.warnV4, "firewall.tcp6_in": tc.warnV6} {
				r, found := findResult(results, "warn", field)
				if found != want {
					t.Errorf("%s SSH lockout warning = %t, want %t", field, found, want)
				}
				if found && (!strings.Contains(r.Message, "22") || !strings.Contains(r.Message, "sshd")) {
					t.Errorf("%s warning should identify the SSH listener on port 22: %s", field, r.Message)
				}
			}
		})
	}
}

func TestInheritedTCPInDoesNotListRestrictedSSH(t *testing.T) {
	cfg, err := LoadBytes([]byte("firewall:\n  enabled: true\n  restricted_tcp: [22]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(cfg.Firewall.TCPIn, 22) {
		t.Error("inheriting public ports must not introduce a restricted port conflict for SSH")
	}
}
