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

func TestSSHScopedSourceNeedsMatchingListener(t *testing.T) {
	useSSHDConfig(t, "ListenAddress 192.0.2.1:2222\nListenAddress [2001:db8::1]:2200\n")
	const policy = `firewall:
  enabled: true
  ipv6: true
  tcp_in: [2200, 2222]
  tcp6_in: [2200, 2222]
  restricted_tcp: [2200, 2222]
`
	for _, tc := range []struct {
		name, sources  string
		warnV4, warnV6 bool
	}{
		{"IPv4 scoped sources", "  tcp_in_allow: [{port: 2200, sources: [192.0.2.10]}, {port: 2222, sources: [192.0.2.10]}]", false, true},
		{"IPv6 scoped sources", "  tcp_in_allow: [{port: 2200, sources: [2001:db8::10]}, {port: 2222, sources: [2001:db8::10]}]", true, false},
		{"IPv4 infra network", "  infra_ips: [192.0.2.0/28]", false, true},
		{"IPv6 infra address", "infra_ips: [2001:db8::10]", true, false},
		{"mapped IPv4 infra network", "  infra_ips: ['::ffff:192.0.2.0/120']", false, true},
		{"infra DNS name", "  infra_ips: [office.example.org]", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(policy + tc.sources))
			if err != nil {
				t.Fatal(err)
			}
			results := ValidateDeepSection(cfg, "firewall")
			for _, check := range []struct {
				field, port string
				want        bool
			}{
				{"firewall.tcp_in", "2222", tc.warnV4},
				{"firewall.tcp6_in", "2200", tc.warnV6},
			} {
				r, ok := findResult(results, "warn", check.field)
				if ok != check.want || (ok && !strings.Contains(r.Message, "port "+check.port)) {
					t.Errorf("want %s warning for port %s = %t, got %v", check.field, check.port, check.want, results)
				}
			}
		})
	}
}

func TestRestrictedSSHPublicThroughPassiveFTP(t *testing.T) {
	useSSHDConfig(t, "Port 2222\n")
	const policy = `webui:
  enabled: true
  listen: "192.0.2.1:2220"
firewall:
  enabled: true
  restricted_tcp: [2222]
  passive_ftp_start: 2220
  passive_ftp_end: 2222
`
	for _, settings := range []string{"  tcp_in: [2222]", "  infra_ips: [192.0.2.8]", "  tcp_in_allow: [{port: 2222, sources: [192.0.2.8]}]"} {
		cfg, err := LoadBytes([]byte(policy + settings))
		if err != nil {
			t.Fatal(err)
		}
		results := append(Validate(cfg), ValidateDeepSection(cfg, "firewall")...)
		var restrictedWarnings int
		for _, r := range results {
			if r.Level != "warn" {
				continue
			}
			switch r.Field {
			case "firewall.tcp_in":
				t.Errorf("unexpected lockout warning: %s", r.Message)
			case "firewall.restricted_tcp":
				restrictedWarnings++
				if !strings.Contains(r.Message, "2222") || !strings.Contains(r.Message, "public") {
					t.Errorf("want public exposure warning for restricted port 2222, got %s", r.Message)
				}
			}
		}
		if restrictedWarnings != 1 {
			t.Errorf("got %d restricted port warnings with %q, want one", restrictedWarnings, settings)
		}
	}
}
