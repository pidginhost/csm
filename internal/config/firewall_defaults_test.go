package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
)

// A partial firewall: block must not lose the unlisted defaults. Before
// per-field merging, "firewall:\n  enabled: true" produced an empty
// tcp_in/tcp_out on a DROP-policy chain - an instant lockout.
func TestPartialFirewallBlockKeepsDefaults(t *testing.T) {
	withFTPServer(t, true)
	cfg, err := LoadBytes([]byte("firewall:\n  enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := firewall.DefaultConfig()
	want.Enabled = true
	if !reflect.DeepEqual(cfg.Firewall, want) {
		t.Errorf("firewall = %#v, want %#v", cfg.Firewall, want)
	}
}

// Explicit values - including empty lists, zeros, and false - must survive
// the per-field merge. An operator who writes tcp_in: [] means "no public
// ports", not "give me the defaults".
func TestPartialFirewallBlockKeepsExplicitValues(t *testing.T) {
	yaml := `firewall:
  enabled: true
  tcp_in: []
  tcp_out: []
  udp_in: []
  udp_out: []
  restricted_tcp: []
  passive_ftp_start: 0
  passive_ftp_end: 0
  conn_rate_limit: 0
  syn_flood_protection: false
  conn_limit: 0
  port_flood: []
  udp_flood: false
  udp_flood_rate: 0
  udp_flood_burst: 0
  drop_nolog: []
  deny_ip_limit: 0
  deny_temp_ip_limit: 0
  smtp_allow_users: []
  smtp_ports: []
  log_dropped: false
  log_rate: 0
  drop_ipv4_options: false
  block_forwarded: false
`
	cfg, err := LoadBytes([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	want := &firewall.FirewallConfig{
		Enabled:        true,
		TCPIn:          []int{},
		TCPOut:         []int{},
		UDPIn:          []int{},
		UDPOut:         []int{},
		RestrictedTCP:  []int{},
		PortFlood:      []firewall.PortFloodRule{},
		DropNoLog:      []int{},
		SMTPAllowUsers: []string{},
		SMTPPorts:      []int{},
	}
	if !reflect.DeepEqual(cfg.Firewall, want) {
		t.Errorf("firewall = %#v, want %#v", cfg.Firewall, want)
	}
}

// A missing firewall: block keeps the full DefaultConfig behaviour.
func TestMissingFirewallBlockGetsFullDefaults(t *testing.T) {
	withFTPServer(t, true)
	cfg, err := LoadBytes([]byte("hostname: x\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := firewall.DefaultConfig()
	if !reflect.DeepEqual(cfg.Firewall, want) {
		t.Fatalf("firewall = %#v, want %#v", cfg.Firewall, want)
	}
}

func TestNullFirewallBlockGetsFullDefaults(t *testing.T) {
	withFTPServer(t, true)
	for _, body := range []string{"firewall:\n", "firewall: null\n", "firewall: ~\n"} {
		cfg, err := LoadBytes([]byte(body))
		if err != nil {
			t.Fatalf("LoadBytes(%q): %v", body, err)
		}
		want := firewall.DefaultConfig()
		if !reflect.DeepEqual(cfg.Firewall, want) {
			t.Errorf("LoadBytes(%q) firewall = %#v, want %#v", body, cfg.Firewall, want)
		}
	}
}

func TestFirewallPresenceSupportsFlowStyleAndAliases(t *testing.T) {
	withFTPServer(t, true)
	tests := map[string]string{
		"top-level alias": `<<: &base
  firewall: &policy {enabled: true, tcp_in: &empty [], tcp_out: *empty, syn_flood_protection: false, conn_limit: 0, log_rate: 0}
firewall: *policy
`,
		"nested flow merge": `firewall:
  <<: &policy {enabled: true, tcp_in: [], tcp_out: [], syn_flood_protection: false, conn_limit: 0, log_rate: 0}
`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			want := firewall.DefaultConfig()
			want.Enabled = true
			want.TCPIn = []int{}
			want.TCPOut = []int{}
			want.SYNFloodProtection = false
			want.ConnLimit = 0
			want.LogRate = 0
			if !reflect.DeepEqual(cfg.Firewall, want) {
				t.Errorf("firewall = %#v, want %#v", cfg.Firewall, want)
			}
		})
	}
}

func TestFirewallPresenceIncludesAliasedDropInKeys(t *testing.T) {
	withFTPServer(t, true)
	dir := t.TempDir()
	main := filepath.Join(dir, "csm.yaml")
	confd := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confd, 0o755); err != nil {
		t.Fatal(err)
	}
	// Reverse the fragment's anchor/alias key order in the base. Aliases must be
	// resolved before DeepMerge or the merged YAML contains a forward alias.
	mainYAML := "hostname: 2026-08-03\nfirewall:\n  log_rate: &base_rate 5\n  conn_limit: *base_rate\n"
	if err := os.WriteFile(main, []byte(mainYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	fragment := `firewall: {enabled: true, tcp_in: &empty [], tcp_out: *empty, syn_flood_protection: false, conn_limit: &zero 0, log_rate: *zero}
`
	if err := os.WriteFile(filepath.Join(confd, "10-firewall.yaml"), []byte(fragment), 0o600); err != nil {
		t.Fatal(err)
	}

	first, err := LoadWithDir(main, confd)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadWithDir(main, confd)
	if err != nil {
		t.Fatal(err)
	}
	want := firewall.DefaultConfig()
	want.Enabled = true
	want.TCPIn = []int{}
	want.TCPOut = []int{}
	want.SYNFloodProtection = false
	want.ConnLimit = 0
	want.LogRate = 0
	if !reflect.DeepEqual(first.Firewall, want) {
		t.Errorf("firewall = %#v, want %#v", first.Firewall, want)
	}
	if first.Hostname != "2026-08-03" {
		t.Errorf("hostname = %q, want date-like string preserved verbatim", first.Hostname)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("repeated LoadWithDir changed defaults: first=%#v second=%#v", first.Firewall, second.Firewall)
	}
}

func TestFirewallPresenceIncludesEveryDropInKey(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "csm.yaml")
	confd := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte("hostname: host.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fragment := `firewall: {enabled: true, tcp_in: [], tcp_out: [], udp_in: [], udp_out: [], restricted_tcp: [], passive_ftp_start: 0, passive_ftp_end: 0, conn_rate_limit: 0, syn_flood_protection: false, conn_limit: 0, port_flood: [], udp_flood: false, udp_flood_rate: 0, udp_flood_burst: 0, drop_nolog: [], deny_ip_limit: 0, deny_temp_ip_limit: 0, smtp_allow_users: [], smtp_ports: [], log_dropped: false, log_rate: 0, drop_ipv4_options: false, block_forwarded: false}
`
	if err := os.WriteFile(filepath.Join(confd, "10-firewall.yaml"), []byte(fragment), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadWithDir(main, confd)
	if err != nil {
		t.Fatal(err)
	}
	want := &firewall.FirewallConfig{
		Enabled:        true,
		TCPIn:          []int{},
		TCPOut:         []int{},
		UDPIn:          []int{},
		UDPOut:         []int{},
		RestrictedTCP:  []int{},
		PortFlood:      []firewall.PortFloodRule{},
		DropNoLog:      []int{},
		SMTPAllowUsers: []string{},
		SMTPPorts:      []int{},
	}
	if !reflect.DeepEqual(cfg.Firewall, want) {
		t.Errorf("firewall = %#v, want %#v", cfg.Firewall, want)
	}
}

// The IPv4 options drop is a security default: an absent key, a partial
// block and a missing block all keep it on.
func TestFirewallDropIPv4OptionsDefaultsOn(t *testing.T) {
	for _, body := range []string{"hostname: x\n", "firewall:\n  enabled: true\n", "firewall:\n  drop_ipv4_options: null\n"} {
		cfg, err := LoadBytes([]byte(body))
		if err != nil {
			t.Fatalf("LoadBytes(%q): %v", body, err)
		}
		if !cfg.Firewall.DropIPv4Options {
			t.Errorf("LoadBytes(%q) drop_ipv4_options = false, want true", body)
		}
	}
}

func TestFirewallDropIPv4OptionsDropInPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, main, fragment string
		want                 bool
	}{
		{"absent", "{}", "{}", true},
		{"partial", "firewall: {enabled: true}", "firewall: {ipv6: true}", true},
		{"null block", "{}", "firewall: null", true},
		{"null key", "{}", "firewall: {drop_ipv4_options: null}", true},
		{"main false", "firewall: {drop_ipv4_options: false}", "firewall: {enabled: true}", false},
		{"fragment false", "firewall: {drop_ipv4_options: true}", "firewall: {drop_ipv4_options: false}", false},
		{"fragment true", "firewall: {drop_ipv4_options: false}", "firewall: {drop_ipv4_options: true}", true},
		{"null resets default", "firewall: {drop_ipv4_options: false}", "firewall: {drop_ipv4_options: null}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "csm.yaml")
			confd := filepath.Join(dir, "conf.d")
			if err := os.Mkdir(confd, 0o755); err != nil {
				t.Fatal(err)
			}
			for path, body := range map[string]string{main: tc.main, filepath.Join(confd, "10-firewall.yaml"): tc.fragment} {
				if err := os.WriteFile(path, []byte(body+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := LoadWithDir(main, confd)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Firewall.DropIPv4Options != tc.want {
				t.Fatalf("drop_ipv4_options = %t, want %t", cfg.Firewall.DropIPv4Options, tc.want)
			}
		})
	}
}

// Blocks cover forwarded traffic by default: an absent key, a partial
// block and a missing block all keep it on.
func TestFirewallBlockForwardedDefaultsOn(t *testing.T) {
	for _, body := range []string{"hostname: x\n", "firewall:\n  enabled: true\n", "firewall:\n  block_forwarded: null\n"} {
		cfg, err := LoadBytes([]byte(body))
		if err != nil {
			t.Fatalf("LoadBytes(%q): %v", body, err)
		}
		if !cfg.Firewall.BlockForwarded {
			t.Errorf("LoadBytes(%q) block_forwarded = false, want true", body)
		}
	}
}

func TestFirewallBlockForwardedDropInPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, main, fragment string
		want                 bool
	}{
		{"absent", "{}", "{}", true},
		{"partial", "firewall: {enabled: true}", "firewall: {ipv6: true}", true},
		{"null block", "{}", "firewall: null", true},
		{"null key", "{}", "firewall: {block_forwarded: null}", true},
		{"main false", "firewall: {block_forwarded: false}", "firewall: {enabled: true}", false},
		{"fragment false", "firewall: {block_forwarded: true}", "firewall: {block_forwarded: false}", false},
		{"fragment true", "firewall: {block_forwarded: false}", "firewall: {block_forwarded: true}", true},
		{"null resets default", "firewall: {block_forwarded: false}", "firewall: {block_forwarded: null}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "csm.yaml")
			confd := filepath.Join(dir, "conf.d")
			if err := os.Mkdir(confd, 0o755); err != nil {
				t.Fatal(err)
			}
			for path, body := range map[string]string{main: tc.main, filepath.Join(confd, "10-firewall.yaml"): tc.fragment} {
				if err := os.WriteFile(path, []byte(body+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := LoadWithDir(main, confd)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Firewall.BlockForwarded != tc.want {
				t.Fatalf("block_forwarded = %t, want %t", cfg.Firewall.BlockForwarded, tc.want)
			}
		})
	}
}

// withFTPServer pins the host probe. DefaultConfig describes a host with an
// FTP server, so tests comparing against it pin installed=true.
func withFTPServer(t *testing.T, installed bool) {
	t.Helper()
	old := ftpServerInstalled
	ftpServerInstalled = func() bool { return installed }
	t.Cleanup(func() { ftpServerInstalled = old })
}

// The default passive range opens 16k public ports. A host without an FTP
// server gets it only when the operator sets it; an explicit value always wins.
func TestPassiveFTPRangeDefaultFollowsFTPServer(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ftp        bool
		yaml       string
		start, end int
	}{
		{"ftp host default", true, "firewall:\n  enabled: true\n", 49152, 65534},
		{"ftp host missing section", true, "hostname: x\n", 49152, 65534},
		{"no ftp default", false, "firewall:\n  enabled: true\n", 0, 0},
		{"no ftp missing section", false, "hostname: x\n", 0, 0},
		{"no ftp null keys", false, "firewall:\n  passive_ftp_start: null\n  passive_ftp_end: ~\n", 0, 0},
		{"no ftp explicit range", false, "firewall:\n  passive_ftp_start: 50000\n  passive_ftp_end: 51000\n", 50000, 51000},
		{"no ftp start only", false, "firewall:\n  passive_ftp_start: 60000\n", 60000, 65534},
		{"no ftp end only", false, "firewall:\n  passive_ftp_end: 60000\n", 49152, 60000},
		{"ftp host explicit zero", true, "firewall:\n  passive_ftp_start: 0\n  passive_ftp_end: 0\n", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFTPServer(t, tc.ftp)
			cfg, err := LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Firewall.PassiveFTPStart != tc.start || cfg.Firewall.PassiveFTPEnd != tc.end {
				t.Errorf("passive range = %d-%d, want %d-%d", cfg.Firewall.PassiveFTPStart, cfg.Firewall.PassiveFTPEnd, tc.start, tc.end)
			}
		})
	}
}
