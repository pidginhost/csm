package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A fragment whose section holds only commented-out keys says nothing about
// that section, so the main file's values must stay in force.
func TestConfDEmptyValueKeepsMainConfig(t *testing.T) {
	const mainYAML = `hostname: host.example
infra_ips: [192.0.2.10/32]
firewall:
  enabled: true
  tcp_in: [22, 2222]
auto_response:
  enabled: true
`
	for name, frag := range map[string]string{
		"control comment only":   "# nothing\n",
		"document marker":        "---\n# firewall:\n#   enabled: true\n",
		"bare marker":            "---\n",
		"explicit null document": "--- null\n",
		"commented firewall":     "firewall:\n#  enabled: true\n",
		"commented tcp_in":       "firewall:\n  tcp_in:\n#    - 2222\n",
		"commented infra_ips":    "infra_ips:\n#  - 192.0.2.11/32\n",
		"commented autoresponse": "auto_response:\n#  enabled: true\n",
		"aliased empty value":    "hostname: host.example\nfirewall: &unset\nauto_response: *unset\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "csm.yaml")
			confd := filepath.Join(dir, "conf.d")
			must(t, os.WriteFile(path, []byte(mainYAML), 0o600))
			must(t, os.Mkdir(confd, 0o700))
			must(t, os.WriteFile(filepath.Join(confd, "10.yaml"), []byte(frag), 0o600))
			cfg, err := LoadWithDir(path, confd)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Hostname != "host.example" || !slices.Equal(cfg.InfraIPs, []string{"192.0.2.10/32"}) ||
				!cfg.AutoResponse.Enabled || !cfg.Firewall.Enabled || !slices.Equal(cfg.Firewall.TCPIn, []int{22, 2222}) {
				t.Errorf("main config lost: host=%q infra=%v ar=%v fw=%v tcp_in=%v",
					cfg.Hostname, cfg.InfraIPs, cfg.AutoResponse.Enabled, cfg.Firewall.Enabled, cfg.Firewall.TCPIn)
			}
		})
	}
}

// Lists append, so a written-out null is the only way a drop-in can clear
// one. It has to keep working, and the operator has to see that it happened.
func TestConfDExplicitNullResetsAndIsLogged(t *testing.T) {
	for _, v := range []string{"null", "~"} {
		dir := t.TempDir()
		must(t, os.WriteFile(filepath.Join(dir, "10.yaml"), []byte("infra_ips: "+v+"\nfirewall: "+v+"\n"), 0o600))
		var cfg *Config
		var err error
		stderr := captureStderr(t, func() {
			cfg, err = LoadBytesWithDir([]byte("hostname: a\ninfra_ips: [192.0.2.1]\nfirewall:\n  enabled: true\n"), dir)
		})
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if len(cfg.InfraIPs) != 0 || cfg.Firewall.Enabled || cfg.Hostname != "a" {
			t.Errorf("%s: infra=%v fw=%v host=%q", v, cfg.InfraIPs, cfg.Firewall.Enabled, cfg.Hostname)
		}
		for _, key := range []string{"infra_ips", "firewall"} {
			if !strings.Contains(stderr, "10.yaml overrides "+key+":") {
				t.Errorf("%s: reset of %s not logged: %q", v, key, stderr)
			}
		}
		if strings.Contains(stderr, "192.0.2.1") {
			t.Errorf("%s: log repeats the dropped list: %q", v, stderr)
		}
	}
}

// A token written where the token list belongs fails to load, and neither the
// override line nor the error may print it.
func TestConfDMistypedTokenListIsNotLogged(t *testing.T) {
	const secret = "0123456789abcdef-example"
	for _, section := range []string{"webui", "mcp"} {
		for name, main := range map[string]string{
			"list":  section + ":\n  tokens:\n    - name: a\n      token: example\n      scope: read\n",
			"empty": section + ":\n  tokens:\n",
		} {
			dir := t.TempDir()
			must(t, os.WriteFile(filepath.Join(dir, "10.yaml"), []byte(section+":\n  tokens: "+secret+"\n"), 0o600))
			var err error
			stderr := captureStderr(t, func() { _, err = LoadBytesWithDir([]byte(main), dir) })
			if err == nil {
				t.Fatalf("%s over %s: a scalar token list loaded", section, name)
			}
			if strings.Contains(stderr+err.Error(), secret) {
				t.Errorf("%s over %s: token printed: stderr %q, error %v", section, name, stderr, err)
			}
		}
	}
}

// YAML type errors may quote only a prefix of a long scalar.
func TestConfDTokenErrorsOmitScalarExcerpts(t *testing.T) {
	for _, section := range []string{"webui", "mcp"} {
		for _, value := range []string{
			"marker", "marker-long-example", "[marker-long-example]",
			"{token: marker-long-example}", "{marker-key: other}", "!!null marker",
		} {
			dir := t.TempDir()
			main := []byte(section + ":\n  tokens: {token: marker-old-example, marker-key: old}\n")
			frag := []byte(section + ":\n  tokens: " + value + "\n")
			must(t, os.WriteFile(filepath.Join(dir, "10.yaml"), frag, 0o600))
			var err error
			stderr := captureStderr(t, func() { _, err = LoadBytesWithDir(main, dir) })
			if err == nil || !strings.Contains(err.Error(), section+".tokens") {
				t.Errorf("%s: expected a token list error identifying the setting", section)
			}
			if strings.Contains(stderr, "marker") || err != nil && strings.Contains(err.Error(), "marker") {
				t.Errorf("%s: malformed token data appeared in diagnostics", section)
			}
		}
	}
}
