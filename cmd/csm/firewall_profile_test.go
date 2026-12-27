package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/integrity"
)

const profileTestConfig = `hostname: host.example
state_path: %s
alerts:
  email:
    to: [%s]
%sintegrity:
  binary_hash: sha256:%s
`

// writeProfileConfig writes a signed main config whose firewall section is fw.
func writeProfileConfig(t *testing.T, path, state, email, fw, binaryHash string) {
	t.Helper()
	body := fmt.Sprintf(profileTestConfig, state, email, fw, binaryHash)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := integrity.SignConfigFilePreserving(path, os.Getenv("CSM_CONFIG_DIR"), "sha256:"+binaryHash); err != nil {
		t.Fatal(err)
	}
}

func profileFixture(t *testing.T) (cfgPath, state string) {
	t.Helper()
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CSM_CONFIG_DIR", confDir)
	saved := controlSocketPath
	controlSocketPath = filepath.Join(dir, "absent.sock")
	t.Cleanup(func() { controlSocketPath = saved })
	return filepath.Join(dir, "csm.yaml"), filepath.Join(dir, "state")
}

func TestFirewallProfileRestoreChangesOnlyTheFirewall(t *testing.T) {
	const savedFW = "firewall:\n  enabled: true\n  # web only\n  tcp_in: [22, 80]\n  conn_rate_limit: 0\n"
	for name, currentFW := range map[string]string{
		"block":   "firewall:\n  enabled: false\n  tcp_in: [22, 25]\n  log_rate: 9\n",
		"flow":    "firewall: {enabled: false}\n",
		"null":    "firewall:\n",
		"missing": "",
	} {
		t.Run(name, func(t *testing.T) {
			cfgPath, state := profileFixture(t)
			writeProfileConfig(t, cfgPath, state, "old@example.com", savedFW, "OLD")
			runCLI(t, []string{"csm", "firewall", "profile", "save", "p1", "--config", cfgPath}, runFirewall)

			writeProfileConfig(t, cfgPath, state, "new@example.com", currentFW, "NEW")
			out := runCLI(t, []string{"csm", "firewall", "profile", "restore", "p1", "--config", cfgPath}, runFirewall)
			if !strings.Contains(out, "p1") {
				t.Errorf("output %q does not name the profile", out)
			}

			data, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			got, err := config.LoadBytes(data)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Alerts.Email.To) != 1 || got.Alerts.Email.To[0] != "new@example.com" {
				t.Errorf("alert recipients = %v, want the current ones", got.Alerts.Email.To)
			}
			if got.Integrity.BinaryHash != "sha256:NEW" {
				t.Errorf("binary hash = %q, want the current one", got.Integrity.BinaryHash)
			}
			if got.Integrity.ConfigHash != integrity.HashConfigStableBytes(data) {
				t.Error("restored config is not signed")
			}
			if fw := got.Firewall; !fw.Enabled || fmt.Sprint(fw.TCPIn) != "[22 80]" || fw.ConnRateLimit != 0 {
				t.Errorf("firewall not restored: enabled=%v tcp_in=%v conn_rate_limit=%d", fw.Enabled, fw.TCPIn, fw.ConnRateLimit)
			}
			if strings.Contains(string(data), "log_rate") || !strings.Contains(string(data), "# web only") {
				t.Errorf("firewall section is not the saved one:\n%s", data)
			}
		})
	}
}

func TestFirewallProfileRestoreRefusals(t *testing.T) {
	const fw = "firewall:\n  enabled: true\n  tcp_in: [22]\n"
	fragment := func(t *testing.T, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(os.Getenv("CSM_CONFIG_DIR"), "10.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pending := func(t *testing.T) {
		t.Cleanup(fakeDaemon(t, func(control.Request) control.Response {
			return control.Response{OK: true, Result: json.RawMessage(`{"pending":true}`)}
		}))
	}
	for name, tc := range map[string]struct {
		profile string
		prepare func(t *testing.T, cfgPath string)
		want    string
	}{
		"no firewall section": {profile: "hostname: h\n", want: "no firewall section"},
		"empty profile":       {profile: "", want: "no firewall section"},
		"unknown setting":     {profile: "firewall:\n  no_such_key: 1\n", want: "no_such_key"},
		"invalid value":       {profile: "firewall:\n  enabled: true\n  tcp_in: [70000]\n", want: "tcp_in"},
		"unsigned drop-in":    {profile: fw, prepare: func(t *testing.T, _ string) { fragment(t, "hostname: other\n") }, want: "csm rehash"},
		"unsigned config": {profile: fw, prepare: func(t *testing.T, cfgPath string) {
			data, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgPath, append(data, "auto_response:\n  enabled: true\n"...), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: "csm rehash"},
		"pending rollback": {profile: fw, prepare: func(t *testing.T, _ string) { pending(t) }, want: "rollback is pending"},
	} {
		t.Run(name, func(t *testing.T) {
			cfgPath, state := profileFixture(t)
			writeProfileConfig(t, cfgPath, state, "new@example.com", "firewall:\n  enabled: false\n", "NEW")
			if tc.prepare != nil {
				tc.prepare(t, cfgPath)
			}
			before, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			err = restoreFirewallProfile(cfgPath, os.Getenv("CSM_CONFIG_DIR"), []byte(tc.profile))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one naming %q", err, tc.want)
			}
			after, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Errorf("refused restore changed the config:\n%s", after)
			}
		})
	}
}
