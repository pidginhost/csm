package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Every package upgrade rehashes, so the operator config check leaves out the
// integrity hashes and nothing else.
func TestCPanelConfigCheckIgnoresOnlyIntegrityHashes(t *testing.T) {
	body, err := os.ReadFile("ci-cpanel-package-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(body), "operator_config() {")
	fn, _, end := strings.Cut(tail, "\n}\n")
	if !ok || !end {
		t.Fatal("missing operator_config")
	}
	base := "hostname: h\nintegrity:\n  binary_hash: sha256:aa\n  config_hash: sha256:bb\n  confd_hash: \"\"\n  immutable: true\nwebui:\n  binary_hash: keep\n# operator setting\n"
	hash := func(yaml string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "csm.yaml"), []byte(yaml), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("bash", "-c", "set -euo pipefail\noperator_config() {"+fn+"\n}\noperator_config "+filepath.Join(dir, "csm.yaml")).Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	want := hash(base)
	if got := hash(strings.NewReplacer("sha256:aa", "sha256:cc", "sha256:bb", "sha256:dd", `confd_hash: ""`, "confd_hash: sha256:ee").Replace(base)); got != want {
		t.Fatal("a rehash changed the operator config hash")
	}
	for name, changed := range map[string]string{
		"immutable":       strings.Replace(base, "immutable: true", "immutable: false", 1),
		"other section":   strings.Replace(base, "binary_hash: keep", "binary_hash: changed", 1),
		"operator line":   strings.Replace(base, "# operator setting\n", "", 1),
		"top-level value": strings.Replace(base, "hostname: h", "hostname: x", 1),
	} {
		if hash(changed) == want {
			t.Errorf("%s change was not detected", name)
		}
	}
}

// Alerts from the test server must not leave it.
func TestCPanelTestConfigSendsNoAlerts(t *testing.T) {
	body, err := os.ReadFile("ci-cpanel-package-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(body), "99-integration.yaml <<'CONFIG'\n")
	block, _, end := strings.Cut(tail, "\nCONFIG\n")
	if !ok || !end {
		t.Fatal("missing integration config")
	}
	var cfg struct {
		Alerts struct {
			Email   struct{ Enabled *bool }
			Webhook struct{ Enabled *bool }
		}
	}
	if err = yaml.Unmarshal([]byte(block), &cfg); err != nil {
		t.Fatal(err)
	}
	if e := cfg.Alerts.Email.Enabled; e == nil || *e {
		t.Fatal("test server must switch alert mail off")
	}
	if w := cfg.Alerts.Webhook.Enabled; w == nil || *w {
		t.Fatal("test server must switch the alert webhook off")
	}
}

func TestCPanelDiagnosticFailuresReachCaller(t *testing.T) {
	body, err := os.ReadFile("ci-cpanel-package-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(body), "collect() {")
	block, _, end := strings.Cut(tail, "# The baseline")
	if !ok || !end {
		t.Fatal("missing diagnostic trap")
	}
	for _, tc := range []struct {
		failed, main string
		want         int
	}{
		{"", "0", 0}, {"journalctl", "0", 1}, {"systemctl", "0", 1}, {"", "17", 17},
	} {
		dir := t.TempDir()
		for _, tool := range []string{"systemctl", "journalctl"} {
			if err := os.WriteFile(filepath.Join(dir, tool), []byte("#!/bin/sh\necho partial-report\n[ \"$FAILED\" != "+tool+" ]\n"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("bash", "-c", "set -eu\ncollect() {"+block+"exit "+tc.main)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "FAILED="+tc.failed, "PATH="+dir+":"+os.Getenv("PATH"))
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.want {
			t.Fatalf("main=%s failed=%s status=%v log=%q", tc.main, tc.failed, cmd.ProcessState, out)
		}
		for _, file := range []string{"cpanel-csm-service.txt", "cpanel-csm-journal.log"} {
			if report, err := os.ReadFile(filepath.Join(dir, file)); err != nil || string(report) != "partial-report\n" {
				t.Fatalf("%s report=%q err=%v", file, report, err)
			}
		}
	}
}
