package scripts

import (
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The upgrade baseline refuses to start with no alert method, so the test
// config keeps one enabled that cannot deliver off the host.
func TestCPanelTestConfigKeepsLocalAlertMethod(t *testing.T) {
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
			Email   struct{ Enabled bool }
			Webhook struct {
				Enabled bool
				URL     string
			}
		}
	}
	if err = yaml.Unmarshal([]byte(block), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Alerts.Email.Enabled {
		t.Fatal("test server must not send alert mail")
	}
	if !cfg.Alerts.Webhook.Enabled {
		t.Fatal("no alert method enabled; the upgrade baseline refuses to start")
	}
	u, err := url.Parse(cfg.Alerts.Webhook.URL)
	if err != nil {
		t.Fatal(err)
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		t.Fatalf("webhook %q leaves the test server", cfg.Alerts.Webhook.URL)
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
