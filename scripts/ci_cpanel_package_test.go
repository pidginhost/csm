package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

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
