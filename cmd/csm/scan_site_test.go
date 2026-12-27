package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

func TestLegacyScanUsesWebServerOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.yaml")
	if err := os.WriteFile(path, []byte("hostname: h.example.test\nstate_path: "+dir+"\nweb_server:\n  type: nginx\n  config_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prevArgs, prevInstall := os.Args, doctorPlatformOverrides
	t.Cleanup(func() { os.Args, doctorPlatformOverrides = prevArgs, prevInstall; platform.ResetForTest() })
	os.Args = []string{"csm", "scan", "alice", "--config", path}
	platform.ResetForTest()
	doctorPlatformOverrides = productionDoctorPlatformOverrides
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{filepath.Join(dir, "homes")}))
	var seen string
	t.Cleanup(checks.StubSiteDiscoveryForTest(func() checks.SiteRoots {
		seen = platform.Detect().NginxConfigDir
		return checks.SiteRoots{Complete: true}
	}))
	runScanLegacy(scanFlags{account: "alice"})
	if seen != dir {
		t.Errorf("discovery used %q, want %q", seen, dir)
	}
}

// The row about unresolved sites belongs in the output, not in an alert.
func TestScanAlertLeavesOutSiteGap(t *testing.T) {
	findings := []alert.Finding{
		{Check: "webshell", Severity: alert.Critical},
		{Check: "site_discovery_gap", Severity: alert.Warning, Message: "sites missing"},
		{Check: "perf_wp_cron", Severity: alert.Warning},
		{Check: "perf_error_logs", Severity: alert.High},
	}
	var got []string
	for _, f := range scanAlertFindings(findings) {
		got = append(got, f.Check)
	}
	if want := []string{"webshell", "perf_error_logs"}; !slices.Equal(got, want) {
		t.Errorf("alerts for %q, want %q", got, want)
	}
	var out strings.Builder
	printLegacyScanFindings(&out, findings, nil)
	if !strings.Contains(out.String(), "sites missing") {
		t.Errorf("output %q does not name the gap", out.String())
	}
}

func TestFoundSiteGrantReportsSharedCoverage(t *testing.T) {
	const shared = "/var/www"
	sites := []checks.SiteRoot{siteRoot(shared+"/a", webSource(checks.SiteUseScan)), webSite(shared + "/b")}
	foundSitesHost(t, checks.SiteRoots{Roots: sites, Complete: true}, map[string]string{sites[0].Path: shared, sites[1].Path: shared})
	status, out, notes := runRoots(&config.Config{}, true)
	if status != 0 || out != foundDropIn(`"-/var/www"`) || !strings.Contains(notes, "covered by this output: 2; left out: 0") || strings.Contains(notes, "no grant for") {
		t.Errorf("status %d, output %q, notes %q", status, out, notes)
	}
}

func TestFoundSiteDoctorGivesReloadStep(t *testing.T) {
	fakeServiceAccess(t, accountServiceAccess{ProtectSystem: "strict"}, nil, alwaysWritable)
	rows := siteAccessDoctorChecks([]checks.SiteRoot{webSite("/var/www/shop")})
	if len(rows) != 1 || !strings.Contains(rows[0].Fix, "systemctl daemon-reload") {
		t.Errorf("advice: %+v", rows)
	}
}

// A caller that checks the exit status must learn that nobody was told about
// the findings. Findings alone are not a failure.
func TestScanAlertFailureFailsTheCommand(t *testing.T) {
	if dir := os.Getenv("CSM_TEST_SCAN_DIR"); dir != "" {
		// scan takes no --config, but the config lookup reads every argument.
		os.Args = []string{"--config=" + filepath.Join(dir, "csm.yaml"), "scan", "alice", "--alert"}
		platform.ResetForTest()
		checks.SetAccountHomeRootsForTest([]string{filepath.Join(dir, "homes")})
		checks.StubSiteDiscoveryForTest(func() checks.SiteRoots { return checks.SiteRoots{Complete: true} })
		runScanAccount()
		os.Exit(0)
	}
	var delivered atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { delivered.Add(1) }))
	defer hook.Close()
	for _, tc := range []struct {
		name, url string
		exit      int
	}{
		// Port 1 on loopback refuses the connection.
		{"unreachable", "http://127.0.0.1:1/hook", 1},
		{"delivered", hook.URL, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "csm.yaml"), []byte("hostname: h.example.test\nstate_path: "+dir+"\nalerts:\n  max_per_hour: 100\n  webhook:\n    enabled: true\n    type: generic\n    url: "+tc.url+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestScanAlertFailureFailsTheCommand$")
			cmd.Env = append(os.Environ(), "CSM_TEST_SCAN_DIR="+dir)
			var out, errOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errOut
			var exitErr *exec.ExitError
			if err := cmd.Run(); err != nil && !errors.As(err, &exitErr) {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "Account 'alice' not found") || strings.Contains(errOut.String(), "Alert dispatch error") != (tc.exit != 0) {
				t.Fatalf("setup: stdout %q stderr %q", out.String(), errOut.String())
			}
			if got := cmd.ProcessState.ExitCode(); got != tc.exit {
				t.Errorf("exit %d, want %d; stderr %q", got, tc.exit, errOut.String())
			}
		})
	}
	if delivered.Load() != 1 {
		t.Errorf("webhook received %d alerts, want 1", delivered.Load())
	}
}
