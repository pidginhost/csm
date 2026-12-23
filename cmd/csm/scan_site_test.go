package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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
