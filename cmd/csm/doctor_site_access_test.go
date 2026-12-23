package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

const siteAccessRow = "web server sites: write access"

func fakeServiceAccess(t *testing.T, access accountServiceAccess, readErr error, writable func(path string) (bool, error)) {
	t.Helper()
	oldRead, oldProbe := readAccountServiceAccess, accountServiceRootWritable
	t.Cleanup(func() { readAccountServiceAccess, accountServiceRootWritable = oldRead, oldProbe })
	readAccountServiceAccess = func() (accountServiceAccess, error) { return access, readErr }
	accountServiceRootWritable = func(_ uint32, path string) (bool, error) { return writable(path) }
}

func alwaysWritable(string) (bool, error) { return true, nil }

// A site without write access never fails doctor: deploy scripts roll an
// upgrade back on exit status 1.
func TestSiteAccessDoctor(t *testing.T) {
	strict := func(paths ...string) accountServiceAccess {
		return accountServiceAccess{ProtectSystem: "strict", MainPID: 42, WritePaths: paths}
	}
	shop, blog := webSite("/var/www/shop"), webSite("/var/www/blog")
	stopped := strict("-/var/www")
	stopped.MainPID = 0
	open := strict()
	open.ProtectSystem = "full"
	var many []checks.SiteRoot
	for _, name := range strings.Split("abcdefg", "") {
		many = append(many, webSite("/srv/s/"+name))
	}
	for _, tc := range []struct {
		name     string
		sites    []checks.SiteRoot
		access   accountServiceAccess
		readErr  error
		writable func(string) (bool, error)
		status   string // "" is no row
		message  []string
		without  string
	}{
		{name: "covered", sites: []checks.SiteRoot{shop, blog}, access: strict("-/home", "-/var/www"), status: "ok", message: []string{"can write to all 2 sites"}},
		{name: "missing", sites: []checks.SiteRoot{shop, blog}, access: strict("-/var/www/blog"), status: "warn",
			message: []string{"cannot write to 1 of 2 sites", "service has no write grant for /var/www/shop"}, without: "for /var/www/blog"},
		{name: "sibling prefix", sites: []checks.SiteRoot{shop}, access: strict("/var/www/sho", "/var/www/shop2"), status: "warn", message: []string{"cannot write to 1 of 1 sites"}},
		{name: "read-only mount", sites: []checks.SiteRoot{shop}, access: strict("/var/www"), writable: func(string) (bool, error) { return false, nil }, status: "warn",
			message: []string{"site directory is read-only in the running service: /var/www/shop"}},
		{name: "read-only without the sandbox", sites: []checks.SiteRoot{shop}, access: open, writable: func(string) (bool, error) { return false, nil }, status: "warn",
			message: []string{"read-only in the running service"}},
		{name: "failed probe", sites: []checks.SiteRoot{shop}, access: strict("/var/www"), writable: func(string) (bool, error) { return false, errors.New("no such process") }, status: "warn",
			message: []string{"/var/www/shop: no such process"}},
		{name: "no systemd", sites: []checks.SiteRoot{shop}, readErr: errors.New("bus down"), status: "warn", message: []string{"cannot inspect csm.service write access: bus down"}},
		{name: "stopped", sites: []checks.SiteRoot{shop}, access: stopped, status: "warn", message: []string{"start the service"}},
		{name: "not strict", sites: []checks.SiteRoot{shop}, access: open, status: "warn", message: []string{"does not use ProtectSystem=strict"}},
		{name: "seven sites", sites: many, access: strict(), status: "warn", message: []string{"cannot write to 7 of 7 sites", "/srv/s/e", "and 2 more"}, without: "/srv/s/f"},
		{name: "escaped name", sites: []checks.SiteRoot{webSite("/srv/a\x1b")}, access: strict(), status: "warn", message: []string{`/srv/a\x1b`}, without: "\x1b"},
		{name: "conditional only", sites: []checks.SiteRoot{siteRoot("/srv/c", webSource(checks.SiteUseScan))}, access: strict()},
		{name: "authorized by account_roots", access: strict(), sites: []checks.SiteRoot{
			siteRoot("/srv/a", checks.SiteSource{Kind: "account_roots", Uses: checks.SiteUseFileAction | checks.SiteUseGrant}),
			siteRoot("/srv/b", shop.Sources[0], checks.SiteSource{Kind: "account_roots", Uses: checks.SiteUseFileAction | checks.SiteUseGrant})}},
		{name: "account_roots without a grant", access: strict(), status: "warn", message: []string{"cannot write to 1 of 1 sites"}, sites: []checks.SiteRoot{
			siteRoot("/srv/b", shop.Sources[0], checks.SiteSource{Kind: "account_roots", Uses: checks.SiteUseScan})}},
		{name: "owner not known", sites: []checks.SiteRoot{siteRoot("/srv/u", webSource(checks.SiteUseScan|checks.SiteUseGrant))}, access: strict()},
		{name: "only account_roots allows file actions", access: strict(), sites: []checks.SiteRoot{
			siteRoot("/srv/c", webSource(checks.SiteUseScan), checks.SiteSource{Kind: "account_roots", Uses: checks.SiteUseScan | checks.SiteUseFileAction})}},
		{name: "no site", access: strict()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writable := tc.writable
			if writable == nil {
				writable = alwaysWritable
			}
			fakeServiceAccess(t, tc.access, tc.readErr, writable)
			got := siteAccessDoctorChecks(tc.sites)
			if tc.status == "" {
				if len(got) != 0 {
					t.Fatalf("checks:\n%s\nwant none", siteRows(got))
				}
				return
			}
			if len(got) != 1 || got[0].Name != siteAccessRow || got[0].Status != tc.status || (got[0].Fix == "") != (tc.status == "ok") {
				t.Fatalf("checks:\n%s\nwant one %s row", siteRows(got), tc.status)
			}
			for _, want := range tc.message {
				if !strings.Contains(got[0].Message, want) {
					t.Errorf("message %q lacks %q", got[0].Message, want)
				}
			}
			if tc.without != "" && strings.Contains(got[0].Message, tc.without) {
				t.Errorf("message %q has %q", got[0].Message, tc.without)
			}
		})
	}
}

// The same missing grant fails for an account_roots entry, as before, and
// only warns for a found site. Neither gets a second row.
func TestDoctorReportSiteAccess(t *testing.T) {
	report := func(t *testing.T, cfg *config.Config, site checks.SiteRoot) DoctorReport {
		foundSitesHost(t, checks.SiteRoots{Roots: []checks.SiteRoot{site}, Complete: true}, nil)
		t.Cleanup(checks.SetAccountHomeRootsForTest([]string{"/home"}))
		fakeServiceAccess(t, accountServiceAccess{ProtectSystem: "strict", MainPID: 42, WritePaths: []string{"-/home"}}, nil, alwaysWritable)
		full, _ := buildSiteReport(cfg)
		full.Checks = slices.DeleteFunc(full.Checks, func(c DoctorCheck) bool { return !strings.HasSuffix(c.Name, "access") })
		full.OverallStatus = collapseDoctor(full.Checks)
		return full
	}
	if format := os.Getenv("CSM_TEST_SITE_ACCESS"); format != "" {
		emitDoctor(report(t, validDoctorConfig(), webSite("/var/www/shop")), format == "json")
		os.Exit(0)
	}
	want := report(t, validDoctorConfig(), webSite("/var/www/shop"))
	if len(want.Checks) != 1 || want.Checks[0].Name != siteAccessRow || want.OverallStatus != "warn" {
		t.Fatalf("found site:\n%s", siteRows(want.Checks))
	}
	for _, format := range []string{"human", "json"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDoctorReportSiteAccess$")
		cmd.Env = append(os.Environ(), "CSM_TEST_SITE_ACCESS="+format)
		out, err := cmd.Output()
		if err != nil {
			t.Errorf("%s: %v, want exit status 0", format, err)
		}
		if format == "human" {
			if string(out) != want.Human() {
				t.Errorf("human output:\n%s\nwant\n%s", out, want.Human())
			}
			continue
		}
		var got DoctorReport
		if err := json.Unmarshal(out, &got); err != nil || siteRows(got.Checks) != siteRows(want.Checks) || got.OverallStatus != want.OverallStatus {
			t.Errorf("json checks:\n%s\nerror %v, want\n%s", siteRows(got.Checks), err, siteRows(want.Checks))
		}
	}

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := validDoctorConfig()
	cfg.AccountRoots = []string{root}
	site := webSite(root)
	site.Sources = append(site.Sources, checks.SiteSource{Kind: "account_roots", Uses: checks.SiteUseGrant | checks.SiteUseFileAction})
	if got := report(t, cfg, site); len(got.Checks) != 1 || got.Checks[0].Name != "account root access" || got.OverallStatus != "fail" {
		t.Errorf("configured site:\n%s", siteRows(got.Checks))
	}
}

// Both commands apply web_server: before they look for sites.
func TestSiteCommandsUseWebServerOverride(t *testing.T) {
	foundSitesHost(t, checks.SiteRoots{}, nil)
	dir := t.TempDir()
	cfg := validDoctorConfig()
	cfg.WebServer.Type, cfg.WebServer.ConfigDir = "nginx", dir
	path := filepath.Join(dir, "csm.yaml")
	if err := os.WriteFile(path, []byte("hostname: h.example.test\nweb_server:\n  type: nginx\n  config_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prevArgs := os.Args
	t.Cleanup(func() { os.Args = prevArgs })
	var seen []string
	resolveSiteRoots = func(*config.Config) checks.SiteRoots {
		seen = append(seen, platform.Detect().NginxConfigDir)
		return checks.SiteRoots{Roots: []checks.SiteRoot{webSite("/var/www/shop")}, Complete: true}
	}
	foundSiteAncestor = func(checks.SiteRoot) (string, error) { return "/var/www", nil }
	doctorPlatformOverrides = func(cfg *config.Config) bool {
		platform.ResetForTest()
		return productionDoctorPlatformOverrides(cfg)
	}
	os.Args = []string{"csm", "systemd-roots", "--found-sites", "--config", path}
	stdout := os.Stdout
	file, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = file
	runSystemdRoots()
	os.Stdout = stdout
	_ = file.Close()
	if out, err := os.ReadFile(filepath.Join(dir, "out")); err != nil || string(out) != foundDropIn(`"-/var/www"`) {
		t.Errorf("systemd-roots printed %q, %v", out, err)
	}
	buildSiteReport(cfg)
	if !slices.Equal(seen, []string{dir, dir}) {
		t.Errorf("nginx directories seen by systemd-roots and doctor: %q, want %q twice", seen, dir)
	}
}
