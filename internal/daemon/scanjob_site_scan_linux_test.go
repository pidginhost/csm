//go:build linux

package daemon

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// siteJobHost is a host without a panel whose Nginx serves srv/a, srv/b and
// srv/c. alice owns them and has no home. No fix root covers them.
func siteJobHost(t *testing.T) (root, quarantine string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	conf := "http {\n"
	for _, site := range []string{"srv/a", "srv/b", "srv/c"} {
		if err := os.MkdirAll(filepath.Join(root, site), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, site, "c99.php"), []byte("<?php\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		conf += " server {\n  root " + root + "/" + site + ";\n }\n"
	}
	if err := os.WriteFile(filepath.Join(root, "nginx.conf"), []byte(conf+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	panel := platform.PanelNone
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	if !platform.SetOverrides(platform.Overrides{Panel: &panel}) {
		t.Fatal("panel fixture refused")
	}
	t.Cleanup(checks.FakeSiteHostForTest(platform.Info{OS: platform.OSDebian, WebServer: platform.WSNginx, NginxConfigDir: root,
		ApacheState: platform.ServiceInactive, NginxState: platform.ServiceActive}, root))
	t.Cleanup(checks.SetSiteOwnerForTest(func(uint32) (string, bool, error) { return "alice", true, nil }))
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{filepath.Join(root, "homes")}))
	t.Cleanup(checks.SetQuarantineFixRootsForTest([]string{filepath.Join(root, "none")}))
	quarantine = t.TempDir()
	t.Cleanup(checks.SetQuarantineDirForTest(quarantine))
	return root, quarantine
}

// A full scan with quarantine takes the files out of the found sites of an
// owner without a home. A site that changed since the scan keeps its file and
// does not stop the others.
func TestScanJobQuarantinesInFoundSites(t *testing.T) {
	root, quarantine := siteJobHost(t)
	prevCfg := config.Active()
	t.Cleanup(func() { config.SetActive(prevCfg) })
	cfg := &config.Config{StatePath: t.TempDir()}
	config.SetActive(cfg)
	st, db := openTestScanJobStores(t)
	m, err := NewScanJobManager(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	b := filepath.Join(root, "srv/b")
	m.siteActions = func(ctx context.Context, cfg *config.Config) *checks.SiteActions {
		for _, step := range []error{
			os.Rename(b, b+".old"),
			os.Mkdir(b, 0o755),
			os.WriteFile(filepath.Join(b, "c99.php"), []byte("<?php\n"), 0o644),
		} {
			if step != nil {
				t.Error(step)
			}
		}
		return checks.NewSiteActions(ctx, cfg)
	}
	id, err := m.Enqueue("account", "alice", checks.FullScanOptions(cfg, false), true)
	if err != nil {
		t.Fatal(err)
	}
	waitForState(t, m, id, "done", 60*time.Second)
	findings, _, err := db.ListScanJobFindings(id, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]alert.Finding{}
	for _, f := range findings {
		if f.FilePath != "" {
			got[strings.TrimPrefix(f.FilePath, root)] = f
		}
	}
	for path, want := range map[string]string{"/srv/a/c99.php": "quarantined", "/srv/b/c99.php": "failed", "/srv/c/c99.php": "quarantined"} {
		f := got[path]
		if f.RemediationStatus != want || f.TenantID != "alice" {
			t.Errorf("%s: %q for %q (%s), want %q for alice", path, f.RemediationStatus, f.TenantID, f.RemediationDetail, want)
		}
		if _, statErr := os.Lstat(root + path); os.IsNotExist(statErr) != (want == "quarantined") {
			t.Errorf("%s on disk: %v", path, statErr)
		}
	}
	if len(got) != 3 {
		t.Errorf("findings %+v", findings)
	}
	records, err := filepath.Glob(filepath.Join(quarantine, "*.meta"))
	if err != nil || len(records) != 2 {
		t.Fatalf("records %v, %v", records, err)
	}
	for _, record := range records {
		data, err := os.ReadFile(record)
		if err != nil {
			t.Fatal(err)
		}
		var meta checks.QuarantineMeta
		if err := json.Unmarshal(data, &meta); err != nil || meta.Site == nil || meta.Site.Root != filepath.Dir(meta.OriginalPath) {
			t.Errorf("record %s does not name its site: %v", data, err)
		}
	}
}

// Finding a site must not widen what an automatic scan acts on.
func TestRespawnScanStaysInHomes(t *testing.T) {
	st, _ := openTestScanJobStores(t)
	m, err := NewScanJobManager(st, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	homesOnly := make(chan bool, 1)
	m.runAccountScan = func(_ context.Context, _ *config.Config, _ *state.Store, _ string, opts checks.AccountScanOptions) []alert.Finding {
		homesOnly <- opts.HomesOnly
		return nil
	}
	d := &Daemon{cfg: &config.Config{}, scanJobs: m}
	id, err := d.requestAccountScan("alice")
	if err != nil {
		t.Fatal(err)
	}
	waitForState(t, m, id, "done", 5*time.Second)
	if !<-homesOnly {
		t.Error("an automatic scan covers found sites")
	}
}

// One discovery serves the list of accounts, every account and the sites
// without an owner. alice is in the list although she has no home.
func TestAllScopeSharesOneSiteDiscovery(t *testing.T) {
	root, _ := siteJobHost(t)
	if err := os.MkdirAll(filepath.Join(root, "homes/bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	discoveries := 0
	t.Cleanup(checks.StubSiteDiscoveryForTest(func() checks.SiteRoots {
		discoveries++
		sites := checks.ResolveSiteRoots(context.Background(), nil)
		for i := range sites.Roots {
			if filepath.Base(sites.Roots[i].Path) == "c" {
				sites.Roots[i].Account = ""
			}
		}
		return sites
	}))
	cfg := &config.Config{StatePath: t.TempDir()}
	st, db := openTestScanJobStores(t)
	m, err := NewScanJobManager(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	id, err := m.Enqueue("all", "", checks.FullScanOptions(cfg, false), false)
	if err != nil {
		t.Fatal(err)
	}
	rec := waitForState(t, m, id, "done", 60*time.Second)
	if rec.AccountsTotal != 2 {
		t.Errorf("%d accounts, want alice and bob", rec.AccountsTotal)
	}
	findings, _, err := db.ListScanJobFindings(id, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range findings {
		if f.FilePath != "" {
			got[strings.TrimPrefix(f.FilePath, root)] += "[" + f.TenantID + "]"
		}
	}
	want := map[string]string{"/srv/a/c99.php": "[alice]", "/srv/b/c99.php": "[alice]", "/srv/c/c99.php": "[]"}
	if !maps.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
	if discoveries != 1 {
		t.Errorf("%d discoveries, want 1", discoveries)
	}
}
