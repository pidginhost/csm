package checks

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

func TestCMSNestedDiscoveryPanelOnlyVolume(t *testing.T) {
	const alice, bob = "home2/alice/public_html", "home2/bob/public_html"
	base := writeConfigTree(t, map[string]string{
		alice + "/blog/configuration.php": canonicalJConfigBody("jos_"),
		bob + "/configuration.php":        canonicalJConfigBody("jos_"),
	})
	m := nestedCMSFS(t, filepath.Join(base, "home"),
		"alice.example: alice==alice==main==alice.example=="+filepath.Join(base, alice)+"\n"+
			"bob.example: bob==bob==main==bob.example=="+filepath.Join(base, bob)+"\n")
	m.open = os.Open
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if !isPathWithinOrEqual(path, base) {
			return nil, os.ErrNotExist
		}
		return os.ReadDir(path)
	}
	suspended := false
	m.stat = func(path string) (os.FileInfo, error) {
		if suspended && path == "/var/cpanel/suspended/bob" {
			return os.Stat(filepath.Join(base, bob))
		}
		if !isPathWithinOrEqual(path, base) {
			return nil, os.ErrNotExist
		}
		return os.Stat(path)
	}
	pass := 0
	withMockCmd(t, &mockCmd{runWithEnv: func(name string, args []string, _ ...string) ([]byte, error) {
		return maliciousRowsFor("joomla", args[len(args)-1], pass), nil
	}})
	store := newTestStore(t)
	cfg := &config.Config{}
	_ = CheckJoomlaContent(t.Context(), cfg, store)
	pass = 1
	owners := map[string]string{
		state.SiteScopes(filepath.Join(base, alice, "blog")): "alice",
		state.SiteScopes(filepath.Join(base, bob)):           "bob",
	}
	admins := map[string]int{}
	for _, finding := range CheckJoomlaContent(t.Context(), cfg, store) {
		want := owners[finding.CoverageScope]
		if want == "" || finding.TenantID != want || dbFindingAccount(finding.Message, finding.Details) != want {
			t.Errorf("%s owner = %q, want %s", finding.Check, finding.TenantID, want)
		}
		if finding.Check == "joomla_admin_injection" {
			admins[finding.TenantID]++
		}
	}
	if !maps.Equal(admins, map[string]int{"alice": 1, "bob": 1}) {
		t.Errorf("new administrators by tenant = %v, want one each", admins)
	}
	suspended = true
	active := map[string]int{}
	for _, finding := range CheckJoomlaContent(t.Context(), cfg, store) {
		if finding.TenantID != "alice" {
			t.Errorf("unexpected active tenant %q", finding.TenantID)
		}
		active[finding.Check]++
	}
	if !maps.Equal(active, map[string]int{"joomla_extensions_injection": 1, "joomla_content_injection": 1}) {
		t.Errorf("active findings = %v, want only Alice's article and extension", active)
	}
	queries := 0
	withRecheckQueries(t, func(mysqlclient.Creds, string, ...any) ([]string, error) {
		queries++
		return nil, nil
	})
	got := verifyJoomlaContentInjection("", "Account: alice\nArticle ID: 42")
	if !got.Checked || !got.Resolved || queries != 1 {
		t.Errorf("recheck = %+v after %d queries, want one clean lookup", got, queries)
	}
}

func TestCMSNestedDiscoveryDirectAliasCoverage(t *testing.T) {
	for _, mode := range []string{"no panel", "target only", "second alias"} {
		t.Run(mode, func(t *testing.T) {
			const root = "alice/sites/region/web/live"
			base := writeConfigTree(t, map[string]string{
				root + "/configuration.php":     canonicalJConfigBody("jos_"),
				"alice/fixed/configuration.php": canonicalJConfigBody("fixed_"),
			})
			target := filepath.Join(base, root)
			alias := filepath.Join(base, "alice/www")
			wpDiscoverySymlink(t, target, alias)
			panel := ""
			gaps := map[string]bool{target: true, alias: true}
			if mode != "no panel" {
				mapped := target
				if mode == "second alias" {
					mapped = filepath.Join(base, "alice/sites/second")
					wpDiscoverySymlink(t, target, mapped)
					gaps[mapped] = true
				}
				panel = "live.example: alice==alice==main==live.example==" + mapped + "\n"
			}
			m := nestedCMSFS(t, base, panel)
			m.open = os.Open
			m.stat = func(path string) (os.FileInfo, error) {
				if !isPathWithinOrEqual(path, base) {
					return nil, os.ErrNotExist
				}
				return os.Stat(path)
			}
			var failed, fixed bool
			withMockCmd(t, &mockCmd{runWithEnv: func(name string, args []string, _ ...string) ([]byte, error) {
				query := args[len(args)-1]
				if strings.Contains(query, "jos_") {
					failed = true
					return nil, os.ErrPermission
				}
				if strings.Contains(query, "fixed_") {
					fixed = true
				}
				return nil, nil
			}})
			const owner, check = "db_content_joomla", "joomla_content_injection"
			store := newTestStore(t)
			store.PurgeAndMergeFindings(nil, []alert.Finding{
				{Check: check, DedupKey: "old", CoverageScope: state.SiteScopes(alias), Severity: alert.High},
				{Check: check, DedupKey: "fixed", CoverageScope: state.SiteScopes(filepath.Join(base, "alice/fixed")), Severity: alert.High},
			})
			ctx, whole := withIncompleteCheckCollector(t.Context())
			ctx, coverage := withCoveragePathCollector(ctx)
			found := CheckJoomlaContent(ctx, &config.Config{}, store)
			unread := coverage.unreadSites(owner)
			if !failed || !fixed || whole.contains(owner) || !maps.Equal(unread, gaps) {
				t.Errorf("failed = %t, fixed = %t, incomplete = %t, unread = %v, want %v", failed, fixed, whole.contains(owner), unread, gaps)
			}
			store.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, found, &state.ScanCoverage{
				UnreadSites: map[string]map[string]bool{check: unread},
			}, nil, nil)
			if got := store.LatestFindings(); len(got) != 1 || got[0].DedupKey != "old" {
				t.Errorf("kept %d findings, want only the old alias", len(got))
			}
		})
	}
}

func TestCMSNestedDiscoveryMappedWordPressBoundary(t *testing.T) {
	const root = "alice/staging/release"
	base := writeConfigTree(t, map[string]string{
		root + "/wp-config.php":             "",
		root + "/blog/wp-config.php":        "",
		root + "/backup/wp-config.php":      "",
		"alice/staging/other/wp-config.php": "",
	})
	mapped := filepath.Join(base, root)
	nestedCMSFS(t, base, "live.example: alice==alice==main==live.example=="+mapped+"\n")
	got := wpInstalls(t.Context(), "db_content")
	want := []string{filepath.Join(mapped, "wp-config.php"), filepath.Join(mapped, "blog/wp-config.php")}
	if !slices.Equal(wpInstallConfigPaths(got), want) {
		t.Errorf("mapped WordPress paths = %v, want %v", wpInstallConfigPaths(got), want)
	}
	for _, site := range got {
		if site.Account != "alice" || site.Served != servedByPanel {
			t.Errorf("wrong owner or serving state for %+v", site)
		}
	}
}
