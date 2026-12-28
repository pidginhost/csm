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

func cmsAliasFS(t *testing.T, base, panel string) *mockOS {
	t.Helper()
	m := nestedCMSFS(t, base, panel)
	m.open = os.Open
	m.stat = func(path string) (os.FileInfo, error) {
		if !isPathWithinOrEqual(path, base) {
			return nil, os.ErrNotExist
		}
		return os.Stat(path)
	}
	return m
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
			cmsAliasFS(t, base, panel)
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

// A direct alias can be the only route to a site below the walk limit.
// The next scan may know only which alias it could not follow.
func TestCMSNestedDiscoveryUnreadAliasAfterSuccess(t *testing.T) {
	for _, failure := range []string{"lstat", "readlink"} {
		t.Run(failure, func(t *testing.T) {
			const root = "alice/sites/region/web/live"
			const owner, check = "db_content_joomla", "joomla_content_injection"
			base := writeConfigTree(t, map[string]string{
				root + "/configuration.php":     canonicalJConfigBody("jos_"),
				"alice/fixed/configuration.php": canonicalJConfigBody("fixed_"),
			})
			target := filepath.Join(base, root)
			alias := filepath.Join(base, "alice/www")
			fixed := filepath.Join(base, "alice/fixed")
			wpDiscoverySymlink(t, target, alias)
			m := cmsAliasFS(t, base, "")
			clean := false
			var visited []string
			withMockCmd(t, &mockCmd{runWithEnv: func(name string, args []string, _ ...string) ([]byte, error) {
				query := args[len(args)-1]
				if !strings.Contains(query, "introtext FROM ") {
					return nil, nil
				}
				id := "1"
				switch {
				case strings.Contains(query, "fixed_content"):
					visited = append(visited, fixed)
					id = "2"
				case strings.Contains(query, "jos_content"):
					visited = append(visited, target)
				default:
					t.Error("unexpected article query")
					return nil, nil
				}
				if clean {
					return nil, nil
				}
				_, row, ok := strings.Cut(string(maliciousRowsFor("joomla", query, 0)), "\t")
				if !ok {
					t.Error("missing article fixture")
					return nil, nil
				}
				return []byte(id + "\t" + row), nil
			}})
			store := newTestStore(t)
			scan := func(wantSites []string, wantUnread map[string]bool) []alert.Finding {
				t.Helper()
				visited = nil
				ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
				ctx, coverage := withCoveragePathCollector(ctx)
				found := CheckJoomlaContent(ctx, &config.Config{}, store)
				unread := coverage.unreadSites(owner)
				slices.Sort(visited)
				if whole.contains(owner) || !slices.Equal(visited, wantSites) || !maps.Equal(unread, wantUnread) {
					t.Fatalf("visited %v, unread %v, incomplete %t", visited, unread, whole.contains(owner))
				}
				store.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, found, &state.ScanCoverage{
					UnreadSites: map[string]map[string]bool{check: unread},
				}, nil, nil)
				return store.LatestFindings()
			}
			original := scan([]string{fixed, target}, nil)
			if len(original) != 2 {
				t.Fatalf("first scan stored %d findings, want two articles", len(original))
			}
			var targetKey string
			for _, finding := range original {
				if finding.Check != check {
					t.Fatalf("unexpected finding %s", finding.Check)
				}
				if strings.Contains(finding.Details, "Article ID: 1\n") {
					targetKey = finding.Key()
				}
			}
			if targetKey == "" {
				t.Fatal("first scan missed the site reached by its alias")
			}
			clean = true
			if failure == "lstat" {
				m.lstat = func(path string) (os.FileInfo, error) {
					if path == alias {
						return nil, os.ErrPermission
					}
					return os.Lstat(path)
				}
			} else {
				m.readlink = func(path string) (string, error) {
					if path == alias {
						return "", os.ErrPermission
					}
					return os.Readlink(path)
				}
			}
			for range 2 {
				got := scan([]string{fixed}, map[string]bool{alias: true})
				if len(got) != 1 || got[0].Key() != targetKey || got[0].CoverageScope != state.SiteScopes(alias) {
					t.Fatalf("retained %d findings, want only the previous article at the unread alias", len(got))
				}
			}
			m.lstat, m.readlink = os.Lstat, os.Readlink
			if got := scan([]string{fixed, target}, nil); len(got) != 0 {
				t.Errorf("retained %d findings after both sites scanned clean", len(got))
			}
		})
	}
}

func TestCMSNestedDiscoveryDirectAliasScopes(t *testing.T) {
	for _, adapter := range cmsAdapterCases() {
		sources := []string{"/home/alice/public_html/"}
		if adapter.name == "magento" {
			sources = append(sources, "/var/www/vhosts/bob/public_html/")
		}
		for i, source := range sources {
			name := adapter.name
			if i > 0 {
				name += " legacy"
			}
			t.Run(name, func(t *testing.T) {
				const root = "alice/sites/region/web/live"
				files := make(map[string]string)
				for path, body := range adapter.files {
					if rel, ok := strings.CutPrefix(path, source); ok {
						files[filepath.Join(root, rel)] = body
					}
				}
				base := writeConfigTree(t, files)
				target := filepath.Join(base, root)
				main := filepath.Join(base, "alice/public_html")
				alias := filepath.Join(base, "alice/www")
				wpDiscoverySymlink(t, target, main)
				wpDiscoverySymlink(t, target, alias)
				cmsAliasFS(t, base, "")
				withMockCmd(t, &mockCmd{runWithEnv: func(name string, args []string, _ ...string) ([]byte, error) {
					return maliciousRowsFor(adapter.name, args[len(args)-1], 0), nil
				}})
				scope := state.SiteScopes(target, main, alias)
				seen := map[string]int{}
				for _, finding := range adapter.run(t.Context(), &config.Config{}, nil) {
					if finding.CoverageScope != scope || finding.TenantID != "alice" {
						t.Errorf("%s owner %q, scope %q, want Alice and %q", finding.Check, finding.TenantID, finding.CoverageScope, scope)
					}
					seen[finding.Check]++
				}
				want := map[string]int{}
				for _, check := range adapter.want {
					want[check] = 1
				}
				switch adapter.name {
				case "opencart":
					want["opencart_content_injection"] = 2
				case "magento", "prestashop":
					want[adapter.name+"_content_injection"] = 3
				}
				if !maps.Equal(seen, want) {
					t.Errorf("findings for two aliases = %v, want one site's findings %v", seen, want)
				}
			})
		}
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
