package checks

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

func nestedCMSFS(t *testing.T, base, panel string) *mockOS {
	t.Helper()
	withAccountHomeRoots(t, base)
	m := &mockOS{
		readDir: os.ReadDir, stat: os.Stat, lstat: os.Lstat, readlink: os.Readlink, glob: filepath.Glob,
		readFile: func(path string) ([]byte, error) {
			if path == userdataDomainsPath && panel != "" {
				return []byte(panel), nil
			}
			return nil, os.ErrNotExist
		},
	}
	withMockOS(t, m)
	return m
}

func nestedCMSPaths(ctx context.Context, marker string) []string {
	if marker == "wp-config.php" {
		return wpInstallConfigPaths(wpInstalls(ctx, "db_content"))
	}
	return cmsDiscover(ctx, marker, "*/public_html/"+marker, "*/*/"+marker)
}

func TestCMSNestedDiscoveryMappedAndUnmapped(t *testing.T) {
	markers := []string{"wp-config.php", "configuration.php", "config.php",
		"sites/default/settings.php", "app/etc/env.php", "app/etc/local.xml", "config/defines.inc.php"}
	const mapped = "alice/sites/region/web/live"
	roots := []string{mapped, mapped + "/a/b", "alice/public_html/blog/site", "alice/addon/one/two"}
	files := map[string]string{}
	for _, root := range append(slices.Clone(roots), mapped+"/a/b/c", "alice/addon/one/two/three", "bob/public_html") {
		for _, marker := range markers {
			files[filepath.Join(root, marker)] = ""
		}
		files[filepath.Join(root, "admin/config.php")] = ""
	}
	base := writeConfigTree(t, files)
	target := filepath.Join(base, mapped)
	alias := filepath.Join(base, "alice/sites/alias")
	wpDiscoverySymlink(t, target, alias)
	m := nestedCMSFS(t, base, "live.example: alice==alice==main==live.example=="+target+"\n"+
		"alias.example: alice==alice==addon==live.example=="+alias+"\n"+
		"other.example: bob==bob==main==other.example=="+filepath.Join(base, "bob/public_html")+"\n")
	reads := 0
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if isPathWithinOrEqual(path, filepath.Join(base, "bob")) {
			t.Fatalf("scoped discovery visited %s", path)
		}
		if path == target {
			reads++
		}
		return os.ReadDir(path)
	}
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(ContextWithAccountScope(t.Context(), "alice")))
	for _, marker := range markers {
		var want []string
		for _, root := range roots {
			want = append(want, filepath.Join(base, root, marker))
		}
		got := nestedCMSPaths(ctx, marker)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s paths = %v, want %v", marker, got, want)
		}
		if whole.contains(marker) || whole.contains("db_content") {
			t.Errorf("%s discovery was incomplete", marker)
		}
	}
	if reads != 1 {
		t.Errorf("mapped directory read %d times, want one shared walk", reads)
	}
	for _, install := range wpInstalls(ctx, "db_objects") {
		state := notServed
		if isPathWithinOrEqual(install.DocRoot, target) {
			state = servedByPanel
		}
		if install.Served != state || install.Account != "alice" {
			t.Errorf("incorrect owner or served state for %+v", install)
		}
	}
}

func TestCMSNestedDiscoveryLinksAndGaps(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/x/y/configuration.php": "",
		"alice/public_html/x/y/wp-config.php":     "",
		"alice/addon/hidden/y/configuration.php":  "",
		"alice/addon/hidden/y/wp-config.php":      "",
		"bob/foreign/configuration.php":           "",
		"bob/foreign/wp-config.php":               "",
	})
	home := filepath.Join(base, "alice")
	live := filepath.Join(home, "public_html/x/y")
	hidden := filepath.Join(home, "addon/hidden")
	foreign := filepath.Join(base, "bob/foreign")
	wpDiscoverySymlink(t, foreign, filepath.Join(home, "addon/link"))
	wpDiscoverySymlink(t, filepath.Join(foreign, "configuration.php"), filepath.Join(live, "config.php"))
	m := nestedCMSFS(t, base, "")
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if path == hidden {
			return nil, os.ErrPermission
		}
		if filepath.Base(path) == "link" || isPathWithinOrEqual(path, foreign) {
			t.Fatalf("entered a foreign directory via %s", path)
		}
		return os.ReadDir(path)
	}
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(ContextWithAccountScope(t.Context(), "alice")))
	ctx, coverage := withCoveragePathCollector(ctx)
	for _, marker := range []string{"wp-config.php", "configuration.php", "config.php"} {
		owner := marker
		if marker == "wp-config.php" {
			owner = "db_content"
		}
		want := []string{filepath.Join(live, marker)}
		gaps := map[string]bool{hidden: true}
		if marker == "config.php" {
			want = nil
			gaps[live] = true
		}
		if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, want) {
			t.Errorf("%s paths = %v, want %v", marker, got, want)
		}
		if got := coverage.unreadSites(owner); !maps.Equal(got, gaps) || whole.contains(owner) {
			t.Errorf("%s gaps = %v, whole = %v, want only %v", marker, got, whole.contains(owner), gaps)
		}
	}
	if _, ok := cmsVerifyInstalls(ctx, "alice", "configuration.php", func(context.Context, string) (wpDBCreds, bool, error) {
		t.Fatal("partial discovery attempted to verify a site")
		return wpDBCreds{}, false, nil
	}); ok {
		t.Fatal("partial account was reported complete")
	}
}

func TestCMSNestedDiscoveryCancellationDoesNotPoisonCycle(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"alice/addon/x/y/configuration.php": ""})
	m := nestedCMSFS(t, base, "")
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if filepath.Base(path) == "addon" {
			cancel()
		}
		return os.ReadDir(path)
	}
	const marker = "configuration.php"
	if got := nestedCMSPaths(canceled, marker); len(got) != 0 || !whole.contains(marker) || canceled.Err() == nil {
		t.Fatalf("canceled discovery = %v, incomplete = %v", got, whole.contains(marker))
	}
	m.readDir = os.ReadDir
	want := []string{filepath.Join(base, "alice/addon/x/y", marker)}
	if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, want) {
		t.Errorf("retry = %v, want %v", got, want)
	}
}

func TestCMSNestedDiscoveryCanceledCacheHit(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"alice/addon/x/y/wp-config.php": ""})
	nestedCMSFS(t, base, "")
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
	if got := wpInstalls(ctx, "db_content"); len(got) != 1 {
		t.Fatalf("warm discovery = %v, want one install", got)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got := wpInstalls(canceled, "wp_core"); len(got) != 0 || !whole.contains("wp_core") || whole.contains("db_content") {
		t.Fatalf("canceled cache hit = %v, gaps for canceled check = %v", got, whole.contains("wp_core"))
	}
}

func TestCMSNestedDiscoveryRevalidatesCachedWordPressPath(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/addon/x/y/wp-config.php": "",
		"bob/foreign/wp-config.php":     "",
	})
	nestedCMSFS(t, base, "")
	ctx, gaps := withIncompleteCheckCollector(withWPInstallCache(ContextWithAccountScope(t.Context(), "alice")))
	// Another adapter completes the shared search before WordPress starts.
	_ = nestedCMSPaths(ctx, "configuration.php")
	root := filepath.Join(base, "alice/addon/x/y")
	if err := os.Rename(root, root+".old"); err != nil {
		t.Fatal(err)
	}
	wpDiscoverySymlink(t, filepath.Join(base, "bob/foreign"), root)
	if got := wpInstalls(ctx, "wp_core"); len(got) != 0 || !gaps.contains("wp_core") {
		t.Errorf("changed directory returned %v, incomplete = %t", got, gaps.contains("wp_core"))
	}
}

func TestCMSNestedDiscoveryOpenCartCompanionDoesNotSpendLimit(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/store/config.php":       "",
		"alice/public_html/store/admin/config.php": "",
	})
	nestedCMSFS(t, base, "")
	ctx, whole := withIncompleteCheckCollector(t.Context())
	got := rankCMSConfigs(ctx, "db_content_opencart", nestedCMSPaths(ctx, "config.php"), 1)
	want := []string{filepath.Join(base, "alice/public_html/store/config.php")}
	if !slices.Equal(got, want) || whole.contains("db_content_opencart") || whole.contains("config.php") {
		t.Errorf("ranked OpenCart paths = %v, want only %v with no truncation", got, want)
	}
}

func TestCMSNestedDiscoveryPanelGap(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/live/configuration.php":    "",
		"bob/foreign/x/configuration.php": "",
	})
	bad := filepath.Join(base, "alice/sites/bad")
	if err := os.Mkdir(filepath.Dir(bad), 0o700); err != nil {
		t.Fatal(err)
	}
	wpDiscoverySymlink(t, filepath.Join(base, "bob/foreign"), bad)
	nestedCMSFS(t, base, "bad.example: alice==alice==main==bad.example=="+bad+"\n")
	ctx, gaps := withIncompleteCheckCollector(ContextWithAccountScope(t.Context(), "alice"))
	const marker = "configuration.php"
	want := []string{filepath.Join(base, "alice/live", marker)}
	if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, want) || !gaps.contains(marker) {
		t.Errorf("paths = %v, incomplete = %t, want %v with a gap", got, gaps.contains(marker), want)
	}
}

func TestCMSNestedDiscoveryMappedDirectWithPartialListing(t *testing.T) {
	const root = "alice/sites/region/web/live"
	base := writeConfigTree(t, map[string]string{root + "/configuration.php": ""})
	target := filepath.Join(base, root)
	alias := filepath.Join(base, "alice/www")
	wpDiscoverySymlink(t, target, alias)
	m := nestedCMSFS(t, base, "live.example: alice==alice==main==live.example=="+target+"\n")
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if path == target {
			return nil, os.ErrPermission
		}
		return os.ReadDir(path)
	}
	ctx, gaps := withCoveragePathCollector(t.Context())
	const marker = "configuration.php"
	want := []string{filepath.Join(target, marker)}
	if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, want) {
		t.Errorf("alias and mapped root = %v, want one direct probe at %v", got, want)
	}
	if unread := gaps.unreadSites(marker); !maps.Equal(unread, map[string]bool{target: true, alias: true}) {
		t.Errorf("unread sites = %v, want the mapped root and its alias", unread)
	}
	m.glob = nil
	if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, want) {
		t.Errorf("partial directory listing lost the mapped root, got %v", got)
	}
}

func TestCMSNestedDiscoveryUnreadMagento2BlocksLegacy(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"alice/addon/x/y/app/etc/local.xml": ""})
	root := filepath.Join(base, "alice/addon/x/y")
	wpDiscoverySymlink(t, "missing", filepath.Join(root, "app/etc/env.php"))
	nestedCMSFS(t, base, "")
	ctx, gaps := withCoveragePathCollector(withWPInstallCache(t.Context()))
	if got := nestedCMSPaths(ctx, "app/etc/env.php"); len(got) != 0 || !gaps.unreadSites("app/etc/env.php")[root] {
		t.Errorf("linked Magento 2 marker = %v, want only a gap", got)
	}
	if got := nestedCMSPaths(ctx, "app/etc/local.xml"); len(got) != 0 {
		t.Errorf("legacy fallback was unsafe, got %v", got)
	}
}

func TestCMSNestedDiscoveryCustomRootFindingsAndRecheck(t *testing.T) {
	for _, adapter := range cmsAdapterCases() {
		t.Run(adapter.name, func(t *testing.T) {
			files := map[string]string{}
			for path, body := range adapter.files {
				if rel, ok := strings.CutPrefix(path, "/home/alice/public_html/"); ok {
					files["alice/addon/home/bob/"+rel] = body
				}
			}
			base := writeConfigTree(t, files)
			withAccountHomeRoots(t, base)
			withMockOS(t, realOS{})
			withMockCmd(t, &mockCmd{runWithEnv: func(name string, args []string, _ ...string) ([]byte, error) {
				return maliciousRowsFor(adapter.name, strings.Join(args, " "), 1), nil
			}})
			findings := adapter.run(t.Context(), &config.Config{}, nil)
			if len(findings) == 0 {
				t.Fatal("no findings from nested site")
			}
			for _, finding := range findings {
				if finding.TenantID != "alice" || dbFindingAccount(finding.Message, finding.Details) != "alice" {
					t.Errorf("wrong account for %s", finding.Check)
				}
			}
			if adapter.name == "joomla" {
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
		})
	}
}
