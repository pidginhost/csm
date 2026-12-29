package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

const largeSiteJoomla = `<?php class JConfig { public $host='localhost'; public $user='u'; public $password='p'; public $db='site'; public $dbprefix='jos_'; }`

// largeSite has more entries than one search reads and a folder that the
// search therefore never enters.
func largeSite(t *testing.T, files map[string]string) (base, root string) {
	t.Helper()
	base = writeConfigTree(t, files)
	root = filepath.Join(base, "alice/public_html")
	images := filepath.Join(root, "images")
	if err := os.MkdirAll(images, 0o755); err != nil { // #nosec G301 -- a site folder.
		t.Fatal(err)
	}
	for i := range cmsRootEntryLimit {
		if err := os.Symlink("x", filepath.Join(images, fmt.Sprintf("img%d.jpg", i))); err != nil {
			t.Fatal(err)
		}
	}
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, base)
	return base, root
}

func scanLargeSite(t *testing.T, st *state.Store, name string, check CheckFunc) []alert.Finding {
	t.Helper()
	ctx, gaps := WithCoverageGaps(t.Context())
	found, purge := runParallelWithContext(ctx, &config.Config{}, nil, []namedCheck{{name, check}}, "test", true)
	StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
	return st.LatestFindings()
}

func TestLargeSiteFindingsClear(t *testing.T) {
	_, root := largeSite(t, map[string]string{
		"alice/public_html/wp-config.php":     "<?php " + realLogin,
		"alice/public_html/configuration.php": largeSiteJoomla,
		"alice/public_html/images/deep/x":     "",
	})
	infected := true
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		switch {
		case infected && strings.Contains(query, "AS pattern_index"):
			return []string{"0\t12\t" + injectedScriptRow + "\t"}, nil
		case infected && strings.HasPrefix(query, "SELECT ID, post_content, post_content_filtered"):
			return []string{"12\t" + injectedScriptRow + "\t"}, nil
		case infected && strings.Contains(query, "jos_content"):
			return []string{"5\tHello\teval(atob(1))<script src=\"https://192.0.2.7/x.js\"></script>"}, nil
		case strings.Contains(query, "jos_"):
			return nil, nil
		}
		return databaseCoverageHealthyRows(query), nil
	})
	for name, tc := range map[string]struct {
		check   CheckFunc
		finding string
	}{
		"db_content":        {CheckDatabaseContent, "db_post_injection"},
		"db_content_joomla": {CheckJoomlaContent, "joomla_content_injection"},
	} {
		t.Run(name, func(t *testing.T) {
			st := newCrontabTestStore(t)
			infected = true
			first := scanLargeSite(t, st, name, tc.check)
			if len(first) != 1 || first[0].Check != tc.finding {
				t.Fatalf("first scan = %v, want only %s", first, tc.finding)
			}
			// A site in a folder the search leaves out, and one about the
			// whole account.
			nested := alert.Finding{Check: tc.finding, DedupKey: "nested", CoverageScope: state.SiteScopes(filepath.Join(root, "images/deep/blog")), Severity: alert.High}
			account := alert.Finding{Check: tc.finding, DedupKey: "account", CoverageScope: state.AccountScopes(filepath.Dir(root)), Severity: alert.High}
			st.PurgeAndMergeFindings(nil, []alert.Finding{nested, account})
			infected = false
			if got := scanLargeSite(t, st, name, tc.check); len(got) != 1 || got[0].DedupKey != "nested" {
				t.Errorf("after cleaning %v remain, want only the site the search left out", got)
			}
			result := VerifyFinding(first[0].Check, first[0].Message, first[0].Details)
			// Neither finding names its database server, so a folder left
			// out can still hold a site with the same database name.
			if result.Checked || result.Resolved {
				t.Errorf("re-check = %+v, want no answer", result)
			}
			infected = true
			if result = VerifyFinding(first[0].Check, first[0].Message, first[0].Details); !result.Checked || result.Resolved {
				t.Errorf("re-check of the infected site = %+v", result)
			}
		})
	}
}

// The search can stop inside the listing of a nested site. Its files are then
// looked up by name, whichever part of the listing was read.
func TestLargeNestedSiteIsStillRead(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"alice/public_html/shop/configuration.php": largeSiteJoomla})
	shop := filepath.Join(base, "alice/public_html/shop")
	for i := range cmsRootEntryLimit {
		if err := os.Symlink("x", filepath.Join(shop, fmt.Sprintf("a%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, base)
	ctx, gaps := withCoveragePathCollector(t.Context())
	if got := nestedCMSPaths(ctx, "configuration.php"); !slices.Equal(got, []string{filepath.Join(shop, "configuration.php")}) {
		t.Errorf("found %v, want the nested site", got)
	}
	if got := gaps.skippedSites("configuration.php"); len(got) != 1 || got[shop+"/"] == "" {
		t.Errorf("left out %v, want what is below the nested site", got)
	}
}

func TestCMSDiscoveryTimeLimit(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/configuration.php":      largeSiteJoomla,
		"alice/public_html/blog/configuration.php": largeSiteJoomla,
	})
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, base)
	old := cmsWalkTime
	cmsWalkTime = 0
	t.Cleanup(func() { cmsWalkTime = old })
	ctx, whole := withIncompleteCheckCollector(t.Context())
	ctx, gaps := withCoveragePathCollector(ctx)
	root := filepath.Join(base, "alice/public_html")
	const marker = "configuration.php"
	if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, []string{filepath.Join(root, marker)}) {
		t.Errorf("found %v, want the direct site", got)
	}
	if got := gaps.skippedSites(marker); whole.contains(marker) || len(gaps.unreadSites(marker)) != 0 || len(got) != 1 || got[root+"/"] == "" {
		t.Errorf("left out %v, want only what is below the site", got)
	}
}

func TestCMSDiscoverySkippedNamesAreBounded(t *testing.T) {
	index := &cmsInventory{}
	budget := &cmsBudget{until: time.Now().Add(time.Hour)}
	for i := range 3 * cmsAccountDirLimit {
		index.skip(budget, "/home/alice/site", fmt.Sprintf("/home/alice/site/d%d", i))
	}
	last := index.base.skipped[len(index.base.skipped)-1]
	if len(index.base.skipped) != cmsAccountDirLimit+1 || last.dir != "/home/alice/site/" {
		t.Errorf("kept %d names ending in %v", len(index.base.skipped), last)
	}
}

// Operators move /home to another volume and leave a link. An account's own
// link must still lead nowhere.
func TestCMSDiscoveryLinkedAccountRoot(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"data/alice/public_html/a/b/configuration.php": largeSiteJoomla,
		"outside/x/configuration.php":                  largeSiteJoomla,
	})
	home := filepath.Join(base, "home")
	wpDiscoverySymlink(t, filepath.Join(base, "data"), home)
	wpDiscoverySymlink(t, filepath.Join(base, "outside"), filepath.Join(base, "data/alice/public_html/link"))
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, home)
	ctx, whole := withIncompleteCheckCollector(t.Context())
	ctx, gaps := withCoveragePathCollector(ctx)
	const marker = "configuration.php"
	if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, []string{filepath.Join(home, "alice/public_html/a/b", marker)}) {
		t.Errorf("found %v, want the nested site under the linked root", got)
	}
	if whole.contains(marker) || len(gaps.unreadSites(marker)) != 0 {
		t.Errorf("linked root left %v unread", gaps.unreadSites(marker))
	}
	if installs, ok := joomlaVerifyInstalls(t.Context(), "alice"); !ok || len(installs) != 1 {
		t.Errorf("re-check found %d sites, ok = %t", len(installs), ok)
	}
}

// Operators also move a single account to another disk and link its home.
func TestCMSDiscoveryLinkedHome(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"disk/alice/public_html/configuration.php":     largeSiteJoomla,
		"disk/alice/public_html/a/b/configuration.php": largeSiteJoomla,
		"disk/alice/public_html/wp-config.php":         "",
		"disk/alice/addon.test/wp-config.php":          "",
		"home/bob/public_html/a/b/wp-config.php":       "",
	})
	home := filepath.Join(base, "home")
	wpDiscoverySymlink(t, "../disk/alice", filepath.Join(home, "alice"))
	wpDiscoverySymlink(t, "../disk/gone", filepath.Join(home, "gone"))
	wpDiscoverySymlink(t, "bob", filepath.Join(home, "robert"))
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, home)
	for marker, want := range map[string][]string{
		"configuration.php": {"alice/public_html/a/b", "alice/public_html"},
		"wp-config.php":     {"alice/addon.test", "alice/public_html", "bob/public_html/a/b"},
	} {
		for _, scope := range []string{"", "alice"} {
			ctx, gaps := withCoveragePathCollector(ContextWithAccountScope(t.Context(), scope))
			got := nestedCMSPaths(ctx, marker)
			var paths []string
			for _, dir := range want {
				if scope == "" || strings.HasPrefix(dir, scope+"/") {
					paths = append(paths, filepath.Join(home, dir, marker))
				}
			}
			slices.Sort(got)
			slices.Sort(paths)
			if !slices.Equal(got, paths) {
				t.Errorf("scope %q found %v, want %v", scope, got, paths)
			}
			if len(gaps.unreadSites(marker))+len(gaps.unreadSites("db_content")) != 0 {
				t.Errorf("scope %q left %v %v unread", scope, gaps.unreadSites(marker), gaps.unreadSites("db_content"))
			}
		}
	}
	if installs, ok := joomlaVerifyInstalls(t.Context(), "alice"); !ok || len(installs) != 1 {
		t.Errorf("re-check found %d sites, ok = %t", len(installs), ok)
	}
}

// The end of a home link can look harmless although an account chose it.
func TestResolveAccountHomeRefusesAccountControlledStep(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"data/carol/public_html/index.html": "",
		"data/bob/index.html":               "",
		"disk/dave/index.html":              "",
	})
	home := filepath.Join(base, "home")
	wpDiscoverySymlink(t, "data", home)
	wpDiscoverySymlink(t, "../carol", filepath.Join(home, "bob/public_html"))
	wpDiscoverySymlink(t, filepath.Join(base, "disk"), filepath.Join(home, "bob/disk"))
	wpDiscoverySymlink(t, "bob/public_html", filepath.Join(home, "linked"))
	wpDiscoverySymlink(t, filepath.Join(base, "data/bob/public_html"), filepath.Join(home, "direct"))
	wpDiscoverySymlink(t, "bob/disk/dave", filepath.Join(home, "outside"))
	wpDiscoverySymlink(t, "loop", filepath.Join(home, "loop"))
	wpDiscoverySymlink(t, "../disk/../disk/dave", filepath.Join(home, "dave"))
	wpDiscoverySymlink(t, "carol", filepath.Join(home, "alias"))
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, home)
	for _, account := range []string{"linked", "direct", "outside", "loop"} {
		if got, err := resolveAccountHome(filepath.Join(home, account)); err == nil {
			t.Errorf("%s resolved to %s, want it refused", account, got)
		}
	}
	for account, want := range map[string]string{"dave": "disk/dave", "alias": "data/carol", "carol": "data/carol"} {
		if got, err := resolveAccountHome(filepath.Join(home, account)); err != nil || got != filepath.Join(base, want) {
			t.Errorf("%s resolved to %s, %v, want %s", account, got, err, want)
		}
	}
}

// Releases before nested discovery stored the administrators of a site
// outside /home without its account.
func TestCMSAdminListSurvivesAccountLabel(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"vhosts/example.com/httpdocs/configuration.php": largeSiteJoomla})
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, filepath.Join(base, "vhosts"))
	path := filepath.Join(base, "vhosts/example.com/httpdocs/configuration.php")
	rows := []string{"1\towner\to@example.test"}
	withCapturedQueries(t, func(query string) []string {
		if strings.Contains(query, "user_usergroup_map") {
			return rows
		}
		return nil
	})
	st := newCrontabTestStore(t)
	creds := jConfigCreds{dbHost: "localhost", dbName: "site", ctx: t.Context()}
	if got := scanJoomlaSuperUsers(st, extractUser(filepath.Dir(path)), creds, "jos_"); len(got) != 0 {
		t.Fatalf("first scan reported %v", got)
	}
	rows = append(rows, "2\tnew\tn@example.test")
	for scan := range 2 {
		got := scanJoomlaInstall(context.Background(), path, st)
		if len(got) != 1 || got[0].Check != "joomla_admin_injection" || !strings.Contains(got[0].Message, "example.com") {
			t.Fatalf("scan %d = %v, want the new administrator", scan, got)
		}
		if scan == 0 {
			rows = append(rows[:1:1], "3\tlater\tl@example.test")
		}
	}
}

func TestDatabaseResponseSearchesOneAccount(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/wp-config.php": "<?php " + realLogin,
		"bob/public_html/wp-config.php":   "<?php " + realLogin,
	})
	m := nestedCMSFS(t, base, "")
	m.open = os.Open
	m.readFile = func(path string) ([]byte, error) {
		if isPathWithinOrEqual(path, base) {
			return os.ReadFile(path) // #nosec G304 -- test fixture.
		}
		return nil, os.ErrNotExist
	}
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if isPathWithinOrEqual(path, filepath.Join(base, "bob")) {
			t.Errorf("read %s for a finding of another account", path)
		}
		return os.ReadDir(path)
	}
	f := alert.Finding{Check: "db_options_injection", Message: "injected (account: alice)", Details: "Database: real\nTable prefix: real_\nOption: foo"}
	if got := dbFindingSites(f, "real"); len(got) != 1 {
		t.Errorf("found %d sites, want one", len(got))
	}
}

// An administrator finding names its server and tables, so a folder that the
// search left out cannot hold the same account.
func TestLargeSiteAdministratorRecheck(t *testing.T) {
	largeSite(t, map[string]string{
		"alice/public_html/configuration.php": largeSiteJoomla,
		"alice/public_html/images/deep/x":     "",
	})
	withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) { return nil, nil })
	got := VerifyFinding("joomla_admin_injection", "new administrator on alice", "Database: site\nTable prefix: jos_\nDatabase host: localhost\nAccount: alice\nRow: 7\towner")
	if !got.Checked || !got.Resolved {
		t.Errorf("re-check of a removed administrator = %+v", got)
	}
}
