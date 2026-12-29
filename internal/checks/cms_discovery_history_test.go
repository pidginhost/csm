package checks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func TestCMSLimitedDiscoveryRefusesLinks(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"data/alice/public_html/other/default/settings.php": "",
		"data/alice/public_html/other/etc/env.php":          "",
		"data/alice/public_html/other/configuration.php":    "",
		"data/bob/public_html/shop/wp-config.php":           "",
		"data/bob/public_html/shop/configuration.php":       "",
	})
	home := filepath.Join(base, "accounts")
	wpDiscoverySymlink(t, "data", home)
	// bob could replace public_html, so this is no operator's home link.
	wpDiscoverySymlink(t, "bob/public_html", filepath.Join(home, "linked"))
	site := filepath.Join(home, "alice/public_html")
	wpDiscoverySymlink(t, "other", filepath.Join(site, "sites"))
	wpDiscoverySymlink(t, "other", filepath.Join(site, "app"))
	wpDiscoverySymlink(t, "other/configuration.php", filepath.Join(site, "configuration.php"))
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, home)
	old := cmsWalkTime
	cmsWalkTime = 0
	t.Cleanup(func() { cmsWalkTime = old })
	for _, tc := range []struct{ account, marker string }{
		{"alice", "sites/default/settings.php"}, {"alice", "app/etc/env.php"}, {"alice", "configuration.php"},
		{"linked", "wp-config.php"}, {"linked", "configuration.php"},
	} {
		ctx, gaps := withCoveragePathCollector(ContextWithAccountScope(t.Context(), tc.account))
		paths := nestedCMSPaths(ctx, tc.marker)
		owner := tc.marker
		if owner == "wp-config.php" {
			owner = "db_content"
		}
		if len(paths) != 0 || len(gaps.unreadSites(owner)) == 0 {
			t.Errorf("%s %s discovered %v with gaps %v, want an unread directory", tc.account, tc.marker, paths, gaps.unreadSites(owner))
		}
	}
	for _, marker := range []string{"sites/default/settings.php", "app/etc", "configuration.php"} {
		_, ok := cmsVerifyInstalls(t.Context(), "alice", marker, func(_ context.Context, path string) (wpDBCreds, bool, error) {
			t.Errorf("re-check reached %s through a link", path)
			return wpDBCreds{}, false, nil
		})
		if ok {
			t.Errorf("%s allowed a re-check through a link", marker)
		}
	}
}

// Accounts link a folder of the main site to a site elsewhere in their home.
// It is found even after the walk stops, and the link is no gap.
func TestCMSLimitedWordPressNestedLink(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/site/wp-config.php": "",
		"alice/other/a/b/c/wp-config.php":      "",
	})
	main := filepath.Join(base, "alice/public_html")
	link := filepath.Join(main, "linked")
	wpDiscoverySymlink(t, "../other/a/b/c", link)
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, base)
	old := cmsWalkTime
	cmsWalkTime = 0
	t.Cleanup(func() { cmsWalkTime = old })
	ctx, gaps := withCoveragePathCollector(t.Context())
	got := nestedCMSPaths(ctx, "wp-config.php")
	slices.Sort(got)
	want := []string{filepath.Join(base, "alice/other/a/b/c/wp-config.php"), filepath.Join(main, "site/wp-config.php")}
	if !slices.Equal(got, want) || len(gaps.unreadSites("db_content")) != 0 {
		t.Errorf("found %q with gaps %v, want both sites and no gap", got, gaps.unreadSites("db_content"))
	}
}

// A site that became an alias can still have old findings under
// its former name. Reading that root does not answer for a skipped child.
func TestCMSLimitedRootKeepsFormerChild(t *testing.T) {
	for _, mapped := range []bool{false, true} {
		t.Run(fmt.Sprintf("mapped=%t", mapped), func(t *testing.T) {
			checkLimitedRootKeepsFormerChild(t, mapped)
		})
	}
}

func checkLimitedRootKeepsFormerChild(t *testing.T, mapped bool) {
	t.Helper()
	base := writeConfigTree(t, map[string]string{
		"alice/live/wp-config.php":               "",
		"alice/live/configuration.php":           "",
		"alice/live/blog/shop/wp-config.php":     "",
		"alice/live/blog/shop/configuration.php": "",
	})
	link := filepath.Join(base, "alice/main")
	wpDiscoverySymlink(t, "live", link)
	var panel string
	if mapped {
		panel = "site.example: alice==alice==main==site.example==" + link + "\n"
	}
	nestedCMSFS(t, base, panel)
	old := cmsWalkTime
	cmsWalkTime = 0
	t.Cleanup(func() { cmsWalkTime = old })
	for _, marker := range []string{"wp-config.php", "configuration.php"} {
		ctx, gaps := withCoveragePathCollector(t.Context())
		paths := nestedCMSPaths(ctx, marker)
		owner := marker
		if marker == "wp-config.php" {
			owner = "db_content"
		}
		want := filepath.Join(base, "alice/live")
		if !slices.Equal(paths, []string{filepath.Join(want, marker)}) {
			t.Errorf("found %v, want the main site alone", paths)
		}
		skipped := gaps.skippedSites(owner)
		if skipped[link+"/"] != want || skipped[want+"/"] != want || skipped[link] != "" {
			t.Errorf("%s skipped %v, want the contents of both names", marker, skipped)
		}
		if marker == "wp-config.php" {
			found := lookupWPInstalls(ctx, "")
			if !slices.Contains(found.verificationGaps(), store.WPDiscoveryGap{Path: link + "/", SkippedFrom: want}) {
				t.Error("verification history would forget the child under its old name")
			}
		}
	}
}

func TestCMSLimitedReadKeepsDirectoryError(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"first": "", "second": ""})
	withMockOS(t, cmsVerifyReadDirErrorOS{})
	entries, err := cmsReadDir(t.Context(), base, 1)
	if len(entries) != 1 || !errors.Is(err, os.ErrPermission) {
		t.Errorf("got %d entries and %v, want one entry and the read failure", len(entries), err)
	}
}

func TestCMSLimitedHomeRechecksExactSite(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"alice/public_html/configuration.php": largeSiteJoomla})
	home := filepath.Join(base, "alice")
	m := cmsAliasFS(t, base, "")
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	for i := range cmsAccountEntryLimit {
		entries = append(entries, fs.FileInfoToDirEntry(fakeFileInfo{name: fmt.Sprintf("note%d", i)}))
	}
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if path == home {
			return entries, nil
		}
		return os.ReadDir(path)
	}
	withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) { return nil, nil })
	got := verifyJoomlaAdminInjection("", cmsRecordedDetails("site", "jos_", "Account: alice\nRow: 7\towner"))
	if !got.Checked || !got.Resolved {
		t.Errorf("exact re-check after a limited home listing = %+v", got)
	}
	if got := verifyJoomlaContentInjection("", "Account: alice\nArticle ID: 7"); got.Checked || got.Resolved {
		t.Errorf("unscoped re-check after a limited home listing = %+v", got)
	}
}

// A glob can miss a root. The portion of its directory that the walk read
// may also end before the marker. Probe the root and hold its children once.
func TestCMSLimitedRootProbesItsOwnMarker(t *testing.T) {
	const marker = "configuration.php"
	base := writeConfigTree(t, map[string]string{"alice/addon/" + marker: ""})
	site := filepath.Join(base, "alice/addon")
	m := nestedCMSFS(t, base, "")
	m.glob = nil
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if path != site {
			return os.ReadDir(path)
		}
		entries := make([]os.DirEntry, 0, cmsRootEntryLimit+1)
		for i := range cmsRootEntryLimit {
			entries = append(entries, fs.FileInfoToDirEntry(accountScanFakeInfo{name: fmt.Sprintf("d%d", i), mode: os.ModeDir, isDir: true}))
		}
		return append(entries, fs.FileInfoToDirEntry(fakeFileInfo{name: marker})), nil
	}
	ctx, gaps := withCoveragePathCollector(t.Context())
	if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, []string{filepath.Join(site, marker)}) {
		t.Errorf("truncated listing missed its direct marker: %v", got)
	}
	if got := gaps.skippedSites(marker); !maps.Equal(got, map[string]string{site + "/": site}) {
		t.Errorf("got %d gaps, want one for the contents of the site", len(got))
	}
}

// Glob hides read failures. If the nested walk never entered a known
// directory either, the absence of a match cannot settle that site.
func TestCMSLimitedUnopenedSite(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/addon/configuration.php": "",
		"alice/addon/wp-config.php":     "",
	})
	site := filepath.Join(base, "alice/addon")
	m := nestedCMSFS(t, base, "")
	m.glob = nil
	old := cmsWalkTime
	cmsWalkTime = 0
	t.Cleanup(func() { cmsWalkTime = old })
	for _, marker := range []string{"configuration.php", "wp-config.php"} {
		owner := marker
		if marker == "wp-config.php" {
			owner = "db_content"
		}
		path := filepath.Join(site, marker)
		m.lstat = func(name string) (os.FileInfo, error) {
			if name == path {
				return nil, os.ErrPermission
			}
			return os.Lstat(name)
		}
		ctx, gaps := withCoveragePathCollector(t.Context())
		if got := nestedCMSPaths(ctx, marker); len(got) != 0 || !gaps.unreadSites(owner)[site] {
			t.Errorf("%s returned %q with unread sites %v, want the inaccessible site", marker, got, gaps.unreadSites(owner))
		}
		m.lstat = os.Lstat
		ctx, gaps = withCoveragePathCollector(t.Context())
		if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, []string{path}) || len(gaps.unreadSites(owner)) != 0 || gaps.skippedSites(owner)[site+"/"] != site {
			t.Errorf("%s returned %q, want the site with only its children skipped", marker, got)
		}
	}
}

func TestCMSAdminHistoryStaysWithItsAccount(t *testing.T) {
	for _, tc := range []struct {
		name, home, cms, owner string
		imports                bool
	}{
		{"named home", "/home", "joomla", "db_content_joomla", false},
		{"WordPress", "/srv/accounts", "wordpress", "db_content", false},
		{"former unnamed home", "/srv/accounts", "joomla", "db_content_joomla", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newCrontabTestStore(t)
			scan := func(account string, ids ...string) []string {
				t.Helper()
				ctx := withScannedSite(t.Context(), filepath.Join(tc.home, account, "public_html"))
				creds := wpDBCreds{dbName: "site", dbHost: "localhost", tablePrefix: "cms_", queryCtx: ctx, queryOwner: tc.owner}
				got := cmsAdminFindings(st, tc.cms, "admin", account, creds, ids, true, func(fields []string) (string, string) {
					return "administrator", "Account: " + account + "\nRow: " + fields[0]
				})
				var added []string
				for _, f := range got {
					added = append(added, detailField(f.Details, "Row"))
				}
				return added
			}
			if ids := scan(unknownAccount, "1"); len(ids) != 0 {
				t.Fatalf("initial inventory reported %v", ids)
			}
			var want []string
			if tc.imports {
				want = []string{"2"}
			}
			for _, account := range []string{"alice", "bob"} {
				if got := scan(account, "1", "2"); !slices.Equal(got, want) {
					t.Errorf("%s first list reported %v, want %v", account, got, want)
				}
				if got := scan(account, "1", "2", "3"); !slices.Equal(got, []string{"3"}) {
					t.Errorf("%s next list reported %v, want only 3", account, got)
				}
			}
			if got := scan(unknownAccount, "1", "2", "3"); !slices.Equal(got, []string{"2", "3"}) {
				t.Errorf("other accounts changed the original history, reported %v", got)
			}
		})
	}
}

func TestCMSAdminRelabeledShopsKeepSeparatePromotions(t *testing.T) {
	h := newPSEmployeeHarness(t)
	scan := func(account string) []alert.Finding {
		creds := psScanCreds("ps_")
		creds.ctx = withScannedSite(t.Context(), filepath.Join("/srv/accounts", account, "public_html"))
		return scanPrestaShopEmployees(h.store, account, creds)
	}
	h.rows = []string{"1\t1\towner@example.test", "2\t4\tstaff@example.test"}
	if got := scan(unknownAccount); len(got) != 0 {
		t.Fatalf("initial inventory reported %v", got)
	}
	h.rows[1] = "2\t1\tstaff@example.test"
	for _, account := range []string{"alice", "bob"} {
		if got := scan(account); len(got) != 1 || detailField(got[0].Details, "Event") != prestashopEventPromoted || detailField(got[0].Details, "Employee id") != "2" {
			t.Errorf("%s promotion = %v", account, got)
		}
		if got := scan(account); len(got) != 0 {
			t.Errorf("%s repeated promotion = %v", account, got)
		}
	}
}

func TestCMSLimitedRecheckRequiresExactDatabase(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/configuration.php": largeSiteJoomla,
		"alice/public_html/wp-config.php":     "<?php " + realLogin,
	})
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, base)
	old := cmsWalkTime
	cmsWalkTime = 0
	t.Cleanup(func() { cmsWalkTime = old })
	var queries int
	withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
		queries++
		return nil, nil
	})
	for name, tc := range map[string]struct {
		check, db, prefix, evidence string
	}{
		"Joomla":    {"joomla_admin_injection", "site", "jos_", "Row: 7\towner"},
		"WordPress": {"db_rogue_admin", "real", "real_", "User ID: 7"},
	} {
		t.Run(name, func(t *testing.T) {
			creds := wpDBCreds{dbName: tc.db, dbHost: "localhost", docrootServed: servedByPanel}
			details := dbContentFindingDetails(creds, tc.prefix, "Database host: "+creds.dbHost, "Account: alice", tc.evidence)
			queries = 0
			if got := VerifyFinding(tc.check, "", details); !got.Checked || !got.Resolved || queries == 0 {
				t.Errorf("exact match = %+v after %d queries", got, queries)
			}
			for label, other := range map[string]string{
				"another host":         strings.Replace(details, "localhost", "db.example.org", 1),
				"spaces in name":       strings.Replace(details, tc.db+"\n", tc.db+" \n", 1),
				"spaces in host":       strings.Replace(details, "localhost", " localhost", 1),
				"line in name":         strings.Replace(details, tc.db+"\n", tc.db+"\nsecond\n", 1),
				"line in host":         strings.Replace(details, "localhost", "localhost\nsecond", 1),
				"extra fields in host": strings.Replace(details, "localhost", "localhost\nAccount: alice\n"+tc.evidence, 1),
			} {
				queries = 0
				if got := VerifyFinding(tc.check, "", other); got.Checked || got.Resolved || queries != 0 {
					t.Errorf("%s = %+v after %d queries, want unchecked without a query", label, got, queries)
				}
			}
		})
	}
}

// Blog administrator and sign-up findings belong to every matching
// network, even though the report names the host that supplied the row.
func TestCMSLimitedRecheckOfSharedNetworks(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	creds := wpDBCreds{dbName: "real", dbHost: n.host, multisite: true, queryCtx: n.ctx}
	if got := checkWPBlogAdmins("alice", creds, "real_"); len(got) != 0 {
		t.Fatalf("initial network scan reported %d findings", len(got))
	}
	n.admins = append(n.admins, blogBackdated)
	n.signup = []string{"open"}
	findings := checkWPBlogAdmins("alice", creds, "real_")
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want the new administrator and the open network", len(findings))
	}
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/wp-config.php": "<?php " + realLogin + "define('MULTISITE', true);",
	})
	withMockOS(t, realOS{})
	withAccountHomeRoots(t, base)
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if query == wpSignupQuery("real_") {
			return []string{"closed"}, nil
		}
		return nil, nil
	})
	old := cmsWalkTime
	t.Cleanup(func() { cmsWalkTime = old })
	for _, finding := range findings {
		cmsWalkTime = 0
		if got := VerifyFinding(finding.Check, finding.Message, finding.Details); got.Checked || got.Resolved {
			t.Errorf("limited search cleared %q: %+v", finding.Message, got)
		}
		cmsWalkTime = old
		moved := strings.Replace(finding.Details, "Database host: localhost", "Database host: old.example.test", 1)
		if got := VerifyFinding(finding.Check, finding.Message, moved); !got.Checked || !got.Resolved {
			t.Errorf("complete search after moving %q: %+v", finding.Message, got)
		}
	}
}

func TestCMSLimitedDiscoveryCannotReplaceBaseline(t *testing.T) {
	st := newCrontabTestStore(t)
	ctx, _ := WithCoverageGaps(t.Context())
	check := namedCheck{"db_content", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		markSiteSkipped(ctx, "db_content", skippedDir{"/home/alice/site/", "/home/alice/site"})
		return []alert.Finding{{Check: "db_post_injection", Message: "partial"}}
	}}
	got, purge := runParallelWithContext(ctx, &config.Config{}, st.BeginBaseline(), []namedCheck{check}, "test", true)
	if len(got) != 0 || slices.Contains(purge, "db_post_injection") {
		t.Errorf("a partial inventory replaced the baseline: %v, %v", got, purge)
	}
}

// A direct login can answer for the schema but fail on the users table.
// Neither answer covers the nested sites that discovery skipped there.
func TestCMSLimitedCatalogKeepsSkippedDescendants(t *testing.T) {
	const root = "/home/alice/site"
	st := newCrontabTestStore(t)
	st.SetLatestFindings([]alert.Finding{
		{Check: "db_malicious_trigger", DedupKey: "child", CoverageScope: state.PrivateUnitScope("hidden", root+"/child")},
		{Check: "db_malicious_trigger", DedupKey: "read", CoverageScope: state.PrivateUnitScope("old", root)},
		{Check: "db_magic_token_user", DedupKey: "user", CoverageScope: state.UnitScope("user", root)},
	})
	got := scanLargeSite(t, st, "db_objects", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		markSiteSkipped(ctx, "db_objects", skippedDir{root, filepath.Dir(root)})
		markDiscoveredSite(ctx, "db_objects", root)
		coverage := dbObjectCoverage{tokenGaps: []string{root}}
		coverage.record("alice", "site", root, true)
		coverage.finish(ctx)
		return nil
	})
	kept := make(map[string]bool)
	for _, row := range got {
		kept[row.DedupKey] = true
	}
	if !maps.Equal(kept, map[string]bool{"child": true, "user": true}) {
		t.Errorf("kept %v, want the skipped child and the unread users table", kept)
	}
}

func TestCMSLimitedDiscoveryKeepsMissingWPWarning(t *testing.T) {
	withMockOS(t, &mockOS{})
	withMockCmd(t, &mockCmd{lookPath: func(name string) (string, error) {
		if name == "wp" {
			return "", errors.New("unavailable")
		}
		return "/usr/bin/" + name, nil
	}})
	ctx := withWPInstallCache(t.Context())
	wpInstallCacheFrom(ctx).byAccount[""] = wpDiscovery{skipped: []skippedDir{{"/home/alice/site/", "/home/alice/site"}}}
	got := CheckHealth(ctx, &config.Config{}, nil)
	if !slices.ContainsFunc(got, func(f alert.Finding) bool { return f.Message == "Optional command not found: wp" }) {
		t.Fatal("limited search treated as proof that WordPress is absent")
	}
}

func TestCMSLimitedHomeBoundsSkippedSites(t *testing.T) {
	index := &cmsInventory{groups: map[string]*cmsMarkerGroup{"configuration.php": {}}}
	budget := &cmsBudget{home: "/home/alice", until: time.Now().Add(-time.Minute)}
	for i := range 3 * cmsAccountDirLimit {
		index.walkRoot(t.Context(), fmt.Sprintf("/home/alice/site%d", i), budget)
	}
	if n := len(index.base.skipped); n != cmsAccountDirLimit+1 || index.base.skipped[n-1] != (skippedDir{"/home/alice/", "/home/alice"}) {
		t.Errorf("retained %d gaps, want bounded names followed by one account gap", n)
	}
	if n := len(index.groups["configuration.php"].candidates); n != cmsAccountDirLimit {
		t.Errorf("queued %d probes, want just the individually tracked roots", n)
	}
}

// A large set of aliases and a large set of children must not produce
// their product in memory. An overflow belongs only to the same account.
func TestCMSLimitedAliasesStayBounded(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	const site, other = "/home/alice/site", "/home/bob/blog"
	d := wpDiscovery{aliases: map[string][]string{other: {"/home/bob/www"}}}
	for i := range cmsRootDirLimit {
		d.aliases[site] = append(d.aliases[site], fmt.Sprintf("/home/alice/alias%d", i))
		d.skipped = append(d.skipped, skippedDir{fmt.Sprintf("%s/d%d", site, i), site})
	}
	d.skipped = append(d.skipped, skippedDir{other + "/shop", other})
	ctx, gaps := withCoveragePathCollector(t.Context())
	d.apply(ctx, "db_content")
	got := gaps.skippedSites("db_content")
	if len(got) > len(d.skipped)+cmsAccountDirLimit+2 || got["/home/alice/"] != "/home/alice" ||
		got["/home/bob/www/shop"] != other || got["/home/bob/"] != "" {
		t.Errorf("got %d gaps with account scopes %q and %q", len(got), got["/home/alice/"], got["/home/bob/"])
	}
	if n := len(d.verificationGaps()); n != len(got) {
		t.Errorf("got %d verification gaps for %d skipped directories", n, len(got))
	}
}

// A direct probe can find a site below the point where the walk stopped.
// The probe settles that site alone, even on a later cache hit.
func TestCMSLimitedDiscoveryDirectProbe(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"home/alice/public_html/blog/wp-config.php":      "",
		"home/alice/public_html/blog/shop/wp-config.php": "",
	})
	base = filepath.Join(base, "home")
	nestedCMSFS(t, base, "")
	setupPluginStore(t)
	withMockCmd(t, &mockCmd{
		runContext:       func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return []byte("[]"), nil },
	})
	old := cmsWalkTime
	cmsWalkTime = 0
	t.Cleanup(func() { cmsWalkTime = old })
	blog := filepath.Join(base, "alice/public_html/blog")
	for _, tc := range []struct {
		name, finding string
		check         CheckFunc
		scope         func(string) string
	}{
		{"wp_core", "wp_core_integrity", CheckWPCore, state.WPCoreScope},
		{"outdated_plugins", "outdated_plugins", CheckOutdatedPlugins, state.WebRootScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newCrontabTestStore(t)
			for i := range 2 {
				st.SetLatestFindings([]alert.Finding{
					{Check: tc.finding, DedupKey: "read", CoverageScope: tc.scope(blog)},
					{Check: tc.finding, DedupKey: "hidden", CoverageScope: tc.scope(blog + "/shop")},
				})
				got := scanLargeSite(t, st, tc.name, tc.check)
				if len(got) != 1 || got[0].DedupKey != "hidden" {
					t.Errorf("scan %d retained %v, want only the undiscovered site", i, got)
				}
			}
		})
	}
}

// A direct alias is known even if the home listing was too long. Only
// a completed verification answers for the installation under both names.
func TestCMSLimitedHomeReadsAlias(t *testing.T) {
	const home = "/home/alice"
	const alias, child = home + "/www", home + "/www/shop"
	for _, kind := range []string{"plugins", "core"} {
		t.Run(kind, func(t *testing.T) {
			db := setupPluginStore(t)
			configPath := pluginQueueRoots(t, 1)[0]
			root := filepath.Dir(configPath)
			at := time.Now().Add(-time.Hour)
			paths := map[string]string{alias: "alice", child: "alice"}
			answers := make(map[string]store.WPVerificationResult)
			for path := range paths {
				answers[path] = store.WPVerificationResult{State: "unverified"}
				if kind == "plugins" {
					if err := db.SetSitePlugins(path, store.SitePlugins{Account: "alice"}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := db.UpdateWPVerification(kind, at, "", paths, answers, true); err != nil {
				t.Fatal(err)
			}
			check, owner := CheckWPCore, "wp_core"
			if kind == "plugins" {
				check, owner = CheckOutdatedPlugins, "outdated_plugins"
			}
			var commandErr error
			withMockCmd(t, &mockCmd{
				runContext:       func(context.Context, string, ...string) ([]byte, error) { return nil, commandErr },
				runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return []byte("[]"), commandErr },
			})
			for _, commandErr = range []error{os.ErrPermission, nil} {
				ctx, gaps := withCoveragePathCollector(withWPInstallCache(t.Context()))
				wpInstallCacheFrom(ctx).byAccount[""] = wpDiscovery{
					installs: []wpInstall{{ConfigPath: configPath, Account: "alice", DocRoot: root}},
					aliases:  map[string][]string{root: {alias}},
					skipped:  []skippedDir{{home + "/", home}},
				}
				check(ctx, &config.Config{}, nil)
				if commandErr == nil && !gaps.discoveredSites(owner)[alias] {
					t.Error("verified alias stayed behind the home limit")
				}
				rows, err := db.WPVerification(kind)
				_, held := rows[alias]
				if err != nil || held != (commandErr != nil) || rows[child].Failures != 1 {
					t.Errorf("after %v: alias retained = %t, child failures = %d, read error = %v", commandErr, held, rows[child].Failures, err)
				}
				if kind == "plugins" {
					sites := db.AllSitePlugins()
					if _, present := sites[alias]; present != (commandErr != nil) || sites[child].Account != "alice" {
						t.Errorf("after %v: cached names = %v", commandErr, slices.Sorted(maps.Keys(sites)))
					}
					if commandErr == nil && !cachedPluginRefresh(db).discovered[alias] {
						t.Error("cached coverage lost the verified alias")
					}
				}
			}
		})
	}
}

// A search limit says nothing about an earlier verification failure below
// the limit. The site in the directory itself can still disappear or recover.
func TestCMSLimitedVerificationHistory(t *testing.T) {
	for _, kind := range []string{"plugins", "core"} {
		t.Run(kind, func(t *testing.T) {
			db := setupPluginStore(t)
			configPath := pluginQueueRoots(t, 1)[0]
			read := filepath.Dir(configPath)
			const removed = "/home/alice/shop"
			const hidden = removed + "/blog\xff"
			const beside = removed + "-old"
			paths := map[string]string{read: "alice", removed: "alice", hidden: "alice", beside: "alice"}
			results := make(map[string]store.WPVerificationResult)
			for path := range paths {
				results[path] = store.WPVerificationResult{State: "unverified", Reason: "wp-cli timed out"}
				if kind == "plugins" {
					if err := db.SetSitePlugins(path, store.SitePlugins{Account: "alice"}); err != nil {
						t.Fatal(err)
					}
				}
			}
			at := time.Now().Add(-time.Hour)
			for i := range 2 {
				if err := db.UpdateWPVerification(kind, at.Add(time.Duration(i)*time.Minute), "", paths, results, true); err != nil {
					t.Fatal(err)
				}
			}
			withMockCmd(t, &mockCmd{
				runContext:       func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
				runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return []byte("[]"), nil },
			})
			ctx, gaps := withCoveragePathCollector(withWPInstallCache(t.Context()))
			wpInstallCacheFrom(ctx).byAccount[""] = wpDiscovery{
				installs: []wpInstall{{ConfigPath: configPath, DocRoot: read, Account: "alice"}},
				skipped:  []skippedDir{{removed + "/", removed}, {read + "/", read}},
			}
			check := CheckWPCore
			if kind == "plugins" {
				check = CheckWPPluginVerification
			}
			findings := check(ctx, &config.Config{}, nil)
			if len(findings) != 1 || findings[0].FilePath != hidden {
				t.Errorf("persistent failures = %v, want only the skipped installation", findings)
			}
			rows, err := db.WPVerification(kind)
			if err != nil || len(rows) != 2 || rows[read].State != "verified" || rows[hidden].Failures != 2 {
				t.Errorf("verification history = %v, %v", rows, err)
			}
			if kind == "plugins" {
				sites := db.AllSitePlugins()
				if len(sites) != 2 || sites[hidden].Account != "alice" || sites[read].Account != "alice" {
					t.Errorf("plugin inventories = %v", sites)
				}
				cached, next := withCoveragePathCollector(t.Context())
				if !ensurePluginCacheFresh(cached, nil, db) {
					t.Fatal("the successful inventory did not publish its refresh")
				}
				for _, owner := range []string{"outdated_plugins", "vulnerable_plugins"} {
					want := map[string]string{removed + "/": removed, read + "/": read}
					if !maps.Equal(gaps.skippedSites(owner), want) || !maps.Equal(next.skippedSites(owner), want) {
						t.Errorf("%s skipped folders on refresh = %v, on reuse = %v", owner, gaps.skippedSites(owner), next.skippedSites(owner))
					}
				}
			}
		})
	}
}
