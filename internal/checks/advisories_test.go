package checks

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

func TestComparePackageVersions(t *testing.T) {
	ordered := [][]string{
		{"1.0.0-dev", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta1", "1.0.0-beta.2", "1.0.0-RC1", "1.0.0", "1.0.0-p1", "1.0.0-p2", "1.0.0-p10", "1.0.1"},
		{"9.0.0RC1", "9.0.0", "9.0.10RC1", "9.0.10"},
		{"4.0.0-canary.0", "4.0.0"},
		{"2.4.5-p13", "2.4.6-alpha1", "2.4.6-p8", "2.4.6-p9", "2.4.7-beta1"},
	}
	for _, versions := range ordered {
		for i, a := range versions {
			for j, b := range versions {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				if got, ok := comparePackageVersions(a, b); !ok || got != want {
					t.Errorf("comparePackageVersions(%q, %q) = %d, %v, want %d", a, b, got, ok, want)
				}
			}
		}
	}
	for _, same := range [][2]string{{"v1.2", "1.2.0"}, {"1.2.3+build5", "1.2.3"}, {"1.2.3-stable", "1.2.3"}, {"1.0.0-beta1", "1.0.0-beta.1"}, {"1.0.0-pl1", "1.0.0-p1"}} {
		if got, ok := comparePackageVersions(same[0], same[1]); !ok || got != 0 {
			t.Errorf("%q and %q compare %d, %v", same[0], same[1], got, ok)
		}
	}
	// A branch or a link has no place in the order, so it can match nothing.
	for _, v := range []string{"", "dev-master", "1.0.x-dev", "2.x-dev", "file:../lib", "git+ssh://git@example.test/a.git#1.0.0", "https://example.test/a-1.0.0.tgz", "latest"} {
		if _, ok := comparePackageVersions(v, "1.0.0"); ok {
			t.Errorf("%q was given a place in the version order", v)
		}
	}
}

func TestAdvisoryAffects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		r       advisory.Range
		want    bool
	}{
		{"below fix", "1.2.3", advisory.Range{To: "1.2.4"}, true},
		{"at fix", "1.2.4", advisory.Range{To: "1.2.4"}, false},
		{"last affected", "1.2.4", advisory.Range{To: "1.2.4", ToInclusive: true}, true},
		{"above last affected", "1.2.5", advisory.Range{To: "1.2.4", ToInclusive: true}, false},
		{"at start", "1.0", advisory.Range{From: "1.0", To: "2.0"}, true},
		{"at excluded start", "1.0", advisory.Range{From: "1.0", FromExclusive: true, To: "2.0"}, false},
		{"before start", "0.9", advisory.Range{From: "1.0", To: "2.0"}, false},
		{"no fix known", "99.0", advisory.Range{}, true},
		{"unreadable version, no bounds", "dev-master", advisory.Range{}, false},
		{"unreadable bound", "1.0", advisory.Range{To: "dev-master"}, false},
	} {
		if got := advisoryAffects(tc.version, []advisory.Range{tc.r}, comparePackageVersions); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// advisoryState installs records as the downloaded feed of a new state
// directory, and operator as the operator's own file.
func advisoryState(t *testing.T, operator string, records ...advisory.Record) *config.Config {
	t.Helper()
	cfg := &config.Config{StatePath: t.TempDir()}
	if err := os.MkdirAll(filepath.Dir(advisory.Path(cfg.StatePath)), 0700); err != nil {
		t.Fatal(err)
	}
	if len(records) > 0 {
		var b bytes.Buffer
		if err := advisory.WriteInstalled(&b, advisory.Feed{Generated: time.Now(), Sources: []advisory.Source{{Name: "a", License: "b"}}, Records: records}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(advisory.Path(cfg.StatePath), b.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if operator != "" {
		if err := os.WriteFile(filepath.Join(cfg.StatePath, supplyChainAdvisoryRelPath), []byte(operator), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

const composerLockPath = "/home/alice/public_html/composer.lock"

// withComposerLock gives the host one account with the given lockfile; the
// state directory stays real.
func withComposerLock(t *testing.T, content string) {
	t.Helper()
	lock := filepath.Join(t.TempDir(), "composer.lock")
	if err := os.WriteFile(lock, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	real := func(name string) string {
		if name == composerLockPath {
			return lock
		}
		return name
	}
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/public_html/composer.lock" {
				return []string{composerLockPath}, nil
			}
			return nil, nil
		},
		readFile: func(name string) ([]byte, error) { return os.ReadFile(real(name)) },
		open:     func(name string) (*os.File, error) { return os.Open(real(name)) },
		stat:     func(name string) (os.FileInfo, error) { return os.Stat(real(name)) },
		lstat:    func(name string) (os.FileInfo, error) { return os.Lstat(real(name)) },
	})
}

func composerRecord(pkg, cve, severity, fixed string) advisory.Record {
	return advisory.Record{Ecosystem: advisory.Composer, Package: pkg, ID: "GHSA-" + cve, CVE: cve, Severity: severity,
		Title: "Problem in " + pkg, Ranges: []advisory.Range{{To: fixed}}}
}

func TestSupplyChainGroupsFeedMatchesPerLockfile(t *testing.T) {
	withComposerLock(t, `{"packages":[{"name":"a/one","version":"1.0.0"},{"name":"a/two","version":"v2.0.0"},{"name":"a/safe","version":"9.0.0"}]}`)
	cfg := advisoryState(t, "",
		composerRecord("a/one", "CVE-2026-0001", "critical", "1.0.1"),
		composerRecord("a/one", "CVE-2026-0002", "low", "1.5.0"),
		composerRecord("a/two", "CVE-2026-0003", "medium", "2.0.1"),
		composerRecord("a/safe", "CVE-2026-0004", "critical", "8.0.0"))
	got := CheckSupplyChain(context.Background(), cfg, nil)
	if len(got) != 1 {
		t.Fatalf("findings = %+v, want one for the lockfile", got)
	}
	f := got[0]
	if f.Check != "dependency_advisories" || f.FilePath != composerLockPath {
		t.Errorf("finding = %+v", f)
	}
	// A lockfile lists what may be installed; it does not prove the code runs.
	if f.Severity != alert.High {
		t.Errorf("severity = %v, want High for a critical advisory", f.Severity)
	}
	for _, want := range []string{"2 vulnerable composer packages", "alice"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("message %q lacks %q", f.Message, want)
		}
	}
	for _, want := range []string{"a/one 1.0.0", "CVE-2026-0001", "CVE-2026-0002", "a/two v2.0.0", "CVE-2026-0003", "1.5.0", composerLockPath} {
		if !strings.Contains(f.Details, want) {
			t.Errorf("details lack %q:\n%s", want, f.Details)
		}
	}
	if strings.Contains(f.Details, "a/safe") {
		t.Error("a fixed package was reported")
	}
}

func TestSupplyChainMergesOperatorFile(t *testing.T) {
	withComposerLock(t, `{"packages":[{"name":"a/one","version":"1.0.0"}]}`)
	operator := `{"advisories":[{"ecosystem":"composer","package":"a/one","id":"CVE-2026-0001","severity":"critical","ranges":[{"introduced":"0","fixed":"1.0.1"}]}]}`
	cfg := advisoryState(t, operator,
		composerRecord("a/one", "CVE-2026-0001", "critical", "1.0.1"),
		composerRecord("a/one", "CVE-2026-0002", "low", "1.5.0"))
	byCheck := map[string]alert.Finding{}
	for _, f := range CheckSupplyChain(context.Background(), cfg, nil) {
		byCheck[f.Check] = f
	}
	if f := byCheck["supply_chain_vuln"]; f.Severity != alert.Critical || !strings.Contains(f.Message, "CVE-2026-0001") {
		t.Errorf("operator finding = %+v", f)
	}
	if f := byCheck["dependency_advisories"]; !strings.Contains(f.Details, "CVE-2026-0002") || strings.Contains(f.Details, "CVE-2026-0001") {
		t.Errorf("feed finding repeats or loses an advisory: %+v", f)
	}

	off := false
	cfg.Advisories.Enabled = &off
	got := CheckSupplyChain(context.Background(), cfg, nil)
	if len(got) != 1 || got[0].Check != "supply_chain_vuln" {
		t.Errorf("with the feed off: %+v", got)
	}
}

func TestDamagedFeedMarksChecksIncomplete(t *testing.T) {
	withComposerLock(t, `{"packages":[{"name":"a/one","version":"1.0.0"}]}`)
	cfg := advisoryState(t, "")
	if err := os.WriteFile(advisory.Path(cfg.StatePath), []byte("junk"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, c := withIncompleteCheckCollector(context.Background())
	if got := CheckSupplyChain(ctx, cfg, nil); len(got) != 0 {
		t.Errorf("findings = %+v", got)
	}
	if !c.contains("supply_chain") {
		t.Error("supply_chain counted as complete without its data")
	}
}

func pluginRecord(slug, cve, severity, fixed string) advisory.Record {
	return advisory.Record{Ecosystem: advisory.WordPressPlugin, Package: slug, ID: "id-" + cve, CVE: cve, Severity: severity,
		Title: "Problem in " + slug, URL: "https://example.test/" + cve, Ranges: []advisory.Range{{To: fixed}}}
}

func feedPluginFindings(t *testing.T, cfg *config.Config, plugins ...store.SitePluginEntry) map[string][]alert.Finding {
	t.Helper()
	db := setupPluginStore(t)
	if err := db.SetSitePlugins("/home/alice/public_html", store.SitePlugins{Account: "alice", Domain: "alice.example", Plugins: plugins}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetPluginRefreshTime(time.Now()); err != nil {
		t.Fatal(err)
	}
	cfg.Thresholds.PluginCheckIntervalMin = 1440
	out := map[string][]alert.Finding{}
	for _, f := range CheckVulnerablePlugins(context.Background(), cfg, nil) {
		out[f.Check] = append(out[f.Check], f)
	}
	return out
}

func TestVulnerablePluginsUsesFeed(t *testing.T) {
	cfg := advisoryState(t, "",
		pluginRecord("shop", "CVE-2026-0001", "critical", "2.0.0"),
		pluginRecord("shop", "CVE-2026-0002", "medium", "3.0.0"),
		pluginRecord("gallery", "CVE-2026-0003", "critical", "2.0.0"),
		pluginRecord("forms", "CVE-2026-0004", "medium", "2.0.0"),
		pluginRecord("fixed", "CVE-2026-0005", "critical", "1.0.0"),
		advisory.Record{Ecosystem: advisory.WordPressPlugin, Package: "closed", ID: "x", Severity: "high", Ranges: []advisory.Range{{}}})
	got := feedPluginFindings(t, cfg,
		store.SitePluginEntry{Slug: "Shop", InstalledVersion: "1.5.0", Status: "active"},
		store.SitePluginEntry{Slug: "gallery", InstalledVersion: "1.0.0", Status: "inactive"},
		store.SitePluginEntry{Slug: "forms", InstalledVersion: "1.0.0", Status: "active"},
		store.SitePluginEntry{Slug: "fixed", InstalledVersion: "1.0.0", Status: "active"},
		store.SitePluginEntry{Slug: "closed", InstalledVersion: "9.0.0", Status: "active"})

	// Critical and loaded by WordPress: its own finding, which is emailed.
	urgent := got["vulnerable_plugins"]
	if len(urgent) != 1 || urgent[0].Severity != alert.Critical || urgent[0].Domain != "alice.example" || urgent[0].TenantID != "alice" {
		t.Fatalf("vulnerable_plugins = %+v", urgent)
	}
	for _, want := range []string{"CVE-2026-0001", "CVE-2026-0002", "update to 3.0.0"} {
		if !strings.Contains(urgent[0].Details, want) {
			t.Errorf("details lack %q:\n%s", want, urgent[0].Details)
		}
	}
	// Everything else: one finding for the site.
	rest := got["plugin_advisories"]
	if len(rest) != 1 || rest[0].Severity != alert.High || !strings.Contains(rest[0].Message, "3 plugins") {
		t.Fatalf("plugin_advisories = %+v", rest)
	}
	for _, want := range []string{"gallery 1.0.0 (inactive)", "forms 1.0.0", "closed 9.0.0", "no fixed version"} {
		if !strings.Contains(rest[0].Details, want) {
			t.Errorf("details lack %q:\n%s", want, rest[0].Details)
		}
	}
	for _, name := range []string{"Shop 1.5.0", "fixed 1.0.0"} {
		if strings.Contains(rest[0].Details, name) {
			t.Errorf("details name %s:\n%s", name, rest[0].Details)
		}
	}
}

// The list built into CSM knows which CVEs are exploited and which ones CSM
// filters, so its entry replaces the feed's.
func TestBuiltInPluginEntryReplacesFeedEntry(t *testing.T) {
	cfg := advisoryState(t, "", pluginRecord("ultimate-member", "CVE-2023-3460", "critical", "2.6.7"))
	got := feedPluginFindings(t, cfg, store.SitePluginEntry{Slug: "ultimate-member", InstalledVersion: "2.4.1", Status: "active"})
	if len(got["vulnerable_plugins"]) != 1 || len(got["plugin_advisories"]) != 0 {
		t.Fatalf("findings = %+v", got)
	}
	if !strings.Contains(got["vulnerable_plugins"][0].Details, "CISA-KEV") {
		t.Errorf("the built-in entry was lost: %+v", got["vulnerable_plugins"][0])
	}
}

func TestPluginAllowlistAndOperatorFileApplyToFeed(t *testing.T) {
	operator := `{"advisories":[{"ecosystem":"wordpress-plugin","package":"inhouse","id":"OWN-1","severity":"critical","ranges":[{"introduced":"0","fixed":"2.0"}]}]}`
	cfg := advisoryState(t, operator, pluginRecord("shop", "CVE-2026-0001", "critical", "2.0.0"))
	cfg.Detection.VulnerablePluginAllow = []string{"shop@1.0"}
	got := feedPluginFindings(t, cfg,
		store.SitePluginEntry{Slug: "shop", InstalledVersion: "1.0", Status: "active"},
		store.SitePluginEntry{Slug: "inhouse", InstalledVersion: "1.0", Status: "active"})
	if len(got["plugin_advisories"]) != 0 || len(got["vulnerable_plugins"]) != 1 || !strings.Contains(got["vulnerable_plugins"][0].Details, "OWN-1") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestPluginAdvisoryPrecedencePerVersion(t *testing.T) {
	const own = `{"advisories":[{"ecosystem":"wordpress-plugin","package":"shop","id":"CVE-1","summary":"local","severity":"medium","ranges":[{"fixed":"2"}]}]}`
	cfg := advisoryState(t, own, pluginRecord("shop", "CVE-1", "critical", "3"),
		pluginRecord("ultimate-member", "CVE-2023-3460", "critical", "3"))
	got := feedPluginFindings(t, cfg,
		store.SitePluginEntry{Slug: "shop", InstalledVersion: "1", Status: "active"},
		store.SitePluginEntry{Slug: "ultimate-member", InstalledVersion: "2.9", Status: "active"})
	if group := got["plugin_advisories"]; len(group) != 1 || !strings.Contains(group[0].Details, "local") || strings.Contains(group[0].Details, "Problem in shop") {
		t.Errorf("missing operator override: %+v", got)
	}
	if urgent := got["vulnerable_plugins"]; len(urgent) != 1 || !strings.Contains(urgent[0].Message, "ultimate-member") {
		t.Errorf("built-in suppressed another range: %+v", urgent)
	}
}

func TestCriticalPluginInclusiveRemedy(t *testing.T) {
	a := pluginRecord("shop", "CVE-1", "critical", "2")
	b := pluginRecord("shop", "CVE-2", "critical", "3")
	b.Ranges[0].ToInclusive = true
	cfg := advisoryState(t, "", a, b)
	got := feedPluginFindings(t, cfg, store.SitePluginEntry{Slug: "shop", InstalledVersion: "1", Status: "active"})["vulnerable_plugins"]
	if len(got) != 1 || !strings.Contains(got[0].Details, "Remediate: update to a version above 3") {
		t.Errorf("remedy leaves a vulnerable version: %+v", got)
	}
}

func TestAdvisoryVersionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		eco, version, fix string
		affected          bool
	}{
		{"composer", "99999999999999999999.0", "2", false},
		{"composer", "1.2.3-beta1-dev", "1.2.3-beta1", true},
		{"composer", "1.2.3-rc1\nforged", "2", false},
		{"npm", "2.0.0-beta", "2.0.0-beta.0", true},
		{"npm", "2.0.0-beta.11", "2.0.0-beta.2", false},
		{"npm", "2.0.0-rc.1", "2.0.0-rc.1.0", true},
		{"npm", "2.0.0-0", "2.0.0-alpha", true},
		{"npm", "2.0.0-p1", "2.0.0", true},
		{"npm", "2.0.0-beta.1+build", "2.0.0-beta.1", false},
		{"npm", "2.0.0-rc.1+build\nforged", "3", false},
	} {
		p := supplyChainPkg{tc.eco, "test", tc.version}
		r := advisory.Record{Ecosystem: tc.eco, Package: p.Name, ID: "CVE-1", Ranges: []advisory.Range{{To: tc.fix}}}
		got := lockfileHits([]supplyChainPkg{p}, advisoryIndex{advisoryKey(tc.eco, p.Name): {r}}, nil)
		if (got.total > 0) != tc.affected {
			t.Errorf("%+v: %d hits", tc, got.total)
		}
	}
}

func TestFeedSnapshotSurvivesReplacement(t *testing.T) {
	cfg := advisoryState(t, "", composerRecord("vendor/pkg", "old", "high", "2"))
	f := openAdvisoryFeed(t.Context(), "supply_chain", cfg)
	newer := advisoryState(t, "", composerRecord("vendor/pkg", "new", "high", "3"))
	if err := os.Rename(advisory.Path(newer.StatePath), advisory.Path(cfg.StatePath)); err != nil {
		t.Fatal(err)
	}
	key := advisoryKey("composer", "vendor/pkg")
	for _, want := range []string{"old", "new"} {
		if want == "new" {
			f = openAdvisoryFeed(t.Context(), "supply_chain", cfg)
		}
		records := readAdvisoryFeed(t.Context(), "supply_chain", f, map[string]bool{key: true})[key]
		if len(records) != 1 || records[0].CVE != want {
			t.Fatalf("want %s, got %+v", want, records)
		}
	}
}

func TestPluginFeedPrerelease(t *testing.T) {
	cfg := advisoryState(t, "", pluginRecord("shop", "CVE-1", "critical", "2.0"))
	got := feedPluginFindings(t, cfg, store.SitePluginEntry{Slug: "shop", InstalledVersion: "2.0-RC1", Status: "active"})
	if len(got["vulnerable_plugins"]) != 1 {
		t.Errorf("release candidate missed: %+v", got)
	}
}

func TestAdvisoryPackageAliasesAndLinks(t *testing.T) {
	for _, lock := range []string{
		`{"packages":{"node_modules/alias":{"name":"@scope/real","version":"1.0.0"},"node_modules/link":{"link":true,"version":"2.0.0"}}}`,
		`{"dependencies":{"alias":{"version":"npm:@scope/real@1.0.0"}}}`,
	} {
		got := parsePackageLock([]byte(lock))
		if len(got) != 1 || got[0].Name != "@scope/real" || got[0].Version != "1.0.0" {
			t.Errorf("resolved packages: %+v", got)
		}
	}
}

func TestOperatorAndFeedUseSameNPMOrder(t *testing.T) {
	p := supplyChainPkg{"npm", "pkg", "2.0.0-beta"}
	a := supplyChainAdvisory{Ecosystem: p.Ecosystem, Package: p.Name, ID: "CVE-1", Ranges: []supplyChainAdvisoryRange{{Fixed: "1"}, {Introduced: "2.0.0-alpha", Fixed: "2.0.0-beta.0"}}}
	r := advisory.Record{Ecosystem: p.Ecosystem, Package: p.Name, ID: a.ID, Ranges: []advisory.Range{{To: "3"}}}
	key := advisoryKey(p.Ecosystem, p.Name)
	if got := lockfileHits([]supplyChainPkg{p}, advisoryIndex{key: {r}}, map[string][]supplyChainAdvisory{key: {a}}); got.total != 0 {
		t.Errorf("repeated operator advisory: %+v", got)
	}
	if got := supplyChainFinding("alice", "package-lock.json", p, a); !strings.Contains(got.Details, "fixed in 2.0.0-beta.0") {
		t.Errorf("wrong branch: %s", got.Details)
	}
}

func TestAdvisoryLinesCountOmittedMatches(t *testing.T) {
	hits := make([]installedHit, maxAdvisoryLines+5)
	for i := range hits {
		hits[i] = installedHit{name: "pkg", version: "1", records: []advisory.Record{{ID: "CVE-1", Severity: "high"}}, bounds: []advisory.Range{{To: "2"}}}
	}
	got := hitLines(hits, 0)
	if strings.Count(got, "CVE-1") != maxAdvisoryLines/2 || !strings.HasSuffix(got, "60 more lines not shown") {
		t.Errorf("wrong truncation: %s", got)
	}
}

// A customer writes the lockfile, so it must not decide how much work or
// memory the check takes, or put a page of text into a finding.
func TestLockfileCannotMultiplyMatches(t *testing.T) {
	var lock strings.Builder
	lock.WriteString(`{"packages":[`)
	for i := range 3000 {
		fmt.Fprintf(&lock, `{"name":"a/many","version":"1.0.%d"},`, i)
	}
	for i := range 200 {
		fmt.Fprintf(&lock, `{"name":"a/p%d","version":"1.0"},`, i)
	}
	lock.WriteString(`{"name":"a/worst","version":"1.0"}]}`)
	withComposerLock(t, lock.String())
	records := []advisory.Record{composerRecord("a/many", "CVE-2026-0001", "low", "2.0"), composerRecord("a/worst", "CVE-2026-0002", "critical", "2.0")}
	for i := range 200 {
		records = append(records, composerRecord(fmt.Sprintf("a/p%d", i), "CVE-2026-0003", "medium", "2.0"))
	}
	operator := `{"advisories":[{"ecosystem":"composer","package":"a/many","id":"OWN-1","severity":"low","ranges":[{"fixed":"2.0"}]}]}`
	byCheck := map[string][]alert.Finding{}
	for _, f := range CheckSupplyChain(context.Background(), advisoryState(t, operator, records...), nil) {
		byCheck[f.Check] = append(byCheck[f.Check], f)
	}
	if n := len(byCheck["supply_chain_vuln"]); n != maxPackageVersions {
		t.Errorf("%d operator findings, want %d", n, maxPackageVersions)
	}
	var grouped, capped bool
	for _, f := range byCheck["dependency_advisories"] {
		if strings.Contains(f.Message, fmt.Sprintf("%d vulnerable composer packages", maxPackageVersions+201)) {
			grouped = f.Severity == alert.High && strings.Contains(f.Details, "a/worst 1.0")
		}
		capped = capped || strings.Contains(f.Message, "too many versions of a/many")
	}
	if !grouped || !capped || len(byCheck["dependency_advisories"]) != 2 {
		t.Errorf("grouped = %v, capped = %v: %+v", grouped, capped, byCheck["dependency_advisories"])
	}
	hits := lockfileHits(parseComposerLock([]byte(lock.String())), func() advisoryIndex {
		ix := advisoryIndex{}
		for _, r := range records {
			ix[advisoryKey(r.Ecosystem, r.Package)] = []advisory.Record{r}
		}
		return ix
	}(), nil)
	if len(hits.kept) != maxAdvisoryLines || hits.total != 3201 {
		t.Errorf("kept %d of %d matches in memory", len(hits.kept), hits.total)
	}
}

func TestLongVersionsMatchNothing(t *testing.T) {
	long := "1" + strings.Repeat(".0", 200)
	for name, order := range map[string]versionOrder{"composer": comparePackageVersions, "npm": compareNPMVersions} {
		for _, v := range []string{long, "1.0.0-" + strings.Repeat("a", 200), "1.0.0-a\x1b[2J", "1.0.0-<b>"} {
			if _, ok := order(v, v); ok {
				t.Errorf("%s: %.20q was given a place in the version order", name, v)
			}
		}
	}
}

func TestLockfileLimitCountsComparableReleases(t *testing.T) {
	for _, ecosystem := range []string{advisory.Composer, advisory.NPM} {
		var pkgs []supplyChainPkg
		for i := range maxPackageVersions {
			pkgs = append(pkgs,
				supplyChainPkg{ecosystem, "vendor/pkg", fmt.Sprintf("dev-branch-%d", i)},
				supplyChainPkg{ecosystem, "vendor/pkg", fmt.Sprintf("v2.0.0+build.%d", i)},
				supplyChainPkg{ecosystem, "Vendor/Pkg", "2.0.0"})
		}
		pkgs = append(pkgs, supplyChainPkg{ecosystem, "vendor/pkg", "1.0.0"})
		got, crowded := distinctPackages(pkgs, func(string) bool { return true })
		if crowded != "" || len(got) != 2 || got[0].Version != "v2.0.0+build.0" || got[1].Version != "1.0.0" {
			t.Errorf("%s: kept %d releases, crowded = %q", ecosystem, len(got), crowded)
		}
	}
}

func TestCrowdedLockfilePreservesPriorFindings(t *testing.T) {
	var lock strings.Builder
	lock.WriteString(`{"packages":[`)
	for i := range maxPackageVersions {
		fmt.Fprintf(&lock, `{"name":"a/pkg","version":"2.0.%d"},`, i)
	}
	lock.WriteString(`{"name":"a/pkg","version":"1.0.0"}]}`)
	withComposerLock(t, lock.String())
	ctx, coverage := withCoveragePathCollector(t.Context())
	ctx, incomplete := withIncompleteCheckCollector(ctx)
	cfg := advisoryState(t, "", composerRecord("a/pkg", "CVE-1", "critical", "2.0"))
	got := CheckSupplyChain(ctx, cfg, nil)
	if len(got) != 1 || !strings.Contains(got[0].Message, "too many versions of a/pkg") {
		t.Fatalf("expected a partial scan warning, got %+v", got)
	}
	if gaps := coverage.gapPaths("supply_chain"); !gaps[composerLockPath] || len(gaps) != 1 || incomplete.contains("supply_chain") {
		t.Errorf("only the crowded lockfile should retain previous findings, gaps = %v", gaps)
	}
}

func TestLockfileLimitsRecordsWithinEachHit(t *testing.T) {
	const pkg = "a/pkg"
	key := advisoryKey(advisory.Composer, pkg)
	var records []advisory.Record
	for i := range 3 * maxAdvisoryLines {
		records = append(records, composerRecord(pkg, fmt.Sprintf("LOW-%d", i), "low", "2"))
	}
	records = append(records, composerRecord(pkg, "LAST", "critical", "3"))
	hits := lockfileHits([]supplyChainPkg{{advisory.Composer, pkg, "1"}}, advisoryIndex{key: records}, nil)
	if hits.total != 1 || len(hits.kept) != 1 {
		t.Fatalf("kept %d of %d hits", len(hits.kept), hits.total)
	}
	h := hits.kept[0]
	if len(h.records) != maxAdvisoryLines-1 || len(h.bounds) != len(h.records) {
		t.Errorf("retained %d records and %d bounds for %d output lines", len(h.records), len(h.bounds), maxAdvisoryLines)
	}
	got := dependencyAdvisoriesFinding(lockfile{}, advisory.Composer, hits)
	if got.Severity != alert.High || !strings.Contains(got.Details, "LAST [critical] Problem in a/pkg; fixed in 3\n  - LOW-0 ") ||
		!strings.HasSuffix(got.Details, fmt.Sprintf("%d more lines not shown", 1+len(records)-maxAdvisoryLines)) {
		t.Errorf("wrong advisory order, bound or count: %s", got.Details)
	}
}

func TestLockfileTruncationUsesReportOrder(t *testing.T) {
	var pkgs []supplyChainPkg
	ix := advisoryIndex{}
	for i := maxAdvisoryLines; i >= 0; i-- {
		name := fmt.Sprintf("a/p%03d", i)
		pkgs = append(pkgs, supplyChainPkg{advisory.Composer, name, "1"})
		ix[advisoryKey(advisory.Composer, name)] = []advisory.Record{composerRecord(name, "A", "medium", "2")}
	}
	hits := lockfileHits(pkgs, ix, nil)
	if got := hitLines(hits.kept, hits.omitted); !strings.HasPrefix(got, "a/p000 1\n") || !strings.HasSuffix(got, fmt.Sprintf("%d more lines not shown", maxAdvisoryLines+2)) {
		t.Errorf("equal ratings truncated in input order: %s", got)
	}
}

func TestLockfileLowRatingOutranksUnrated(t *testing.T) {
	key := advisoryKey(advisory.Composer, "a/pkg")
	ix := advisoryIndex{}
	for range maxAdvisoryLines {
		ix[key] = append(ix[key], composerRecord("a/pkg", "UNRATED", "", "2"))
	}
	ix[key] = append(ix[key], composerRecord("a/pkg", "RATED", "low", "2"))
	hits := lockfileHits([]supplyChainPkg{{advisory.Composer, "a/pkg", "1"}}, ix, nil)
	got := dependencyAdvisoriesFinding(lockfile{}, advisory.Composer, hits)
	if !strings.HasSuffix(got.Message, "worst rating low") || !strings.Contains(got.Details, "  - RATED [low]") {
		t.Errorf("lost the only rated advisory: %s", got.Message)
	}
}
