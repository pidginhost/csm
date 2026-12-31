package checks

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

// The panel map accepts this label, but it is not valid Punycode.
const undecodableHost = "xn--0.example.org"

func TestNormalizeHost_AcceptsNamesBrowsersOpen(t *testing.T) {
	for _, tc := range []struct{ host, want string }{
		{"my_shop.example.com", "my_shop.example.com"},
		{"MY_Shop.Example.com.", "my_shop.example.com"},
		{"ab--cd.example.com", "ab--cd.example.com"},
		{"-lead.example.com", "-lead.example.com"},
		{"trail-.example.com", "trail-.example.com"},
		{"b\u00fccher_x.example.com", "xn--bcher_x-n2a.example.com"},
		{"\uff4dy_shop.example.com", "my_shop.example.com"},
		{"my_shop.example.com\u3002", "my_shop.example.com"},
		{"\u0130_shop.example", "xn--i_shop-pyd.example"},
		{"i\u0307_shop.example", "xn--i_shop-pyd.example"},
		{"2001:DB8::1", "2001:db8::1"},
		{"::ffff:192.0.2.1", "::ffff:192.0.2.1"},
	} {
		if got := normalizeHost(tc.host); got != tc.want {
			t.Errorf("normalizeHost(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestNormalizeHost_RefusesForbiddenCharactersAfterMapping(t *testing.T) {
	for _, host := range []string{
		"shop\uff0fx.example.com", // slash
		"shop\uff03x.example.com", // number sign
		"shop\uff20x.example.com", // at sign
		"shop\uff1ax.example.com", // colon
		"shop\uff05x.example.com", // percent sign
		"shop\u3000x.example.com", // space
		"shop x.example.com",
		"\u3000shop.example.com",
		"shop.example.com\u3000",
		"shop\x7fx.example.com",
		"2001:db8::1%zone",
		undecodableHost,
	} {
		if got := normalizeHost(host); got != "" {
			t.Errorf("normalizeHost(%q) = %q, want it refused", host, got)
		}
	}
}

func TestBrowserHostDistinctNames(t *testing.T) {
	for _, tc := range []struct{ site, target string }{
		{"i_shop.example", "\u0130_shop.example"},
		{"my_shop.example", "my_shop.example.."},
		{"my_shop.example", "my_shop.example\u3002."},
		{"192.0.2.1", "[::ffff:192.0.2.1]"},
	} {
		address := "https://" + tc.target + "/"
		if got := siteurlHostFinding(t, address, servedByPanel, tc.site); got == nil {
			t.Errorf("%s claimed %s", tc.site, address)
		}
		markup := "<a style=\"position:absolute;left:-9999px\" href=\"" + address + "\">x</a>"
		if got := hiddenOffsiteLinks(markup, tc.site); len(got.hosts) != 1 {
			t.Errorf("link from %s to %s treated as local", tc.site, address)
		}
	}
}

func TestBrowserHostScriptAuthority(t *testing.T) {
	for rest, want := range map[string]string{
		"\u0130_shop.example\u3002:443/a.js": "xn--i_shop-pyd.example:443/a.js",
		"my_shop.example../a.js":             "my_shop.example../a.js",
		"my_shop%2Eexample./a%2Fb.js":        "my_shop.example/a%2Fb.js",
		"my_shop%2Fexample/a.js":             "my_shop%2Fexample/a.js",
	} {
		if got := normalizeScriptAuthority(rest); got != want {
			t.Errorf("normalized %q to %q, want %q", rest, got, want)
		}
	}
}

func TestCheckWPHiddenLinks_ReportsUnusualTargetName(t *testing.T) {
	for _, target := range []string{"casino_x.example.com", "ab--cd.example.com", "casino-.example.com"} {
		posts := []string{hiddenLinkPostBatchRow("9",
			`<div style="position:absolute;left:-9999px"><a href="https://`+target+`/">x</a></div>`)}
		if got := hiddenLinkFindings(t, siteRows(), posts); len(got) != 1 {
			t.Errorf("hidden link to %q produced %d findings, want 1", target, len(got))
		}
	}
}

func TestCheckWPHiddenLinks_ScansSiteWithUnusualName(t *testing.T) {
	const address = "https://my_shop.example.org"
	site := []string{"site\tsiteurl\t" + address + "\t\t27\tsite"}
	container := func(host string) []string {
		return []string{hiddenLinkPostBatchRow("9",
			`<div style="position:absolute;left:-9999px"><a href="https://`+host+`/">x</a></div>`)}
	}
	if got := hiddenLinkFindings(t, site, container("casino.example.com")); len(got) != 1 {
		t.Errorf("foreign link on %s produced %d findings, want 1", address, len(got))
	}
	if got := hiddenLinkFindings(t, site, container("my_shop.example.org")); len(got) != 0 {
		t.Errorf("link back to the site itself was reported: %+v", got)
	}
}

func TestForeignSiteURL_UnusualNamesFollowOwnership(t *testing.T) {
	const owned = "my_shop.example.org"
	if got := siteurlHostFinding(t, "https://MY_shop.example.org/", servedByPanel, owned); got != nil {
		t.Errorf("own address was reported: %s", got.Message)
	}
	if got := siteurlHostFinding(t, "https://evil_x.example.com/", servedByPanel, owned); got == nil {
		t.Error("a foreign address with an underscore was not reported")
	}
}

// panelMapCreds takes a domain map through install discovery, as a scan does.
func panelMapCreds(t *testing.T, domainMap string) (wpDBCreds, bool) {
	t.Helper()
	old := osFS
	osFS = &servedRootsFS{
		mockOSGlobRoots: mockOSGlobRoots{files: []string{"/home/alice/public_html/wp-config.php"}},
		domainMap:       domainMap,
	}
	t.Cleanup(func() { osFS = old })
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	_, served, domains := wpConfigPathsWithDomains(ctx)
	return wpDBCreds{
		dbName:        "wp",
		docrootServed: served["/home/alice/public_html/wp-config.php"],
		panelDomains:  newPanelDomainOwnership(domains),
	}, incomplete.contains("db_content")
}

const alicePanelRow = "alice.example: alice==root==main==alice.example==/home/alice/public_html\n"

func TestForeignSiteURL_PanelKeepsIDNADistinctions(t *testing.T) {
	for _, prefix := range []string{"", "*."} {
		creds, incomplete := panelMapCreds(t, alicePanelRow+
			prefix+"i_shop.alice.example: alice==root==addon==alice.example==/home/alice/public_html\n"+
			prefix+"\u0130_shop.alice.example: bob==root==addon==bob.example==/home/bob/public_html\n")
		if incomplete {
			t.Errorf("distinct panel names with prefix %q conflicted", prefix)
		}
		for _, label := range []string{"\u0130_shop", "xn--i_shop-pyd"} {
			address := "https://www." + label + ".alice.example/"
			if got := foreignSiteURLFinding("alice", creds, "wp_", "siteurl", address); got == nil {
				t.Errorf("Alice claimed Bob's %s with prefix %q", address, prefix)
			}
		}
	}
}

func TestForeignSiteURL_OnlyExplicitWildcardsDelegate(t *testing.T) {
	for _, literal := range []string{"\uff0a.alice.example", "*\u3002alice.example", "\u00ad*.alice.example"} {
		creds, incomplete := panelMapCreds(t, alicePanelRow+
			literal+": bob==root==addon==bob.example==/home/bob/public_html\n")
		if incomplete || !panelHostOwnedByAccount(creds.panelDomains, "alice", "www.alice.example") {
			t.Errorf("%q displaced the parent owner", literal)
		}
		if panelHostOwnedByAccount(creds.panelDomains, "bob", "www.alice.example") {
			t.Errorf("%q became a wildcard", literal)
		}
		if !panelHostOwnedByAccount(creds.panelDomains, "bob", "*.alice.example") {
			t.Errorf("lost literal name %q", literal)
		}
	}
}

func TestForeignSiteURL_WildcardAndLiteralStarCanCoexist(t *testing.T) {
	creds, incomplete := panelMapCreds(t, alicePanelRow+
		"\uff0a.alice.example: bob==root==addon==bob.example==/home/bob/public_html\n"+
		"*.alice.example: carol==root==sub==carol.example==/home/carol/public_html\n")
	if incomplete || !panelHostOwnedByAccount(creds.panelDomains, "bob", "*.alice.example") ||
		!panelHostOwnedByAccount(creds.panelDomains, "carol", "www.alice.example") {
		t.Fatal("literal star and wildcard did not keep separate owners")
	}
}

func TestForeignSiteURL_EquivalentNamesCannotHaveTwoOwners(t *testing.T) {
	for _, prefix := range []string{"", "*."} {
		creds, incomplete := panelMapCreds(t, alicePanelRow+
			prefix+"\u0130_shop.example: alice==root==addon==alice.example==/home/alice/public_html\n"+
			prefix+"xn--i_shop-pyd.example: bob==root==addon==bob.example==/home/bob/public_html\n")
		if !incomplete || creds.panelDomains != nil {
			t.Errorf("conflicting panel names with prefix %q allowed an ownership decision", prefix)
		}
	}
}

func TestForeignSiteURL_UnjudgedAccountRetainsCoverageGap(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice"),
		"/home/bob/public_html/wp-config.php":   databaseCoverageConfig("bob"),
		userdataDomainsPath: alicePanelRow +
			"*.shop.alice.example: bob==root==main==bob.example==/home/bob/public_html\n" +
			undecodableHost + ": bob==root==addon==bob.example==/home/bob/public_html\n",
	}, nil)
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, creds mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "SELECT option_name, option_value FROM wp_options WHERE option_name IN") {
			if creds.DBName == "bob" {
				return []string{"siteurl\thttps://foreign.example/"}, nil
			}
			return []string{"siteurl\thttps://www.shop.alice.example/"}, nil
		}
		return databaseCoverageHealthyRows(query), nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	ctx, coverage := withCoveragePathCollector(ctx)
	findings := CheckDatabaseContent(ctx, nil, nil)
	summary := databaseCoverageSummary(t, findings)
	if incomplete.contains("db_content") || !maps.Equal(coverage.unreadSites("db_content"), map[string]bool{"/home/bob/public_html": true}) {
		t.Errorf("unread sites = %v, want Bob's only", coverage.unreadSites("db_content"))
	}
	for _, want := range []string{
		"incomplete_domains=1 (example: /home/bob/public_html/wp-config.php)",
		"Domain name that cannot be decoded, for example: \"" + undecodableHost + "\" (account: bob)\n",
	} {
		if !strings.Contains(summary.Details, want) {
			t.Errorf("summary lacks %q: %s", want, summary.Details)
		}
	}
	if strings.Contains(summary.Details, "additional installs may be missing") {
		t.Errorf("summary claims missing installs: %s", summary.Details)
	}
	done := coverage.completedScopes("db_content")
	var reported int
	for _, f := range findings {
		if f.Check == "db_siteurl_foreign_host" {
			reported++
			if f.TenantID != "alice" {
				t.Errorf("judged account %q", f.TenantID)
			}
		}
	}
	if reported != 1 {
		t.Errorf("got %d foreign addresses, want Alice's only", reported)
	}
	if len(done) != 1 || !done[dbContentDedupKey("alice", wpDBCreds{dbName: "alice", dbHost: "localhost"}, "wp_")] {
		t.Errorf("completed scopes = %v, want only Alice's database", done)
	}
}

func TestForeignSiteURL_UnusualNameOnAnotherAccount(t *testing.T) {
	for _, domain := range []string{"my_shop.example.org", "ab--cd.example.org", "*.my_shop.example.org"} {
		creds, incomplete := panelMapCreds(t, alicePanelRow+
			domain+": bob==root==main==bob.example==/home/bob/public_html\n")
		if incomplete {
			t.Errorf("%s: the scan was marked incomplete", domain)
		}
		if got := foreignSiteURLFinding("alice", creds, "wp_", "siteurl", "https://attacker.example/"); got == nil {
			t.Errorf("%s: another account's domain stopped the check for alice", domain)
		}
	}
}

// The account holding the unreadable name may own the address in question, so
// only its own sites are left unjudged. Its other names still count as its own.
func TestForeignSiteURL_UndecodableNameStopsOnlyItsAccount(t *testing.T) {
	for _, domain := range []string{
		undecodableHost, "*." + undecodableHost, "shop\uff0fx.example.org",
		"shop.example.org\u3000", "\u3000shop.example.org", "\u3000*.alice.example", "*. alice.example",
	} {
		creds, incomplete := panelMapCreds(t, alicePanelRow+
			domain+": bob==root==addon==bob.example==/home/bob/public_html\n"+
			"shop.alice.example: bob==root==main==bob.example==/home/bob/public_html\n")
		if incomplete {
			t.Errorf("%q: the search for sites was marked incomplete", domain)
		}
		for _, address := range []string{"https://attacker.example/", "https://shop.alice.example/"} {
			if got := foreignSiteURLFinding("alice", creds, "wp_", "siteurl", address); got == nil {
				t.Errorf("%q: %s was not reported for alice", domain, address)
			}
		}
		if got := foreignSiteURLFinding("bob", creds, "wp_", "siteurl", "https://attacker.example/"); got != nil {
			t.Errorf("%q: bob was judged on a partial domain list: %s", domain, got.Message)
		}
	}
}

// Every check that searches for sites shares this result. The row of an
// undecodable name still gives its document root, so no site is missing.
func TestUndecodableDomainHidesNoSite(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	const alice, bob = "/home/alice/public_html/wp-config.php", "/home/bob/addon/wp-config.php"
	const good = "alice.example: alice==root==main==alice.example==/home/alice/public_html\n"
	for name, tc := range map[string]struct {
		row        string
		incomplete bool
	}{
		"undecodable name":    {undecodableHost + ": bob==root==addon==bob.example==/home/bob/addon\n", false},
		"undecodable pattern": {"*." + undecodableHost + ": bob==root==addon==bob.example==/home/bob/addon\n", false},
		"unreadable account":  {undecodableHost + ": b/../b==root==addon==bob.example==/home/bob/addon\n", true},
		"no account":          {undecodableHost + ": ==root==addon==bob.example==/home/bob/addon\n", true},
		"foreign root":        {undecodableHost + ": bob==root==addon==bob.example==/home/alice/addon\n", true},
		"no document root":    {undecodableHost + ": bob==root==addon\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			withDatabaseCoverageInstalls(t, map[string]string{
				alice: "", bob: "", userdataDomainsPath: good + tc.row,
			}, nil)
			for _, scope := range []string{"", "alice"} {
				d := discoverWPInstalls(t.Context(), scope)
				if d.incomplete != tc.incomplete || len(d.unread) != 0 {
					t.Errorf("scope %q: incomplete = %v, unread = %v, want %v and none", scope, d.incomplete, d.unread, tc.incomplete)
				}
			}
			var roots []string
			for _, in := range discoverWPInstalls(t.Context(), "").installs {
				roots = append(roots, in.ConfigPath)
			}
			if slices.Sort(roots); !slices.Equal(roots, []string{alice, bob}) {
				t.Errorf("found %v", roots)
			}
		})
	}
}

// Both owners once had a foreign site address and shared an administrator
// password, and both sites are clean now. Bob's address may be the name that
// cannot be decoded, so that finding stays. Nothing else does: the password
// check depends on the shared search for sites, not on any name.
func TestUndecodableDomainKeepsOnlyItsOwnersFindings(t *testing.T) {
	const alice, bob = "/home/alice/public_html/wp-config.php", "/home/bob/public_html/wp-config.php"
	const bobRow = "bob.example: bob==root==main==bob.example==/home/bob/public_html\n"
	siteurl := map[string]string{"alice": "https://foreign.example/", "bob": "https://foreign.example/"}
	password := map[string]string{"alice": "same", "bob": "same"}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, creds mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "SELECT option_name, option_value FROM wp_options WHERE option_name IN") {
			return []string{"siteurl\t" + siteurl[creds.DBName]}, nil
		}
		if strings.HasPrefix(query, "SELECT DISTINCT u.user_pass FROM") {
			return []string{password[creds.DBName]}, nil
		}
		return databaseCoverageHealthyRows(query), nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	sites, runs := unreadSiteRuns.runs, incompleteRuns.runs
	unreadSiteRuns.runs, incompleteRuns.runs = nil, nil
	t.Cleanup(func() { unreadSiteRuns.runs, incompleteRuns.runs = sites, runs })
	st := newCrontabTestStore(t)
	checks := []namedCheck{{"db_content", CheckDatabaseContent}, {"credential_reuse", CheckCredentialReuse}}
	scan := func(rows string) []string {
		t.Helper()
		withDatabaseCoverageInstalls(t, map[string]string{
			alice: databaseCoverageConfig("alice"), bob: databaseCoverageConfig("bob"), userdataDomainsPath: rows,
		}, nil)
		ctx, gaps := WithCoverageGaps(t.Context())
		found, purge := runParallelWithContext(ctx, &config.Config{}, st, checks, "deep", false)
		StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
		var held []string
		for _, f := range st.LatestFindings() {
			if f.Check == "db_siteurl_foreign_host" || f.Check == "credential_reuse" {
				held = append(held, strings.TrimSpace(f.Check+" "+f.TenantID))
			}
		}
		slices.Sort(held)
		return held
	}

	want := []string{"credential_reuse", "db_siteurl_foreign_host alice", "db_siteurl_foreign_host bob"}
	if held := scan(alicePanelRow + bobRow); !slices.Equal(held, want) {
		t.Fatalf("first scan reported %q, want %q", held, want)
	}
	siteurl["alice"], siteurl["bob"] = "https://alice.example/", "https://"+undecodableHost+"/"
	password["bob"] = "other"
	broken := alicePanelRow + bobRow + undecodableHost + ": bob==root==addon==bob.example==/home/bob/public_html\n"
	for run := range stuckCheckRuns {
		if held := scan(broken); !slices.Equal(held, []string{"db_siteurl_foreign_host bob"}) {
			t.Errorf("scan %d kept %q, want only Bob's site address", run+1, held)
		}
	}
	if got := ChecksStayingIncomplete(); len(got) != 0 {
		t.Errorf("whole checks reported incomplete: %v", got)
	}
	if got := SitesStayingUnread(); len(got) != 1 || !slices.Equal(got["/home/bob/public_html"], []string{"db_content"}) {
		t.Errorf("sites reported unread: %v, want Bob's", got)
	}
	siteurl["bob"] = "https://bob.example/"
	if held := scan(alicePanelRow + bobRow); len(held) != 0 {
		t.Errorf("findings stayed after the name was removed: %v", held)
	}
}
