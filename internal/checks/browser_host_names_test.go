package checks

import (
	"context"
	"testing"
)

// undecodableHost passes the panel map's own name filter, but no browser can
// open it: the label is not valid punycode.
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
		{"2001:DB8::1", "2001:db8::1"},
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
		"shop\x7fx.example.com",
		undecodableHost,
	} {
		if got := normalizeHost(host); got != "" {
			t.Errorf("normalizeHost(%q) = %q, want it refused", host, got)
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
	for _, domain := range []string{undecodableHost, "*." + undecodableHost, "shop\uff0fx.example.org"} {
		creds, incomplete := panelMapCreds(t, alicePanelRow+
			domain+": bob==root==addon==bob.example==/home/bob/public_html\n"+
			"shop.alice.example: bob==root==main==bob.example==/home/bob/public_html\n")
		if !incomplete {
			t.Errorf("%q: the scan was not marked incomplete", domain)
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
