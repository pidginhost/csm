//go:build linux

package checks

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/yara"
	"github.com/pidginhost/csm/internal/zipdir"
)

const uploadsDir = "/wp-content/uploads"

// siteGapRows are the rows that make a scan incomplete.
func (h *accountSiteHost) siteGapRows(rows []alert.Finding) []string {
	return slices.DeleteFunc(h.rows(rows), func(row string) bool { return !strings.HasPrefix(row, "account_scan: ") })
}

// A home reports no read failure of its web shell and PHP checks. A site
// right below it is read by the scan of the home alone.
func TestAccountSiteReadFailures(t *testing.T) {
	const pages = "CSM could not read %s in the site @/var/www/c, so findings may be missing. Check the path and its permissions, then scan again"
	for _, tc := range []struct{ site, denied, want string }{
		{"var/www/c", "", fmt.Sprintf(pages, "@/var/www/c")},
		{"home/bob/public_html", "", ""},
		{"var/www/c", pluginFile, fmt.Sprintf(pages, "@/var/www/c"+pluginFile)},
		{"var/www/c", "/wp-content/plugins/shop/.htaccess", fmt.Sprintf(pages, "@/var/www/c/wp-content/plugins/shop/.htaccess")},
		{"var/www/c", "/login.html", fmt.Sprintf(pages, "@/var/www/c/login.html")},
		{"var/www/c", "/wp-content/plugins", fmt.Sprintf(pages, "@/var/www/c/wp-content/plugins")},
	} {
		t.Run(tc.site+tc.denied, func(t *testing.T) {
			h := newAccountSiteHost(t)
			if tc.site != "var/www/c" {
				h.own(uidBob, tc.site)
				h.declare(t, tc.site)
			}
			h.dir(t, tc.site)
			path := h.p(tc.site + tc.denied)
			prev := osFS
			t.Cleanup(func() { osFS = prev })
			if filepath.Ext(tc.denied) == "" {
				h.dir(t, tc.site+tc.denied)
				osFS = eaccesOS{OS: prev, deny: map[string]bool{path: true}}
			} else {
				h.put(t, tc.site+tc.denied, strings.Repeat(" ", 3500))
				osFS = unreadableFileOS{OS: prev, deny: map[string]bool{path: true}}
			}
			var want []string
			if tc.want != "" {
				want = []string{"account_scan: " + tc.want}
			}
			wantRows(t, "gaps", h.siteGapRows(RunAccountScan(h.cfg, nil, "bob")), want)
		})
	}
}

// brokenReadOS opens a file whose content cannot be read.
type brokenReadOS struct {
	OS
	path string
}

func (o brokenReadOS) Open(name string) (*os.File, error) {
	if name == o.path {
		return os.OpenFile(name, os.O_WRONLY, 0)
	}
	return o.OS.Open(name)
}

// The other checks of a site read some of the same paths. Here the PHP check
// runs alone.
func TestAccountSitePHPCheckNamesItsGaps(t *testing.T) {
	const dir = "/wp-content/plugins/shop"
	for name, tc := range map[string]struct {
		path string
		fs   func(prev OS, path string) OS
	}{
		"directory": {dir, func(prev OS, path string) OS { return eaccesOS{OS: prev, deny: map[string]bool{path: true}} }},
		"file":      {pluginFile, func(prev OS, path string) OS { return unreadableFileOS{OS: prev, deny: map[string]bool{path: true}} }},
		".htaccess": {dir + "/.htaccess", func(prev OS, path string) OS { return unreadableFileOS{OS: prev, deny: map[string]bool{path: true}} }},
		"content":   {pluginFile, func(prev OS, path string) OS { return brokenReadOS{OS: prev, path: path} }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			h.put(t, "var/www/c"+pluginFile, "<?php\n")
			h.put(t, "var/www/c"+dir+"/.htaccess", "")
			prev := osFS
			t.Cleanup(func() { osFS = prev })
			osFS = tc.fs(prev, h.p("var/www/c"+tc.path))
			ctx, sites := withAccountSites(ContextWithAccountScope(context.Background(), "bob"), h.cfg, "bob", AccountScanOptions{})
			i := slices.IndexFunc(siteContentChecks, func(c namedCheck) bool { return c.name == "site_php_content" })
			rows := h.siteGapRows(siteContentChecks[i].fn(context.WithValue(ctx, accountSitesKey{}, sites), h.cfg, nil))
			if len(rows) != 1 || !strings.Contains(rows[0], "could not read @/var/www/c"+tc.path+" in the site") {
				t.Errorf("rows %q", rows)
			}
		})
	}
}

func TestAccountSiteCountsUnreadablePaths(t *testing.T) {
	h := newAccountSiteHost(t)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = eaccesOS{OS: prev, deny: map[string]bool{h.p("var/www/c/a"): true, h.p("var/www/c/b"): true}}
	h.dir(t, "var/www/c/a")
	h.dir(t, "var/www/c/b")
	wantRows(t, "gaps", h.siteGapRows(RunAccountScan(h.cfg, nil, "bob")),
		[]string{"account_scan: CSM could not read @/var/www/c/a and 1 more in the site @/var/www/c, so findings may be missing. Check the path and its permissions, then scan again"})
}

// Only a link to a directory that the PHP check needs leaves a scan
// incomplete. Nothing is read through any link.
func TestAccountSiteLinksAndMissingPaths(t *testing.T) {
	const linked = "account_scan: The PHP check does not follow the symbolic link @/var/www/c/%s in the site @/var/www/c, so findings may be missing. Check the files behind the link yourself"
	for _, tc := range []struct {
		name    string
		arrange func(t *testing.T, h *accountSiteHost)
		want    string
		file    string
	}{
		{name: "no WordPress directory", arrange: func(*testing.T, *accountSiteHost) {}},
		{name: "file instead of wp-content", arrange: func(t *testing.T, h *accountSiteHost) { h.put(t, "var/www/c/wp-content", "") }},
		{name: "file instead of plugins", arrange: func(t *testing.T, h *accountSiteHost) { h.put(t, "var/www/c/wp-content/plugins", "") }},
		{name: "broken link", arrange: func(t *testing.T, h *accountSiteHost) { h.link(t, h.p("gone"), "var/www/c/wp-content") }},
		{name: "link to itself", arrange: func(t *testing.T, h *accountSiteHost) { h.link(t, "wp-content", "var/www/c/wp-content") }},
		{name: "link to a file", arrange: func(t *testing.T, h *accountSiteHost) {
			h.dir(t, "var/www/c/wp-content")
			h.link(t, h.put(t, "shared/file", ""), "var/www/c/wp-content/plugins")
		}},
		{name: "link to a directory without PHP directories", arrange: func(t *testing.T, h *accountSiteHost) {
			h.dir(t, "shared/uploads")
			h.link(t, h.p("shared"), "var/www/c/wp-content")
		}},
		{name: "linked wp-content", want: "wp-content", arrange: func(t *testing.T, h *accountSiteHost) {
			h.put(t, "shared/plugins/shop/load.php", wholeFileShell)
			h.dir(t, "shared/themes")
			h.link(t, h.p("shared"), "var/www/c/wp-content")
		}},
		{name: "links behind a link", want: "wp-content", arrange: func(t *testing.T, h *accountSiteHost) {
			h.put(t, "other/shop/load.php", wholeFileShell)
			h.dir(t, "shared")
			h.link(t, h.p("other"), "shared/plugins")
			h.link(t, h.p("shared"), "var/www/c/wp-content")
		}},
		{name: "linked plugins", want: "wp-content/plugins", arrange: func(t *testing.T, h *accountSiteHost) {
			h.put(t, "shared/shop/load.php", wholeFileShell)
			h.dir(t, "var/www/c/wp-content")
			h.link(t, h.p("shared"), "var/www/c/wp-content/plugins")
		}},
		{name: "linked .htaccess", file: "/wp-content/plugins/shop/notes.txt", arrange: func(t *testing.T, h *accountSiteHost) {
			h.put(t, "var/www/c/wp-content/plugins/shop/notes.txt", wholeFileShell)
			h.link(t, h.put(t, "shared/rules", ""), "var/www/c/wp-content/plugins/shop/.htaccess")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			prev := osFS
			t.Cleanup(func() { osFS = prev })
			osFS = realOS{}
			tc.arrange(t, h)
			rows := RunAccountScan(h.cfg, nil, "bob")
			var want []string
			if tc.want != "" {
				want = []string{fmt.Sprintf(linked, tc.want)}
			}
			wantRows(t, "gaps", h.siteGapRows(rows), want)
			var files []string
			for _, f := range rows {
				if f.FilePath != "" {
					files = append(files, strings.TrimPrefix(f.FilePath, h.p("var/www/c")))
				}
			}
			if strings.Join(files, " ") != tc.file {
				t.Errorf("files %q, want %q", files, tc.file)
			}
		})
	}
}

func TestAccountScanNestedDirectoryOwner(t *testing.T) {
	h := newAccountSiteHost(t)
	const site = "var/www/a/LEVIATHAN"
	const pages = "var/www/a/ExampleCompany"
	h.put(t, pages+"/login.html", officePhishHTML+strings.Repeat(" ", 3500))
	h.own(uidAlice, pages)
	h.dir(t, site)
	h.own(uidAlice, site)
	h.declare(t, site, pages)
	for _, account := range []string{"", "alice"} {
		rows := RunAccountScan(h.cfg, nil, account)
		if got := slices.ContainsFunc(rows, func(f alert.Finding) bool { return f.FilePath == h.p(pages) && f.Check == "phishing_directory" }); got != (account == "alice") {
			t.Errorf("scan of %q has %q", account, h.rows(rows))
		}
		if got := slices.ContainsFunc(rows, func(f alert.Finding) bool { return f.FilePath == h.p(site) && f.Check == "webshell" }); got != (account == "alice") {
			t.Errorf("scan of %q has %q", account, h.rows(rows))
		}
	}
}

// siteFinding is the row of a check that a scan with quarantine may act on.
func (h *accountSiteHost) siteFinding(t *testing.T, rows []alert.Finding, path string) alert.Finding {
	t.Helper()
	i := slices.IndexFunc(rows, func(f alert.Finding) bool {
		return f.FilePath == h.p(path) && eligibleFullScanChecks[f.Check] && (!yaraMatchChecks[f.Check] || f.RuleMayQuarantine)
	})
	if i < 0 {
		t.Fatalf("no finding for %s in %q", path, h.rows(rows))
	}
	return rows[i]
}

// wantMoved quarantines the file of f, or expects a refusal with these words.
func (h *accountSiteHost) wantMoved(t *testing.T, f alert.Finding, refusal string) {
	t.Helper()
	before, err := os.ReadFile(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	result, eligible := h.operator(f.Site).QuarantineFindingFile(f)
	after, err := os.ReadFile(f.FilePath)
	switch {
	case refusal == "":
		if !eligible || !result.Success || !os.IsNotExist(err) {
			t.Errorf("%s was not moved: %+v, %v", f.FilePath, result, err)
		}
	case !eligible || result.Success || !result.Refused || !strings.Contains(result.Error, refusal):
		t.Errorf("%s: %+v, want a refusal with %q", f.FilePath, result, refusal)
	case err != nil || string(after) != string(before):
		t.Errorf("%s changed: %v", f.FilePath, err)
	}
}

// Below the fix roots an account scan moves what it moved before sites were
// found, whoever owns the site. Elsewhere it needs the owner's own scan.
func TestAccountScanQuarantineRespectsSiteOwner(t *testing.T) {
	const none, other = "CSM knows no owner for this site. Nothing was changed. Check the file, then run csm clean on it or remove it yourself",
		"The scanned account does not own this site. Check the file manually"
	for _, tc := range []struct {
		name    string
		uid     uint32
		outside string
	}{
		{"alice", uidAlice, ""},
		{"bob", uidBob, other},
		{"root", 0, none},
		{"www-data", 33, none},
		{"shared", 1010, none},
		{"unknown", 4242, none},
	} {
		for _, below := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s below fix roots %t", tc.name, below), func(t *testing.T) {
				h := newAccountSiteHost(t)
				withSiteAccounts(t, "root:x:0", "www-data:x:33", "alice:x:1001", "bob:x:1003", "one:x:1010", "two:x:1010")
				h.drop(t, "home/alice/public_html", "home/alice/public_html"+uploadsDir)
				h.own(tc.uid, "home/alice/public_html")
				h.declare(t, "home/alice/public_html")
				want := tc.outside
				if below {
					fixQuarantineAllowedRoots, want = []string{h.p("home")}, ""
				}
				rows := RunAccountScan(h.cfg, nil, "alice")
				if below {
					h.put(t, "home/alice/public_html/new.php", "another file")
					if err := os.Rename(h.p("home/alice/public_html/new.php"), h.p("home/alice/public_html/c99.php")); err != nil {
						t.Fatal(err)
					}
				}
				for _, file := range []string{"/c99.php", uploadsDir + "/c99.php"} {
					h.wantMoved(t, h.siteFinding(t, rows, "home/alice/public_html"+file), want)
				}
			})
		}
	}
}

func TestUnownedSiteScanNeverQuarantines(t *testing.T) {
	h := overlapHost(t)
	fixQuarantineAllowedRoots = []string{h.p("home"), h.p("srv")}
	rows := h.scan(context.Background(), "")
	for _, site := range []string{"home/alice/none", "srv/none", "var/www/a"} {
		h.wantMoved(t, h.siteFinding(t, rows, site+"/c99.php"), "CSM knows no owner for this site")
	}
}

// An accepted YARA match keeps the limits of a found site.
func TestScanQuarantineOfYARAMatchRespectsSiteOwner(t *testing.T) {
	for _, tc := range []struct {
		site    string
		uid     uint32
		account string
		refusal string
	}{
		{"srv/own", uidAlice, "alice", ""},
		{"srv/other", 0, "", "CSM knows no owner for this site"},
	} {
		h := newAccountSiteHost(t)
		h.put(t, tc.site+"/kit.php", string(yaraScript(t, 2048)))
		if tc.uid != 0 {
			h.own(tc.uid, tc.site)
		}
		h.declare(t, tc.site)
		yara.SetActive(fixedYARABackend{acceptedYARAMatch()})
		rows := h.scan(context.Background(), tc.account)
		i := slices.IndexFunc(rows, func(f alert.Finding) bool {
			return f.FilePath == h.p(tc.site+"/kit.php") && f.Check == "yara_match_scheduled" && f.RuleMayQuarantine
		})
		if i < 0 {
			t.Fatal("missing eligible YARA match")
		}
		h.wantMoved(t, rows[i], tc.refusal)
	}
}

func TestAccountScanQuarantineInConditionalSite(t *testing.T) {
	for _, below := range []bool{true, false} {
		h := conditionalSiteHost(t, "home/bob/public_html")
		h.drop(t, "home/bob/public_html")
		want := "add it to account_roots"
		if below {
			fixQuarantineAllowedRoots, want = []string{h.p("home")}, ""
		}
		h.wantMoved(t, h.siteFinding(t, RunAccountScan(h.cfg, nil, "bob"), "home/bob/public_html/c99.php"), want)
	}
}

func TestScanQuarantineSkipsSitePutBack(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/c", "srv/other")
	rows := h.scan(h.swapDuringScan(t, true), "bob")
	i := slices.IndexFunc(rows, func(f alert.Finding) bool { return f.Check == "yara_match_scheduled" })
	if i < 0 {
		t.Fatalf("missing YARA detection: %q", h.rows(rows))
	}
	// Only the YARA row is guaranteed to predate the change. Use that
	// row's binding and exercise an eligible check for the same file.
	f := rows[i]
	if f.Site == nil || !siteStillBound(f.Site) {
		t.Fatal("the original site must be back before quarantine")
	}
	f.Check = "webshell"
	if result, eligible := h.operator(f.Site).QuarantineFindingFile(f); !eligible || !result.Refused || result.Success || !strings.Contains(result.Error, "scan again") {
		t.Errorf("quarantine of changed site: %+v", result)
	}
	if _, err := os.Stat(f.FilePath); err != nil {
		t.Error(err)
	}
}

func TestAccountScanKeepsHomeCompanions(t *testing.T) {
	h := newAccountSiteHost(t)
	const site = "home/bob/public_html/nested"
	h.own(uidBob, site)
	h.declare(t, site)
	yara.SetActive(&companionSnapshotBackend{t: t})
	path := h.put(t, site+pluginFile, wholeFileShell+"\n// https://pastebin.com/raw/abc")
	h.drop(t, filepath.Dir(site+pluginFile))
	opts := DefaultAccountScanOptions(h.cfg)
	opts.HomesOnly = true
	before := RunAccountScanWithOptions(context.Background(), h.cfg, nil, "bob", opts)
	after := RunAccountScan(h.cfg, nil, "bob")
	has := func(rows []alert.Finding) bool {
		return slices.ContainsFunc(rows, func(f alert.Finding) bool { return f.FilePath == path && f.Check == "yara_match_scheduled" })
	}
	if !has(before) || !has(after) {
		t.Errorf("home %q, with site %q", h.rows(before), h.rows(after))
	}
}

func TestSiteDroppedRetainsParallelDiscovery(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a")
	h.want(t, "first")
	prev := discoverSiteRoots
	t.Cleanup(func() { discoverSiteRoots = prev })
	discoverSiteRoots = func(ctx context.Context, cfg *config.Config) SiteRoots {
		snap := prev(ctx, cfg)
		discoverSiteRoots = prev
		h.serve(t, "srv/a", "srv/new")
		h.want(t, "newer")
		return snap
	}
	h.want(t, "older")
	h.nginx(t, "", "srv/a")
	h.want(t, "next", "site:@/srv/new")
}

func TestSiteDroppedLateCheckUsesRunDiscovery(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a")
	h.want(t, "first")
	earlier := namedCheck{siteDroppedCheck, func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		siteRootsFrom(ctx, cfg)
		h.serve(t, "srv/a", "srv/new")
		h.want(t, "newer")
		return CheckSiteDropped(ctx, cfg, h.st)
	}}
	if findings, _ := runParallelWithContext(context.Background(), h.cfg, h.st, []namedCheck{earlier}, "test", true); len(findings) != 0 {
		t.Errorf("older scan reported newer site as dropped: %+v", findings)
	}
}

func TestAccountSiteDoesNotFollowPHPLinks(t *testing.T) {
	for _, which := range []string{"directory", "file"} {
		t.Run(which, func(t *testing.T) {
			h := newAccountSiteHost(t)
			prev := osFS
			t.Cleanup(func() { osFS = prev })
			osFS = realOS{}
			regular := h.put(t, "var/www/c/wp-content/themes/shop/load.php", wholeFileShell)
			path := h.put(t, "var/www/a/b"+pluginFile, wholeFileShell)
			link := h.p("var/www/c" + pluginFile)
			if which == "directory" {
				path, link = filepath.Dir(filepath.Dir(path)), filepath.Dir(filepath.Dir(link))
			}
			if err := os.MkdirAll(filepath.Dir(link), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path, link); err != nil {
				t.Fatal(err)
			}
			rows := RunAccountScan(h.cfg, nil, "bob")
			if !slices.ContainsFunc(rows, func(f alert.Finding) bool { return f.FilePath == regular && f.Site != nil }) {
				t.Fatalf("missed regular PHP in the same site: %q", h.rows(rows))
			}
			if slices.ContainsFunc(rows, func(f alert.Finding) bool { return f.FilePath == h.p("var/www/c"+pluginFile) }) {
				t.Errorf("reported another site's PHP: %q", h.rows(rows))
			}
		})
	}
}

// Each read of a site refuses a link that appears after the listing.
func TestAccountSiteReadsArePinned(t *testing.T) {
	h := newAccountSiteHost(t)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = realOS{}
	h.put(t, "var/www/a/b/shop/load.php", wholeFileShell)
	link := h.link(t, h.p("var/www/a/b/shop"), "var/www/c/shop")
	site := context.WithValue(context.Background(), accountSitesKey{}, &accountSites{})
	for name, read := range map[string]func(context.Context) error{
		"directory": func(ctx context.Context) error {
			_, err := readAccountDir(ctx, link)
			return err
		},
		"file": func(ctx context.Context) error {
			f, err := openAccountContent(ctx, link+"/load.php")
			if err == nil {
				_ = f.Close()
			}
			return err
		},
	} {
		if err := read(context.Background()); err != nil {
			t.Errorf("control: %s: %v", name, err)
		}
		if err := read(site); !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR) {
			t.Errorf("%s was read through a link: %v", name, err)
		}
	}
}

// A linked file is no file of the site, whatever its name or size.
func TestAccountSiteSkipsLinkedFiles(t *testing.T) {
	h := newAccountSiteHost(t)
	big := h.put(t, "var/www/a/b/load.php", strings.Repeat(" ", 4096))
	h.dir(t, "var/www/c/wp-content/plugins/shop")
	h.link(t, big, "var/www/c"+pluginFile)
	h.link(t, big, "var/www/c/c99.php")
	opts := FullScanOptions(h.cfg, false)
	opts.MaxFileBytes = 1024
	var files []string
	for _, f := range RunAccountScanWithOptions(context.Background(), h.cfg, nil, "bob", opts) {
		if f.FilePath != "" {
			files = append(files, f.FilePath)
		}
	}
	if len(files) != 0 {
		t.Errorf("reported %q", files)
	}
}

func TestAccountSiteNamesUnreadableLinkTarget(t *testing.T) {
	h := newAccountSiteHost(t)
	h.dir(t, "shared")
	h.dir(t, "var/www/c/wp-content")
	plugins := h.link(t, h.p("shared"), "var/www/c/wp-content/plugins")
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = eaccesOS{OS: prev, deny: map[string]bool{plugins: true}}
	if rows := h.siteGapRows(RunAccountScan(h.cfg, nil, "bob")); len(rows) != 1 || !strings.Contains(rows[0], "symbolic link @/var/www/c/wp-content/plugins ") {
		t.Errorf("rows %q", rows)
	}
}

func TestAccountSiteConditionalScanLeavesPluginAlone(t *testing.T) {
	h := conditionalSiteHost(t, "srv/shop")
	body := wholeFileShell + "// https://pastebin.com/raw/abc\n?>\n<p>site</p>\n"
	path := h.put(t, "srv/shop"+pluginFile, body)
	rows := RunAccountScan(h.cfg, nil, "bob")
	i := slices.IndexFunc(rows, func(f alert.Finding) bool {
		return f.FilePath == path && eligibleFullScanChecks[f.Check] && f.Severity == alert.Critical
	})
	if i < 0 {
		t.Fatal("missing plugin finding")
	}
	f := rows[i]
	result, eligible := SiteTarget{Binding: f.Site}.QuarantineFindingFile(f)
	if data, err := os.ReadFile(path); err != nil || string(data) != body || !eligible || !result.Refused {
		t.Errorf("plugin in conditional site: %v, %+v", err, result)
	}
}

// What a parallel scan changed, added or removed meanwhile stays its decision.
func TestSiteHistoryKeepsParallelDecisions(t *testing.T) {
	site := func(path, owner string) knownSite { return knownSite{Path: path, Owner: owner} }
	before := []knownSite{site("/a", "x"), site("/b", "x"), site("/removed", "x")}
	latest := []knownSite{site("/a", "x"), site("/b", "y"), site("/added", "x")}
	current := map[string]knownSite{}
	for _, path := range []string{"/a", "/b", "/removed", "/added", "/new"} {
		current[path] = site(path, "x")
	}
	unchanged, concurrent := mergeSiteHistory(before, latest, current)
	paths := func(sites []knownSite) string {
		var out []string
		for _, s := range sites {
			out = append(out, s.Path)
		}
		return strings.Join(out, " ")
	}
	if paths(unchanged) != "/a" || paths(concurrent) != "/b /added" {
		t.Errorf("unchanged %q, concurrent %q", paths(unchanged), paths(concurrent))
	}
	if got := strings.Join(slices.Sorted(maps.Keys(current)), " "); got != "/a /new" {
		t.Errorf("left to save %q, want /a and /new", got)
	}
}

// A run that met the changes of another one has not judged every site.
func TestSiteDroppedIncompleteAfterParallelChange(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		h := newDroppedHost(t)
		h.serve(t, "srv/a")
		h.want(t, "first")
		prev := discoverSiteRoots
		t.Cleanup(func() { discoverSiteRoots = prev })
		discoverSiteRoots = func(ctx context.Context, cfg *config.Config) SiteRoots {
			discoverSiteRoots = prev
			if parallel {
				h.serve(t, "srv/a", "srv/new")
				h.want(t, "parallel")
			}
			return prev(ctx, cfg)
		}
		ctx, collector := withIncompleteCheckCollector(context.Background())
		CheckSiteDropped(WithSiteRoots(ctx, h.cfg), h.cfg, h.st)
		if _, marked := collector.names[siteDroppedCheck]; marked != parallel {
			t.Errorf("parallel %t: incomplete %t", parallel, marked)
		}
	}
}

func TestSiteDroppedReportsLossAlongsideParallelAddition(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b")
	h.want(t, "first")
	prev := discoverSiteRoots
	t.Cleanup(func() { discoverSiteRoots = prev })
	discoverSiteRoots = func(ctx context.Context, cfg *config.Config) SiteRoots {
		discoverSiteRoots = prev
		h.serve(t, "srv/a", "srv/b", "srv/new")
		h.want(t, "parallel")
		h.nginx(t, "", "srv/b", "srv/new")
		return prev(ctx, cfg)
	}
	h.want(t, "latest", "site:@/srv/a")
}

func TestSiteDroppedParallelMoveKeepsDeclaration(t *testing.T) {
	h := newDroppedHost(t)
	h.dir(t, "srv/app/r1")
	h.dir(t, "srv/app/r2")
	h.link(t, "r1", "srv/app/current")
	h.nginx(t, "", "srv/app/current")
	h.want(t, "initial")
	prev := discoverSiteRoots
	t.Cleanup(func() { discoverSiteRoots = prev })
	discoverSiteRoots = func(ctx context.Context, cfg *config.Config) SiteRoots {
		discoverSiteRoots = prev
		h.nginx(t, "", "srv/app/current", "srv/app/r2")
		h.want(t, "parallel")
		if err := os.Remove(h.p("srv/app/current")); err != nil {
			t.Fatal(err)
		}
		h.link(t, "r2", "srv/app/current")
		return prev(ctx, cfg)
	}
	h.want(t, "moved")
	h.want(t, "next")
}

func TestAccountSiteQuarantineLeavesDirectoryReplacement(t *testing.T) {
	for _, path := range []string{"var/www/c/LEVIATHAN", "var/www/LEVIATHAN"} {
		t.Run(path, func(t *testing.T) {
			h := newAccountSiteHost(t)
			h.dir(t, path)
			h.own(uidBob, path)
			if filepath.Dir(path) == "var/www" {
				h.declare(t, path)
			}
			rows := RunAccountScan(h.cfg, nil, "bob")
			i := slices.IndexFunc(rows, func(f alert.Finding) bool { return f.FilePath == h.p(path) && f.Check == "webshell" })
			if i < 0 {
				t.Fatalf("missing directory: %q", h.rows(rows))
			}
			f := rows[i]
			if _, eligible := h.operator(f.Site).QuarantineFindingFile(f); eligible {
				t.Fatal("directory eligible for file quarantine")
			}
			if err := os.Rename(f.FilePath, f.FilePath+".old"); err != nil {
				t.Fatal(err)
			}
			h.put(t, path, "replacement")
			result, _ := h.operator(f.Site).QuarantineFindingFile(f)
			if data, err := os.ReadFile(f.FilePath); err != nil || string(data) != "replacement" || result.Success {
				t.Errorf("replacement: %v, %+v", err, result)
			}
		})
	}
}

// touchOnceOS touches path after its first Lstat.
type touchOnceOS struct {
	OS
	path string
	done *bool
}

func (o touchOnceOS) Lstat(name string) (os.FileInfo, error) {
	info, err := o.OS.Lstat(name)
	if name == o.path && !*o.done {
		*o.done = true
		_ = os.Chtimes(name, time.Now(), time.Now().Add(time.Hour))
	}
	return info, err
}

// recheck scans a new host for every step, changes the file and quarantines
// it. Outside the fix roots only another file or other content is refused.
func recheck(t *testing.T, path, body string, arrange func(t *testing.T) (*accountSiteHost, []alert.Finding)) {
	const changed = "The file changed after detection. Check the file, then scan again"
	for _, step := range []struct {
		name, want string
		change     func(t *testing.T, path string)
	}{
		{"unchanged", "", func(*testing.T, string) {}},
		{"touched", "", func(t *testing.T, path string) {
			if err := os.Chtimes(path, time.Now(), time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}},
		{"touched during the check", "", func(t *testing.T, path string) {
			prev := osFS
			t.Cleanup(func() { osFS = prev })
			osFS = touchOnceOS{OS: prev, path: path, done: new(bool)}
		}},
		{"another file with the same content", changed, func(t *testing.T, path string) {
			if err := os.WriteFile(path+".new", []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
		}},
		{"other content of the same size and time", changed, func(t *testing.T, path string) {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body[:len(body)-1]+"X"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(step.name, func(t *testing.T) {
			h, rows := arrange(t)
			f := h.siteFinding(t, rows, path)
			step.change(t, h.p(path))
			h.wantMoved(t, f, step.want)
		})
	}
}

const criticalPHP = "<?php\n@eval(base64_decode($_POST['x'])); system($_GET['c']); // dormant malware\n"

func TestAccountSiteQuarantineRechecksFile(t *testing.T) {
	page := officePhishHTML + strings.Repeat(" ", 3500)
	for path, body := range map[string]string{
		"var/www/c/c99.php":                       "dormant malware",
		"var/www/c/run.cgix":                      "dormant malware",
		"var/www/c/login.html":                    page,
		"var/www/c/wp-content/languages/load.php": criticalPHP,
	} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			recheck(t, path, body, func(t *testing.T) (*accountSiteHost, []alert.Finding) {
				h := newAccountSiteHost(t)
				h.put(t, path, body)
				return h, RunAccountScan(h.cfg, nil, "bob")
			})
		})
	}
}

func TestAccountSiteQuarantineRechecksCompanion(t *testing.T) {
	recheck(t, "var/www/c/neighbor.php", criticalPHP, func(t *testing.T) (*accountSiteHost, []alert.Finding) {
		h := newAccountSiteHost(t)
		h.drop(t, "var/www/c")
		h.put(t, "var/www/c/neighbor.php", criticalPHP)
		return h, RunAccountScan(h.cfg, nil, "bob")
	})
}

func TestAccountSiteQuarantineRechecksIndexedFile(t *testing.T) {
	const site = "home/bob/public_html"
	recheck(t, site+uploadsDir+"/c99.php", "dormant malware", func(t *testing.T) (*accountSiteHost, []alert.Finding) {
		h := newAccountSiteHost(t)
		h.own(uidBob, site)
		h.declare(t, site)
		h.drop(t, site+uploadsDir)
		rows := slices.DeleteFunc(h.scan(context.Background(), "bob"), func(f alert.Finding) bool { return f.Check != "new_webshell_file" })
		return h, rows
	})
}

// The scan that stays in the homes leaves the check of a file to the callers
// it always had.
func TestHomesOnlyScanSetsNoFileIdentity(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "home/bob/public_html")
	for _, homesOnly := range []bool{false, true} {
		opts := DefaultAccountScanOptions(h.cfg)
		opts.HomesOnly = homesOnly
		f := h.siteFinding(t, RunAccountScanWithOptions(WithSiteRoots(context.Background(), h.cfg), h.cfg, nil, "bob", opts), "home/bob/public_html/c99.php")
		if (f.ScanFileIdentity == "") != homesOnly || f.FileResponseIdentity != "" {
			t.Errorf("homes only %t: identities %q, %q", homesOnly, f.ScanFileIdentity, f.FileResponseIdentity)
		}
	}
}

// A file that took the place of the detected one, or grew, has no identity.
func TestScanIdentityNeedsTheDetectedFile(t *testing.T) {
	h := newAccountSiteHost(t)
	path := h.put(t, "var/www/c/c99.php", "dormant malware")
	ctx := WithSiteRoots(ContextWithScanOptions(context.Background(), DefaultAccountScanOptions(h.cfg)), h.cfg)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if accountFileIdentity(ctx, path, info) == "" {
		t.Fatal("control: no identity")
	}
	if err := os.WriteFile(path, []byte("dormant malware, more"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := accountFileIdentity(ctx, path, info); got != "" {
		t.Errorf("identity of a changed file: %q", got)
	}
	other := h.put(t, "var/www/c/other", "dormant malware")
	if got := accountFileIdentity(ctx, other, info); got != "" {
		t.Errorf("identity of another file: %q", got)
	}
}

// The walk of a home reads a document root right below it, but does not judge
// the directory itself. The scan of the site does, and reads nothing twice.
func TestAccountScanJudgesDocumentRootBelowHome(t *testing.T) {
	const shells, pages = "home/bob/LEVIATHAN", "home/bob/ExampleCompany"
	for _, ignored := range []bool{false, true} {
		h := newAccountSiteHost(t)
		h.drop(t, shells, shells+"/sub")
		h.dir(t, shells+"/sub/LEVIATHAN")
		h.put(t, pages+"/login.html", officePhishHTML+strings.Repeat(" ", 3500))
		h.own(uidBob, shells, pages)
		h.declare(t, shells, pages)
		want := []string{
			"phishing_page @/" + pages + "/login.html bob [@/" + pages + "]",
			"webshell @/" + shells + "/sub/LEVIATHAN bob [@/" + shells + "]",
		}
		opts := FullScanOptions(h.cfg, ignored)
		if ignored {
			h.cfg.Suppressions.IgnorePaths = []string{h.p(shells), h.p(pages)}
		} else {
			want = append(want, "phishing_directory @/"+pages+" bob [@/"+pages+"]", "webshell @/"+shells+" bob [@/"+shells+"]")
			want = append(want, both(shells, "bob", shells)...)
			want = append(want, both(shells+"/sub", "bob", shells)...)
		}
		rows := RunAccountScanWithOptions(context.Background(), h.cfg, nil, "bob", opts)
		if ignored {
			// The walk of the home applies the setting to what it lists.
			want = nil
			rows = slices.DeleteFunc(rows, func(f alert.Finding) bool { return f.FilePath != h.p(shells) && f.FilePath != h.p(pages) })
		}
		wantRows(t, fmt.Sprintf("ignored %t", ignored), h.rows(rows), want)
		if n := len(h.yara.scans()); !ignored && n != 3 {
			t.Errorf("YARA read %d files, want 3", n)
		}
	}
}

// ignore_paths also covers the site directory of a site that has its own walk.
func TestAccountSiteDirectoryKeepsToIgnorePaths(t *testing.T) {
	const shells, pages = "srv/LEVIATHAN", "srv/ExampleCompany"
	for _, ignored := range []bool{false, true} {
		h := newAccountSiteHost(t)
		h.dir(t, shells)
		h.put(t, pages+"/login.html", officePhishHTML+strings.Repeat(" ", 3500))
		h.own(uidBob, shells, pages)
		h.declare(t, shells, pages)
		if ignored {
			h.cfg.Suppressions.IgnorePaths = []string{h.p(shells), h.p(pages)}
		}
		rows := RunAccountScanWithOptions(context.Background(), h.cfg, nil, "bob", DefaultAccountScanOptions(h.cfg))
		for _, dir := range []string{shells, pages} {
			if got := slices.ContainsFunc(rows, func(f alert.Finding) bool { return f.FilePath == h.p(dir) }); got == ignored {
				t.Errorf("ignored %t: row for %s: %t", ignored, dir, got)
			}
		}
	}
}

// swappedOS answers for path as after a swap between a listing and the open.
type swappedOS struct {
	OS
	path string
	err  error
}

func (o swappedOS) fail(op, name string) error {
	switch {
	case name != o.path:
		return nil
	case o.err == errNonRegularFile:
		return o.err
	default:
		return &os.PathError{Op: op, Path: name, Err: o.err}
	}
}

func (o swappedOS) Open(name string) (*os.File, error) {
	if err := o.fail("open", name); err != nil {
		return nil, err
	}
	return o.OS.Open(name)
}

func (o swappedOS) ReadDir(name string) ([]os.DirEntry, error) {
	if err := o.fail("open", name); err != nil {
		return nil, err
	}
	return o.OS.ReadDir(name)
}

// A path that a listing just named and that is no longer what it was changed
// during the scan. One that is gone holds nothing.
func TestAccountSiteNamesPathsSwappedDuringScan(t *testing.T) {
	for _, path := range []string{"/sub", "/login.html", "/kit.php", "/wp-content/plugins/shop", pluginFile, "/office365.zip"} {
		for _, swap := range []error{syscall.ELOOP, syscall.ENOTDIR, errNonRegularFile, syscall.ENOENT} {
			t.Run(path+" "+swap.Error(), func(t *testing.T) {
				h := newAccountSiteHost(t)
				if filepath.Ext(path) == "" {
					h.dir(t, "var/www/c"+path)
				} else {
					h.put(t, "var/www/c"+path, strings.Repeat(" ", 3500))
				}
				prev := osFS
				t.Cleanup(func() { osFS = prev })
				osFS = swappedOS{OS: prev, path: h.p("var/www/c" + path), err: swap}
				rows := h.siteGapRows(RunAccountScan(h.cfg, nil, "bob"))
				if errors.Is(swap, syscall.ENOENT) {
					wantRows(t, "gone", rows, nil)
				} else if len(rows) != 1 || !strings.Contains(rows[0], "could not read @/var/www/c"+path+" in the site") {
					t.Errorf("rows %q", rows)
				}
			})
		}
	}
}

// countingOS counts the reads below dir.
type countingOS struct {
	OS
	dir   string
	mu    *sync.Mutex
	reads map[string]int
}

func (o countingOS) count(name string) {
	if strings.HasPrefix(name, o.dir+"/") {
		o.mu.Lock()
		o.reads[name]++
		o.mu.Unlock()
	}
}

func (o countingOS) Open(name string) (*os.File, error) {
	o.count(name)
	return o.OS.Open(name)
}

func (o countingOS) ReadDir(name string) ([]os.DirEntry, error) {
	o.count(name)
	return o.OS.ReadDir(name)
}

func TestAccountScanReadsDocumentRootBelowHomeOnce(t *testing.T) {
	const site = "home/bob/public_html"
	var reads []map[string]int
	for _, homesOnly := range []bool{true, false} {
		h := newAccountSiteHost(t)
		h.dir(t, site+"/sub")
		h.put(t, site+"/login.html", strings.Repeat(" ", 3500))
		h.put(t, site+pluginFile, "<?php\n")
		h.own(uidBob, site)
		h.declare(t, site)
		prev := osFS
		t.Cleanup(func() { osFS = prev })
		fs := countingOS{OS: prev, dir: h.p(site), mu: &sync.Mutex{}, reads: map[string]int{}}
		osFS = fs
		opts := DefaultAccountScanOptions(h.cfg)
		opts.HomesOnly = homesOnly
		RunAccountScanWithOptions(context.Background(), h.cfg, nil, "bob", opts)
		osFS = prev
		counts := map[string]int{}
		for name, n := range fs.reads {
			counts[strings.TrimPrefix(name, h.root)] = n
		}
		reads = append(reads, counts)
	}
	if len(reads[0]) == 0 || !maps.Equal(reads[0], reads[1]) {
		t.Errorf("reads of the home scan %v, with the site %v", reads[0], reads[1])
	}
}

func TestAccountSiteScanWithPinnedListing(t *testing.T) {
	h := newAccountSiteHost(t)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = realOS{}
	h.put(t, "var/www/c/sub/login.html", officePhishHTML+strings.Repeat(" ", 3500))
	h.put(t, "var/www/c/sub/run.cgix", "x")
	rows := RunAccountScan(h.cfg, nil, "bob")
	wantRows(t, "gaps", h.siteGapRows(rows), nil)
	for _, name := range []string{"login.html", "run.cgix"} {
		h.wantMoved(t, h.siteFinding(t, rows, "var/www/c/sub/"+name), "")
	}
}

// afterListOS runs a change right after the first listing of dir.
type afterListOS struct {
	OS
	dir    string
	change func()
}

func (o afterListOS) ReadDir(name string) ([]os.DirEntry, error) {
	entries, err := o.OS.ReadDir(name)
	if name == o.dir {
		o.change()
	}
	return entries, err
}

func TestAccountSiteNamesPageSwappedBeforeStat(t *testing.T) {
	h := newAccountSiteHost(t)
	page := h.put(t, "var/www/c/login.html", strings.Repeat(" ", 3500))
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = afterListOS{OS: prev, dir: h.p("var/www/c"), change: sync.OnceFunc(func() {
		if err := errors.Join(os.Rename(page, h.p("moved")), os.Symlink(h.p("moved"), page)); err != nil {
			t.Error(err)
		}
	})}
	ctx := context.WithValue(context.Background(), accountSitesKey{}, &accountSites{})
	gaps := &siteReadGaps{}
	var findings []alert.Finding
	scanForPhishing(context.WithValue(ctx, siteReadGapsKey{}, gaps), h.p("var/www/c"), 3, "bob", h.cfg, &findings)
	if gaps.first != page {
		t.Errorf("gap %q, want %q", gaps.first, page)
	}
}

// Here a real link takes the place of a listed file and directory.
func TestAccountSiteNamesLinkPutInPlace(t *testing.T) {
	for _, path := range []string{pluginFile, "/wp-content/plugins/zshop"} {
		t.Run(path, func(t *testing.T) {
			h := newAccountSiteHost(t)
			prev, now := osFS, phpContentNow
			t.Cleanup(func() { osFS, phpContentNow = prev, now })
			osFS = realOS{}
			secret := h.put(t, "var/www/a/b/load.php", wholeFileShell)
			h.put(t, "var/www/c"+pluginFile, "<?php\n")
			listed := h.p("var/www/c" + path)
			if path != pluginFile {
				secret = filepath.Dir(secret)
				h.put(t, "var/www/c"+path+"/load.php", "<?php\n")
			}
			swapped := false
			phpContentNow = func() time.Time {
				if !swapped {
					swapped = true
					if err := errors.Join(os.Rename(listed, h.p("moved")), os.Symlink(secret, listed)); err != nil {
						t.Error(err)
					}
				}
				return now()
			}
			ctx, sites := withAccountSites(ContextWithAccountScope(context.Background(), "bob"), h.cfg, "bob", AccountScanOptions{})
			i := slices.IndexFunc(siteContentChecks, func(c namedCheck) bool { return c.name == "site_php_content" })
			rows := siteContentChecks[i].fn(context.WithValue(ctx, accountSitesKey{}, sites), h.cfg, nil)
			if gaps := h.siteGapRows(rows); len(rows) != 1 || len(gaps) != 1 || !strings.Contains(gaps[0], "could not read @/var/www/c"+path+" in the site") {
				t.Errorf("rows %q", h.rows(rows))
			}
		})
	}
}

func TestAccountSiteListingRefusesLinks(t *testing.T) {
	h := newAccountSiteHost(t)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = realOS{}
	h.drop(t, "var/www/a/b/ExampleCompany")
	h.put(t, "var/www/a/b/ExampleCompany/login.html", officePhishHTML+strings.Repeat(" ", 3500))
	link := h.link(t, h.p("var/www/a/b/ExampleCompany"), "var/www/c/ExampleCompany")
	for name, walk := range map[string]func(ctx context.Context, findings *[]alert.Finding){
		"webshells": func(ctx context.Context, findings *[]alert.Finding) {
			scanForWebshells(ctx, link, 3, webshellNames, webshellDirs, h.cfg, findings)
		},
		"phishing": func(ctx context.Context, findings *[]alert.Finding) {
			scanForPhishing(ctx, link, 3, "bob", h.cfg, findings)
		},
		"directory": func(ctx context.Context, findings *[]alert.Finding) {
			if f := analyzeDirectoryStructure(ctx, link, "bob", h.cfg); f != nil {
				*findings = append(*findings, *f)
			}
		},
	} {
		var home, site []alert.Finding
		walk(context.Background(), &home)
		gaps := &siteReadGaps{}
		ctx := context.WithValue(context.Background(), accountSitesKey{}, &accountSites{})
		walk(context.WithValue(ctx, siteReadGapsKey{}, gaps), &site)
		if len(home) == 0 {
			t.Errorf("control: %s finds nothing", name)
		}
		if len(site) != 0 || gaps.first != link {
			t.Errorf("%s: %q, gap %q", name, h.rows(site), gaps.first)
		}
	}
}

// Only a file without any ZIP structure is no gap. Another program can open an
// archive that CSM rejects, so everything else CSM could not list is one.
func TestAccountSiteArchiveGaps(t *testing.T) {
	const kit, other = "/office365.zip", "/paypal-login.zip"
	const unchecked = "account_scan: CSM could not check the archive @/var/www/c" + kit + "%s in the site @/var/www/c, so findings may be missing. Scan again. If this repeats, look for archive worker errors in the CSM log"
	junk := strings.Repeat("no archive ", 200)
	row := fmt.Sprintf(unchecked, "")
	archive, err := os.ReadFile(kitZip(t))
	if err != nil {
		t.Fatal(err)
	}
	damaged := strings.ReplaceAll(string(archive), "PK\x01\x02", "PK\x01\xff")
	if damaged == string(archive) {
		t.Fatal("the archive has no central directory")
	}
	// The owner makes the file harmless while CSM looks at it.
	rewrite := zipListerFunc(func(_ context.Context, f *os.File, _ int64, _ uint64, _ func(string, bool) error) error {
		if err := os.WriteFile(f.Name(), []byte(junk), 0o644); err != nil {
			t.Fatal(err)
		}
		return zipdir.ErrFormat
	})
	for _, tc := range []struct {
		name   string
		lister ZipLister
		files  map[string]string
		want   string
	}{
		{name: "no ZIP", lister: inProcessZipLister{}, files: map[string]string{kit: junk}},
		{name: "cut short", lister: inProcessZipLister{}, files: map[string]string{kit: string(archive[:len(archive)-1])}, want: row},
		{name: "damaged directory", lister: inProcessZipLister{}, files: map[string]string{kit: damaged}, want: row},
		{name: "local header", lister: inProcessZipLister{}, files: map[string]string{kit: junk + "PK\x03\x04" + junk}, want: row},
		{name: "directory header", lister: inProcessZipLister{}, files: map[string]string{kit: junk + "PK\x01\x02" + junk}, want: row},
		{name: "end of directory", lister: inProcessZipLister{}, files: map[string]string{kit: junk + "PK\x05\x06"}, want: row},
		{name: "signature across two reads", lister: inProcessZipLister{}, files: map[string]string{kit: strings.Repeat("x", 64<<10-2) + "PK\x03\x04" + junk}, want: row},
		{name: "longer while read", lister: rewrite, files: map[string]string{kit: strings.Repeat("other text ", 150)}, want: row},
		{name: "shorter while read", lister: rewrite, files: map[string]string{kit: junk + junk}, want: row},
		{name: "directory over the limit", lister: &fakeZipLister{err: zipdir.ErrScanLimit}, files: map[string]string{kit: junk}, want: row},
		{name: "no worker", files: map[string]string{kit: junk}, want: row},
		{name: "no worker, two archives", files: map[string]string{kit: string(archive), other: string(archive)}, want: fmt.Sprintf(unchecked, " and 1 more")},
		{name: "worker fails", lister: &fakeZipLister{err: fmt.Errorf("listing: %w: %w", zipdir.ErrFormat, workerproc.ErrWorkerFailed)},
			files: map[string]string{kit: junk}, want: row},
		{name: "worker does not start", lister: &fakeZipLister{err: workerproc.ErrSpawn}, files: map[string]string{kit: junk}, want: row},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			useZipLister(t, tc.lister)
			for name, body := range tc.files {
				h.put(t, "var/www/c"+name, body)
			}
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			wantRows(t, "gaps", h.siteGapRows(RunAccountScan(h.cfg, nil, "bob")), want)
		})
	}
}

// The walk of a home keeps its rule: an archive it could not list retires no
// finding.
func TestDamagedArchiveInHomeKeepsFindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "office365.zip")
	if err := os.WriteFile(path, []byte(strings.Repeat("no archive ", 200)), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, c := withIncompleteCheckCollector(context.Background())
	if v, _ := classifyKitZip(ctx, path); v != zipNotKit || !c.contains("phishing") {
		t.Errorf("verdict %v, incomplete %v", v, c.contains("phishing"))
	}
}
