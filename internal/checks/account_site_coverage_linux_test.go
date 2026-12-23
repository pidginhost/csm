//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/yara"
)

func TestAccountSiteReadFailures(t *testing.T) {
	for _, tc := range []struct{ site, denied string }{
		{"var/www/c", ""},
		{"home/bob/public_html", ""},
		{"var/www/c", pluginFile},
		{"var/www/c", "/login.html"},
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
			if tc.denied == "" {
				osFS = eaccesOS{OS: prev, deny: map[string]bool{path: true}}
			} else {
				h.put(t, tc.site+tc.denied, strings.Repeat(" ", 3500))
				osFS = unreadableFileOS{OS: prev, deny: map[string]bool{path: true}}
			}
			rows := RunAccountScan(h.cfg, nil, "bob")
			if !slices.ContainsFunc(rows, func(f alert.Finding) bool {
				return f.Check == "account_scan" && strings.Contains(f.Message, h.p(tc.site))
			}) {
				t.Errorf("no incomplete scan warning for %s: %q", path, h.rows(rows))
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

func TestAccountScanQuarantineRespectsSiteOwner(t *testing.T) {
	h := overlapHost(t)
	fixQuarantineAllowedRoots = []string{h.p("home")}
	for _, site := range []string{"home/alice/bobsite", "home/alice/none"} {
		path := h.p(site + "/c99.php")
		rows := RunAccountScan(h.cfg, nil, "alice")
		i := slices.IndexFunc(rows, func(f alert.Finding) bool { return f.Check == "webshell" && f.FilePath == path })
		if i < 0 {
			t.Fatalf("missing home row %s", path)
		}
		f := rows[i]
		if result, eligible := h.operator(f.Site).QuarantineFindingFile(f); !eligible || !result.Refused || result.Success {
			t.Errorf("expected refusal for %s, got %+v", path, result)
		}
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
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

func TestAccountSiteQuarantineRechecksFile(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/c")
	rows := RunAccountScan(h.cfg, nil, "bob")
	i := slices.IndexFunc(rows, func(f alert.Finding) bool { return f.Check == "webshell" })
	if i < 0 {
		t.Fatal("missing webshell")
	}
	f := rows[i]
	if err := os.Rename(f.FilePath, f.FilePath+".old"); err != nil {
		t.Fatal(err)
	}
	h.put(t, "var/www/c/c99.php", "replacement")
	result, eligible := h.operator(f.Site).QuarantineFindingFile(f)
	if data, err := os.ReadFile(f.FilePath); err != nil || string(data) != "replacement" || !eligible || !result.Refused || result.Success {
		t.Errorf("replacement: %v, %+v", err, result)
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
	result, eligible := QuarantineFindingFile(f)
	if data, err := os.ReadFile(path); err != nil || string(data) != body || !eligible || !result.Refused {
		t.Errorf("plugin in conditional site: %v, %+v", err, result)
	}
}

func TestAccountSiteQuarantineRechecksCompanion(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/c")
	const body = "<?php\n@eval(base64_decode($_POST['x'])); system($_GET['c']); // dormant malware\n"
	path := h.put(t, "var/www/c/neighbor.php", body)
	rows := RunAccountScan(h.cfg, nil, "bob")
	i := slices.IndexFunc(rows, func(f alert.Finding) bool { return f.FilePath == path && eligibleFullScanChecks[f.Check] })
	if i < 0 {
		t.Fatalf("missing companion: %q", h.rows(rows))
	}
	f := rows[i]
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	h.put(t, "var/www/c/neighbor.php", body)
	result, eligible := h.operator(f.Site).QuarantineFindingFile(f)
	if data, err := os.ReadFile(path); err != nil || string(data) != body || !eligible || !result.Refused {
		t.Errorf("companion: %v, %+v", err, result)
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
			fixQuarantineAllowedRoots = []string{h.p("var/www")}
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

func TestAccountSiteQuarantineRechecksIndexedFile(t *testing.T) {
	h := newAccountSiteHost(t)
	const site = "home/bob/public_html"
	h.own(uidBob, site)
	h.declare(t, site)
	h.drop(t, site+"/wp-content/uploads")
	fixQuarantineAllowedRoots = []string{h.p("home")}
	rows := h.scan(context.Background(), "bob")
	i := slices.IndexFunc(rows, func(f alert.Finding) bool { return f.Check == "new_webshell_file" })
	if i < 0 {
		t.Fatalf("missing file index finding: %q", h.rows(rows))
	}
	f := rows[i]
	if err := os.Rename(f.FilePath, f.FilePath+".old"); err != nil {
		t.Fatal(err)
	}
	h.put(t, site+"/wp-content/uploads/c99.php", "replacement")
	result, eligible := h.operator(f.Site).QuarantineFindingFile(f)
	if data, err := os.ReadFile(f.FilePath); err != nil || string(data) != "replacement" || !eligible || !result.Refused {
		t.Errorf("replacement: %v, %+v", err, result)
	}
}
