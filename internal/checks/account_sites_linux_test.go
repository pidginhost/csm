//go:build linux

package checks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// The scan of a home is what it was before sites were found: whatever sites the
// host has, no finding of it goes missing or changes.
func TestAccountScanKeepsEveryHomeFinding(t *testing.T) {
	for _, layout := range homeScanLayouts {
		t.Run(layout.name, func(t *testing.T) {
			h := layout.arrange(t)
			type row struct{ check, path, message, details, tenant string }
			scan := func(ctx context.Context, account string, opts AccountScanOptions) map[row]int {
				rows := map[row]int{}
				for _, f := range RunAccountScanWithOptions(ctx, h.cfg, nil, account, opts) {
					rows[row{f.Check, f.FilePath, f.Message, f.Details, f.TenantID}]++
				}
				return rows
			}
			job := WithSiteRoots(context.Background(), h.cfg)
			accounts, err := EnumerateScanAccounts(job, h.cfg)
			if err != nil {
				t.Fatal(err)
			}
			total := 0
			for name, opts := range map[string]AccountScanOptions{"default": DefaultAccountScanOptions(h.cfg), "full": FullScanOptions(h.cfg, false)} {
				homes := opts
				homes.HomesOnly = true
				for _, account := range accounts {
					before := scan(context.Background(), account, homes)
					for scope, ctx := range map[string]context.Context{"alone": context.Background(), "job": job} {
						now := scan(ctx, account, opts)
						for r, n := range before {
							if r.check != "account_scan" && now[r] < n {
								t.Errorf("%s scan of %s, %s: %d of %d rows left of %+v", name, account, scope, now[r], n, r)
							}
						}
					}
					total += len(before)
				}
			}
			if total == 0 {
				t.Error("control: the scans of the homes find nothing")
			}
		})
	}
}

// both is the webshell and the YARA row of the file dropped in dir.
func both(dir, tenant, site string) []string {
	if site != "" {
		site = " [@/" + site + "]"
	}
	return []string{
		"webshell @/" + dir + "/c99.php " + tenant + site,
		"yara_match_scheduled @/" + dir + "/c99.php " + tenant + site,
	}
}

func wantRows(t *testing.T, name string, got []string, want ...[]string) {
	t.Helper()
	all := slices.Concat(want...)
	slices.Sort(all)
	if !slices.Equal(got, all) {
		t.Errorf("%s:\ngot  %s\nwant %s", name, strings.Join(got, "\n     "), strings.Join(all, "\n     "))
	}
}

func TestAccountScanCoversOwnedSites(t *testing.T) {
	for _, tc := range []struct {
		name  string
		drops []string
		want  [][]string
	}{
		{"site only", []string{"var/www/c"}, [][]string{both("var/www/c", "bob", "var/www/c")}},
		{"home only", []string{"home/bob/public_html"}, [][]string{both("home/bob/public_html", "bob", "")}},
		{"both", []string{"var/www/c", "home/bob/public_html"}, [][]string{both("var/www/c", "bob", "var/www/c"), both("home/bob/public_html", "bob", "")}},
		{"neither", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			h.drop(t, tc.drops...)
			start := h.detections
			wantRows(t, "bob", h.rows(h.scan(context.Background(), "bob")), tc.want...)
			if h.detections != start+1 {
				t.Errorf("%d discoveries, want 1", h.detections-start)
			}
		})
	}
}

// The default scan finds the same files without the YARA pass.
func TestDefaultAccountScanCoversOwnedSites(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/c")
	path := h.p("var/www/c/wp-content/plugins/shop/load.php")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(wholeFileShell), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := RunAccountScan(h.cfg, nil, "bob")
	for _, want := range []string{h.p("var/www/c/c99.php"), path} {
		if !slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.FilePath == want && f.Site != nil && f.TenantID == "bob" }) {
			t.Errorf("no finding for %s in %q", want, h.rows(findings))
		}
	}
	if scans := h.yara.scans(); len(scans) != 0 {
		t.Errorf("default scan ran YARA on %q", scans)
	}
}

// The PHP pass reads only the WordPress directories of a document root. A
// site around such a root, or inside one, takes none of them out.
func TestAccountScanPHPInNestedSites(t *testing.T) {
	h := newAccountSiteHost(t)
	h.dir(t, "home/bob/public_html")
	h.own(uidBob, "home/bob", "home/bob/public_html")
	plugin := "home/bob/public_html/wp-content/plugins/shop"
	h.dir(t, plugin)
	h.own(uidBob, "home/bob/public_html/wp-content", "home/bob/public_html/wp-content/plugins", plugin)
	h.declare(t, "home/bob", plugin)
	path := h.p(plugin + "/load.php")
	if err := os.WriteFile(path, []byte(wholeFileShell), 0o644); err != nil {
		t.Fatal(err)
	}
	if findings := RunAccountScan(h.cfg, nil, "bob"); !slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.FilePath == path }) {
		t.Errorf("no finding for %s in %q", path, h.rows(findings))
	}
}

var overlapRows = map[string][][]string{
	"alice": {
		both("var/www/a/b", "alice", "var/www/a/b"),
		both("home/alice/public_html", "alice", "home/alice/public_html"),
		both("home/alice/public_html/blog", "alice", "home/alice/public_html/blog"),
		both("home/alice/plain", "alice", ""),
		both("home/alice/none", "alice", "home/alice/none"),
		both("home/alice/bobsite", "alice", "home/alice/bobsite"),
	},
	"bob": {
		both("var/www/c", "bob", "var/www/c"),
		both("srv/bob", "bob", "srv/bob"),
		both("home/alice/bobsite", "bob", "home/alice/bobsite"),
		both("home/bob", "bob", "home/bob"),
	},
	"": {
		both("var/www/a", "", "var/www/a"),
		both("srv/none", "", "srv/none"),
		both("home/alice/none", "", "home/alice/none"),
	},
}

// A site belongs to the scan of its owner, whether the scans share a discovery
// or not. The scan of a home also reports the sites of others inside it.
func TestAccountScansSplitOverlappingSites(t *testing.T) {
	for _, shared := range []bool{true, false} {
		h := overlapHost(t)
		start := h.detections
		ctx := context.Background()
		if shared {
			ctx = WithSiteRoots(ctx, h.cfg)
		}
		var wg sync.WaitGroup
		got := make([][]string, 3)
		accounts := []string{"alice", "bob", ""}
		for i, account := range accounts {
			wg.Go(func() { got[i] = h.rows(h.scan(ctx, account)) })
		}
		wg.Wait()
		for i, account := range accounts {
			wantRows(t, "scan of "+account, got[i], overlapRows[account]...)
		}
		// Of the 11 files, three are in a home and in a site with its own walk:
		// blog, bobsite and none. A document root right below its home is not.
		if n := len(h.yara.scans()); n != 14 {
			t.Errorf("YARA read %d files, want 14", n)
		}
		if want := map[bool]int{true: 1, false: 3}[shared]; h.detections != start+want {
			t.Errorf("%d discoveries, want %d", h.detections-start, want)
		}
	}
}

// A site can hold the homes. Each account scan still covers its home, and the
// walk of the site reads all of them.
func TestAccountScanSiteAroundHomes(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "srv/homes", "srv/homes/alice/public_html", "srv/homes/alice/none", "srv/homes/bob/www")
	h.declare(t, "srv/homes", "srv/homes/alice/none")
	withAccountHomeRoots(t, h.p("srv/homes"))
	wantRows(t, "alice", h.rows(h.scan(context.Background(), "alice")), both("srv/homes/alice/public_html", "alice", "srv/homes"), both("srv/homes/alice/none", "alice", "srv/homes/alice/none"))
	wantRows(t, "unowned", h.rows(h.scan(context.Background(), "")), both("srv/homes", "", "srv/homes"), both("srv/homes/alice/public_html", "", "srv/homes"),
		both("srv/homes/bob/www", "", "srv/homes"), both("srv/homes/alice/none", "", "srv/homes/alice/none"))
}

// The checks that read only homes have no scan in the site of bob in the home
// of alice yet. What they find there stays with the home, once.
func TestAccountScanKeepsHomeCheckRowsOfForeignSite(t *testing.T) {
	h := overlapHost(t)
	want := h.plant(t, h.p("home/alice/bobsite/sub"), ".htaccess")
	for account, owns := range map[string]bool{"alice": true, "bob": false, "": false} {
		findings := RunAccountScanWithOptions(context.Background(), h.cfg, nil, account, DefaultAccountScanOptions(h.cfg))
		got := slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.FilePath == want && f.TenantID == account })
		if got != owns {
			t.Errorf("scan of %q reports %s: %t", account, want, got)
		}
	}
}

// A document root that links into a site is read through the link as before.
// The scan of the site's owner reads the site as well.
func TestAccountScanDocumentRootLinksToSite(t *testing.T) {
	for owner, uid := range map[string]uint32{"alice": uidAlice, "bob": uidBob} {
		h := newAccountSiteHost(t)
		h.drop(t, "srv/shop", "srv/shop/deep")
		h.own(uid, "srv/shop", "srv/shop/deep")
		h.declare(t, "srv/shop")
		h.dir(t, "home/alice")
		h.link(t, h.p("srv/shop/deep"), "home/alice/public_html")
		site := [][]string{both("srv/shop", owner, "srv/shop"), both("srv/shop/deep", owner, "srv/shop")}
		home := [][]string{{"webshell @/home/alice/public_html/c99.php alice", "yara_scan_incomplete: YARA deep scan could not cover 1 location(s)"}}
		if owner == "alice" {
			home = append(home, site...)
		} else {
			wantRows(t, "bob", h.rows(h.scan(context.Background(), "bob")), site...)
		}
		wantRows(t, "alice", h.rows(h.scan(context.Background(), "alice")), home...)
	}
}

// Neither a directory, a link nor a change alice makes takes a finding out of
// the scan of bob or of a site without an owner.
func TestTenantCannotHideRowsOfAnotherSite(t *testing.T) {
	bob := [][]string{both("var/www/c", "bob", "var/www/c"), both("var/www/c/x", "bob", "var/www/c")}
	none := [][]string{both("var/www/a", "", "var/www/a"), both("srv/open", "", "srv/open")}
	for name, arrange := range map[string]func(t *testing.T, h *accountSiteHost){
		"control": func(*testing.T, *accountSiteHost) {},
		"directory of alice inside the site": func(t *testing.T, h *accountSiteHost) {
			h.own(uidAlice, "var/www/c/x")
		},
		"alice links her site into the site of bob": func(t *testing.T, h *accountSiteHost) {
			h.own(uidAlice, "var/www/c/x")
			h.aliceLink(t, "var/www/c/x", "srv/alice/current")
			h.declare(t, "srv/open", "srv/alice/current")
		},
		"alice links her site to the site of bob": func(t *testing.T, h *accountSiteHost) {
			h.aliceLink(t, "var/www/c", "srv/alice/current")
			h.declare(t, "srv/open", "srv/alice/current")
		},
		"alice links her document root to the site of bob": func(t *testing.T, h *accountSiteHost) {
			h.dir(t, "home/alice")
			h.aliceLink(t, "var/www/c", "home/alice/public_html")
		},
		"alice links her site to a site without an owner": func(t *testing.T, h *accountSiteHost) {
			h.aliceLink(t, "srv/open", "srv/alice/current")
			h.declare(t, "srv/open", "srv/alice/current")
		},
		"alice replaces her nested site during the scan": func(t *testing.T, h *accountSiteHost) {
			b := h.p("var/www/a/b")
			h.yara.onScan = sync.OnceFunc(func() {
				if err := os.Rename(b, b+".old"); err != nil {
					t.Error(err)
				}
				if err := os.Symlink(h.p("var/www/a"), b); err != nil {
					t.Error(err)
				}
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			h.drop(t, "var/www/c", "var/www/c/x", "var/www/a", "srv/open")
			h.dir(t, "srv/alice")
			h.own(uidAlice, "srv/alice")
			h.declare(t, "srv/open")
			arrange(t, h)
			// alice's tricks may cost completeness, which every scan says.
			files := func(findings []alert.Finding) []string {
				return h.rows(slices.DeleteFunc(findings, func(f alert.Finding) bool { return f.Check == "site_discovery_gap" }))
			}
			ctx := WithSiteRoots(context.Background(), h.cfg)
			wantRows(t, "unowned", files(h.scan(ctx, "")), none...)
			wantRows(t, "bob", files(h.scan(ctx, "bob")), bob...)
		})
	}
}

const changedDuringScan = "account_scan: The site directory @/%s changed during the scan, so findings may be missing or name other files. Check the directory, then scan again"

// swapDuringScan replaces the site var/www/c, once YARA has read its file, by
// a directory with files of the same names. The site is put back after the
// first check that misses it when back is set.
func (h *accountSiteHost) swapDuringScan(t *testing.T, back bool) context.Context {
	t.Helper()
	c := h.p("var/www/c")
	// The scan starts from the site as it was found.
	ctx := WithSiteRoots(context.Background(), h.cfg)
	siteRootsFrom(ctx, h.cfg)
	var mu sync.Mutex
	swapped := false
	rename := func(from, to string) {
		if err := os.Rename(from, to); err != nil {
			t.Error(err)
		}
	}
	h.yara.onScan = sync.OnceFunc(func() {
		mu.Lock()
		defer mu.Unlock()
		rename(c, c+".old")
		rename(h.p("srv/other"), c)
		swapped = true
	})
	prev := siteRootReopen
	t.Cleanup(func() { siteRootReopen = prev })
	siteRootReopen = func(path string) (os.FileInfo, error) {
		mu.Lock()
		defer mu.Unlock()
		info, err := prev(path)
		if back && swapped && path == c {
			rename(c, h.p("srv/other"))
			rename(c+".old", c)
			swapped = false
		}
		return info, err
	}
	return ctx
}

// A site that changes keeps its findings, bound to the directory they came
// from, and the scan is not complete. An owner who renames the site hides
// nothing, and no quarantine touches the directory that took its place.
func TestAccountScanKeepsRowsOfChangedSite(t *testing.T) {
	const plugin = "wp-content/plugins/shop/load.php"
	body := []byte(wholeFileShell + "// dormant malware")
	for _, tc := range []struct {
		name          string
		back, covered bool
	}{{name: "replaced"}, {name: "put back", back: true}, {name: "below a fix root", covered: true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			for _, dir := range []string{"var/www/c", "srv/other"} {
				path := h.p(dir + "/" + plugin)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0o644); err != nil {
					t.Fatal(err)
				}
				h.drop(t, dir)
			}
			if tc.covered {
				fixQuarantineAllowedRoots = []string{h.p("var/www")}
			}
			want := diskBinding(t, h.p("var/www/c"), uidBob)
			findings := h.scan(h.swapDuringScan(t, tc.back), "bob")
			note := strings.ReplaceAll(changedDuringScan, "%s", "var/www/c")
			if rows := h.rows(findings); !slices.Contains(rows, note) {
				t.Errorf("the change is not reported: %q", rows)
			}
			kept := false
			for _, f := range findings {
				if f.FilePath == "" {
					continue
				}
				kept = kept || f.Check == "yara_match_scheduled"
				if f.TenantID != "bob" || f.Site == nil || *f.Site != *want {
					t.Errorf("%s %s of %q bound to %+v, want %+v", f.Check, f.FilePath, f.TenantID, f.Site, want)
				}
			}
			if !kept {
				t.Fatalf("the finding made before the change is gone: %q", h.rows(findings))
			}
			if tc.back {
				return
			}
			h.own(uidAlice, "var/www/c")
			for _, name := range []string{"c99.php", plugin} {
				path := h.p("var/www/c/" + name)
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				f := siteScanFinding(path, want)
				res, eligible := h.operator(want).QuarantineFindingFile(f)
				if !eligible || res.Success || !strings.Contains(res.Error, "was replaced, moved or changed owner") {
					t.Errorf("%s: %+v, %v, want a refusal", name, res, eligible)
				}
				if after, err := os.ReadFile(path); err != nil || !slices.Equal(after, before) {
					t.Errorf("%s of the other owner changed: %v", name, err)
				}
			}
			if moved := h.quarantined(t); len(moved) != 0 {
				t.Errorf("quarantine holds %q", moved)
			}
		})
	}
}

func TestAccountScanUnknownAccount(t *testing.T) {
	const unknown = "account_scan: Account 'typo' not found"
	const gap = "account_scan: Account 'typo' has no home directory. CSM could not resolve every web server site, so it cannot tell whether the account owns one. Run csm doctor for the reasons"
	for _, tc := range []struct {
		name    string
		arrange func(h *accountSiteHost)
		want    []string
	}{
		{"complete", func(*accountSiteHost) {}, []string{unknown}},
		{"unread site", func(h *accountSiteHost) { h.fail[h.p("var/www/a")] = os.ErrPermission }, []string{gap}},
		{"failed owner lookup", func(h *accountSiteHost) { h.own(uidBroken, "var/www/a") }, []string{gap}},
		{"LiteSpeed", func(h *accountSiteHost) { h.set(func(i *platform.Info) { i.WebServer = platform.WSLiteSpeed }) }, []string{gap}},
	} {
		h := newAccountSiteHost(t)
		h.drop(t, "var/www/c")
		tc.arrange(h)
		wantRows(t, tc.name, h.rows(h.scan(context.Background(), "typo")), tc.want)
	}
	h := newAccountSiteHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wantRows(t, "canceled", h.rows(h.scan(ctx, "typo")))
}

// A gap elsewhere is reported once and takes no finding away.
func TestAccountScanReportsDiscoveryGap(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/a", "var/www/c", "home/bob/public_html")
	h.fail[h.p("var/www/a/b")] = os.ErrPermission
	gap := []string{"site_discovery_gap: CSM could not resolve every web server site, so this scan may not cover all of them. Run csm doctor for the reasons"}
	bob := slices.Concat(both("var/www/c", "bob", "var/www/c"), both("home/bob/public_html", "bob", ""))
	wantRows(t, "one account", h.rows(h.scan(context.Background(), "bob")), bob, gap)
	ctx := WithSiteRoots(context.Background(), h.cfg)
	wantRows(t, "account of a job", h.rows(h.scan(ctx, "bob")), bob)
	wantRows(t, "last pass of a job", h.rows(h.scan(ctx, "")), both("var/www/a", "", "var/www/a"), gap)
}

// withSiteAccounts lets the real account policy decide who owns a site.
func withSiteAccounts(t *testing.T, users ...string) {
	t.Helper()
	siteOwner = nil
	passwd := filepath.Join(t.TempDir(), "passwd")
	content := strings.Join(append(users, ""), ":100::/nonexistent:/bin/sh\n")
	if err := os.WriteFile(passwd, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.SetPasswdPathForTest(passwd))
}

// Two logins with one UID, and nobody, own no site.
func TestAccountScanLeavesOutUncertainOwners(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "srv/shared", "srv/nobody")
	h.own(1010, "srv/shared")
	h.own(65534, "srv/nobody")
	h.declare(t, "srv/shared", "srv/nobody")
	withSiteAccounts(t, "one:x:1010", "two:x:1010", "nobody:x:65534")
	ctx := WithSiteRoots(context.Background(), h.cfg)
	for _, account := range []string{"one", "two", "nobody"} {
		if got := h.rows(h.scan(ctx, account)); len(got) != 1 || !strings.HasPrefix(got[0], "account_scan: ") {
			t.Errorf("scan of %s reports %q", account, got)
		}
	}
	got := h.rows(h.scan(ctx, ""))
	for _, want := range slices.Concat(both("srv/shared", "", "srv/shared"), both("srv/nobody", "", "srv/nobody")) {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

// A scan started by an automatic response covers what it covered before sites
// were found: the home, with every site in it, and nothing else.
func TestHomesOnlyScanIgnoresSites(t *testing.T) {
	h := overlapHost(t)
	start := h.detections
	opts := FullScanOptions(h.cfg, false)
	opts.HomesOnly = true
	got := h.rows(RunAccountScanWithOptions(context.Background(), h.cfg, nil, "alice", opts))
	var want [][]string
	for _, dir := range []string{"public_html", "public_html/blog", "bobsite", "plain", "none"} {
		want = append(want, both("home/alice/"+dir, "alice", ""))
	}
	wantRows(t, "alice", got, want...)
	if err := os.RemoveAll(h.p("home/bob")); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "bob", h.rows(RunAccountScanWithOptions(context.Background(), h.cfg, nil, "bob", opts)), []string{"account_scan: Account 'bob' not found"})
	if h.detections != start {
		t.Errorf("%d discoveries, want none", h.detections-start)
	}
}

func TestPanelAccountScanIgnoresSites(t *testing.T) {
	for _, panel := range []platform.Panel{platform.PanelCPanel, platform.PanelPlesk, platform.PanelDA} {
		h := overlapHost(t)
		withInventoryPanel(t, panel)
		h.drop(t, "home/bob/public_html")
		h.cfg.AccountRoots = []string{h.p("srv/bob")}
		start := h.detections
		homes := FullScanOptions(h.cfg, false)
		homes.HomesOnly = true
		for _, account := range []string{"alice", "bob"} {
			want := h.rows(RunAccountScanWithOptions(context.Background(), h.cfg, nil, account, homes))
			wantRows(t, string(panel)+" "+account, h.rows(h.scan(context.Background(), account)), want)
			if len(want) == 0 {
				t.Errorf("%s: control: no findings for %s", panel, account)
			}
		}
		if h.detections != start {
			t.Errorf("%s: %d discoveries, want none", panel, h.detections-start)
		}
	}
}

// An account scan is a report. The host's findings and baselines stay.
func TestAccountScanKeepsHostState(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/a", "var/www/c", "home/bob/public_html")
	h.wordpress(t, "var/www/c", "c_wp", "")
	st, err := state.Open(h.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.SetLatestFindings([]alert.Finding{{Check: "webshell", Message: "earlier", FilePath: h.p("var/www/c/gone.php")}})
	files := func() map[string]time.Time {
		out := map[string]time.Time{}
		entries, err := os.ReadDir(h.cfg.StatePath)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				t.Fatal(err)
			}
			out[e.Name()] = info.ModTime()
		}
		return out
	}
	before := files()
	for _, account := range []string{"bob", ""} {
		for _, opts := range []AccountScanOptions{DefaultAccountScanOptions(h.cfg), FullScanOptions(h.cfg, false)} {
			if len(RunAccountScanWithOptions(context.Background(), h.cfg, st, account, opts)) == 0 {
				t.Fatalf("control: scan of %q found nothing", account)
			}
		}
	}
	if got := st.LatestFindings(); len(got) != 1 || got[0].Message != "earlier" {
		t.Errorf("latest findings %+v", got)
	}
	for name := range files() {
		if _, ok := before[name]; !ok {
			t.Errorf("scan wrote %s", name)
		}
	}
}

// A site has the time budget of a document root.
func TestSiteChecksHaveHeavyBudget(t *testing.T) {
	for _, c := range append(slices.Clip(siteContentChecks), namedCheck{name: "site_yara"}) {
		if timeoutFor(c.name) != timeoutFor("yara_deep") {
			t.Errorf("%s may run for %s only", c.name, timeoutFor(c.name))
		}
	}
}

// A site that runs out of time keeps the findings of the sites before it.
func TestAccountScanKeepsFinishedSitesOnTimeout(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "srv/bob", "var/www/c")
	h.own(uidBob, "srv/bob")
	h.declare(t, "srv/bob")
	ctx, sites := withAccountSites(context.Background(), h.cfg, "bob", DefaultAccountScanOptions(h.cfg))
	ctx = context.WithValue(ctx, accountSitesKey{}, sites)
	partial := &accountScanPartialResults{}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, accountScanPartialKey{}, partial))
	siteContentCheck(nil, func(ctx context.Context, _ *config.Config, site string, findings *[]alert.Finding) {
		if site == h.p("var/www/c") {
			cancel()
			return
		}
		*findings = append(*findings, alert.Finding{FilePath: site})
	})(ctx, h.cfg, nil)
	if got := partial.snapshot(); len(got) != 1 || got[0].FilePath != h.p("srv/bob") {
		t.Errorf("kept %+v", got)
	}
}

// The files of one site are quarantined although another site of the owner
// was replaced after the scan. The owner has no home.
func TestScanQuarantineContinuesPastChangedSite(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "srv/bob", "srv/last", "var/www/c", "var/www/a/b")
	h.own(uidBob, "srv/bob", "srv/last")
	h.declare(t, "srv/bob", "srv/last")
	findings := RunAccountScan(h.cfg, nil, "bob")
	last := h.p("srv/last")
	if err := os.Rename(last, last+".old"); err != nil {
		t.Fatal(err)
	}
	h.drop(t, "srv/last")
	actions := NewSiteActions(context.Background(), h.cfg)
	done := map[string]bool{}
	for _, f := range findings {
		res, eligible := SiteTarget{Actions: actions, Binding: f.Site}.QuarantineFindingFile(f)
		if !eligible {
			t.Errorf("%+v is not eligible", f)
		}
		done[strings.TrimPrefix(f.FilePath, h.root)] = res.Success
	}
	want := map[string]bool{"/srv/bob/c99.php": true, "/srv/last/c99.php": false, "/var/www/c/c99.php": true}
	if len(done) != len(want) {
		t.Fatalf("results %v, want %v", done, want)
	}
	for path, ok := range want {
		_, err := os.Lstat(h.p(path[1:]))
		if done[path] != ok || os.IsNotExist(err) != ok {
			t.Errorf("%s: quarantined %v, %v", path, done[path], err)
		}
	}
	if _, err := os.Lstat(h.p("var/www/a/b/c99.php")); err != nil {
		t.Errorf("file of alice: %v", err)
	}
}

// A server-wide scan covers every home and every site owner, once each.
func TestEnumerateScanAccountsOnPlainHost(t *testing.T) {
	list := func(h *accountSiteHost) string {
		accounts, err := EnumerateScanAccounts(context.Background(), h.cfg)
		if accounts == nil {
			t.Error("no list")
		}
		return strings.Join(accounts, " ") + map[bool]string{true: " and an error"}[err != nil]
	}
	h := newAccountSiteHost(t)
	h.dir(t, "home/bob")
	h.dir(t, "home/carol")
	if got := list(h); got != "alice bob carol" {
		t.Errorf("accounts %q", got)
	}
	// What an earlier cPanel left behind says nothing about this host.
	h.dir(t, "users")
	if err := os.WriteFile(h.p("users/dave"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.dir(t, "home/dave-old")
	prev := osFS
	osFS = registryOS{users: h.p("users")}
	if got := list(h); got != "alice bob carol dave-old" {
		t.Errorf("with an old registry: %q", got)
	}
	osFS = prev
	h.fail[h.p("var/www/c")] = os.ErrPermission
	if got := list(h); got != "alice bob carol dave-old" {
		t.Errorf("with a discovery gap: %q", got)
	}
	delete(h.fail, h.p("var/www/c"))
	// The site owners stay usable when the homes cannot be read.
	file := h.p("var/www/c/index.html")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	withAccountHomeRoots(t, file)
	if got := list(h); got != "alice bob and an error" {
		t.Errorf("without homes: %q", got)
	}
	h.declare(t)
	h.own(0, "var/www/a/b", "var/www/c")
	withAccountHomeRoots(t, h.p("absent"))
	if got := list(h); got != "" {
		t.Errorf("without accounts: %q", got)
	}
}

func TestUnownedSiteScanNeedsPlainHost(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/a")
	opts := FullScanOptions(h.cfg, false)
	wantRows(t, "plain", h.rows(RunUnownedSiteScan(context.Background(), h.cfg, nil, opts)), both("var/www/a", "", "var/www/a"))
	withInventoryPanel(t, platform.PanelCPanel)
	wantRows(t, "panel", h.rows(RunUnownedSiteScan(context.Background(), h.cfg, nil, opts)))
}

// The whole of a server-wide scan on a host with every kind of owner: each
// planted file is reported, outside the homes exactly once, and nothing the
// scan of the homes alone reports goes missing.
func TestAllAccountsReportEveryFile(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/a", "var/www/a/b", "var/www/c",
		"srv/none", "srv/shared", "srv/nobody",
		"home/alice/public_html", "home/alice/public_html/blog", "home/alice/bobsite", "home/alice/bobsite/more", "home/alice/none", "home/alice/shared", "home/alice/plain",
		"home/bob/public_html", "home/carol/www")
	h.own(uidAlice, "home/alice/public_html", "home/alice/public_html/blog")
	h.own(uidBob, "home/alice/bobsite", "home/alice/bobsite/more")
	h.own(1010, "srv/shared", "home/alice/shared")
	h.own(65534, "srv/nobody")
	h.declare(t, "srv/none", "srv/shared", "srv/nobody", "home/alice/public_html", "home/alice/public_html/blog",
		"home/alice/bobsite", "home/alice/bobsite/more", "home/alice/none", "home/alice/shared")
	// Only checks of a home report these.
	planted := map[string]string{}
	for _, dir := range []string{"home/alice/public_html/sub", "home/alice/bobsite", "home/alice/bobsite/sub", "home/alice/none/sub", "home/bob/public_html/sub"} {
		planted[h.plant(t, h.p(dir), ".htaccess")] = "htaccess_injection"
	}
	for _, dir := range []string{"home/alice/bobsite/wp-content/uploads", "home/alice/public_html/wp-content/uploads"} {
		h.dir(t, dir)
		path := h.p(dir + "/load.php")
		if err := os.WriteFile(path, []byte(wholeFileShell), 0o644); err != nil {
			t.Fatal(err)
		}
		planted[path] = ""
	}
	withSiteAccounts(t, "alice:x:1001", "bob:x:1003", "one:x:1010", "two:x:1010", "nobody:x:65534")

	type row struct{ check, path string }
	all := func(homesOnly bool) map[row]int {
		t.Helper()
		ctx := WithSiteRoots(context.Background(), h.cfg)
		accounts, err := EnumerateScanAccounts(ctx, h.cfg)
		if err != nil || !slices.Equal(accounts, []string{"alice", "bob", "carol"}) {
			t.Fatalf("accounts %q, %v", accounts, err)
		}
		opts := FullScanOptions(h.cfg, false)
		opts.HomesOnly = homesOnly
		var findings []alert.Finding
		for _, account := range accounts {
			findings = append(findings, RunAccountScanWithOptions(ctx, h.cfg, nil, account, opts)...)
		}
		if !homesOnly {
			findings = append(findings, RunUnownedSiteScan(ctx, h.cfg, nil, opts)...)
		}
		rows := map[row]int{}
		for _, f := range findings {
			rows[row{f.Check, strings.TrimPrefix(f.FilePath, h.root)}]++
		}
		return rows
	}
	before, now := all(true), all(false)
	for r := range before {
		if now[r] == 0 {
			t.Errorf("%s %s is no longer reported", r.check, r.path)
		}
	}
	files := 0
	err := filepath.WalkDir(h.root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.Name() != "c99.php" {
			return err
		}
		files++
		for _, check := range []string{"webshell", "yara_match_scheduled"} {
			r := row{check, strings.TrimPrefix(path, h.root)}
			if n := now[r]; n == 0 || n > 1 && !strings.HasPrefix(r.path, "/home/alice/") {
				t.Errorf("%s %s reported %d times", r.check, r.path, n)
			}
		}
		return nil
	})
	if err != nil || files != 15 {
		t.Fatalf("%d planted files, %v", files, err)
	}
	for path, check := range planted {
		found := false
		for r := range before {
			found = found || r.path == strings.TrimPrefix(path, h.root) && (check == "" || r.check == check)
		}
		if !found {
			t.Errorf("control: the homes alone do not report %s", path)
		}
	}
}

// A site in a plugin directory of another site stops the walk around it. Its
// own walk then reads what that one would have read.
func TestAccountScanSiteBelowPlugins(t *testing.T) {
	h := newAccountSiteHost(t)
	path := h.put(t, "var/www/a"+pluginFile, wholeFileShell)
	site := strings.TrimPrefix(filepath.Dir(path), h.root+"/")
	page := h.put(t, site+"/pages/login.html", officePhishHTML+strings.Repeat(" ", 3500))
	h.own(uidBob, site)
	h.declare(t, site)
	for account, want := range map[string]bool{"bob": true, "": false} {
		findings := RunAccountScanWithOptions(context.Background(), h.cfg, nil, account, DefaultAccountScanOptions(h.cfg))
		for _, file := range []string{path, page} {
			if got := slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.FilePath == file }); got != want {
				t.Errorf("scan of %q reports %s: %v", account, file, got)
			}
		}
	}
}

// The PHP pass starts in the WordPress directories of a site. Where these lie
// in another site, they belong to the scan of that one.
func TestAccountScanSiteIsWordPressDirectory(t *testing.T) {
	for _, tc := range []struct {
		name, outer, site, file string
		want                    map[string]bool
	}{
		{"wp-content", "srv/www", "srv/www/wp-content", "srv/www/wp-content/plugins/z/load.php", map[string]bool{"bob": true, "": false}},
		{"plugins", "srv/www", "srv/www/wp-content/plugins", "srv/www/wp-content/plugins/z/load.php", map[string]bool{"bob": true, "": false}},
		{"wp-content in a home that is a site", "home/bob", "home/bob/wp-content", "home/bob/wp-content/plugins/z/load.php", map[string]bool{"bob": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			path := h.put(t, tc.file, wholeFileShell)
			if tc.outer == "home/bob" {
				h.own(uidBob, tc.outer)
			}
			h.own(uidBob, tc.site)
			h.declare(t, tc.outer, tc.site)
			for account, want := range tc.want {
				findings := RunAccountScanWithOptions(context.Background(), h.cfg, nil, account, DefaultAccountScanOptions(h.cfg))
				if got := slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.FilePath == path }); got != want {
					t.Errorf("scan of %q reports the file: %v, want %v: %q", account, got, want, h.rows(findings))
				}
			}
		})
	}
}

// The file index reads homes. A full scan without one leaves it out: it would
// count as unfinished, or read the homes of every account.
func TestFullScanWithoutHomeSkipsFileIndex(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/a", "var/www/c")
	upload := h.put(t, "home/alice/public_html/wp-content/uploads/load.php", wholeFileShell)
	reported := func(f alert.Finding) bool { return f.FilePath == upload }
	if !slices.ContainsFunc(h.scan(context.Background(), "alice"), reported) {
		t.Fatal("control: the file index does not report the upload")
	}
	for _, account := range []string{"bob", ""} {
		ctx, completion := withIncompleteCheckCollector(context.Background())
		findings := h.scan(ctx, account)
		if len(findings) == 0 {
			t.Errorf("control: scan of %q found nothing", account)
		}
		if slices.ContainsFunc(findings, reported) || completion.contains("file_index") {
			t.Errorf("scan of %q ran the file index: %q", account, h.rows(findings))
		}
	}
}

// Every check that covers sites, at the depth it has in a document root, plus
// the crontab of an owner without a home.
func TestAccountScanSiteChecks(t *testing.T) {
	h := newAccountSiteHost(t)
	deep := "var/www/c/1/2/3/4/5/6/7"
	h.drop(t, deep)
	page := h.put(t, deep+"/login.html", officePhishHTML+strings.Repeat(" ", 3500))
	plugin := h.put(t, "var/www/c"+pluginFile, wholeFileShell)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	cron := filepath.Join(cronSpoolDir(), "bob")
	osFS = crontabOS{OS: prev, path: cron, data: "* * * * * SEED PRNG defunct-kernel\n"}
	findings := RunAccountScan(h.cfg, nil, "bob")
	for path, check := range map[string]string{h.p(deep + "/c99.php"): "webshell", page: "phishing_page", plugin: "", cron: "suspicious_crontab"} {
		if !slices.ContainsFunc(findings, func(f alert.Finding) bool {
			return f.FilePath == path && f.TenantID == "bob" && (check == "" || f.Check == check && !strings.Contains(f.Details, "Account: \n"))
		}) {
			t.Errorf("no %s finding for %s in %+v", check, path, findings)
		}
	}
}

type crontabOS struct {
	OS
	path, data string
}

func (c crontabOS) ReadFile(name string) ([]byte, error) {
	if name == c.path {
		return []byte(c.data), nil
	}
	return c.OS.ReadFile(name)
}

// The YARA pass of sites reads images last and keeps to ignore_paths.
func TestAccountScanSiteYARAPasses(t *testing.T) {
	h := newAccountSiteHost(t)
	h.dir(t, "srv/bob")
	h.own(uidBob, "srv/bob")
	h.declare(t, "srv/bob")
	h.drop(t, "srv/bob")
	image := h.put(t, "var/www/c/a.jpg", "dormant malware")
	h.put(t, "var/www/c/z.php", "code")
	h.cfg.Suppressions.IgnorePaths = []string{"bo?"} // only the directory itself
	yaraFiles := func(respect bool) []string {
		var files []string
		for _, f := range RunAccountScanWithOptions(context.Background(), h.cfg, nil, "bob", FullScanOptions(h.cfg, respect)) {
			if f.Check == "yara_match_scheduled" {
				files = append(files, f.FilePath)
			}
		}
		return files
	}
	if got := yaraFiles(true); !slices.Equal(got, []string{image}) {
		t.Errorf("with ignore_paths: %q", got)
	}
	// The companion sweep reads the code once more after the pass.
	if got := h.yara.scans(); !slices.Equal(got, []string{"code", "dormant malware", "code"}) {
		t.Errorf("order %q", got)
	}
	if got := yaraFiles(false); len(got) != 2 {
		t.Errorf("without ignore_paths: %q", got)
	}
}

// A linked home and its sites are one place. A site without an owner in it is
// part of the scan of the account.
func TestAccountScanLinkedHome(t *testing.T) {
	h := newAccountSiteHost(t)
	path := h.put(t, "data/alice/www/none"+pluginFile, wholeFileShell)
	h.link(t, h.p("data/alice"), "home/alice")
	h.declare(t, "data/alice/www/none")
	if findings := RunAccountScan(h.cfg, nil, "alice"); !slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.FilePath == path }) {
		t.Errorf("no finding for %s in %q", path, h.rows(findings))
	}
}

// A site of root inside the site of an account has no owner. The scan of that
// account covers it, once. Discovery refuses one of a service user there, and
// its files stay part of the site around it.
func TestAccountScanUnownedSiteInOwnedSite(t *testing.T) {
	for uid, site := range map[uint32]string{0: "var/www/c/static", uidSystem: "var/www/c"} {
		h := newAccountSiteHost(t)
		h.drop(t, "var/www/c", "var/www/c/static")
		h.own(uid, "var/www/c/static")
		h.declare(t, "var/www/c/static")
		ctx := WithSiteRoots(context.Background(), h.cfg)
		wantRows(t, "bob", h.rows(h.scan(ctx, "bob")), both("var/www/c", "bob", "var/www/c"), both("var/www/c/static", "bob", site))
		if got := h.scan(ctx, ""); slices.ContainsFunc(got, func(f alert.Finding) bool { return f.FilePath != "" }) {
			t.Errorf("unowned: %q", h.rows(got))
		}
	}
}

// The walk of the home reads a site that is one of its document roots. A
// change there makes the scan incomplete too.
func TestAccountScanReportsChangedSiteInHome(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "home/bob/public_html")
	h.own(uidBob, "home/bob/public_html")
	h.declare(t, "home/bob/public_html")
	site := h.p("home/bob/public_html")
	h.yara.onScan = sync.OnceFunc(func() {
		if err := os.Rename(site, site+".old"); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(site, 0o755); err != nil {
			t.Error(err)
		}
	})
	rows := h.rows(h.scan(WithSiteRoots(context.Background(), h.cfg), "bob"))
	if want := strings.ReplaceAll(changedDuringScan, "%s", "home/bob/public_html"); !slices.Contains(rows, want) {
		t.Errorf("rows %q, want %q", rows, want)
	}
}

// Conditional configuration is enough to scan a site for its owner. It lets no
// scan change a file there.
func TestAccountScanConditionalSite(t *testing.T) {
	h := conditionalSiteHost(t, "srv/shop")
	h.drop(t, "srv/shop")
	h.put(t, "srv/shop"+pluginFile, wholeFileShell+"?>\n<p>site</p>\n")
	if accounts, err := EnumerateScanAccounts(context.Background(), h.cfg); err != nil || !slices.Contains(accounts, "bob") {
		t.Errorf("accounts %q, %v", accounts, err)
	}
	findings := RunAccountScan(h.cfg, nil, "bob")
	names := map[string]bool{}
	actions := NewSiteActions(context.Background(), h.cfg)
	for _, f := range findings {
		before, err := os.ReadFile(f.FilePath)
		if err != nil {
			t.Fatal(err)
		}
		names[filepath.Base(f.FilePath)] = f.TenantID == "bob"
		f.Severity = alert.Critical
		f.Check = "webshell"
		res, eligible := SiteTarget{Actions: actions, Binding: f.Site}.QuarantineFindingFile(f)
		if !eligible || res.Success || !strings.Contains(res.Error, "the web server configuration alone does not allow changes") {
			t.Errorf("%s: %+v, %v, want a refusal", f.FilePath, res, eligible)
		}
		if after, err := os.ReadFile(f.FilePath); err != nil || !slices.Equal(after, before) {
			t.Errorf("%s changed: %v", f.FilePath, err)
		}
	}
	if !names["c99.php"] || !names["load.php"] {
		t.Errorf("findings %q", h.rows(findings))
	}
	if moved := h.quarantined(t); len(moved) != 0 {
		t.Errorf("quarantine holds %q", moved)
	}
}

// A file beside a finding is reported after the walks. In a site that was
// replaced during the scan it is refused like every other.
func TestScanQuarantineRefusesCompanionInReplacedSite(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/c", "srv/other")
	h.put(t, "srv/other/x.php", "<?php\n@eval(base64_decode($_POST['x'])); system($_GET['c']); // dormant malware\n")
	fixQuarantineAllowedRoots = []string{h.p("var/www")}
	want := diskBinding(t, h.p("var/www/c"), uidBob)
	companion := h.p("var/www/c/x.php")
	findings := h.scan(h.swapDuringScan(t, false), "bob")
	h.own(uidAlice, "var/www/c")
	found := false
	for _, f := range findings {
		if f.FilePath == "" {
			continue
		}
		found = found || f.FilePath == companion && f.Severity == alert.Critical
		if f.Site == nil || *f.Site != *want {
			t.Errorf("%s %s bound to %+v, want %+v", f.Check, f.FilePath, f.Site, want)
		}
		if res, _ := h.operator(f.Site).QuarantineFindingFile(f); res.Success {
			t.Errorf("%s: %+v", f.FilePath, res)
		}
	}
	if !found {
		t.Errorf("control: no finding for %s in %q", companion, h.rows(findings))
	}
	if _, err := os.Stat(companion); err != nil {
		t.Error(err)
	}
}

// What the refusal of a replaced site advises works. Listing the site lifts it
// for a fix, but not for the quarantine of a scan: that needs a new scan.
func TestReplacedSiteAdviceWorks(t *testing.T) {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/c")
	path := h.p("var/www/c/c99.php")
	old := *diskBinding(t, h.p("var/www/c"), uidBob)
	old.Ino++
	fix := func() RemediationResult {
		return h.operator(&old).ApplyFix(context.Background(), "webshell", "", "", path)
	}
	quarantine := func(site *alert.SiteBinding) RemediationResult {
		res, _ := h.operator(site).QuarantineFindingFile(siteScanFinding(path, site))
		return res
	}
	if res := fix(); res.Success || !strings.Contains(res.Error, "add it to account_roots") {
		t.Errorf("fix: %+v", res)
	}
	for _, listed := range []bool{false, true} {
		if listed {
			fixQuarantineAllowedRoots = []string{h.p("var/www/c")}
		}
		if res := quarantine(&old); res.Success || !strings.HasSuffix(res.Error, "Check the directory, then scan again") {
			t.Errorf("quarantine, listed %v: %+v", listed, res)
		}
		if listed {
			if res := fix(); !res.Success {
				t.Errorf("fix after the site was listed: %+v", res)
			}
			h.drop(t, "var/www/c")
		}
		scanned := h.scan(context.Background(), "bob")
		i := slices.IndexFunc(scanned, func(f alert.Finding) bool { return f.FilePath == path && f.Check == "webshell" })
		if i < 0 {
			t.Fatalf("control: findings %q", h.rows(scanned))
		}
		if res := quarantine(scanned[i].Site); !res.Success {
			t.Errorf("quarantine after a new scan, listed %v: %+v", listed, res)
		}
		h.drop(t, "var/www/c")
	}
}

// Below a fix root the binding only guards the quarantine. A site that was
// replaced or got another owner is refused. In an unchanged one the file is
// moved or cleaned, and its record names no site: the restore needs none.
func TestScanQuarantineBelowFixRoot(t *testing.T) {
	for _, change := range []string{"none", "replaced", "owner"} {
		t.Run(change, func(t *testing.T) {
			h := newAccountSiteHost(t)
			fixQuarantineAllowedRoots = []string{h.p("var/www")}
			for _, dir := range []string{"var/www/c", "srv/other"} {
				h.drop(t, dir)
				h.put(t, dir+pluginFile, wholeFileShell+"?>\n<p>site</p>\n")
			}
			findings := RunAccountScan(h.cfg, nil, "bob")
			c := h.p("var/www/c")
			switch change {
			case "replaced":
				if err := os.Rename(c, c+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(h.p("srv/other"), c); err != nil {
					t.Fatal(err)
				}
			case "owner":
				h.own(uidAlice, "var/www/c")
			}
			done := map[string]bool{}
			for _, f := range findings {
				f.Severity = alert.Critical
				f.Check = "webshell"
				res, eligible := h.operator(f.Site).QuarantineFindingFile(f)
				if !eligible || res.Success != (change == "none") {
					t.Errorf("%s: %+v, %v", f.FilePath, res, eligible)
				}
				if change != "none" && (!strings.HasSuffix(res.Error, "Check the directory, then scan again") || strings.Contains(res.Error, "account_roots")) {
					t.Errorf("advice in %q", res.Error)
				}
				done[filepath.Base(f.FilePath)] = true
			}
			if !done["c99.php"] || !done["load.php"] {
				t.Errorf("control: findings %q", h.rows(findings))
			}
			records := h.quarantined(t)
			if (len(records) == 0) != (change != "none") {
				t.Errorf("quarantine holds %q", records)
			}
			for _, path := range records {
				if !strings.HasSuffix(path, ".meta") {
					continue
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var meta QuarantineMeta
				if err := json.Unmarshal(data, &meta); err != nil || meta.Site != nil {
					t.Errorf("record %s names %+v, %v", path, meta.Site, err)
				}
			}
		})
	}
}
