//go:build linux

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
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// droppedHost is a plain host whose served sites change between deep scans.
type droppedHost struct {
	*siteDiscovery
	cfg *config.Config
	st  *state.Store
}

func newDroppedHost(t *testing.T) *droppedHost {
	t.Helper()
	withInventoryPanel(t, platform.PanelNone)
	h := &droppedHost{siteDiscovery: newSiteDiscovery(t), cfg: &config.Config{}, st: errorLogTestStore(t)}
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceActive })
	return h
}

func (h *droppedHost) nginx(t *testing.T, extra string, sites ...string) {
	t.Helper()
	body := "http {\n"
	for _, site := range sites {
		body += "server {\n root @/" + site + ";\n}\n"
	}
	h.conf(t, "etc/nginx/nginx.conf", body+extra+"}\n")
}

func (h *droppedHost) apache(t *testing.T, sites ...string) {
	t.Helper()
	body := ""
	for _, site := range sites {
		body += "<VirtualHost *:80>\nDocumentRoot @/" + site + "\n</VirtualHost>\n"
	}
	h.conf(t, "etc/apache2/apache2.conf", body)
	h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
}

// serve creates the sites and makes Nginx name exactly these.
func (h *droppedHost) serve(t *testing.T, sites ...string) {
	t.Helper()
	for _, site := range sites {
		h.dir(t, site)
	}
	h.nginx(t, "", sites...)
}

func (h *droppedHost) scanWith(t *testing.T, ctx context.Context, checks ...namedCheck) []alert.Finding {
	t.Helper()
	ctx, gaps := WithCoverageGaps(ctx)
	findings, purge := runParallelWithContext(ctx, h.cfg, h.st, append(checks, namedCheck{"site_dropped", CheckSiteDropped}), "test", true)
	StoreLatestScanFindingsWithCoverage(h.st, purge, findings, gaps.Snapshot())
	var rows []alert.Finding
	for _, f := range h.st.LatestFindings() {
		if f.Check == siteDroppedCheck {
			rows = append(rows, f)
		}
	}
	return rows
}

func (h *droppedHost) scan(t *testing.T) []alert.Finding {
	t.Helper()
	return h.scanWith(t, context.Background())
}

// want scans once and compares the identities of the rows that are listed.
func (h *droppedHost) want(t *testing.T, step string, keys ...string) []alert.Finding {
	t.Helper()
	rows := h.scan(t)
	var got []string
	for _, f := range rows {
		got = append(got, strings.ReplaceAll(f.DedupKey, h.root, "@"))
		if f.Severity != alert.Warning || !strings.Contains(f.Details, "dismiss this finding") {
			t.Errorf("%s: row %+v, want a warning that says how to end it", step, f)
		}
	}
	slices.Sort(got)
	slices.Sort(keys)
	if !slices.Equal(got, keys) {
		t.Fatalf("%s: rows %q, want %q", step, got, keys)
	}
	return rows
}

func (h *droppedHost) saved(t *testing.T) string {
	t.Helper()
	raw, _ := h.st.GetRaw(siteDroppedStateKey)
	return raw
}

func (h *droppedHost) many(uid uint32, dir string, n int) []string {
	var sites []string
	for i := range n {
		site := fmt.Sprintf("%s/s%02d", dir, i)
		h.own(uid, site)
		sites = append(sites, site)
	}
	return sites
}

func mustContain(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("text %q lacks %q", text, part)
		}
	}
}

func TestSiteDroppedWarnsOncePerSite(t *testing.T) {
	h := newDroppedHost(t)
	dir := t.TempDir()
	var err error
	if h.st, err = state.Open(dir); err != nil {
		t.Fatal(err)
	}
	h.serve(t, "srv/a", "srv/b", "srv/c")
	h.want(t, "first run only records")
	h.nginx(t, "", "srv/c")
	if err = h.st.Close(); err != nil {
		t.Fatal(err)
	}
	if h.st, err = state.Open(dir); err != nil {
		t.Fatal(err)
	}
	rows := h.want(t, "after a restart", "site:@/srv/a", "site:@/srv/b")
	for _, f := range rows {
		mustContain(t, f.Message, "Site no longer scanned: "+f.FilePath)
		mustContain(t, f.Details, "No web server declaration leads to an existing site here.", "account_roots")
	}
	h.want(t, "still gone", "site:@/srv/a", "site:@/srv/b")
	saved := h.saved(t)
	h.want(t, "unchanged", "site:@/srv/a", "site:@/srv/b")
	if h.saved(t) != saved {
		t.Error("an unchanged host rewrote the stored sites")
	}
	h.nginx(t, "", "srv/a", "srv/c")
	h.want(t, "one is back", "site:@/srv/b")

	// The tier that does not own the check leaves its row alone.
	StoreLatestScanFindings(h.st, LatestPurgeCheckNamesForTier(TierCritical), nil)
	if !containsFindingCheck(h.st.LatestFindings(), siteDroppedCheck) {
		t.Error("a critical scan cleared the row")
	}
	if !deepCheckNames()["site_dropped"] || !slices.Contains(LatestPurgeCheckNamesForTier(TierDeep), siteDroppedCheck) {
		t.Error("the deep tier does not own site_dropped")
	}
}

func TestSiteDroppedReasons(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/refused", "srv/absent", "srv/hidden")
	h.want(t, "record")

	h.fail[h.p("srv/refused")] = os.ErrPermission
	if err := os.Remove(h.p("srv/absent")); err != nil {
		t.Fatal(err)
	}
	h.nginx(t, "include @/etc/nginx/missing.conf;\n", "srv/refused", "srv/absent")
	details := map[string]string{}
	for _, f := range h.want(t, "gone", "site:@/srv/refused", "site:@/srv/absent", "site:@/srv/hidden") {
		details[filepath.Base(f.FilePath)] = f.Details
	}
	// The same reason and remedy as csm doctor.
	for _, issue := range ResolveSiteRoots(context.Background(), h.cfg).Issues {
		name := filepath.Base(issue.Path)
		if name == "missing.conf" {
			name = "hidden"
		}
		mustContain(t, details[name], issue.Message(), issue.Remedy)
	}
	mustContain(t, details["refused"], "still names this site")
	mustContain(t, details["absent"], "still names this site", "directory does not exist")
	mustContain(t, details["hidden"], "could not read everything", "missing.conf")
}

func TestSiteDroppedEscapesNames(t *testing.T) {
	h := newDroppedHost(t)
	names := []string{"srv/bidi\u202e", "srv/bad\xff", `srv/back\slash`}
	h.serve(t, names...)
	h.apache(t, names[:2]...)
	h.want(t, "record")
	if n := strings.Count(h.saved(t), `"path"`); n != len(names) {
		t.Fatalf("recorded %d sites, want %d", n, len(names))
	}
	h.want(t, "still served")
	h.nginx(t, "")
	h.apache(t)
	for _, f := range h.want(t, "gone", `site:@/srv/bidi\u202e`, `site:@/srv/bad\xff`, `site:@/srv/back\\slash`) {
		if text := f.Message + f.Details + f.FilePath; strings.ContainsAny(text, "\u202e\ufffd") {
			t.Errorf("unescaped text %q", text)
		}
	}
}

// A release link gives the same declaration a new directory on each deploy.
func TestSiteDroppedFollowsReleaseLink(t *testing.T) {
	h := newDroppedHost(t)
	h.dir(t, "srv/app/r1")
	h.dir(t, "srv/app/r2")
	h.link(t, "r1", "srv/app/current")
	h.nginx(t, "", "srv/app/current")
	h.want(t, "record")
	if err := os.Remove(h.p("srv/app/current")); err != nil {
		t.Fatal(err)
	}
	h.link(t, "r2", "srv/app/current")
	h.want(t, "deployed")
	if err := os.Remove(h.p("srv/app/current")); err != nil {
		t.Fatal(err)
	}
	mustContain(t, h.want(t, "link gone", "site:@/srv/app/r2")[0].Details, "still names this site")
}

// A second declaration that CSM refuses still names the directory the link left.
func TestSiteDroppedRefusedDeclarationIsNoMove(t *testing.T) {
	h := newDroppedHost(t)
	h.dir(t, "srv/r1")
	h.dir(t, "srv/r2")
	h.link(t, h.p("srv/r1"), "srv/current")
	h.nginx(t, "", "srv/current", "srv/r1")
	h.want(t, "record")
	if err := os.Remove(h.p("srv/current")); err != nil {
		t.Fatal(err)
	}
	h.link(t, h.p("srv/r2"), "srv/current")
	h.fail[h.p("srv/r1")] = os.ErrPermission
	mustContain(t, h.want(t, "one moved, one refused", "site:@/srv/r1")[0].Details, "still names this site")
}

// userDirHost serves one UserDir site per name. The returned accounts and
// error are what the next discovery reads.
func userDirHost(t *testing.T, names ...string) (h *droppedHost, accounts *[]platform.SiteAccount, listErr *error) {
	t.Helper()
	h, accounts, listErr = newDroppedHost(t), new([]platform.SiteAccount), new(error)
	uid := uint32(os.Getuid())
	for _, name := range names {
		h.dir(t, "home/"+name+"/public_html")
		h.own(uid, "home/"+name, "home/"+name+"/public_html")
		*accounts = append(*accounts, platform.SiteAccount{UID: uid, Name: name, Home: h.p("home/" + name)})
	}
	prev := siteAccounts
	t.Cleanup(func() { siteAccounts = prev })
	siteAccounts = func() ([]platform.SiteAccount, error) { return *accounts, *listErr }
	withAccountRoots(t, h.p("home"))
	h.set(func(i *platform.Info) {
		i.ApacheState, i.NginxState = platform.ServiceActive, platform.ServiceInactive
	})
	h.dir(t, "srv/main")
	h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/srv/main\nUserDir public_html\n")
	h.want(t, "record")
	if n := strings.Count(h.saved(t), `"path"`); n != len(names)+1 {
		t.Fatalf("recorded %d sites, want %d: %s", n, len(names)+1, h.saved(t))
	}
	return h, accounts, listErr
}

// UserDir declares every user's site with the same text.
func TestSiteDroppedUserDirKeepsUsersApart(t *testing.T) {
	h, _, _ := userDirHost(t, "alice", "bob")
	if err := os.Remove(h.p("home/alice/public_html")); err != nil {
		t.Fatal(err)
	}
	rows := h.want(t, "one user removed the directory", "site:@/home/alice/public_html")
	mustContain(t, rows[0].Details, "No web server declaration leads to an existing site here.")
}

// Each broken user gets the reason csm doctor gives for that user.
func TestSiteDroppedUserDirReasons(t *testing.T) {
	h, accounts, _ := userDirHost(t, "alice", "bob", "carol", "dave")
	(*accounts)[0].UID++
	prev := userDirStat
	t.Cleanup(func() { userDirStat = prev })
	userDirStat = func(p string) (os.FileInfo, error) {
		if strings.Contains(p, "/bob/") || strings.Contains(p, "/carol/") {
			return nil, os.ErrPermission
		}
		return prev(p)
	}
	rows := h.want(t, "broken", "site:@/home/alice/public_html", "site:@/home/bob/public_html", "site:@/home/carol/public_html")
	details := map[string]string{}
	for _, f := range rows {
		details[f.FilePath] = f.Details
	}
	for path, reason := range map[string]string{"home/alice": "home not owned by the account", "home/bob/public_html": "folder unreadable", "home/carol/public_html": "folder unreadable"} {
		issues := ResolveSiteRoots(context.Background(), h.cfg).Issues
		i := slices.IndexFunc(issues, func(i SiteIssue) bool { return i.Path == h.p(path) })
		if i < 0 {
			t.Fatalf("doctor has no problem for %s: %+v", path, issues)
		}
		site := h.p(strings.TrimSuffix(path, "/public_html") + "/public_html")
		mustContain(t, details[site], "still names this site", reason, issues[i].Message(), issues[i].Remedy)
	}
}

// A fault no tenant can cause is one row, whoever owns the sites it hides.
func TestSiteDroppedHostWideGapIsOneRow(t *testing.T) {
	t.Run("variable root", func(t *testing.T) {
		h := newDroppedHost(t)
		var sites []string
		for i := range 40 {
			site := fmt.Sprintf("srv/s%02d", i)
			h.own(uint32(5000+i), site)
			sites = append(sites, site)
		}
		h.serve(t, append(sites, "srv/keep")...)
		h.want(t, "record")
		h.nginx(t, "server {\n root @/srv/$host;\n}\n", "srv/keep")
		f := h.want(t, "variable root", "server:nginx")[0]
		mustContain(t, f.Message, ": 40")
		mustContain(t, f.Details, "variable-dependent path")
	})
	t.Run("owner of a link", func(t *testing.T) {
		h := newDroppedHost(t)
		var sites []string
		for i := range 40 {
			home := fmt.Sprintf("srv/s%02d", i)
			h.dir(t, home+"/r1")
			h.link(t, "r1", home+"/current")
			h.own(uint32(5000+i), home, home+"/r1", home+"/current")
			sites = append(sites, home+"/current")
		}
		siteOwner = func(uid uint32) (string, bool, error) { return fmt.Sprintf("user%d", uid), uid >= 5000, nil }
		h.nginx(t, "", sites...)
		h.want(t, "record")
		siteOwner = func(uint32) (string, bool, error) { return "", false, os.ErrPermission }
		f := h.want(t, "unreadable", "server:nginx")[0]
		mustContain(t, f.Message, ": 40")
		mustContain(t, f.Details, "still names this site", "owner lookup failed")
	})
	t.Run("account records", func(t *testing.T) {
		var names []string
		for i := range 40 {
			names = append(names, fmt.Sprintf("user%02d", i))
		}
		h, _, listErr := userDirHost(t, names...)
		*listErr = os.ErrPermission
		f := h.want(t, "unreadable", "server:apache")[0]
		mustContain(t, f.Message, ": 40")
		mustContain(t, f.Details, "account enumeration failed")
	})
}

func TestSiteDroppedWholeServer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, h *droppedHost)
		text   string
	}{
		{"stopped", func(_ *testing.T, h *droppedHost) {
			h.set(func(i *platform.Info) { i.NginxState = platform.ServiceInactive })
		}, "The nginx service is stopped"},
		{"unknown state", func(_ *testing.T, h *droppedHost) {
			h.set(func(i *platform.Info) { i.NginxState = platform.ServiceUnknown })
		}, "nginx service state is unknown"},
		{"main file missing", func(t *testing.T, h *droppedHost) {
			if err := os.Remove(h.p("etc/nginx/nginx.conf")); err != nil {
				t.Fatal(err)
			}
		}, remedySiteMainFile},
		{"nothing readable", func(t *testing.T, h *droppedHost) {
			h.conf(t, "etc/nginx/nginx.conf", "http {\n include @/etc/nginx/gone.conf;\n}\n")
		}, "gone.conf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDroppedHost(t)
			h.serve(t, "srv/a", "srv/b", "srv/both")
			h.apache(t, "srv/both")
			h.want(t, "record")
			tc.change(t, h)
			f := h.want(t, "down", "server:nginx")[0]
			mustContain(t, f.Message, "nginx", ": 2")
			mustContain(t, f.Details, tc.text, h.p("srv/a"), h.p("srv/b"))
			if f.FilePath != "" || strings.Contains(f.Details, h.p("srv/both")) {
				t.Errorf("row %+v, want the two sites only Nginx served", f)
			}
			h.serve(t, "srv/a", "srv/both")
			h.set(func(i *platform.Info) { i.NginxState = platform.ServiceActive })
			h.want(t, "back without one site", "site:@/srv/b")
		})
	}
	t.Run("both servers", func(t *testing.T) {
		h := newDroppedHost(t)
		h.serve(t, "srv/a", "srv/both")
		h.apache(t, "srv/both")
		h.want(t, "record")
		h.set(func(i *platform.Info) {
			i.ApacheState, i.NginxState = platform.ServiceInactive, platform.ServiceInactive
		})
		for _, f := range h.want(t, "both down", "server:apache", "server:nginx") {
			mustContain(t, f.Message, map[string]string{"server:apache": ": 1", "server:nginx": ": 2"}[f.DedupKey])
		}
	})
	t.Run("crashed", func(t *testing.T) {
		h := newDroppedHost(t)
		h.serve(t, "srv/a")
		h.want(t, "record")
		h.set(func(i *platform.Info) { i.NginxState = platform.ServiceFailed })
		h.want(t, "its configuration still names the site")
	})
	// Apache without any site has a gap of its own, but it was read.
	t.Run("last site removed", func(t *testing.T) {
		h := newDroppedHost(t)
		h.serve(t, "srv/a", "srv/b")
		h.nginx(t, "", "srv/a")
		h.apache(t, "srv/b")
		h.want(t, "record")
		h.nginx(t, "")
		h.apache(t)
		h.want(t, "readable configuration", "site:@/srv/a", "site:@/srv/b")
	})
}

func TestSiteDroppedCoveredSites(t *testing.T) {
	h := newDroppedHost(t)
	h.modelConfiguredPaths(t, nil)
	h.serve(t, "srv/listed", "srv/tree/below", "var/www", "var/www/inner", "srv/plain")
	h.want(t, "record")
	h.nginx(t, "", "var/www")
	h.cfg.AccountRoots = []string{h.p("srv/listed"), h.p("srv/tree")}
	h.want(t, "listed, below a listed root and inside a site", "site:@/srv/plain")
	// Coverage that ends leaves each site to be reported on its own.
	h.cfg.AccountRoots = nil
	h.nginx(t, "")
	h.want(t, "no longer covered", "site:@/srv/plain", "site:@/srv/listed", "site:@/srv/tree/below", "site:@/var/www", "site:@/var/www/inner")
}

func TestSiteDroppedIgnoresConfiguredOnlyRoots(t *testing.T) {
	h := newDroppedHost(t)
	h.modelConfiguredPaths(t, nil)
	h.serve(t, "srv/a")
	h.dir(t, "srv/pattern/x")
	h.cfg.AccountRoots = []string{h.p("srv/pattern/*")}
	h.want(t, "record")
	if err := os.Remove(h.p("srv/pattern/x")); err != nil {
		t.Fatal(err)
	}
	h.want(t, "a pattern match went away")
}

// Discovery that did not finish proves nothing about any site.
func TestSiteDroppedUnfinishedDiscoveryChangesNothing(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b", "srv/c")
	h.want(t, "record")
	h.nginx(t, "", "srv/b", "srv/c")
	h.want(t, "one gone", "site:@/srv/a")
	saved := h.saved(t)
	// Each case would clear the first row and add another.
	h.serve(t, "srv/a", "srv/new")

	same := func(name string, rows []alert.Finding) {
		t.Helper()
		if len(rows) != 1 || rows[0].FilePath != h.p("srv/a") || h.saved(t) != saved {
			t.Errorf("%s: rows %+v state %s, want both unchanged", name, rows, h.saved(t))
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	same("cancelled", h.scanWith(t, ctx))

	facts := siteRootsPlatform
	siteRootsPlatform = func() platform.Info { panic("broken facts") }
	same("panicked", h.scan(t))
	siteRootsPlatform = func() platform.Info { return platform.Info{Panel: platform.PanelPlesk} }
	same("panel seen only by a fresh look", h.scan(t))
	// Called directly: the runner would hide a panic in the check itself.
	if rows := CheckSiteDropped(context.Background(), h.cfg, h.st); rows != nil {
		t.Errorf("no discovery at all: rows %+v", rows)
	}

	prevTimeout := timeoutForFunc
	timeoutForFunc = func(string) time.Duration { return 20 * time.Millisecond }
	t.Cleanup(func() { timeoutForFunc = prevTimeout })
	prevDiscover := discoverSiteRoots
	t.Cleanup(func() { discoverSiteRoots = prevDiscover })
	siteRootsPlatform = facts
	release, done := make(chan struct{}), make(chan struct{})
	discoverSiteRoots = func(ctx context.Context, cfg *config.Config) SiteRoots {
		defer close(done)
		<-release
		return prevDiscover(ctx, cfg)
	}
	same("timed out", h.scan(t))
	close(release)
	<-done
	discoverSiteRoots = prevDiscover
	timeoutForFunc = prevTimeout
	h.want(t, "finished", "site:@/srv/b", "site:@/srv/c")
}

// A site that goes away after the run's discovery was recorded by that run,
// so the next one reports it, even a site seen for the first time.
func TestSiteDroppedDuringScanIsReportedNext(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/old")
	h.want(t, "record")
	h.serve(t, "srv/old", "srv/new")
	discovered := make(chan struct{})
	mover := namedCheck{"mover", func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		siteRootsFrom(ctx, cfg)
		h.nginx(t, "")
		close(discovered)
		return nil
	}}
	checks := []namedCheck{mover, {"late", func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
		<-discovered
		return CheckSiteDropped(ctx, cfg, st)
	}}}
	if findings, _ := runParallelWithContext(context.Background(), h.cfg, h.st, checks, "test", true); len(findings) != 0 {
		t.Fatalf("same run reported %+v, want the sites its discovery had", findings)
	}
	h.want(t, "next run", "site:@/srv/old", "site:@/srv/new")
}

func (h *droppedHost) dismiss(t *testing.T, rows ...alert.Finding) {
	t.Helper()
	for _, f := range rows {
		if _, ok := h.st.DismissFindingAsShown(f.Key(), f.ContentSHA256); !ok {
			t.Fatalf("dismissing %s was refused", f.Key())
		}
	}
}

func TestSiteDroppedDismissal(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b")
	h.want(t, "record")
	h.nginx(t, "", "srv/b")
	h.dismiss(t, h.want(t, "gone", "site:@/srv/a")...)
	h.want(t, "dismissed")
	h.want(t, "stays dismissed")
	if strings.Contains(h.saved(t), "srv/a") {
		t.Error("a dismissed site is still stored")
	}
	h.nginx(t, "", "srv/a", "srv/b")
	h.want(t, "found again")
	h.nginx(t, "", "srv/b")
	rows := h.want(t, "lost again", "site:@/srv/a")
	if h.st.Acknowledged(rows[0]) {
		t.Error("the old dismissal still covers the site")
	}
}

func TestSiteDroppedGroupDismissal(t *testing.T) {
	h := newDroppedHost(t)
	alice := h.many(uidAlice, "srv/alice", 12)
	h.serve(t, append(alice, "srv/keep")...)
	h.want(t, "record")
	h.nginx(t, "", alice[11], "srv/keep")
	h.dismiss(t, h.want(t, "eleven gone", "owner:alice")...)

	// The twelfth goes after the operator judged the row.
	h.nginx(t, "", "srv/keep")
	h.want(t, "not covered by the dismissal", "site:@/"+alice[11])

	h.nginx(t, "", append(alice, "srv/keep")...)
	h.want(t, "found again")
	h.nginx(t, "", append(alice[1:], "srv/keep")...)
	h.want(t, "one lost again", "site:@/"+alice[0])
	h.nginx(t, "", "srv/keep")
	rows := h.want(t, "all lost again", "owner:alice")
	if h.st.Acknowledged(rows[0]) {
		t.Error("the old dismissal still covers the group")
	}
}

func TestSiteDroppedServerDismissal(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a")
	h.want(t, "record")
	state := func(s platform.ServiceState) { h.set(func(i *platform.Info) { i.NginxState = s }) }
	state(platform.ServiceInactive)
	h.dismiss(t, h.want(t, "down", "server:nginx")...)
	h.want(t, "dismissed")
	state(platform.ServiceActive)
	h.want(t, "up")
	state(platform.ServiceInactive)
	if rows := h.want(t, "down again", "server:nginx"); h.st.Acknowledged(rows[0]) {
		t.Error("the old dismissal still covers the server")
	}
}

// A baseline accepts the rows it saw. It must not hide a later group.
func TestSiteDroppedAfterBaseline(t *testing.T) {
	h := newDroppedHost(t)
	alice := h.many(uidAlice, "srv/alice", 11)
	h.serve(t, append(alice, "srv/a")...)
	h.want(t, "record")
	h.nginx(t, "")
	h.st.SetBaseline(h.want(t, "gone", "owner:alice", "site:@/srv/a"))
	h.want(t, "accepted")
	h.nginx(t, "", append(alice, "srv/a")...)
	h.want(t, "found again")
	h.nginx(t, "")
	for _, f := range h.want(t, "gone again", "owner:alice", "site:@/srv/a") {
		if h.st.Acknowledged(f) {
			t.Errorf("the baseline still covers %s", f.DedupKey)
		}
	}
}

// The scan of a baseline records the served sites anew: a site already gone is
// forgotten, and one that goes afterwards is reported.
func TestSiteDroppedBaselineScan(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b", "srv/c")
	h.want(t, "record")
	h.serve(t, "srv/b", "srv/c", "srv/new")
	scan := h.st.BeginBaseline()
	findings, _ := runParallel(h.cfg, scan, []namedCheck{{siteDroppedCheck, CheckSiteDropped}}, "test", true)
	if len(findings) != 0 {
		t.Fatalf("baseline reported a prior loss: %+v", findings)
	}
	if err := scan.CommitBaseline(findings); err != nil {
		t.Fatal(err)
	}
	h.nginx(t, "", "srv/c")
	h.want(t, "gone after the baseline", "site:@/srv/b", "site:@/srv/new")
}

func TestSiteDroppedGroupsPerOwner(t *testing.T) {
	h := newDroppedHost(t)
	alice := h.many(uidAlice, "srv/alice", 11)
	h.own(uidBob, "srv/bob")
	h.own(uidSystem, "srv/system")
	h.serve(t, append(alice, "srv/bob", "srv/system", "srv/keep")...)
	h.want(t, "record")
	h.fail[h.p(alice[0])] = os.ErrPermission
	h.nginx(t, "", alice[0], "srv/keep")
	var group alert.Finding
	for _, f := range h.want(t, "gone", "owner:alice", "site:@/srv/bob", "site:@/srv/system") {
		if f.DedupKey == "owner:alice" {
			group = f
		}
	}
	mustContain(t, group.Message, "alice", ": 11")
	mustContain(t, group.Details, h.p(alice[0]), "still names this site", "found no declaration", "and 1 more")
	if group.FilePath != "" || strings.Contains(group.Details, h.p(alice[10])) {
		t.Errorf("group row %+v, want no path and a bounded list", group)
	}

	// An unread include hides sites of any owner behind one cause.
	h2 := newDroppedHost(t)
	mixed := append(h2.many(uidAlice, "srv/alice", 6), h2.many(uidBob, "srv/bob", 6)...)
	h2.serve(t, append(mixed, "srv/keep")...)
	h2.want(t, "record")
	h2.nginx(t, "include @/etc/nginx/missing.conf;\n", "srv/keep")
	mustContain(t, h2.want(t, "hidden", "server:nginx")[0].Details, "missing.conf", "and 2 more")
}

// A site that comes and goes keeps its alert state, so it alerts once a day
// at most.
func TestSiteDroppedFlappingKeepsAlertState(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b")
	h.want(t, "record")
	for round := range 3 {
		h.nginx(t, "", "srv/b")
		rows := h.want(t, "gone", "site:@/srv/a")
		if fresh := h.st.FilterNew(rows); (len(fresh) == 1) != (round == 0) {
			t.Fatalf("round %d: %d new alerts", round, len(fresh))
		}
		h.st.Update(rows)
		h.nginx(t, "", "srv/a", "srv/b")
		h.want(t, "back")
	}
}

func TestSiteDroppedStateBoundAndDamage(t *testing.T) {
	h := newDroppedHost(t)
	prevCap, prevWarn := siteDroppedRecordCap, siteDroppedWarn
	t.Cleanup(func() { siteDroppedRecordCap, siteDroppedWarn = prevCap, prevWarn })
	siteDroppedRecordCap = 2
	var logged []string
	siteDroppedWarn = func(msg string, _ ...any) { logged = append(logged, msg) }
	h.serve(t, "srv/m", "srv/n")
	h.want(t, "record")
	if len(logged) != 0 {
		t.Fatalf("logged %q within the bound", logged)
	}
	h.serve(t, "srv/a", "srv/b", "srv/n")
	h.want(t, "at the bound", "site:@/srv/m")
	if saved := h.saved(t); len(logged) != 1 || !strings.Contains(saved, "srv/m") || !strings.Contains(saved, "srv/n") || strings.Contains(saved, "srv/a") {
		t.Fatalf("logged %q, state %s; want the known sites kept and one log line", logged, saved)
	}

	logged = nil
	siteDroppedRecordCap = prevCap
	h.st.SetRaw(siteDroppedStateKey, `[{"path":`)
	h.want(t, "damaged state is a first run")
	h.nginx(t, "", "srv/a", "srv/b")
	h.want(t, "recorded again", "site:@/srv/n")
	if len(logged) != 1 {
		t.Fatalf("logged %q, want one line for the damaged state", logged)
	}
}

func TestSiteDroppedOutsideItsScope(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b")
	h.want(t, "record")
	h.nginx(t, "", "srv/b")
	saved := h.saved(t)

	withAccountRoots(t, h.dir(t, "home"))
	h.dir(t, "home/alice")
	for _, f := range RunAccountScan(h.cfg, h.st, "alice") {
		if f.Check == siteDroppedCheck {
			t.Errorf("an account scan reported %+v", f)
		}
	}
	if h.saved(t) != saved {
		t.Error("an account scan changed the stored sites")
	}
	withInventoryPanel(t, platform.PanelCPanel)
	h.want(t, "panel host")
	if h.saved(t) != saved {
		t.Error("a panel host changed the stored sites")
	}
}

// A rule for one site hides its row, never a row that also stands for others.
func TestSiteDroppedSuppression(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b")
	h.want(t, "record")
	rules := []state.SuppressionRule{{Check: siteDroppedCheck, PathPattern: h.p("srv/a")}}
	h.nginx(t, "", "srv/b")
	if f := h.want(t, "gone", "site:@/srv/a")[0]; !h.st.IsSuppressed(f, rules) {
		t.Error("the rule for the site does not hide its row")
	}
	h.nginx(t, "", "srv/a", "srv/b")
	h.want(t, "found again")
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceInactive })
	f := h.want(t, "down", "server:nginx")[0]
	mustContain(t, f.Details, h.p("srv/a"))
	if h.st.IsSuppressed(f, rules) {
		t.Error("the rule for one site hides the server's row")
	}
}

// A parallel run can record a new site while this one is still discovering.
func TestSiteDroppedParallelRunAddsSite(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a")
	h.want(t, "record")
	prev := discoverSiteRoots
	t.Cleanup(func() { discoverSiteRoots = prev })
	discoverSiteRoots = func(ctx context.Context, cfg *config.Config) SiteRoots {
		snap := prev(ctx, cfg)
		discoverSiteRoots = prev
		h.serve(t, "srv/a", "srv/new")
		h.want(t, "parallel run")
		return snap
	}
	h.want(t, "older discovery")
	h.want(t, "next run")
	h.nginx(t, "")
	h.want(t, "both known", "site:@/srv/a", "site:@/srv/new")
}

// scanDismissing dismisses shown after the check ran and before its rows are
// stored.
func (h *droppedHost) scanDismissing(t *testing.T, shown []alert.Finding) {
	t.Helper()
	findings, purge := runParallelWithContext(context.Background(), h.cfg, h.st, []namedCheck{{"site_dropped", CheckSiteDropped}}, "test", true)
	h.dismiss(t, shown...)
	StoreLatestScanFindingsWithCoverage(h.st, purge, findings, nil)
}

// The operator can dismiss the listed row while a scan that already counted
// one more site has not stored its rows yet.
func TestSiteDroppedDismissalDuringScan(t *testing.T) {
	h := newDroppedHost(t)
	alice := h.many(uidAlice, "srv/alice", 12)
	h.serve(t, append(alice, "srv/keep")...)
	h.want(t, "record")
	h.nginx(t, "", alice[11], "srv/keep")
	shown := h.want(t, "eleven", "owner:alice")
	h.nginx(t, "", "srv/keep")
	h.scanDismissing(t, shown)
	// The error is a repeated warning, never a lost one.
	rows := h.want(t, "the twelfth was never judged", "owner:alice")
	mustContain(t, rows[0].Message, ": 12")
	if h.st.Acknowledged(rows[0]) {
		t.Error("the dismissal of eleven sites covers twelve")
	}
	// The list the operator loaded earlier no longer matches the row.
	if _, ok := h.st.DismissFindingAsShown(rows[0].Key(), shown[0].ContentSHA256); ok {
		t.Error("a stale page dismissed a row that lists another site")
	}
	h.st.DismissFindingWithUndo(rows[0].Key())
	h.want(t, "all twelve judged")
	h.want(t, "and forgotten")
}

func TestSiteDroppedDropsUnusableRecords(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a")
	prev := siteDroppedWarn
	t.Cleanup(func() { siteDroppedWarn = prev })
	var logged []string
	siteDroppedWarn = func(msg string, _ ...any) { logged = append(logged, msg) }
	h.st.SetRaw(siteDroppedStateKey, `[{"path":"/srv/x"},{"servers":["nginx"]},{"path":"/srv/y","servers":["nginx"]}]`)
	h.nginx(t, "include @/etc/nginx/missing.conf;\n", "srv/a")
	h.want(t, "one usable record", "site:/srv/y")
	if len(logged) != 1 || strings.Contains(h.saved(t), "/srv/x") {
		t.Errorf("logged %q, state %s", logged, h.saved(t))
	}
}

func TestSiteDroppedServersAreDismissedApart(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/both", "srv/n")
	h.apache(t, "srv/both")
	h.want(t, "record")
	servers := func(apache, nginx platform.ServiceState) {
		h.set(func(i *platform.Info) { i.ApacheState, i.NginxState = apache, nginx })
	}
	servers(platform.ServiceInactive, platform.ServiceInactive)
	rows := h.want(t, "both down", "server:apache", "server:nginx")
	apache := slices.IndexFunc(rows, func(f alert.Finding) bool { return f.DedupKey == "server:apache" })
	h.dismiss(t, rows[1-apache])
	h.want(t, "nginx dismissed", "server:apache")
	h.want(t, "and stays so", "server:apache")
	// The dismissal was about Nginx. Apache running without the site is news.
	servers(platform.ServiceActive, platform.ServiceInactive)
	h.dir(t, "srv/other")
	h.apache(t, "srv/other")
	h.dismiss(t, h.want(t, "apache lost it", "site:@/srv/both")...)
	h.want(t, "both dismissed")
	if strings.Contains(h.saved(t), "srv/both") {
		t.Error("the site is still stored")
	}
}

// A site that was gone before its server stopped keeps its own row.
func TestSiteDroppedBeforeServerStopped(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b")
	h.want(t, "record")
	h.nginx(t, "", "srv/b")
	h.want(t, "a removed", "site:@/srv/a")
	for _, down := range []platform.ServiceState{platform.ServiceInactive, platform.ServiceUnknown} {
		h.set(func(i *platform.Info) { i.NginxState = down })
		for _, f := range h.want(t, "nginx down", "site:@/srv/a", "server:nginx") {
			if f.DedupKey == "server:nginx" {
				mustContain(t, f.Message, ": 1")
				h.dismiss(t, f)
			}
		}
		h.set(func(i *platform.Info) { i.NginxState = platform.ServiceActive })
		h.want(t, "nginx up, a still gone", "site:@/srv/a")
	}
}

// Coverage ends a drop-out. A dismissal of the old row, made before the scan
// that found the site covered, says nothing about the next one.
func TestSiteDroppedAfterCoverageIsNew(t *testing.T) {
	h := newDroppedHost(t)
	h.modelConfiguredPaths(t, nil)
	h.serve(t, "srv/a", "srv/b")
	h.want(t, "record")
	h.nginx(t, "", "srv/b")
	h.dismiss(t, h.want(t, "gone", "site:@/srv/a")...)
	h.cfg.AccountRoots = []string{h.p("srv/a")}
	h.want(t, "covered")
	h.cfg.AccountRoots = nil
	if rows := h.want(t, "uncovered", "site:@/srv/a"); h.st.Acknowledged(rows[0]) {
		t.Error("the old dismissal still covers the site")
	}
}

func TestSiteDroppedCollapsesAboveTen(t *testing.T) {
	h := newDroppedHost(t)
	alice := h.many(uidAlice, "srv/alice", siteDroppedCollapseCap+1)
	h.serve(t, append(alice, "srv/keep")...)
	h.want(t, "record")
	var own []string
	for _, site := range alice[1:] {
		own = append(own, "site:@/"+site)
	}
	h.nginx(t, "", alice[0], "srv/keep")
	h.want(t, "ten", own...)
	if strings.Contains(h.saved(t), "owner:alice") {
		t.Errorf("stored a row that was not reported: %s", h.saved(t))
	}
	h.nginx(t, "", "srv/keep")
	h.want(t, "eleven", "owner:alice")
	if strings.Contains(h.saved(t), "site:") {
		t.Errorf("stored a row that was not reported: %s", h.saved(t))
	}
}

// A refused UserDir home does not hold back a site that another declaration
// of the same path has moved.
func TestSiteDroppedMoveBeatsRefusedHome(t *testing.T) {
	h, accounts, _ := userDirHost(t, "alice")
	h.dir(t, "home/alice/r1")
	h.dir(t, "home/alice/r2")
	h.own((*accounts)[0].UID, "home/alice/r1", "home/alice/r2")
	relink := func(to string) {
		if err := os.Remove(h.p("home/alice/public_html")); err != nil {
			t.Fatal(err)
		}
		h.link(t, to, "home/alice/public_html")
		h.own((*accounts)[0].UID, "home/alice/public_html")
	}
	siteOwner = func(uid uint32) (string, bool, error) { return "alice", uid == (*accounts)[0].UID, nil }
	relink("r1")
	h.nginx(t, "", "home/alice/public_html")
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceActive })
	h.want(t, "record")
	relink("r2")
	withAccountRoots(t, h.p("srv"))
	if refusedPaths(ResolveSiteRoots(context.Background(), h.cfg).Issues)[h.p("home/alice/public_html")] == nil {
		t.Fatal("the home is not refused")
	}
	h.want(t, "moved")
	if strings.Contains(h.saved(t), "alice/r1") || !strings.Contains(h.saved(t), "alice/r2") {
		t.Errorf("state %s, want only r2", h.saved(t))
	}
}

func TestSiteDroppedOwnerText(t *testing.T) {
	src := []SiteSource{{Family: platform.WSNginx, Kind: "root", mapped: "/srv/a"}}
	sites := servedSites(SiteRoots{Roots: []SiteRoot{
		{Path: "/srv/a", UID: 1001, Account: "al\u202eice", Sources: src},
		{Path: "/srv/b", UID: 33, Sources: src},
	}})
	if a, b := sites["/srv/a"].Owner, sites["/srv/b"].Owner; a != `al\u202eice` || b != "UID 33" {
		t.Errorf("owners %q and %q", a, b)
	}
}

func TestSiteDroppedHidingIssue(t *testing.T) {
	issue := func(family platform.WebServer, mapped string) SiteIssue {
		return SiteIssue{Source: SiteSource{Family: family, mapped: mapped}}
	}
	site, home := issue(platform.WSNginx, "/srv/a"), issue(platform.WSNginx, "/srv/b")
	whole, other := issue(platform.WSNginx, ""), issue(platform.WSApache, "")
	warn := issue(platform.WSNginx, "")
	warn.Severity = SiteIssueWarn
	for _, tc := range []struct {
		name     string
		problems []SiteIssue
		want     SiteIssue
	}{
		{"one that hides any site", []SiteIssue{other, site, whole}, whole},
		{"else the first of the server", []SiteIssue{other, site, home}, site},
		{"else the first", []SiteIssue{other, warn}, other},
	} {
		if got := hidingIssue(tc.problems, platform.WSNginx); got.Source.Family != tc.want.Source.Family || got.Source.mapped != tc.want.Source.mapped || got.Severity != tc.want.Severity {
			t.Errorf("%s: got %+v, want %+v", tc.name, got.Source, tc.want.Source)
		}
	}
}

// The check's own time can end just after discovery did.
func TestSiteDroppedCancelledAfterDiscovery(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/a", "srv/b")
	h.want(t, "record")
	h.nginx(t, "", "srv/b")
	saved := h.saved(t)
	prev := discoverSiteRoots
	t.Cleanup(func() { discoverSiteRoots = prev })
	ctx, cancel := context.WithCancel(context.Background())
	discoverSiteRoots = func(ctx context.Context, cfg *config.Config) SiteRoots {
		defer cancel()
		return prev(ctx, cfg)
	}
	if rows := CheckSiteDropped(ctx, h.cfg, h.st); rows != nil || h.saved(t) != saved {
		t.Errorf("rows %+v state %s, want none and no change", rows, h.saved(t))
	}
}

func TestSiteDroppedLogsFailedSave(t *testing.T) {
	h := newDroppedHost(t)
	dir := filepath.Join(t.TempDir(), "state")
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	prev := siteDroppedWarn
	t.Cleanup(func() { siteDroppedWarn = prev })
	var logged []string
	siteDroppedWarn = func(msg string, _ ...any) { logged = append(logged, msg) }
	h.serve(t, "srv/a")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	CheckSiteDropped(context.Background(), h.cfg, st)
	if len(logged) != 1 || !strings.Contains(logged[0], "was not saved") {
		t.Errorf("logged %q", logged)
	}
}

// The same number of sites is not the same sites.
func TestSiteDroppedDismissalComparesSites(t *testing.T) {
	h := newDroppedHost(t)
	alice := h.many(uidAlice, "srv/alice", 12)
	h.serve(t, append(alice, "srv/keep")...)
	h.want(t, "record")
	h.nginx(t, "", alice[11], "srv/keep")
	shown := h.want(t, "eleven", "owner:alice")
	h.nginx(t, "", alice[0], "srv/keep")
	h.scanDismissing(t, shown)
	rows := h.want(t, "one came back, another went", "owner:alice")
	mustContain(t, rows[0].Message, ": 11")
	if rows[0].ContentSHA256 == shown[0].ContentSHA256 {
		t.Error("two sets of sites share a digest")
	}
}

// A dismissed row stays tied to the sites it listed while another row keeps
// the site stored.
func TestSiteDroppedDismissedRowKeepsDigest(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/both", "srv/n")
	h.apache(t, "srv/both")
	h.want(t, "record")
	h.set(func(i *platform.Info) {
		i.ApacheState, i.NginxState = platform.ServiceInactive, platform.ServiceInactive
	})
	for _, f := range h.want(t, "both down", "server:apache", "server:nginx") {
		if f.DedupKey != "server:nginx" {
			continue
		}
		h.dismiss(t, f)
		h.want(t, "nginx dismissed", "server:apache")
		mustContain(t, h.saved(t), `"server:nginx":"`+f.ContentSHA256+`"`)
	}
}

// One server refuses the site, the other one that served it is stopped.
func TestSiteDroppedRefusalComesBeforeServerDown(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "srv/both", "srv/n")
	h.apache(t, "srv/both")
	h.want(t, "record")
	h.fail[h.p("srv/both")] = os.ErrPermission
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceInactive })
	for _, f := range h.want(t, "refused and down", "site:@/srv/both", "server:nginx") {
		if f.DedupKey == "server:nginx" {
			mustContain(t, f.Message, ": 1")
		} else {
			mustContain(t, f.Details, "still names this site")
		}
	}
}

// A refused home costs the folders UserDir names, not every site below it.
func TestSiteDroppedWideHomeClaimsOnlyItsFolders(t *testing.T) {
	h, accounts, _ := userDirHost(t, "alice")
	*accounts = append(*accounts, platform.SiteAccount{UID: 1999, Name: "deploy", Home: h.p("srv")})
	sites := []string{"srv/a", "srv/b", "srv/c"}
	for i, site := range sites {
		h.own(uint32(5000+i), site)
	}
	h.serve(t, sites...)
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceActive })
	h.want(t, "record")
	h.nginx(t, "", "srv/b", "srv/c")
	f := h.want(t, "one removed", "site:@/srv/a")[0]
	mustContain(t, f.Details, "found no declaration for this site")
	h.nginx(t, "", sites...)
	h.want(t, "found again")
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceInactive })
	mustContain(t, h.want(t, "nginx stopped", "server:nginx")[0].Message, ": 3")
}

// Every folder of a refused home is named, and the home stays one problem.
func TestSiteDroppedRefusedHomeWithTwoFolders(t *testing.T) {
	h, accounts, _ := userDirHost(t, "alice", "bob")
	h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/srv/main\nUserDir www public_html\n")
	h.dir(t, "home/bob/www")
	h.own((*accounts)[1].UID, "home/bob/www")
	h.want(t, "bob uses the other folder", "site:@/home/bob/public_html")
	for i := range *accounts {
		(*accounts)[i].UID++
	}
	rows := h.want(t, "both homes refused", "site:@/home/alice/public_html", "site:@/home/bob/public_html", "site:@/home/bob/www")
	for _, f := range rows {
		mustContain(t, f.Details, "still names this site", filepath.Dir(f.FilePath)+": home not owned by the account")
	}
	if n := len(ResolveSiteRoots(context.Background(), h.cfg).Issues); n != 2 {
		t.Errorf("%d problems for two homes", n)
	}
}

func TestSiteDroppedUserDirFolders(t *testing.T) {
	dirs := []apacheSetting{{args: []string{"www", "../bob/www", "/srv/*/www", "${DIR}"}}, {args: []string{"sites/main/"}}}
	want := []string{"/home/alice/www", "/home/alice/sites/main"}
	if got := userDirFolders("/home/alice", dirs); !slices.Equal(got, want) {
		t.Errorf("folders %q, want %q", got, want)
	}
}

// Each owner can break the own home, so many of them are still many causes.
func TestSiteDroppedRefusedHomesStayApart(t *testing.T) {
	var names, rows []string
	for i := range siteDroppedCollapseCap + 1 {
		name := fmt.Sprintf("user%02d", i)
		names = append(names, name)
		rows = append(rows, "site:@/home/"+name+"/public_html")
	}
	h, accounts, _ := userDirHost(t, names...)
	for i := range *accounts {
		(*accounts)[i].UID++
	}
	h.want(t, "all refused", rows...)
}
