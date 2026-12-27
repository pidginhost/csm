//go:build linux

package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// Without a panel, sites come from the web server configuration. An account
// that breaks its own site must not make the site list incomplete for the
// rest, and a link at its site must not turn its home into a site.
func TestPHPProcessPlainHostSites(t *testing.T) {
	const (
		aliceHidden  = "home/alice/.config/x.php"
		aliceSite    = "home/alice/www/tmp/x.php"
		aliceRelease = "home/alice/releases/3/tmp/x.php"
		bobSite      = "home/bob/www/tmp/x.php"
	)
	alice := map[string]bool{aliceHidden: true, aliceSite: false}
	stopped := map[string]bool{aliceHidden: true, aliceSite: false, bobSite: false}
	relink := func(name, target string) func(*testing.T, *siteDiscovery) {
		return func(t *testing.T, d *siteDiscovery) {
			if target != "/" {
				target = d.p(target)
			}
			if err := os.Rename(d.p(name), d.p(name+".old")); err != nil {
				t.Fatal(err)
			}
			d.link(t, target, name)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *siteDiscovery)
		listed string // An account_roots pattern.
		want   map[string]bool
	}{
		{name: "as declared", want: stopped},
		{name: "another site leads to /", change: relink("home/bob/www", "/"), want: alice},
		{name: "another site leads to /, configured", change: relink("home/bob/www", "/"), listed: "home/*/www", want: alice},
		{name: "another site leads to this home", change: relink("home/bob/www", "home/alice"), want: stopped},
		{name: "another site leads to this home, configured", change: relink("home/bob/www", "home/alice"), listed: "home/*/www", want: stopped},
		{name: "another site is missing", change: func(t *testing.T, d *siteDiscovery) {
			if err := os.RemoveAll(d.p("home/bob/www")); err != nil {
				t.Fatal(err)
			}
		}, want: stopped},
		{name: "another home is open to everybody", change: func(t *testing.T, d *siteDiscovery) {
			if err := os.Chmod(d.p("home/bob"), 0o777); err != nil { // #nosec G302 -- what an account can do.
				t.Fatal(err)
			}
		}, want: stopped},
		{name: "site leads to its home", change: relink("home/alice/www", "home/alice"), want: map[string]bool{aliceHidden: true}},
		{name: "site leads to its home, configured", change: relink("home/alice/www", "home/alice"), listed: "home/*/www", want: map[string]bool{aliceHidden: true}},
		{name: "site leads to the hidden directory", change: relink("home/alice/www", "home/alice/.config"), want: map[string]bool{aliceHidden: true}},
		{name: "site leads to a release", change: relink("home/alice/www", "home/alice/releases/3"), want: map[string]bool{aliceHidden: true, aliceRelease: false}},
		{name: "link of root leads to a release", change: func(t *testing.T, d *siteDiscovery) {
			d.dir(t, "srv")
			d.link(t, d.p("home/alice/releases/3"), "srv/live")
			d.conf(t, "etc/nginx/nginx.conf", "http {\n server {\n  root @/srv/live;\n }\n}\n")
		}, want: map[string]bool{aliceHidden: true, aliceRelease: false}},
		{name: "unreadable configuration", change: func(t *testing.T, d *siteDiscovery) {
			d.conf(t, "etc/nginx/nginx.conf", "http {\n include @/etc/nginx/missing.conf;\n server {\n  root @/home/alice/www;\n }\n}\n")
		}, want: map[string]bool{aliceHidden: false, aliceSite: false}},
		{name: "account_roots with a bad pattern", listed: "home/[/www", want: map[string]bool{aliceHidden: false, aliceSite: false}},
		{name: "account_roots with a looping directory", change: func(t *testing.T, d *siteDiscovery) {
			d.link(t, "domains", "home/bob/domains")
		}, listed: "home/*/domains/*", want: stopped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The usual test directory is below /tmp, which is what is judged.
			base, err := os.MkdirTemp(".", "php-script-test-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(base) })
			if base, err = filepath.Abs(base); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", base)
			withInventoryPanel(t, platform.PanelNone)
			d := newSiteDiscovery(t)
			for _, script := range []string{aliceHidden, aliceSite, aliceRelease, bobSite} {
				d.file(t, script)
			}
			d.own(uidAlice, "home/alice", "home/alice/www", "home/alice/.config", "home/alice/releases", "home/alice/releases/3")
			d.own(uidBob, "home/bob", "home/bob/www")
			d.conf(t, "etc/nginx/nginx.conf", "http {\n server {\n  root @/home/alice/www;\n }\n server {\n  root @/home/bob/www;\n }\n}\n")
			d.set(func(i *platform.Info) { i.NginxState = platform.ServiceActive })
			prev := siteAccounts
			t.Cleanup(func() { siteAccounts = prev })
			siteAccounts = func() ([]platform.SiteAccount, error) {
				return []platform.SiteAccount{{Name: "alice", UID: uidAlice, Home: d.p("home/alice")}, {Name: "bob", UID: uidBob, Home: d.p("home/bob")}}, nil
			}
			cfg := &config.Config{}
			if tc.listed != "" {
				cfg.AccountRoots = []string{d.p(tc.listed)}
			}
			if tc.change != nil {
				tc.change(t, d)
			}
			withMockOS(t, phpWorker{})
			d.modelConfiguredPaths(t, nil)
			for script, want := range tc.want {
				risk := newPHPScripts(context.Background(), cfg).judge("700", []byte("lsphp\x00"+d.p(script)+"\x00"))
				if risk == nil || (risk.severity == alert.Critical) != want {
					t.Errorf("%s: risk = %+v, want stopped %v", script, risk, want)
				}
			}
			siteAccounts = func() ([]platform.SiteAccount, error) { return nil, errors.New("unreadable") }
			if risk := newPHPScripts(context.Background(), cfg).judge("700", []byte("lsphp\x00"+d.p(aliceHidden)+"\x00")); risk == nil || risk.severity != alert.High {
				t.Errorf("account records unreadable: risk = %+v", risk)
			}
		})
	}
}
