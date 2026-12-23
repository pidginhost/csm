//go:build linux

package checks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

// The monitor names the site of a file from the sites it watches. It starts
// no discovery for a finding.
func TestMonitorBindsFindingsToTheirSite(t *testing.T) {
	h := newPlainSiteHost(t)
	outsideFixRoots(t)
	h.modelConfiguredPaths(t, nil)
	site, nested := h.p("var/www/c"), h.p("var/www/a/b")
	roots := CaptureMonitorRoots(h.cfg)
	bind := func(f alert.Finding) *alert.SiteBinding {
		h.noDiscovery(t, func() { roots.BindFinding(&f) })
		return f.Site
	}
	for path, want := range map[string]*alert.SiteBinding{
		site + "/deep/x.php": diskBinding(t, site, uidBob),
		nested + "/x.php":    diskBinding(t, nested, uidAlice),
		site:                 nil,
		site + "-old/x.php":  nil,
		"x.php":              nil,
		"":                   nil,
	} {
		if got := bind(alert.Finding{FilePath: path}); !reflect.DeepEqual(got, want) {
			t.Errorf("%q bound to %+v, want %+v", path, got, want)
		}
	}
	other := &alert.SiteBinding{Root: "/srv/other"}
	if got := bind(alert.Finding{FilePath: site + "/x.php", Site: other}); got != other {
		t.Errorf("binding replaced by %+v", got)
	}

	fixQuarantineAllowedRoots = []string{site}
	if got := bind(alert.Finding{FilePath: site + "/x.php"}); got != nil {
		t.Errorf("a file below a fix root bound to %+v", got)
	}
	fixQuarantineAllowedRoots = nil

	// The binding is evidence of what was there, so a directory that took the
	// place of the watched one gets none.
	if err := errors.Join(os.Rename(site, site+".old"), os.Mkdir(site, 0o755)); err != nil {
		t.Fatal(err)
	}
	if got := bind(alert.Finding{FilePath: site + "/x.php"}); got != nil {
		t.Errorf("a file in a new directory bound to %+v", got)
	}
}

func TestPanelMonitorBindsNothing(t *testing.T) {
	h := newPlainSiteHost(t)
	outsideFixRoots(t)
	withInventoryPanel(t, platform.PanelCPanel)
	f := alert.Finding{FilePath: h.p("var/www/c/x.php")}
	h.noDiscovery(t, func() {
		roots := CaptureMonitorRoots(h.cfg)
		roots.BindFinding(&f)
	})
	if f.Site != nil {
		t.Errorf("bound to %+v", f.Site)
	}
}

// A file an automatic response took from a found site can go back only when
// its record names the site.
func TestAutomaticRecordsNameTheSite(t *testing.T) {
	record := func(t *testing.T, dir string) QuarantineMeta {
		t.Helper()
		metas, err := filepath.Glob(filepath.Join(dir, "*.meta"))
		if err != nil || len(metas) != 1 {
			t.Fatalf("records %v, %v", metas, err)
		}
		data, err := os.ReadFile(metas[0])
		if err != nil {
			t.Fatal(err)
		}
		var meta QuarantineMeta
		if err := json.Unmarshal(data, &meta); err != nil {
			t.Fatal(err)
		}
		return meta
	}
	// injected keeps page output around the injection, so it is cleaned.
	injected := wholeFileShell + "?>\n<p>site</p>\n"
	for _, bound := range []bool{true, false} {
		setup := func(t *testing.T, rel, body string) (*siteActionHost, alert.Finding) {
			h := newSiteActionHost(t)
			path := h.plant(t, filepath.Dir(h.p("var/www/c/"+rel)), filepath.Base(rel))
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			f := siteScanFinding(path, nil)
			if bound {
				f.Site = diskBinding(t, h.p("var/www/c"), uidBob)
			}
			return h, f
		}
		name := "bound "
		if !bound {
			name = "unbound "
		}
		t.Run(name+"clean", func(t *testing.T) {
			cfg, _ := fileResponseFixture(t, "")
			h, f := setup(t, "wp-content/plugins/shop/load.php", injected)
			h.noDiscovery(t, func() {
				if actions := AutoQuarantineFiles(cfg, []alert.Finding{f}); len(actions) != 1 || actions[0].RemediationStatus != "cleaned" {
					t.Fatalf("actions %+v", actions)
				}
			})
			if meta := record(t, filepath.Join(h.quarantine, "pre_clean")); !reflect.DeepEqual(meta.Site, f.Site) {
				t.Errorf("record names %+v, want %+v", meta.Site, f.Site)
			}
		})
		t.Run(name+"clean of a manual scan", func(t *testing.T) {
			h, f := setup(t, "wp-content/plugins/shop/load.php", injected)
			h.noDiscovery(t, func() {
				if res, _ := (SiteTarget{Binding: f.Site}).QuarantineFindingFile(f); res.RemediationStatus != "cleaned" {
					t.Fatalf("result %+v", res)
				}
			})
			if meta := record(t, filepath.Join(h.quarantine, "pre_clean")); !reflect.DeepEqual(meta.Site, f.Site) {
				t.Errorf("record names %+v, want %+v", meta.Site, f.Site)
			}
		})
		t.Run(name+"inline quarantine", func(t *testing.T) {
			cfg, _ := fileResponseFixture(t, "")
			h, f := setup(t, "x.php", "x")
			site := f.Site
			f = realtimeDropper(t, f.FilePath)
			f.Site = site
			data, readErr := os.ReadFile(f.FilePath)
			info, statErr := os.Lstat(f.FilePath)
			if err := errors.Join(readErr, statErr); err != nil {
				t.Fatal(err)
			}
			h.noDiscovery(t, func() {
				if _, moved, _ := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, data, info); !moved {
					t.Fatal("not quarantined")
				}
			})
			if meta := record(t, h.quarantine); !reflect.DeepEqual(meta.Site, site) {
				t.Errorf("record names %+v, want %+v", meta.Site, site)
			}
		})
	}
}

func TestMonitorSkipsFixRootsWithoutSiteCandidate(t *testing.T) {
	h := newPlainSiteHost(t)
	plain := CaptureMonitorRoots(h.cfg)
	withInventoryPanel(t, platform.PanelCPanel)
	panel := CaptureMonitorRoots(h.cfg)
	previous := accountHomeRoots
	t.Cleanup(func() { accountHomeRoots = previous })
	calls := 0
	accountHomeRoots = func() []string {
		calls++
		return previous()
	}
	panel.BindFinding(&alert.Finding{FilePath: h.p("var/www/c/x.php")})
	plain.BindFinding(&alert.Finding{FilePath: h.p("srv/x.php")})
	plain.BindFinding(&alert.Finding{FilePath: h.p("var/www/c/x.php"), Site: diskBinding(t, h.p("var/www/c"), uidBob)})
	if calls != 0 {
		t.Errorf("looked up fix roots %d times without a site to bind", calls)
	}
}
