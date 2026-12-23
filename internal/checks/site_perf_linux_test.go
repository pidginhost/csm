//go:build linux

package checks

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

// sitePerfFixes is every performance fix, each with a file it changes.
var sitePerfFixes = []struct {
	name, file, body, fixed string
	fix                     func(s SiteTarget, path string) RemediationResult
}{
	{"error log", "error_log", "PHP Warning: noise\n", "", func(s SiteTarget, p string) RemediationResult {
		return s.FixErrorLogBloat(p, fixPerfAllowedRoots)
	}},
	{"display errors", ".user.ini", "display_errors = On\n", "display_errors = Off", func(s SiteTarget, p string) RemediationResult {
		return s.FixDisplayErrorsOn(p, fixPerfAllowedRoots)
	}},
}

func TestOperatorPerformanceFixesInDiscoveredSites(t *testing.T) {
	for _, tc := range sitePerfFixes {
		plant := func(t *testing.T) (*siteActionHost, string) {
			h := newSiteActionHost(t)
			withPerfFixRoots(t, t.TempDir())
			path := h.plant(t, filepath.Join(h.p("var/www/c"), "deep"), tc.file)
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			return h, path
		}
		unchanged := func(t *testing.T, path string) {
			t.Helper()
			if data, err := os.ReadFile(path); err != nil || string(data) != tc.body {
				t.Errorf("%s changed: %q, %v", path, data, err)
			}
		}
		t.Run(tc.name, func(t *testing.T) {
			h, path := plant(t)
			h.noDiscovery(t, func() {
				if res := tc.fix(SiteTarget{}, path); res.Success {
					t.Errorf("fixed without an operator's authority: %+v", res)
				}
			})
			unchanged(t, path)
			if res := tc.fix(h.operator(diskBinding(t, h.p("var/www/c"), uidBob)), path); !res.Success {
				t.Errorf("result %+v", res)
			}
			if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), tc.fixed) || string(data) == tc.body {
				t.Errorf("file holds %q, %v", data, err)
			}
		})
		t.Run(tc.name+" in a changed site", func(t *testing.T) {
			h, path := plant(t)
			binding := diskBinding(t, h.p("var/www/c"), uidBob)
			h.own(uidAlice, "var/www/c")
			if res := tc.fix(h.operator(binding), path); res.Success || !strings.Contains(res.Error, "Nothing was changed") {
				t.Errorf("result %+v, want a refusal", res)
			}
			unchanged(t, path)
		})
		t.Run(tc.name+" on a read-only site", func(t *testing.T) {
			h, path := plant(t)
			withSiteWriteAccess(t, func() error { return syscall.EROFS })
			if res := tc.fix(h.operator(nil), path); res.Success || !strings.Contains(res.Error, "no write access to this site") {
				t.Errorf("result %+v", res)
			}
			unchanged(t, path)
		})
		t.Run(tc.name+" after a move", func(t *testing.T) {
			h, path := plant(t)
			dir := filepath.Dir(path)
			withSiteWriteAccess(t, func() error { return os.Rename(dir, dir+".old") })
			if res := tc.fix(h.operator(nil), path); res.Success || !strings.Contains(res.Error, "Nothing was changed") {
				t.Errorf("result %+v, want a refusal", res)
			}
			unchanged(t, filepath.Join(dir+".old", tc.file))
		})
	}
}

func withSiteWriteAccess(t *testing.T, access func() error) {
	t.Helper()
	prev := siteWriteAccess
	t.Cleanup(func() { siteWriteAccess = prev })
	siteWriteAccess = func(*safepath.Dir) error { return access() }
}

func TestErrorLogMovedBeforeTheTruncateIsLeftAlone(t *testing.T) {
	h := newSiteActionHost(t)
	withPerfFixRoots(t, t.TempDir())
	path := h.plant(t, h.p("var/www/c"), "error_log")
	// The first look at the directory comes before the open, so the file
	// moves between the open and the truncate.
	prev, opens := openSiteParent, 0
	t.Cleanup(func() { openSiteParent = prev })
	openSiteParent = func(dir string) (*safepath.Dir, error) {
		if opens++; opens == 2 {
			if err := os.Rename(path, path+".old"); err != nil {
				t.Error(err)
			}
		}
		return prev(dir)
	}
	res := h.operator(nil).FixErrorLogBloat(path, fixPerfAllowedRoots)
	if res.Success || !res.Refused || !strings.Contains(res.Error, "Nothing was changed") {
		t.Errorf("result %+v, want a refusal", res)
	}
	assertPlanted(t, path+".old")
}

func TestErrorLogReplacedDuringTheFixIsNoSuccess(t *testing.T) {
	h := newSiteActionHost(t)
	withPerfFixRoots(t, t.TempDir())
	path := h.plant(t, h.p("var/www/c"), "error_log")
	prev := truncateFile
	t.Cleanup(func() { truncateFile = prev })
	truncateFile = func(f *os.File) error {
		if err := os.Rename(path, path+".old"); err != nil {
			t.Error(err)
		}
		h.plant(t, filepath.Dir(path), "error_log")
		return prev(f)
	}
	res := h.operator(nil).FixErrorLogBloat(path, fixPerfAllowedRoots)
	if res.Success || res.Refused || !strings.Contains(res.Error, "the checked file was emptied") || !strings.Contains(res.Error, path) {
		t.Errorf("result %+v", res)
	}
	assertPlanted(t, path)
}

// CSM cannot check all the code the cron job would run as the site owner, so
// an operator's request changes nothing in a found site.
func TestWPCronFixIsRefusedInFoundSites(t *testing.T) {
	roots := func() []string { return fixPerfAllowedRoots }
	h := newSiteActionHost(t)
	withPerfFixRoots(t, h.p("var/www/a"))
	covered := h.wordpress(t, "var/www/a", "alice_wp", "")
	withWPCronOwner(t, "bob")
	opts := WPCronFixOptions{PHPBin: "/usr/bin/php"}
	site := h.p("var/www/c")
	stale := diskBinding(t, site, uidBob)
	stale.Ino++
	for name, tc := range map[string]struct {
		rel    string
		target SiteTarget
		want   string
	}{
		"operator":               {"var/www/c", h.operator(nil), "cannot verify all the code"},
		"operator below a site":  {"var/www/c/home/bob/shop", h.operator(diskBinding(t, site, uidBob)), "cannot verify all the code"},
		"operator, changed site": {"var/www/c", h.operator(stale), "cannot verify all the code"},
		"no authority":           {"var/www/c", SiteTarget{}, "outside the allowed remediation roots"},
		"no site":                {"srv/plain", h.operator(nil), "outside the allowed remediation roots"},
	} {
		t.Run(name, func(t *testing.T) {
			path := h.wordpress(t, tc.rel, "bob_wp", "")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			rec := &crontabRecorder{}
			mock := rec.mock()
			commands := 0
			read, install := mock.runAllowNonZero, mock.run
			mock.runAllowNonZero = func(name string, args ...string) ([]byte, error) { commands++; return read(name, args...) }
			mock.run = func(name string, args ...string) ([]byte, error) { commands++; return install(name, args...) }
			withMockCmd(t, mock)
			res := tc.target.FixDisableWPCron(path, fixPerfAllowedRoots, opts)
			if res.Success || !res.Refused || !strings.Contains(res.Error, tc.want) {
				t.Errorf("result %+v, want a refusal with %q", res, tc.want)
			}
			if refused := strings.HasPrefix(tc.want, "cannot"); refused {
				for _, want := range []string{"Nothing was changed", "DISABLE_WP_CRON", path, "wp-cron.php"} {
					if !res.Refused || !strings.Contains(res.Error, want) {
						t.Errorf("result %+v, want a refusal with %q", res, want)
					}
				}
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != string(before) || commands != 0 {
				t.Errorf("%d commands ran, wp-config.php %q, %v", commands, after, err)
			}
			if !WPCronFixByHand(path, roots) {
				t.Error("the fix is still offered")
			}
		})
	}

	// Below today's fix roots nothing changes, and no site is asked for.
	rec := &crontabRecorder{}
	withMockCmd(t, rec.mock())
	if WPCronFixByHand(covered, roots) {
		t.Error("the fix is not offered below a fix root")
	}
	h.noDiscovery(t, func() {
		if res := h.operator(nil).FixDisableWPCron(covered, fixPerfAllowedRoots, opts); !res.Success || rec.installCalls != 1 {
			t.Errorf("result %+v, %d crontab edits", res, rec.installCalls)
		}
	})
	withInventoryPanel(t, platform.PanelCPanel)
	resolved := false
	if WPCronFixByHand(h.p("var/www/c/wp-config.php"), func() []string { resolved = true; return fixPerfAllowedRoots }) {
		t.Error("a panel host stopped offering the fix")
	}
	if resolved {
		t.Error("a panel host resolved every document root for the offer")
	}
}
