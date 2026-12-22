//go:build linux

package checks

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/safepath"
)

// bobs makes site rel belong to bob, with the UID its files have on disk.
func (h *siteActionHost) bobs(t *testing.T, rel string) uint32 {
	t.Helper()
	uid := uint32(os.Getuid())
	if uid == 0 {
		return uidBob
	}
	prev := siteOwner
	t.Cleanup(func() { siteOwner = prev })
	siteOwner = func(id uint32) (string, bool, error) {
		if id == uid {
			return "bob", true, nil
		}
		return prev(id)
	}
	h.own(uid, rel)
	return uid
}

// siteWordPress plants an install of bob in rel, which is in site var/www/c.
func (h *siteActionHost) siteWordPress(t *testing.T, rel string) (wpConfig string, uid uint32) {
	t.Helper()
	uid = h.bobs(t, "var/www/c")
	wpConfig = h.wordpress(t, rel, "bob_wp", "")
	if os.Getuid() == 0 {
		if err := os.Chown(wpConfig, int(uid), -1); err != nil {
			t.Fatal(err)
		}
	}
	prev := wpCronOwnerName
	t.Cleanup(func() { wpCronOwnerName = prev })
	wpCronOwnerName = func(info os.FileInfo) (string, error) {
		if info.Sys().(*syscall.Stat_t).Uid == uid {
			return "bob", nil
		}
		return "alice", nil
	}
	return wpConfig, uid
}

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

func TestOperatorWPCronFixInDiscoveredSites(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(t *testing.T, h *siteActionHost, wpConfig string)
		// want is part of the refusal, or "" for a fix.
		want string
	}{
		"fixed": {func(*testing.T, *siteActionHost, string) {}, ""},
		"owner without an account": {func(t *testing.T, h *siteActionHost, _ string) {
			prev := siteOwner
			siteOwner = func(uint32) (string, bool, error) { return "", false, nil }
			t.Cleanup(func() { siteOwner = prev })
		}, "regular account"},
		"file of another owner": {func(t *testing.T, h *siteActionHost, wpConfig string) {
			// The names agree, so only the UID can tell.
			h.own(uidAlice, "var/www/c")
			withWPCronOwner(t, "alice")
			if os.Getuid() == 0 {
				h.own(uidBob, "var/www/c")
				withWPCronOwner(t, "bob")
				if err := os.Chown(wpConfig, uidAlice, -1); err != nil {
					t.Fatal(err)
				}
			}
		}, "does not belong to the owner"},
		"another account name": {func(t *testing.T, _ *siteActionHost, _ string) {
			withWPCronOwner(t, "alice")
		}, "does not belong to the owner"},
		"read-only site": {func(t *testing.T, _ *siteActionHost, _ string) {
			withSiteWriteAccess(t, func() error { return syscall.EROFS })
		}, "no write access to this site"},
		"moved site": {func(t *testing.T, h *siteActionHost, _ string) {
			site := h.p("var/www/c")
			withSiteWriteAccess(t, func() error {
				if err := os.Rename(site, site+".old"); err != nil {
					return err
				}
				return os.Mkdir(site, 0o755)
			})
		}, "moved or replaced"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSiteActionHost(t)
			withPerfFixRoots(t, t.TempDir())
			wpConfig, _ := h.siteWordPress(t, "var/www/c")
			before, err := os.ReadFile(wpConfig)
			if err != nil {
				t.Fatal(err)
			}
			held, err := os.Open(wpConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			tc.arrange(t, h, wpConfig)
			rec := &crontabRecorder{}
			withMockCmd(t, rec.mock())
			res := h.operator(nil).FixDisableWPCron(wpConfig, fixPerfAllowedRoots, WPCronFixOptions{PHPBin: "/usr/bin/php"})
			if tc.want == "" {
				after, readErr := os.ReadFile(wpConfig)
				if !res.Success || rec.installCalls != 1 || readErr != nil || !strings.Contains(string(after), "DISABLE_WP_CRON") {
					t.Fatalf("result %+v, %d crontab edits, file %q", res, rec.installCalls, after)
				}
				return
			}
			if res.Success || !res.Refused || !strings.Contains(res.Error, tc.want) || !strings.Contains(res.Error, "Nothing was changed") {
				t.Errorf("result %+v, want a refusal with %q", res, tc.want)
			}
			if rec.installCalls != 0 {
				t.Errorf("a refused fix edited the crontab: %q", rec.lastInstalled)
			}
			after := make([]byte, len(before)+100)
			n, _ := held.ReadAt(after, 0)
			if string(after[:n]) != string(before) {
				t.Errorf("wp-config.php changed: %q", after[:n])
			}
		})
	}
}

// The crontab is written first. When the site moves after that, the error
// must not claim that nothing changed.
func TestWPCronFixReportsTheCrontabItLeft(t *testing.T) {
	h := newSiteActionHost(t)
	withPerfFixRoots(t, t.TempDir())
	wpConfig, _ := h.siteWordPress(t, "var/www/c")
	site := h.p("var/www/c")
	rec := &crontabRecorder{}
	mock := rec.mock()
	install := mock.run
	mock.run = func(name string, args ...string) ([]byte, error) {
		if err := os.Rename(site, site+".old"); err != nil {
			t.Error(err)
		}
		return install(name, args...)
	}
	withMockCmd(t, mock)
	res := h.operator(nil).FixDisableWPCron(wpConfig, fixPerfAllowedRoots, WPCronFixOptions{PHPBin: "/usr/bin/php"})
	if res.Success || !strings.Contains(res.Error, "system cron installed") || strings.Contains(res.Error, "Nothing was changed") {
		t.Errorf("result %+v", res)
	}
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
	if res.Success || !strings.Contains(res.Error, "the checked file was emptied") || !strings.Contains(res.Error, path) {
		t.Errorf("result %+v", res)
	}
	assertPlanted(t, path)
}

// The tenant names the directories in its site, so they never say whose
// crontab changes.
func TestWPCronFixIgnoresAccountNamesInThePath(t *testing.T) {
	h := newSiteActionHost(t)
	withPerfFixRoots(t, t.TempDir())
	wpConfig, _ := h.siteWordPress(t, "var/www/c/home/alice")
	rec := &crontabRecorder{}
	mock := rec.mock()
	var users []string
	read, install := mock.runAllowNonZero, mock.run
	mock.runAllowNonZero = func(name string, args ...string) ([]byte, error) {
		users = append(users, name+" "+strings.Join(args[:2], " "))
		return read(name, args...)
	}
	mock.run = func(name string, args ...string) ([]byte, error) {
		users = append(users, name+" "+strings.Join(args[:2], " "))
		return install(name, args...)
	}
	withMockCmd(t, mock)
	res := h.operator(nil).FixDisableWPCron(wpConfig, fixPerfAllowedRoots, WPCronFixOptions{PHPBin: "/usr/bin/php"})
	if !res.Success || strings.Join(users, ",") != "crontab -u bob,crontab -u bob" {
		t.Errorf("result %+v, commands %q", res, users)
	}
}

// The cron job runs code as the site owner, so nobody else may be able to
// replace that code. The file with the problem is named in each refusal.
func TestWPCronFixNeedsCodeOnlyTheOwnerCanReplace(t *testing.T) {
	const rel = "var/www/c/apps/blog"
	chmod := func(rel string, mode os.FileMode) func(*testing.T, *siteActionHost) {
		return func(t *testing.T, h *siteActionHost) {
			if err := os.Chmod(h.p(rel), mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	replace := func(rel string, with func(path string) error) func(*testing.T, *siteActionHost) {
		return func(t *testing.T, h *siteActionHost) {
			if err := errors.Join(os.Remove(h.p(rel)), with(h.p(rel))); err != nil {
				t.Fatal(err)
			}
		}
	}
	owned := func(rel string, uid uint32) func(*testing.T, *siteActionHost) {
		return func(t *testing.T, h *siteActionHost) {
			prev := siteEntryUID
			t.Cleanup(func() { siteEntryUID = prev })
			siteEntryUID = func(path string, info os.FileInfo) uint32 {
				if path == h.p(rel) {
					return uid
				}
				return prev(path, info)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		arrange func(*testing.T, *siteActionHost)
		// problem is the path the refusal names, "" for a fix.
		problem string
	}{
		{"normal site", func(*testing.T, *siteActionHost) {}, ""},
		{"directory of root", owned("var/www/c/apps", 0), ""},
		{"group-writable site", chmod("var/www/c", 0o775), "var/www/c"},
		{"group-writable directory between", chmod("var/www/c/apps", 0o775), "var/www/c/apps"},
		{"world-writable install", chmod(rel, 0o757), rel},
		{"directory of another account", owned("var/www/c/apps", uidAlice), "var/www/c/apps"},
		{"code of another account", owned(rel+"/wp-load.php", uidAlice), rel + "/wp-load.php"},
		{"group-writable wp-settings.php", chmod(rel+"/wp-settings.php", 0o664), rel + "/wp-settings.php"},
		{"group-writable wp-config.php", chmod(rel+"/wp-config.php", 0o664), rel + "/wp-config.php"},
		{"linked wp-cron.php", replace(rel+"/wp-cron.php", func(p string) error {
			return os.Symlink("wp-load.php", p)
		}), rel + "/wp-cron.php"},
		{"wp-cron.php is a directory", replace(rel+"/wp-cron.php", func(p string) error { return os.Mkdir(p, 0o755) }), rel + "/wp-cron.php"},
		{"missing wp-load.php", replace(rel+"/wp-load.php", func(string) error { return nil }), rel + "/wp-load.php"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			withPerfFixRoots(t, t.TempDir())
			wpConfig, _ := h.siteWordPress(t, rel)
			before, err := os.ReadFile(wpConfig)
			if err != nil {
				t.Fatal(err)
			}
			tc.arrange(t, h)
			rec := &crontabRecorder{}
			mock := rec.mock()
			commands := 0
			read, install := mock.runAllowNonZero, mock.run
			mock.runAllowNonZero = func(name string, args ...string) ([]byte, error) { commands++; return read(name, args...) }
			mock.run = func(name string, args ...string) ([]byte, error) { commands++; return install(name, args...) }
			withMockCmd(t, mock)
			res := h.operator(nil).FixDisableWPCron(wpConfig, fixPerfAllowedRoots, WPCronFixOptions{PHPBin: "/usr/bin/php"})
			after, err := os.ReadFile(wpConfig)
			if err != nil {
				t.Fatal(err)
			}
			if tc.problem == "" {
				if !res.Success || rec.installCalls != 1 || string(after) == string(before) {
					t.Errorf("result %+v, %d crontab edits", res, rec.installCalls)
				}
				return
			}
			if res.Success || !res.Refused {
				t.Errorf("result %+v, want a refusal", res)
			}
			for _, want := range []string{h.p(tc.problem) + " ", "Nothing was changed", "by hand"} {
				if !strings.Contains(res.Error, want) {
					t.Errorf("error %q, want %q", res.Error, want)
				}
			}
			if commands != 0 || string(after) != string(before) {
				t.Errorf("a refusal ran %d commands, wp-config.php %q", commands, after)
			}
		})
	}
}

// Below today's fix roots the fix asks for none of that.
func TestWPCronFixBelowFixRootsIsUnchanged(t *testing.T) {
	h := newSiteActionHost(t)
	wpConfig, _ := h.siteWordPress(t, "var/www/c")
	withPerfFixRoots(t, h.p("var/www/c"))
	if err := os.Chmod(h.p("var/www/c"), 0o777); err != nil {
		t.Fatal(err)
	}
	withMockCmd(t, (&crontabRecorder{}).mock())
	if res := h.operator(nil).FixDisableWPCron(wpConfig, fixPerfAllowedRoots, WPCronFixOptions{PHPBin: "/usr/bin/php"}); !res.Success {
		t.Errorf("result %+v", res)
	}
}

// The job opens its path again at every run, and WordPress loads plugins,
// themes and drop-ins with it, so all of them count.
func TestWPCronFixChecksParentsAndPlugins(t *testing.T) {
	const (
		rel     = "var/www/c/apps/blog"
		content = rel + "/wp-content"
	)
	type arrange = func(*testing.T, *siteActionHost)
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	chmod := func(rel string, mode os.FileMode) arrange {
		return func(t *testing.T, h *siteActionHost) { must(t, os.Chmod(h.p(rel), mode)) }
	}
	owned := func(rel string, uid uint32) arrange {
		return func(t *testing.T, h *siteActionHost) {
			prev := siteEntryUID
			t.Cleanup(func() { siteEntryUID = prev })
			siteEntryUID = func(path string, info os.FileInfo) uint32 {
				if path == h.p(rel) {
					return uid
				}
				return prev(path, info)
			}
		}
	}
	// swap replaces a directory while the walk is in the one above it.
	swap := func(rel string, with func(old, path string) error) arrange {
		return func(t *testing.T, h *siteActionHost) {
			prev, done := siteEntryUID, false
			t.Cleanup(func() { siteEntryUID = prev })
			siteEntryUID = func(path string, info os.FileInfo) uint32 {
				if dir := h.p(rel); path == filepath.Dir(dir) && !done {
					done = true
					must(t, errors.Join(os.Rename(dir, dir+".old"), with(dir+".old", dir)))
				}
				return prev(path, info)
			}
		}
	}
	empty := func(_, path string) error { return os.Mkdir(path, 0o755) }
	link := func(rel string) arrange {
		return func(t *testing.T, h *siteActionHost) {
			must(t, errors.Join(os.Rename(h.p(rel), h.p(rel)+".real"), os.Symlink(h.p(rel)+".real", h.p(rel))))
		}
	}
	all := func(steps ...arrange) arrange {
		return func(t *testing.T, h *siteActionHost) {
			for _, step := range steps {
				step(t, h)
			}
		}
	}
	setting := func(name string) arrange {
		return func(t *testing.T, h *siteActionHost) {
			path := h.p(rel + "/wp-config.php")
			data, err := os.ReadFile(path)
			must(t, err)
			must(t, os.WriteFile(path, []byte(strings.Replace(string(data), "$table_prefix", "define('"+name+"', '/srv/x');\n$table_prefix", 1)), 0o644))
		}
	}
	for _, tc := range []struct {
		name    string
		arrange arrange
		// problem is the path the refusal names, "" for a fix.
		problem string
	}{
		{"normal site", func(*testing.T, *siteActionHost) {}, ""},
		{"no wp-content", func(t *testing.T, h *siteActionHost) { must(t, os.RemoveAll(h.p(content))) }, ""},
		{"group-writable uploads", chmod(content+"/uploads", 0o775), ""},
		{"linked uploads", link(content + "/uploads"), ""},
		{"sticky directory of root", all(owned("var/www", 0), chmod("var/www", 0o777|os.ModeSticky)), ""},

		{"group-writable parent", chmod("var/www", 0o775), "var/www"},
		{"parent of another account", owned("var", uidAlice), "var"},
		{"group-writable directory of root", all(owned("var/www", 0), chmod("var/www", 0o775)), "var/www"},
		{"sticky directory of the owner", chmod("var/www", 0o777|os.ModeSticky), "var/www"},
		{"account below a sticky directory", all(owned("var", 0), chmod("var", 0o777|os.ModeSticky), owned("var/www", uidAlice)), "var/www"},
		{"sticky site of root", all(owned("var/www/c", 0), chmod("var/www/c", 0o777|os.ModeSticky)), "var/www/c"},
		{"site replaced by a link", swap("var/www/c", os.Symlink), "var/www/c"},
		{"site replaced", swap("var/www/c", empty), "var/www/c"},
		{"install replaced", swap(rel, empty), rel},

		{"group-writable wp-includes", chmod(rel+"/wp-includes", 0o775), rel + "/wp-includes"},
		{"linked wp-includes", link(rel + "/wp-includes"), rel + "/wp-includes"},
		{"group-writable wp-content", chmod(content, 0o775), content},
		{"linked wp-content", link(content), content},
		{"plugins of another account", owned(content+"/plugins", uidAlice), content + "/plugins"},
		{"group-writable themes", chmod(content+"/themes", 0o775), content + "/themes"},
		{"linked mu-plugins", link(content + "/mu-plugins"), content + "/mu-plugins"},
		{"group-writable plugin", chmod(content+"/plugins/shop", 0o775), content + "/plugins/shop"},
		{"plugin file of another account", owned(content+"/plugins/hello.php", uidAlice), content + "/plugins/hello.php"},
		{"linked plugin", link(content + "/plugins/shop"), content + "/plugins/shop"},
		{"group-writable theme", chmod(content+"/themes/basic", 0o775), content + "/themes/basic"},
		{"writable mu-plugin", chmod(content+"/mu-plugins/load.php", 0o666), content + "/mu-plugins/load.php"},
		{"writable drop-in", chmod(content+"/object-cache.php", 0o664), content + "/object-cache.php"},
		{"linked drop-in", link(content + "/object-cache.php"), content + "/object-cache.php"},
		{"content elsewhere", setting("WP_CONTENT_DIR"), rel + "/wp-config.php"},
		{"plugins elsewhere", setting("WP_PLUGIN_DIR"), rel + "/wp-config.php"},
		{"mu-plugins elsewhere", setting("WPMU_PLUGIN_DIR"), rel + "/wp-config.php"},
		{"too many plugins", func(t *testing.T, h *siteActionHost) {
			prev := maxCronCodeEntries
			t.Cleanup(func() { maxCronCodeEntries = prev })
			maxCronCodeEntries = 1
		}, content},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			withPerfFixRoots(t, t.TempDir())
			wpConfig, _ := h.siteWordPress(t, rel)
			for _, dir := range []string{"uploads", "plugins/shop", "themes/basic", "mu-plugins"} {
				h.dir(t, content+"/"+dir)
			}
			for _, name := range []string{"plugins/hello.php", "mu-plugins/load.php", "object-cache.php"} {
				h.file(t, content+"/"+name)
			}
			tc.arrange(t, h)
			held, err := os.Open(wpConfig)
			must(t, err)
			defer held.Close()
			before, err := os.ReadFile(wpConfig)
			must(t, err)
			rec := &crontabRecorder{}
			mock := rec.mock()
			commands := 0
			read, install := mock.runAllowNonZero, mock.run
			mock.runAllowNonZero = func(name string, args ...string) ([]byte, error) { commands++; return read(name, args...) }
			mock.run = func(name string, args ...string) ([]byte, error) { commands++; return install(name, args...) }
			withMockCmd(t, mock)

			res := h.operator(nil).FixDisableWPCron(wpConfig, fixPerfAllowedRoots, WPCronFixOptions{PHPBin: "/usr/bin/php"})
			if tc.problem == "" {
				if !res.Success || rec.installCalls != 1 {
					t.Errorf("result %+v, %d crontab edits", res, rec.installCalls)
				}
				return
			}
			if res.Success || !res.Refused {
				t.Errorf("result %+v, want a refusal", res)
			}
			for _, want := range []string{h.p(tc.problem) + " ", "Nothing was changed", "by hand"} {
				if !strings.Contains(res.Error, want) {
					t.Errorf("error %q, want %q", res.Error, want)
				}
			}
			after, err := os.ReadFile(wpConfig)
			if os.IsNotExist(err) {
				// The case moved the directory, so follow the directory it moved to.
				after, err = os.ReadFile(strings.Replace(wpConfig, h.p(tc.problem)+"/", h.p(tc.problem)+".old/", 1))
			}
			must(t, err)
			still, err := io.ReadAll(held)
			must(t, err)
			if commands != 0 || string(after) != string(before) || string(still) != string(before) {
				t.Errorf("a refusal ran %d commands, wp-config.php %q", commands, after)
			}
		})
	}
}
