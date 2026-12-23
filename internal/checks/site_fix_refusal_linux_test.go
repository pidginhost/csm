//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/safepath"
)

// The web answers follow Refused: every fix that stops at the site check has
// left the file alone and must say so.
func TestSiteFixRefusalsAreMarked(t *testing.T) {
	type fix struct {
		name, file, body string
		run              func(s SiteTarget, path string) RemediationResult
	}
	fixes := []fix{
		{"error log", "error_log", "noise\n", func(s SiteTarget, path string) RemediationResult {
			return s.FixErrorLogBloat(path, []string{"/nonexistent"})
		}},
		{"display errors", ".user.ini", "display_errors = On\n", func(s SiteTarget, path string) RemediationResult {
			return s.FixDisplayErrorsOn(path, []string{"/nonexistent"})
		}},
	}
	for _, f := range siteFixes {
		fixes = append(fixes, fix{f.name, f.file, siteHtaccessBody, func(s SiteTarget, path string) RemediationResult {
			return s.ApplyFix(context.Background(), f.check, "", "", path)
		}})
	}
	for _, f := range fixes {
		for name, dir := range map[string]string{"replaced": "var/www/c", "no site": "srv/plain"} {
			t.Run(f.name+", "+name, func(t *testing.T) {
				h := newSiteActionHost(t)
				path := h.plant(t, h.p(dir), f.file)
				if err := os.WriteFile(path, []byte(f.body), 0o644); err != nil {
					t.Fatal(err)
				}
				stale := diskBinding(t, h.p("var/www/c"), uidBob)
				stale.Ino++
				if name == "no site" {
					stale = nil
				}
				res := f.run(h.operator(stale), path)
				if res.Success || !res.Refused {
					t.Errorf("result %+v, want a refusal", res)
				}
				if data, err := os.ReadFile(path); err != nil || string(data) != f.body {
					t.Errorf("file holds %q, %v", data, err)
				}
			})
		}
	}
}

// The owner swaps the file after the check. Below a fix root as in a found
// site that is a refusal, unless the same fix killed a process or failed to.
func TestSwappedFileIsARefusal(t *testing.T) {
	type fix struct {
		name, file, check, details string
		signal                     error
		done                       bool
	}
	fixes := []fix{
		{name: "process killed", file: "x.php", check: "backdoor_binary", details: "PID: 4242", done: true},
		{name: "process not killed", file: "x.php", check: "backdoor_binary", details: "PID: 4242", signal: syscall.EPERM, done: true},
		{name: "no process", file: "x.php", check: "backdoor_binary", details: "PID: 4242", signal: os.ErrProcessDone},
	}
	for _, f := range siteFixes {
		fixes = append(fixes, fix{name: f.name, file: f.file, check: f.check})
	}
	prevSignal := signalProcess
	t.Cleanup(func() { signalProcess = prevSignal })
	for _, f := range fixes {
		t.Run(f.name, func(t *testing.T) {
			signalProcess = func(context.Context, int, syscall.Signal, func() error) error { return f.signal }
			h := newSiteActionHost(t)
			path := h.plant(t, h.p("var/www/c"), f.file)
			prev := fixAfterPathResolved
			t.Cleanup(func() { fixAfterPathResolved = prev })
			fixAfterPathResolved = func(p string) {
				if err := os.Rename(p, p+".old"); err != nil {
					t.Fatal(err)
				}
				h.plant(t, filepath.Dir(p), filepath.Base(p))
			}
			res := h.operator(nil).ApplyFix(context.Background(), f.check, "", f.details, path)
			if res.Success || res.Refused == f.done {
				t.Errorf("result %+v, want refused %t", res, !f.done)
			}
			assertPlanted(t, path)
			if f.name == "permissions" {
				ini := h.plant(t, h.p("var/www/c"), ".user.ini")
				if res = h.operator(nil).FixDisplayErrorsOn(ini, []string{"/nonexistent"}); res.Success || !res.Refused {
					t.Errorf("display_errors: %+v, want a refusal", res)
				}
				assertPlanted(t, ini)
			}
		})
	}
}

// A fix that ends with a refused write keeps its copy of the file, so the
// answer is no refusal. The automatic responses still read the shared error.
func TestFixThatKeepsACopyIsNoRefusal(t *testing.T) {
	replace := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("other"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	apply := func(check string) func(SiteTarget, string) RemediationResult {
		return func(s SiteTarget, path string) RemediationResult {
			return s.ApplyFix(context.Background(), check, "", "", path)
		}
	}
	for _, tc := range []struct {
		name, file, body string
		run              func(SiteTarget, string) RemediationResult
	}{
		{"quarantine", "x.php", wholeFileShell, apply("webshell")},
		{"kill and quarantine", "x.php", wholeFileShell, apply("backdoor_binary")},
		{"htaccess injection", ".htaccess", siteHtaccessBody, apply("htaccess_injection")},
		{"htaccess clean", ".htaccess", siteHtaccessBody, apply("htaccess_handler_abuse")},
	} {
		for _, target := range []string{"found site", "fix root"} {
			t.Run(tc.name+", "+target, func(t *testing.T) {
				h := newSiteActionHost(t)
				if target == "fix root" {
					roots := []string{h.p("var/www")}
					fixQuarantineAllowedRoots, fixHtaccessAllowedRoots = roots, roots
				}
				path := h.plant(t, h.p("var/www/c"), tc.file)
				if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
					t.Fatal(err)
				}
				copyFile := quarantineCopyByFD
				t.Cleanup(func() { quarantineCopyByFD = copyFile })
				quarantineCopyByFD = func(f *os.File, dest string, meta []byte, size int64) error {
					err := copyFile(f, dest, meta, size)
					replace(t, path)
					return err
				}
				if tc.file == ".htaccess" {
					// The last step before the backup.
					withSiteWriteAccess(t, func() error {
						replace(t, path)
						return nil
					})
				}
				res := tc.run(h.operator(nil), path)
				if res.Success || res.Refused || res.Error == "" {
					t.Errorf("result %+v, want an error that is no refusal", res)
				}
				if kept := h.quarantined(t); len(kept) != 2 {
					t.Errorf("kept %v, want the copy and its record", kept)
				}
				if data, err := os.ReadFile(path); err != nil || string(data) != "other" {
					t.Errorf("replacement holds %q, %v", data, err)
				}
			})
		}
	}
}

// Without a copy the same race is a refusal.
func TestFixThatKeepsNoCopyIsARefusal(t *testing.T) {
	h := newSiteActionHost(t)
	path := h.plant(t, h.p("var/www/c"), "x.php")
	copyFile := quarantineCopyByFD
	t.Cleanup(func() { quarantineCopyByFD = copyFile })
	quarantineCopyByFD = func(f *os.File, dest string, meta []byte, size int64) error {
		err := copyFile(f, dest, meta, size)
		if writeErr := os.WriteFile(path, []byte("rewritten by its owner"), 0o644); writeErr != nil {
			t.Fatal(writeErr)
		}
		return err
	}
	res := h.operator(nil).ApplyFix(context.Background(), "webshell", "", "", path)
	if res.Success || !res.Refused || len(h.quarantined(t)) != 0 {
		t.Errorf("result %+v, kept %v", res, h.quarantined(t))
	}
}

// An edit in the last moment is put back, and the file that was already in its
// place stays in a recovery directory.
func TestFixThatKeepsAnEntryIsNoRefusal(t *testing.T) {
	check := func(t *testing.T, path, body string, fix func() RemediationResult) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		prev := exchangeLoaderFile
		t.Cleanup(func() { exchangeLoaderFile = prev })
		exchangeLoaderFile = func(stage *safepath.Dir, staged string, dir *safepath.Dir, name string) error {
			if err := os.WriteFile(path, []byte("# edited\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return prev(stage, staged, dir, name)
		}
		res := fix()
		if res.Success || res.Refused || !strings.Contains(res.Error, "exchanged file retained in ") {
			t.Errorf("result %+v", res)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "# edited\n" {
			t.Errorf("file holds %q, %v", data, err)
		}
	}
	t.Run("shell startup file", func(t *testing.T) {
		_, homes := fileResponseFixture(t, "")
		withShellCleanRoots(t, homes, t.TempDir())
		htaccessBackupDirRoot = filepath.Join(quarantineDir, "pre_clean")
		path := filepath.Join(homes, "alice", ".bashrc")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		check(t, path, "# keep\n"+testLoaderLine()+"\n", func() RemediationResult {
			return SiteTarget{}.ApplyFix(context.Background(), "shell_startup_backdoor", "", "", path)
		})
	})
	t.Run("display errors", func(t *testing.T) {
		h := newSiteActionHost(t)
		path := h.plant(t, h.p("var/www/c"), ".user.ini")
		check(t, path, "display_errors = On\n", func() RemediationResult {
			return h.operator(nil).FixDisplayErrorsOn(path, []string{"/nonexistent"})
		})
	})
}

// A fix that does not apply to the file is a refusal, not a failure of CSM.
func TestFixThatDoesNotApplyIsARefusal(t *testing.T) {
	cron := func(path string, roots []string) RemediationResult {
		return FixDisableWPCronInRoots(path, roots, WPCronFixOptions{})
	}
	htaccess := func(path string, roots []string) RemediationResult {
		fixHtaccessAllowedRoots = roots
		return SiteTarget{}.ApplyFix(context.Background(), "htaccess_injection", "", "", path)
	}
	for _, tc := range []struct {
		name, file, body string
		run              func(string, []string) RemediationResult
		want             string
	}{
		{"log is a directory", "error_log/", "", FixErrorLogBloatInRoots, "refusing to truncate a directory"},
		{"other log", "access_log", "x\n", FixErrorLogBloatInRoots, "refusing to truncate non error_log file"},
		{"INI is a directory", ".user.ini/", "", FixDisplayErrorsOnInRoots, "refusing to edit a directory"},
		{"PHP file", "x.php", "<?php\n", FixDisplayErrorsOnInRoots, "only supports"},
		{"INI without the directive", ".user.ini", "log_errors = On\n", FixDisplayErrorsOnInRoots, "no display_errors directive"},
		{"config is a directory", "wp-config.php/", "", cron, "refusing to edit a directory"},
		{"not the config", "x.php", "<?php\n", cron, "only applies to wp-config.php"},
		{"no WordPress", "wp-config.php", "<?php\n", cron, "not a complete WordPress install"},
		{"clean htaccess", ".htaccess", "Options -Indexes\n", htaccess, "no malicious directives found"},
		{"not an htaccess", "x.php", "<?php\n", htaccess, "only applies to .htaccess"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			root := h.p("home/bob")
			path := filepath.Join(root, tc.file)
			var err error
			if strings.HasSuffix(tc.file, "/") {
				err = os.MkdirAll(path, 0o755)
			} else if err = os.MkdirAll(root, 0o755); err == nil {
				err = os.WriteFile(path, []byte(tc.body), 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
			res := tc.run(path, []string{root})
			if res.Success || !res.Refused || !strings.Contains(res.Error, tc.want) {
				t.Errorf("result %+v, want a refusal with %q", res, tc.want)
			}
		})
	}
}

// The error log fix words its errors itself and must not lose the refusal.
func TestSwappedErrorLogIsARefusal(t *testing.T) {
	h := newSiteActionHost(t)
	path := h.plant(t, h.p("var/www/c"), "error_log")
	withSiteWriteAccess(t, func() error {
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		h.plant(t, filepath.Dir(path), "error_log")
		return nil
	})
	res := h.operator(nil).FixErrorLogBloat(path, []string{"/nonexistent"})
	if res.Success || !res.Refused || !strings.HasPrefix(res.Error, "truncate failed: ") {
		t.Errorf("result %+v, want a refusal", res)
	}
	assertPlanted(t, path)
}
