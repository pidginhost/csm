//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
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
