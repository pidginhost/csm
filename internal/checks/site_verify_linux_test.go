//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// siteRechecks is every re-check that reads one site file, each with a file
// that still has the reported condition and a way to repair it.
var siteRechecks = []struct {
	check, file string
	arm         func(path string) error
	repair      func(path string) error
}{
	{"world_writable_php", "x.php", func(p string) error { return os.Chmod(p, 0o666) }, func(p string) error { return os.Chmod(p, 0o644) }},
	{"group_writable_php", "x.php", func(p string) error { return os.Chmod(p, 0o664) }, func(p string) error { return os.Chmod(p, 0o644) }},
	{"phishing_page", "x.php", nil, os.Remove},
	{"suspicious_php_content", "x.php", func(p string) error {
		return os.WriteFile(p, []byte("<?php eval(base64_decode($_POST['x'])); system($_GET['c']);"), 0o644)
	}, os.Remove},
	{"htaccess_handler_abuse", ".htaccess", nil, func(p string) error { return os.WriteFile(p, []byte("Options -Indexes\n"), 0o644) }},
	{"htaccess_injection", ".htaccess", func(p string) error {
		return os.WriteFile(p, []byte("php_value auto_prepend_file /tmp/x.php\n"), 0o644)
	}, os.Remove},
	{"suid_binary", "x", func(p string) error { return os.Chmod(p, 0o755|os.ModeSetuid) }, func(p string) error { return os.Chmod(p, 0o755) }},
}

func (h *siteActionHost) recheck(check, path string, b *alert.SiteBinding) VerifyResult {
	return VerifyFindingInput(VerifyInput{Check: check, Message: check, Path: path, Site: h.operator(b)})
}

func TestOperatorRechecksFilesInDiscoveredSites(t *testing.T) {
	for _, tc := range siteRechecks {
		t.Run(tc.check, func(t *testing.T) {
			h := newSiteActionHost(t)
			site := h.p("var/www/c")
			path := h.plant(t, filepath.Join(site, "deep"), tc.file)
			if tc.arm != nil {
				if err := tc.arm(path); err != nil {
					t.Fatal(err)
				}
			}
			h.noDiscovery(t, func() {
				if res := VerifyFindingInput(VerifyInput{Check: tc.check, Message: tc.check, Path: path}); res.Checked {
					t.Errorf("checked without an operator's authority: %+v", res)
				}
			})
			for _, binding := range []*alert.SiteBinding{nil, diskBinding(t, site, uidBob)} {
				if res := h.recheck(tc.check, path, binding); !res.Checked || res.Resolved {
					t.Errorf("binding %v: %+v, want still present", binding, res)
				}
			}
			if err := tc.repair(path); err != nil {
				t.Fatal(err)
			}
			if res := h.recheck(tc.check, path, diskBinding(t, site, uidBob)); !res.Checked || !res.Resolved {
				t.Errorf("after the repair: %+v, want resolved", res)
			}
		})
	}
}

// The file is missing or harmless in each of these, but for a reason that
// says nothing about the finding.
func TestRecheckOfAChangedSiteIsNotChecked(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, h *siteActionHost, site string){
		"vanished": func(t *testing.T, _ *siteActionHost, site string) {
			if err := os.Rename(site, site+".old"); err != nil {
				t.Fatal(err)
			}
		},
		"vanished and undeclared": func(t *testing.T, h *siteActionHost, site string) {
			if err := os.Rename(site, site+".old"); err != nil {
				t.Fatal(err)
			}
			h.conf(t, "etc/nginx/c.conf", "")
		},
		"replaced": func(t *testing.T, _ *siteActionHost, site string) {
			if err := os.Rename(site, site+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(site, "deep"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"new owner": func(t *testing.T, h *siteActionHost, site string) {
			if err := os.RemoveAll(filepath.Join(site, "deep")); err != nil {
				t.Fatal(err)
			}
			h.own(uidAlice, "var/www/c")
		},
		"unreadable": func(t *testing.T, h *siteActionHost, site string) {
			h.fail[site] = os.ErrPermission
		},
		"parent is a link": func(t *testing.T, h *siteActionHost, site string) {
			deep := filepath.Join(site, "deep")
			if err := os.Rename(deep, deep+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(h.dir(t, "srv/empty"), deep); err != nil {
				t.Fatal(err)
			}
		},
	} {
		for _, tc := range siteRechecks {
			t.Run(name+"/"+tc.check, func(t *testing.T) {
				h := newSiteActionHost(t)
				site := h.p("var/www/c")
				path := h.plant(t, filepath.Join(site, "deep"), tc.file)
				binding := diskBinding(t, site, uidBob)
				change(t, h, site)
				if res := h.recheck(tc.check, path, binding); res.Checked || res.Resolved || res.Detail == "" {
					t.Errorf("%+v, want not checked with a reason", res)
				}
			})
		}
	}
}

// An install is often the site directory itself, which no fix may touch. Its
// re-check looks at the files in it.
func TestOperatorRechecksWordPressInDiscoveredSites(t *testing.T) {
	for _, check := range []string{"wp_core_integrity", "outdated_plugins"} {
		for _, rel := range []string{"var/www/c", "var/www/c/blog"} {
			t.Run(check+"/"+rel, func(t *testing.T) {
				h := newSiteActionHost(t)
				withWPVerifyAllowedRoots(t, t.TempDir())
				wpConfig := h.wordpress(t, rel, "bob_wp", "")
				binding := diskBinding(t, h.p("var/www/c"), uidBob)
				ran := ""
				old := cmdExec
				t.Cleanup(func() { SetCmdRunner(old) })
				SetCmdRunner(&mockCmd{
					runContext: func(_ context.Context, name string, args ...string) ([]byte, error) {
						ran = name + " " + strings.Join(args, " ")
						return []byte("Success: WordPress installation verifies against checksums.\n"), nil
					},
				})
				verify := func(site SiteTarget) VerifyResult {
					return VerifyFindingInput(VerifyInput{Check: check, Details: "Path: " + h.p(rel), Site: site})
				}
				if res := verify(SiteTarget{}); res.Checked || ran != "" {
					t.Errorf("checked without an operator's authority: %+v, ran %q", res, ran)
				}
				if res := verify(h.operator(binding)); check == "wp_core_integrity" && (!res.Resolved || !strings.Contains(ran, "--path="+h.p(rel))) {
					t.Errorf("%+v, ran %q", res, ran)
				}
				if err := os.Remove(wpConfig); err != nil {
					t.Fatal(err)
				}
				if res := verify(h.operator(binding)); !res.Checked || !res.Resolved {
					t.Errorf("removed install: %+v, want resolved", res)
				}
				if err := os.Rename(h.p("var/www/c"), h.p("var/www/c.old")); err != nil {
					t.Fatal(err)
				}
				if res := verify(h.operator(binding)); res.Checked {
					t.Errorf("vanished site: %+v, want not checked", res)
				}
			})
		}
	}
}
