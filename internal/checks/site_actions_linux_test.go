//go:build linux

package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
)

const siteHtaccessBody = "AddHandler cgi-script .alfa\nOptions -Indexes\n"

// siteActionHost is a plain host whose sites no fix root of 4.21.0 covers,
// with every quarantine and backup below one private directory.
type siteActionHost struct {
	*plainSiteHost
	quarantine string
}

func newSiteActionHost(t *testing.T) *siteActionHost {
	t.Helper()
	h := &siteActionHost{plainSiteHost: newPlainSiteHost(t), quarantine: filepath.Join(t.TempDir(), "quarantine")}
	outsideFixRoots(t)
	h.modelConfiguredPaths(t, nil)
	withQuarantineDir(t, h.quarantine)
	prev := htaccessBackupDirRoot
	t.Cleanup(func() { htaccessBackupDirRoot = prev })
	htaccessBackupDirRoot = filepath.Join(h.quarantine, "pre_clean")
	return h
}

func (h *siteActionHost) operator(b *alert.SiteBinding) SiteTarget {
	return SiteTarget{Actions: NewSiteActions(context.Background(), h.cfg), Binding: b}
}

// siteFixes is every operator fix that reaches a site file.
var siteFixes = []struct {
	name, file, check string
}{
	{"permissions", "x.php", "world_writable_php"},
	{"quarantine", "x.php", "webshell"},
	{"kill and quarantine", "x.php", "backdoor_binary"},
	{"htaccess injection", ".htaccess", "htaccess_injection"},
	{"htaccess clean", ".htaccess", "htaccess_handler_abuse"},
}

func (h *siteActionHost) plant(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(siteHtaccessBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertPlanted(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != siteHtaccessBody {
		t.Errorf("%s changed: %q, %v", path, data, err)
	}
	if info, statErr := os.Stat(path); statErr == nil && info.Mode().Perm() != 0o666 {
		t.Errorf("%s mode changed to %o", path, info.Mode().Perm())
	}
}

func (h *siteActionHost) quarantined(t *testing.T) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(h.quarantine, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return files
}

func (h *siteActionHost) recordedSite(t *testing.T) *alert.SiteBinding {
	t.Helper()
	var metas []QuarantineMeta
	for _, path := range h.quarantined(t) {
		if filepath.Ext(path) != ".meta" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var meta QuarantineMeta
		if err := json.Unmarshal(data, &meta); err != nil {
			t.Fatal(err)
		}
		metas = append(metas, meta)
	}
	if len(metas) != 1 {
		t.Fatalf("%d quarantine records, want 1", len(metas))
	}
	return metas[0].Site
}

func TestOperatorFixesFilesInDiscoveredSites(t *testing.T) {
	for _, fix := range siteFixes {
		for _, bound := range []bool{true, false} {
			t.Run(fix.name+map[bool]string{true: " bound", false: " unbound"}[bound], func(t *testing.T) {
				h := newSiteActionHost(t)
				site := h.p("var/www/c")
				path := h.plant(t, filepath.Join(site, "deep"), fix.file)
				before, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}

				// Without an operator's authority the same file is refused as
				// in 4.21.0, and nothing is discovered.
				h.noDiscovery(t, func() {
					if res := (SiteTarget{}).ApplyFix(context.Background(), fix.check, "", "", path); res.Success || !strings.Contains(res.Error, "outside the allowed remediation roots") {
						t.Fatalf("fix without authority: %+v", res)
					}
				})
				assertPlanted(t, path)

				binding := diskBinding(t, site, uidBob)
				want := binding
				if !bound {
					binding = nil
				}
				start := h.detections
				res := h.operator(binding).ApplyFix(context.Background(), fix.check, "", "", path)
				if !res.Success {
					t.Fatalf("fix refused: %+v", res)
				}
				if n := h.detections - start; n != 1 {
					t.Fatalf("%d discoveries for one action", n)
				}
				after, statErr := os.Stat(path)
				switch fix.file {
				case ".htaccess":
					data, readErr := os.ReadFile(path)
					if readErr != nil || string(data) != "Options -Indexes\n" {
						t.Fatalf("cleaned file %q, %v", data, readErr)
					}
					if statErr != nil || after.Mode() != before.Mode() || after.Sys().(*syscall.Stat_t).Uid != before.Sys().(*syscall.Stat_t).Uid {
						t.Fatalf("owner or mode changed: %v, %v", after, statErr)
					}
				default:
					if fix.check == "world_writable_php" {
						if statErr != nil || after.Mode().Perm() != 0o644 {
							t.Fatalf("mode after the fix: %v, %v", after, statErr)
						}
						return
					}
					if !os.IsNotExist(statErr) {
						t.Fatalf("quarantined file still there: %v", statErr)
					}
				}
				if got := h.recordedSite(t); !reflect.DeepEqual(got, want) {
					t.Fatalf("record names site %+v, want %+v", got, want)
				}
			})
		}
	}
}

func TestOperatorQuarantinesDirectoryInDiscoveredSite(t *testing.T) {
	h := newSiteActionHost(t)
	dir := h.p("var/www/c/phish")
	h.plant(t, dir, "x.php")
	res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", dir)
	if !res.Success {
		t.Fatalf("%+v", res)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("directory still there: %v", err)
	}
	if got := h.recordedSite(t); !reflect.DeepEqual(got, diskBinding(t, h.p("var/www/c"), uidBob)) {
		t.Fatalf("record names site %+v", got)
	}
}

// Every case plants the same file at path, breaks the claim to it and
// expects each fix to leave the file, and the quarantine, as they were.
func TestOperatorFixRefusedOutsideTheSelectedSite(t *testing.T) {
	replaceDir := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Rename(path, path+".gone"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	siteC := func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
		return h.p("var/www/c"), diskBinding(t, h.p("var/www/c"), uidBob)
	}
	for _, tc := range []struct {
		name string
		// arrange returns the directory for the file and the finding's site.
		arrange func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding)
		want    string
		none    bool
	}{
		{name: "sibling prefix", want: "outside the allowed remediation roots", arrange: func(_ *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			return h.p("var/www/c-old"), nil
		}},
		{name: "no site at all", want: "outside the allowed remediation roots", arrange: func(_ *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			return h.p("srv/other"), nil
		}},
		{name: "new owner", want: listSiteAdvice, arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			dir, b := siteC(t, h)
			h.own(uidAlice, "var/www/c")
			return dir, b
		}},
		{name: "replaced directory", want: listSiteAdvice, arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			dir, b := siteC(t, h)
			replaceDir(t, dir)
			return dir, b
		}},
		{name: "removed mapping", want: "no longer finds a site", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			dir, b := siteC(t, h)
			h.conf(t, "etc/nginx/c.conf", "")
			return dir, b
		}},
		{name: "stopped server", want: "no longer finds a site", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			dir, b := siteC(t, h)
			h.set(func(i *platform.Info) { i.NginxState = platform.ServiceInactive })
			return dir, b
		}},
		{name: "removed mapping, no recorded site", want: "outside the allowed remediation roots", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			h.conf(t, "etc/nginx/c.conf", "")
			return h.p("var/www/c"), nil
		}},
		{name: "rotated link, old release", want: "no longer finds a site", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			old := h.dir(t, "srv/r1")
			h.dir(t, "srv/r2")
			h.link(t, "r2", "srv/current")
			h.conf(t, "etc/nginx/c.conf", "server {\n root @/srv/current;\n}\n")
			return old, diskBinding(t, old, 0)
		}},
		{name: "rotated link, new release", want: listSiteAdvice, arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			old := h.dir(t, "srv/r1")
			h.dir(t, "srv/r2")
			h.link(t, "r2", "srv/current")
			h.conf(t, "etc/nginx/c.conf", "server {\n root @/srv/current;\n}\n")
			return h.p("srv/r2"), diskBinding(t, old, 0)
		}},
		{name: "link below the site", want: "changed", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			h.dir(t, "srv/outside")
			h.link(t, h.p("srv/outside"), "var/www/c/link")
			return h.p("var/www/c/link"), nil
		}},
		{name: "unreadable nested site", want: "could not resolve", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			h.fail[h.p("var/www/a/b")] = syscall.EACCES
			return h.p("var/www/a/b/sub"), nil
		}},
		{name: "conditional site", want: "the web server configuration alone does not allow changes in ", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/a\n<IfModule ssl_module>\n<VirtualHost *:443>\nDocumentRoot @/srv/cond\n</VirtualHost>\n</IfModule>\n")
			h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
			return h.dir(t, "srv/cond"), nil
		}},
		{name: "owner lookup failed", want: "the web server configuration alone does not allow changes in ", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			h.own(uidBroken, "var/www/c")
			return h.p("var/www/c"), nil
		}},
		// 4.21.0 drops every configured root while one entry is invalid.
		{name: "only an account_roots entry", want: "outside the allowed remediation roots", arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			dir := h.dir(t, "srv/own")
			h.cfg.AccountRoots = []string{dir, "relative/*"}
			return dir, nil
		}},
		{name: "panel host", want: "outside the allowed remediation roots", none: true, arrange: func(t *testing.T, h *siteActionHost) (string, *alert.SiteBinding) {
			withInventoryPanel(t, platform.PanelCPanel)
			return h.p("var/www/c"), nil
		}},
	} {
		for _, fix := range siteFixes {
			t.Run(tc.name+"/"+fix.name, func(t *testing.T) {
				h := newSiteActionHost(t)
				dir, binding := tc.arrange(t, h)
				path := h.plant(t, dir, fix.file)
				before := h.detections
				res := h.operator(binding).ApplyFix(context.Background(), fix.check, "", "", path)
				if res.Success || !strings.Contains(res.Error, tc.want) {
					t.Errorf("result %+v, want a refusal with %q", res, tc.want)
				}
				if tc.none && h.detections != before {
					t.Error("panel host ran a discovery")
				}
				assertPlanted(t, path)
				if left := h.quarantined(t); len(left) != 0 {
					t.Errorf("refused fix left %v", left)
				}
			})
		}
	}
}

// A root declared through a variable serves sites discovery cannot name. The
// site around them must not lend them its authority, and every other file of
// that site keeps its own.
func TestOperatorFixRefusedBesideVariableRoots(t *testing.T) {
	nginx := func(root string) func(*testing.T, *siteActionHost) {
		return func(t *testing.T, h *siteActionHost) {
			h.conf(t, "etc/nginx/c.conf", plainSiteC+"server {\n root "+root+";\n}\n")
		}
	}
	apache := func(lines string) func(*testing.T, *siteActionHost) {
		return func(t *testing.T, h *siteActionHost) {
			h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/a\n"+lines)
			h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
		}
	}
	for _, tc := range []struct {
		name    string
		arrange func(t *testing.T, h *siteActionHost)
		target  string
		allowed bool
	}{
		{"below the prefix", nginx("@/var/www/c/apps/$app"), "var/www/c/apps/foo", false},
		{"the prefix itself", nginx("@/var/www/c/apps/$app"), "var/www/c/apps", false},
		{"around the prefix", nginx("@/var/www/c/in/apps/$app"), "var/www/c/in", false},
		{"beside the prefix", nginx("@/var/www/c/apps/$app"), "var/www/c/other", true},
		{"a name that only starts like the prefix", nginx("@/var/www/c/apps/$app"), "var/www/c/apps-old", true},
		{"part of a name before the variable", nginx("@/var/www/c/apps/v$app/web"), "var/www/c/apps/foo", false},
		{"braces", nginx("@/var/www/c/apps/${app}"), "var/www/c/apps/foo", false},
		{"capture in a root", nginx("@/var/www/c/apps/$1"), "var/www/c/apps/foo", false},
		{"root in a location", func(t *testing.T, h *siteActionHost) {
			h.conf(t, "etc/nginx/c.conf", "server {\n root @/var/www/c;\n location /x/ {\n  root @/var/www/c/apps/$app;\n }\n}\n")
		}, "var/www/c/apps/foo", false},
		{"the prefix is the site", nginx("@/var/www/c/$app"), "var/www/c/foo", false},
		{"the prefix is above the site", nginx("@/var/www/$host"), "var/www/c/foo", true},
		{"the prefix is above the site, partial name", nginx("@/var/www/c$x"), "var/www/c/foo", true},
		{"no literal prefix", nginx("$base/apps"), "var/www/c/foo", true},
		{"linked prefix", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/c/apps/foo")
			h.link(t, h.p("var/www/c"), "srv/live")
			nginx("@/srv/live/apps/$app")(t, h)
		}, "var/www/c/apps/foo", false},
		{"parent step after a link", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/c/apps/foo")
			h.dir(t, "var/www/c/live")
			h.link(t, h.p("var/www/c/live"), "srv/live")
			nginx("@/srv/live/../apps/$app")(t, h)
		}, "var/www/c/apps/foo", false},
		{"missing prefix", nginx("@/var/www/c/gone/$app"), "var/www/c/foo", true},
		{"alias keeps the site", func(t *testing.T, h *siteActionHost) {
			h.conf(t, "etc/nginx/c.conf", "server {\n root @/var/www/c;\n location ~ ^/f/(.*)$ {\n  alias @/var/www/c/apps/$1;\n }\n}\n")
		}, "var/www/c/apps/foo", true},
		{"DocumentRoot", apache("<VirtualHost *:80>\nDocumentRoot @/var/www/a/apps/${App}\n</VirtualHost>\n"), "var/www/a/apps/foo", false},
		{"relative DocumentRoot", apache("ServerRoot @/var/www\n<VirtualHost *:80>\nDocumentRoot a/apps/${App}\n</VirtualHost>\n"), "var/www/a/apps/foo", false},
		{"VirtualDocumentRoot", apache("VirtualDocumentRoot @/var/www/a/apps/%0/web\n"), "var/www/a/apps/foo", false},
		{"VirtualDocumentRootIP", apache("VirtualDocumentRootIP @/var/www/a/apps/%4\n"), "var/www/a/apps/foo", false},
		{"VirtualDocumentRoot with an escaped percent", apache("VirtualDocumentRoot @/var/www/a/50%%/%0\n"), "var/www/a/50%/foo", false},
		{"VirtualDocumentRoot without a variable", apache("VirtualDocumentRoot @/var/www/a/apps\n"), "var/www/a/apps/foo", false},
		{"VirtualDocumentRoot off", apache("VirtualDocumentRoot @/var/www/a/apps/%0\nVirtualDocumentRoot none\n"), "var/www/a/apps/foo", true},
		{"ScriptAliasMatch keeps the site", apache("ScriptAliasMatch ^/f/(.*)$ @/var/www/a/apps/$1\n"), "var/www/a/apps/foo", true},
		{"VirtualScriptAlias keeps the site", apache("VirtualScriptAlias @/var/www/a/apps/%0\n"), "var/www/a/apps/foo", true},
	} {
		for _, check := range []string{"phishing_directory", "webshell"} {
			if check == "webshell" && tc.name == "around the prefix" {
				continue // a file is around nothing
			}
			t.Run(tc.name+"/"+check, func(t *testing.T) {
				h := newSiteActionHost(t)
				path := h.plant(t, h.p(tc.target), "x.php")
				tc.arrange(t, h)
				target := path
				if check == "phishing_directory" {
					target = h.p(tc.target)
				}
				res := h.operator(nil).ApplyFix(context.Background(), check, "", "", target)
				if tc.allowed {
					if !res.Success {
						t.Errorf("fix refused: %+v", res)
					}
					return
				}
				if res.Success || !strings.Contains(res.Error, "through a variable") || !strings.Contains(res.Error, listSiteAdvice) {
					t.Errorf("result %+v, want a refusal that names the variable and account_roots", res)
				}
				assertPlanted(t, path)
				if left := h.quarantined(t); len(left) != 0 {
					t.Errorf("refused fix left %v", left)
				}
			})
		}
	}
}

// A customer controls the prefix directory of its own sites. Linking it into
// another customer's site must not block the cleanup there. A link that could
// lead a site root there still counts, and the literal name always does.
func TestVariableRootPrefixFollowsOnlyTrustedLinks(t *testing.T) {
	const inside = "var/www/c/apps/foo"
	for _, tc := range []struct {
		name string
		// arrange makes the link the prefix leads through and returns the prefix.
		arrange func(t *testing.T, h *siteActionHost) string
		target  string
		allowed bool
	}{
		{"another tenant's link", func(t *testing.T, h *siteActionHost) string {
			h.dir(t, "srv/a")
			h.link(t, h.p("var/www/c/apps"), "srv/a/apps")
			h.own(uidAlice, "srv/a", "srv/a/apps")
			return "srv/a/apps"
		}, inside, true},
		{"another tenant's link to the whole site", func(t *testing.T, h *siteActionHost) string {
			h.dir(t, "srv/a")
			h.link(t, h.p("var/www/c"), "srv/a/apps")
			h.own(uidAlice, "srv/a", "srv/a/apps")
			return "srv/a/apps"
		}, inside, true},
		{"root's link in another tenant's directory", func(t *testing.T, h *siteActionHost) string {
			h.dir(t, "srv/a")
			h.link(t, h.p("var/www/c/apps"), "srv/a/apps")
			h.own(uidAlice, "srv/a")
			return "srv/a/apps"
		}, inside, true},
		{"a system account's link", func(t *testing.T, h *siteActionHost) string {
			h.link(t, h.p("var/www/c/apps"), "srv/apps")
			h.own(uidSystem, "srv/apps")
			return "srv/apps"
		}, inside, true},
		{"root's link", func(t *testing.T, h *siteActionHost) string {
			h.link(t, h.p("var/www/c/apps"), "srv/apps")
			return "srv/apps"
		}, inside, false},
		{"the site owner's link", func(t *testing.T, h *siteActionHost) string {
			h.dir(t, "srv/b")
			h.link(t, h.p("var/www/c/apps"), "srv/b/apps")
			h.own(uidBob, "srv/b", "srv/b/apps")
			return "srv/b/apps"
		}, inside, false},
		{"the site owner's link through root's link", func(t *testing.T, h *siteActionHost) string {
			h.dir(t, "srv/b")
			h.link(t, h.p("var/www/c/apps"), "srv/live")
			h.link(t, h.p("srv/live"), "srv/b/apps")
			h.own(uidBob, "srv/b", "srv/b/apps")
			return "srv/b/apps"
		}, inside, false},
		{"literal name of an untrusted link", func(t *testing.T, h *siteActionHost) string {
			h.dir(t, "srv/a")
			h.own(uidAlice, "srv/a")
			h.dir(t, "var/www/c/in")
			h.link(t, h.p("srv/a"), "var/www/c/in/live")
			h.own(uidBob, "var/www/c/in", "var/www/c/in/live")
			return "var/www/c/in/live"
		}, "var/www/c/in", false},
		{"literal name of a dangling link", func(t *testing.T, h *siteActionHost) string {
			h.dir(t, "var/www/c/in")
			h.link(t, h.p("srv/gone"), "var/www/c/in/live")
			return "var/www/c/in/live"
		}, "var/www/c/in", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			path := h.plant(t, h.p(tc.target), "x.php")
			h.own(uidBob, "var/www/c/apps", inside)
			h.conf(t, "etc/nginx/c.conf", plainSiteC+"server {\n root @/"+tc.arrange(t, h)+"/$app;\n}\n")
			res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", h.p(tc.target))
			if tc.allowed {
				if !res.Success {
					t.Errorf("fix refused: %+v", res)
				}
				return
			}
			if res.Success || !strings.Contains(res.Error, "through a variable") {
				t.Errorf("result %+v, want a refusal that names the variable", res)
			}
			assertPlanted(t, path)
		})
	}
}

// tenantLinkHost adds the root-owned site srv/rootsite and the tree srv/alice
// to the fixture. alice controls srv/alice and every link made in it.
func tenantLinkHost(t *testing.T) *siteActionHost {
	h := newSiteActionHost(t)
	h.dir(t, "srv/rootsite/bad")
	h.dir(t, "srv/alice/site")
	h.own(uidAlice, "srv/alice", "srv/alice/site")
	return h
}

func (h *siteActionHost) aliceLink(t *testing.T, target, rel string) {
	t.Helper()
	h.link(t, h.p(target), rel)
	h.own(uidAlice, rel)
}

// serve declares the usual sites and one server for every further root.
func (h *siteActionHost) serve(t *testing.T, roots ...string) {
	t.Helper()
	body := plainSiteC
	for _, root := range append([]string{"srv/rootsite", "srv/alice/site"}, roots...) {
		body += "server {\n root @/" + root + ";\n}\n"
	}
	h.conf(t, "etc/nginx/c.conf", body)
}

// A tenant decides where its own links lead, so nothing reached through one
// may stop the cleanup of another owner's site.
func TestTenantLinksBlockNoFixInAnotherSite(t *testing.T) {
	// The trade: a tenant that owns a directory inside a root-owned site, and
	// links its declared site there, stops an operator from moving that
	// directory or one around it. The files in it stay fixable.
	unmoved := map[string]string{
		"a site of the tenant around which the fix acts": "another site",
		"a site of the tenant at the target":             "is itself a site directory",
	}
	for _, tc := range []struct {
		name    string
		arrange func(t *testing.T, h *siteActionHost)
		target  string
	}{
		{"declared root leads to another tenant's site", func(t *testing.T, h *siteActionHost) {
			h.aliceLink(t, "var/www/c", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "var/www/c/deep"},
		{"declared root leads into another tenant's site", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/c/deep")
			h.aliceLink(t, "var/www/c/deep", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "var/www/c/deep"},
		{"declared root leads to a root-owned site", func(t *testing.T, h *siteActionHost) {
			h.aliceLink(t, "srv/rootsite", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"missing target in a root-owned site", func(t *testing.T, h *siteActionHost) {
			h.aliceLink(t, "srv/rootsite/bad/nope", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"missing target in another tenant's site", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/c/deep")
			h.aliceLink(t, "var/www/c/deep/nope", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "var/www/c/deep"},
		{"unreadable target", func(t *testing.T, h *siteActionHost) {
			h.fail[h.dir(t, "srv/rootsite/bad/closed")] = syscall.EACCES
			h.aliceLink(t, "srv/rootsite/bad/closed", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"a system account's link to its own directory", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/in")
			h.link(t, h.p("srv/rootsite/bad/in/nope"), "srv/rootsite/bad/current")
			h.own(uidSystem, "srv/rootsite/bad", "srv/rootsite/bad/in", "srv/rootsite/bad/current")
			h.serve(t, "srv/rootsite/bad/current")
		}, "srv/rootsite/bad/in"},
		{"chain of two links", func(t *testing.T, h *siteActionHost) {
			h.aliceLink(t, "srv/rootsite/bad", "srv/alice/next")
			h.aliceLink(t, "srv/alice/next", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"chain of two links to a missing target", func(t *testing.T, h *siteActionHost) {
			h.aliceLink(t, "srv/rootsite/bad/nope", "srv/alice/next")
			h.aliceLink(t, "srv/alice/next", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"chain that ends with root's link", func(t *testing.T, h *siteActionHost) {
			h.link(t, h.p("srv/rootsite/bad/nope"), "srv/live")
			h.aliceLink(t, "srv/live", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"chain through root's link in the site", func(t *testing.T, h *siteActionHost) {
			h.link(t, h.p("var/www/a/gone"), "srv/rootsite/bad/live")
			h.aliceLink(t, "srv/rootsite/bad/live", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"chain through the tenant's link in the site", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/own")
			h.own(uidAlice, "srv/rootsite/bad/own")
			h.aliceLink(t, "var/www/c/nope", "srv/rootsite/bad/own/next")
			h.aliceLink(t, "srv/rootsite/bad/own/next", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"chain through a link of the site's owner in the tenant's tree", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/alice2")
			h.dir(t, "var/www/c/deep")
			h.link(t, h.p("var/www/c/deep/nope"), "srv/alice/next")
			h.own(uidBob, "var/www/c/deep", "srv/alice/next")
			h.own(uidAlice, "srv/alice2")
			h.aliceLink(t, "srv/alice/next", "srv/alice2/current")
			h.serve(t, "srv/alice2/current")
		}, "var/www/c/deep"},
		{"chain that starts with root's link", func(t *testing.T, h *siteActionHost) {
			h.aliceLink(t, "srv/rootsite/bad/nope", "srv/alice/current")
			h.link(t, h.p("srv/alice/current"), "srv/live")
			h.serve(t, "srv/live")
		}, "srv/rootsite/bad"},
		{"root's link moved into the tenant's tree", func(t *testing.T, h *siteActionHost) {
			h.link(t, h.p("srv/rootsite/bad/nope"), "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"a site of the tenant around which the fix acts", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/own")
			h.own(uidAlice, "srv/rootsite/bad/own")
			h.aliceLink(t, "srv/rootsite/bad/own", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"a site of the tenant at the target", func(t *testing.T, h *siteActionHost) {
			h.own(uidAlice, "srv/rootsite/bad")
			h.aliceLink(t, "srv/rootsite/bad", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/rootsite/bad"},
		{"variable root leads to the tenant's directory", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/own")
			h.own(uidAlice, "srv/rootsite/bad/own")
			h.aliceLink(t, "srv/rootsite/bad/own", "srv/alice/apps")
			h.serve(t, "srv/alice/apps/$app")
		}, "srv/rootsite/bad"},
		{"account_roots match", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/c/deep")
			h.aliceLink(t, "var/www/c/deep", "srv/alice/public")
			h.cfg.AccountRoots = []string{h.p("srv/*/public")}
			h.serve(t)
		}, "var/www/c/deep"},
		{"account_roots match in the tenant's own directory", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/in")
			h.own(uidAlice, "srv/rootsite/bad/in")
			h.aliceLink(t, "srv/rootsite/bad/in", "srv/alice/public")
			h.cfg.AccountRoots = []string{h.p("srv/*/public")}
			h.serve(t)
		}, "srv/rootsite/bad/in"},
		{"a system account's account_roots match in its own directory", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/system")
			h.dir(t, "srv/rootsite/bad/in")
			h.link(t, h.p("srv/rootsite/bad/in"), "srv/system/public")
			h.own(uidSystem, "srv/system", "srv/system/public", "srv/rootsite/bad/in")
			h.cfg.AccountRoots = []string{h.p("srv/*/public")}
			h.serve(t)
		}, "srv/rootsite/bad"},
		{"account_roots match inside the target", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/in")
			h.aliceLink(t, "srv/rootsite/bad/in", "srv/alice/public")
			h.cfg.AccountRoots = []string{h.p("srv/*/public")}
			h.serve(t)
		}, "srv/rootsite/bad"},
		{"account_roots pattern through a link loop", func(t *testing.T, h *siteActionHost) {
			h.aliceLink(t, "srv/alice/releases", "srv/alice/releases")
			h.cfg.AccountRoots = []string{h.p("srv/*/releases/*")}
			h.serve(t)
		}, "srv/rootsite/bad"},
		{"UserDir folder", func(t *testing.T, h *siteActionHost) {
			h.userDirOfAlice(t, "srv/rootsite/bad")
			h.serve(t)
		}, "srv/rootsite/bad"},
	} {
		for _, check := range []string{"phishing_directory", "webshell"} {
			t.Run(tc.name+"/"+check, func(t *testing.T) {
				h := tenantLinkHost(t)
				tc.arrange(t, h)
				path := h.plant(t, h.p(tc.target), "x.php")
				target := path
				if check == "phishing_directory" {
					target = h.p(tc.target)
				}
				res := h.operator(nil).ApplyFix(context.Background(), check, "", "", target)
				if want := unmoved[tc.name]; want != "" && check == "phishing_directory" {
					if res.Success || !strings.Contains(res.Error, want) {
						t.Errorf("result %+v, want a refusal with %q", res, want)
					}
					assertPlanted(t, path)
				} else if !res.Success {
					t.Errorf("fix refused: %+v", res)
				}
			})
		}
	}
}

// userDirOfAlice serves alice's public_html, a link to target. The owner of a
// home is read from the disk, so alice is the user running the test here, or
// gets the home when that is root.
func (h *siteActionHost) userDirOfAlice(t *testing.T, target string) {
	t.Helper()
	uid := uint32(os.Getuid())
	prevAccounts, prevBases := siteAccounts, accountHomeRoots
	t.Cleanup(func() { siteAccounts, accountHomeRoots = prevAccounts, prevBases })
	siteAccounts = func() ([]platform.SiteAccount, error) {
		return []platform.SiteAccount{{Name: "alice", UID: uid, Home: h.p("homes/alice")}}, nil
	}
	accountHomeRoots = func() []string { return []string{h.p("homes")} }
	home := h.dir(t, "homes/alice")
	if uid == 0 {
		uid = uidAlice
		if err := os.Chown(home, int(uid), -1); err != nil {
			t.Fatal(err)
		}
	}
	h.link(t, h.p(target), "homes/alice/public_html")
	h.own(uid, "homes/alice", "homes/alice/public_html")
	h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/a\nUserDir public_html\n")
	h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	issues := ResolveSiteRoots(context.Background(), h.cfg).Issues
	if !slices.ContainsFunc(issues, func(i SiteIssue) bool { return i.Path == h.p("homes/alice/public_html") }) {
		t.Fatalf("issues %+v, want one for public_html", issues)
	}
}

// Where a declaration, root's link or the owner of the acted-on site leads, a
// fix still stops.
func TestUncertainSitesStillStopFixes(t *testing.T) {
	const unresolved, nested = "could not resolve", "another site"
	for _, tc := range []struct {
		name    string
		arrange func(t *testing.T, h *siteActionHost)
		target  string
		want    string
	}{
		{"root's link to an unreadable target", func(t *testing.T, h *siteActionHost) {
			h.fail[h.dir(t, "srv/rootsite/bad/closed")] = syscall.EACCES
			h.link(t, h.p("srv/rootsite/bad/closed"), "srv/live")
			h.serve(t, "srv/live")
		}, "srv/rootsite/bad", unresolved},
		{"root's link to a missing target", func(t *testing.T, h *siteActionHost) {
			h.link(t, h.p("srv/rootsite/bad/nope"), "srv/live")
			h.serve(t, "srv/live")
		}, "srv/rootsite/bad", unresolved},
		{"root's link to a nested site", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/in")
			h.link(t, h.p("srv/rootsite/bad/in"), "srv/live")
			h.serve(t, "srv/live")
		}, "srv/rootsite/bad", nested},
		{"root's link matched by account_roots", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/in")
			h.link(t, h.p("srv/rootsite/bad/in"), "srv/live")
			h.cfg.AccountRoots = []string{h.p("srv/live")}
			h.serve(t)
		}, "srv/rootsite/bad", nested},
		{"the tenant's link in its own tree", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/alice/site/in")
			h.own(uidAlice, "srv/alice/site/in")
			h.aliceLink(t, "srv/alice/site/in/nope", "srv/alice/current")
			h.serve(t, "srv/alice/current")
		}, "srv/alice/site/in", unresolved},
		// The trade: root must take the site out of the configuration before an
		// operator can move the directory around it.
		{"the tenant's tree inside a root-owned site", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/rootsite/bad/r1")
			h.own(uidAlice, "srv/rootsite/bad", "srv/rootsite/bad/r1")
			h.aliceLink(t, "srv/rootsite/bad/r1", "srv/rootsite/bad/current")
			h.serve(t, "srv/rootsite/bad/current")
		}, "srv/rootsite/bad", nested},
		{"the tenant's link between its own trees", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/alice2")
			h.dir(t, "srv/alice/site/in")
			h.own(uidAlice, "srv/alice2", "srv/alice/site/in")
			h.aliceLink(t, "srv/alice/site/in/nope", "srv/alice2/current")
			h.serve(t, "srv/alice2/current")
		}, "srv/alice/site/in", unresolved},
		// The trade for one simple rule: a tenant's bad link into its own other
		// site blocks fixes there, even at a directory of root. It harms no one else.
		{"missing target in root's directory in the tenant's other site", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/alice2")
			h.dir(t, "srv/alice/site/up")
			h.own(uidAlice, "srv/alice2")
			h.aliceLink(t, "srv/alice/site/up/nope", "srv/alice2/current")
			h.serve(t, "srv/alice2/current")
		}, "srv/alice/site/up", unresolved},
		{"the tenant's nested site in its own site", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/alice2")
			h.dir(t, "srv/alice/site/in/sub")
			h.own(uidAlice, "srv/alice2", "srv/alice/site/in", "srv/alice/site/in/sub")
			h.aliceLink(t, "srv/alice/site/in/sub", "srv/alice2/current")
			h.serve(t, "srv/alice2/current")
		}, "srv/alice/site/in", nested},
		{"the tenant's nested site behind root's link", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "srv/alice2")
			h.dir(t, "srv/alice/site/in/sub")
			h.own(uidAlice, "srv/alice2", "srv/alice/site/in", "srv/alice/site/in/sub")
			h.link(t, h.p("srv/alice/site/in/sub"), "srv/live")
			h.aliceLink(t, "srv/live", "srv/alice2/current")
			h.serve(t, "srv/alice2/current")
		}, "srv/alice/site/in", nested},
		{"the declared path", func(t *testing.T, h *siteActionHost) {
			h.own(uidAlice, "srv/rootsite/bad")
			h.aliceLink(t, "var/www/c", "srv/rootsite/bad/current")
			h.serve(t, "srv/rootsite/bad/current")
		}, "srv/rootsite/bad", unresolved},
		{"the link's own path", func(t *testing.T, h *siteActionHost) {
			h.own(uidAlice, "srv/rootsite/bad")
			h.aliceLink(t, "var/www/c", "srv/rootsite/bad/current")
			h.link(t, h.p("srv/rootsite/bad/current"), "srv/live")
			h.serve(t, "srv/live")
		}, "srv/rootsite/bad", unresolved},
		{"a literal path that crosses owners", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/c/deep/up")
			h.own(uidBob, "var/www/c/deep")
			h.own(uidAlice, "var/www/c/deep/up")
			h.serve(t, "var/www/c/deep/up")
		}, "var/www/c/deep", unresolved},
		{"account_roots pattern that cannot be listed", func(t *testing.T, h *siteActionHost) {
			h.link(t, h.p("srv/rootsite/bad/loop"), "srv/rootsite/bad/loop")
			h.cfg.AccountRoots = []string{h.p("srv/rootsite/*/loop/*")}
			h.serve(t)
		}, "srv/rootsite/bad", unresolved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tenantLinkHost(t)
			tc.arrange(t, h)
			target := h.p(tc.target)
			path := h.plant(t, target, "x.php")
			res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", target)
			if res.Success || !strings.Contains(res.Error, tc.want) {
				t.Errorf("result %+v, want a refusal with %q", res, tc.want)
			}
			assertPlanted(t, path)
		})
	}
}

// The trade: a declared link to the tenant's own directory makes it the
// tenant's site, also inside a root-owned one. When the tenant moves the link
// after a scan, the fix of a recorded finding there waits for the next scan.
func TestTenantLinkDecidesTheRecordedSite(t *testing.T) {
	for name, linkedAtScan := range map[string]bool{"linked before the scan": true, "linked after the scan": false} {
		t.Run(name, func(t *testing.T) {
			h := tenantLinkHost(t)
			path := h.plant(t, h.p("srv/rootsite/bad"), "x.php")
			h.own(uidAlice, "srv/rootsite/bad")
			h.serve(t, "srv/alice/current")
			link := func() { h.aliceLink(t, "srv/rootsite/bad", "srv/alice/current") }
			want := diskBinding(t, h.p("srv/rootsite"), 0)
			if linkedAtScan {
				link()
				want = diskBinding(t, h.p("srv/rootsite/bad"), uidAlice)
			}
			findings, _ := runParallel(h.cfg, nil, []namedCheck{reportFindings(true, path)}, "test", true)
			if len(findings) != 1 || !reflect.DeepEqual(findings[0].Site, want) {
				t.Fatalf("findings %+v, want one bound to %+v", findings, want)
			}
			if !linkedAtScan {
				link()
			}
			res := h.operator(findings[0].Site).ApplyFix(context.Background(), "webshell", "", "", path)
			if linkedAtScan {
				if !res.Success {
					t.Errorf("fix refused: %+v", res)
				}
				return
			}
			if res.Success || !strings.Contains(res.Error, "is now in the site") {
				t.Errorf("result %+v, want a refusal", res)
			}
			assertPlanted(t, path)
		})
	}
}

// alice links a directory that account_roots matches to srv, the parent of
// every site here. bob's site is reached through bob's own link and keeps its
// files. The trade: it keeps them also when the server declares srv, so an
// operator cannot move bob's site out of root's.
func TestTenantLinkToAParentKeepsTheSitesInIt(t *testing.T) {
	for _, tc := range []struct {
		name    string
		target  string
		declare []string
		site    string
		uid     uint32
	}{
		{"linked to the parent", "srv", nil, "srv/bob", uidBob},
		{"linked to the parent, which is a site too", "srv", []string{"srv"}, "srv/bob", uidBob},
		{"linked to the site itself", "srv/bob", nil, "srv/bob", uidBob},
	} {
		for _, check := range []string{"phishing_directory", "webshell"} {
			t.Run(tc.name+"/"+check, func(t *testing.T) {
				h := tenantLinkHost(t)
				h.dir(t, "homes/alice")
				h.dir(t, "homes/bob")
				h.dir(t, "srv/bob/deep")
				h.link(t, h.p("srv/bob"), "homes/bob/current")
				h.own(uidBob, "homes/bob", "homes/bob/current", "srv/bob", "srv/bob/deep")
				h.own(uidAlice, "homes/alice")
				h.aliceLink(t, tc.target, "homes/alice/www")
				h.cfg.AccountRoots = []string{h.p("homes/*/www")}
				h.serve(t, append([]string{"homes/bob/current"}, tc.declare...)...)
				target := h.plant(t, h.p("srv/bob/deep"), "x.php")
				findings, _ := runParallel(h.cfg, nil, []namedCheck{reportFindings(true, target)}, "test", true)
				if len(findings) != 1 || !reflect.DeepEqual(findings[0].Site, diskBinding(t, h.p(tc.site), tc.uid)) {
					t.Fatalf("findings %+v, want one bound to %s", findings, tc.site)
				}
				if check == "phishing_directory" {
					target = filepath.Dir(target)
				}
				if res := h.operator(findings[0].Site).ApplyFix(context.Background(), check, "", "", target); !res.Success {
					t.Errorf("fix refused: %+v", res)
				}
				if snap := ResolveSiteRoots(context.Background(), h.cfg); !slices.ContainsFunc(snap.Roots, func(r SiteRoot) bool { return r.Path == h.p(tc.target) }) {
					t.Errorf("roots %+v, want %s for scans", snap.Roots, tc.target)
				}
			})
		}
	}
}

// The tenant's link leads to its own directory through a link of root, so it
// passes the discovery rules and names a site like any other.
func TestTenantLinkThroughRootsLinkNamesASite(t *testing.T) {
	h := tenantLinkHost(t)
	h.dir(t, "srv/data")
	h.own(uidAlice, "srv/data")
	h.link(t, h.p("srv/data"), "srv/live")
	h.aliceLink(t, "srv/live", "srv/alice/current")
	h.serve(t, "srv/alice/current")
	path := h.plant(t, h.p("srv/data/deep"), "x.php")
	if res := h.operator(diskBinding(t, h.p("srv/data"), uidAlice)).ApplyFix(context.Background(), "webshell", "", "", path); !res.Success {
		t.Errorf("fix refused: %+v", res)
	}
}

// A tenant that replaces its link by a directory after discovery followed it
// must not make the target look like one the configuration chose.
func TestReplacedTenantLinkStaysTheTenantsChoice(t *testing.T) {
	h := tenantLinkHost(t)
	h.dir(t, "srv/alice/public")
	h.own(uidAlice, "srv/alice/public")
	if uid := siteLinkChooser(h.p("srv/alice/public"), h.p("var/www/c")); uid != uidAlice {
		t.Errorf("chooser %d, want %d", uid, uidAlice)
	}
}

// A declaration refused before its path is followed names no link and no other
// path, so only the declared path itself can stop a fix there.
func TestDeclarationRefusedUnreadStopsFixes(t *testing.T) {
	h := tenantLinkHost(t)
	h.serve(t)
	h.conf(t, "etc/apache2/apache2.conf", "ServerRoot @/srv/rootsite\nDocumentRoot \"x\x01/../bad/in\"\n")
	h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	path := h.plant(t, h.p("srv/rootsite/bad"), "x.php")
	res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", h.p("srv/rootsite/bad"))
	if res.Success || !strings.Contains(res.Error, "could not resolve "+h.p("srv/rootsite/bad/in")) {
		t.Errorf("result %+v, want a refusal that names the declared path", res)
	}
	assertPlanted(t, path)
}

// A prefix link that moves while it is followed says nothing certain about
// the directory it led to.
func TestPrefixLinkMovedWhileFollowed(t *testing.T) {
	h := newSiteActionHost(t)
	target := h.dir(t, "var/www/c/apps")
	link := h.link(t, target, "srv/apps")
	if got, ok := followSiteLinks(link); !ok || got != (siteBoundary{path: target}) {
		t.Fatalf("boundary %v %t, want %s", got, ok, target)
	}
	entry, moved := siteRootEntry, false
	siteRootEntry = func(parent *safepath.Dir, path, name string, judge func(string, os.FileInfo) error) (*safepath.Dir, *os.File, string, os.FileInfo, error) {
		dir, file, to, info, err := entry(parent, path, name, judge)
		if path == target && !moved {
			moved = true
			if rmErr := os.Remove(link); rmErr != nil {
				t.Error(rmErr)
			}
			h.link(t, h.p("var/www/a"), "srv/apps")
		}
		return dir, file, to, info, err
	}
	if got, ok := followSiteLinks(link); ok || !moved {
		t.Errorf("boundary %v accepted, moved %t", got, moved)
	}
}

// A tenant that replaces its directory while account_roots is expanded leaves
// that directory uncertain, not the sites beside it.
func TestReplacedGlobParentStopsOnlyFixesInIt(t *testing.T) {
	h := tenantLinkHost(t)
	h.serve(t)
	h.cfg.AccountRoots = []string{h.p("srv/*/public")}
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = rotatingSiteGlobOS{OS: prev, afterRead: func(path string) {
		if path == h.p("srv/rootsite") {
			if err := os.Rename(h.p("srv/alice"), h.p("old")); err != nil {
				t.Error(err)
			}
			h.dir(t, "srv/alice")
		}
	}}
	snap := ResolveSiteRoots(context.Background(), h.cfg)
	if want := []siteBoundary{{path: h.p("srv/alice")}}; !slices.Equal(snap.boundaries, want) {
		t.Errorf("boundaries %v, want %v", snap.boundaries, want)
	}
	if !slices.Contains(snap.refused, h.p("srv")) {
		t.Errorf("refused %q, want the whole prefix for purges", snap.refused)
	}
}

// releaseHost serves bob's site inside a root-owned one, through bob's link
// to the current release.
func releaseHost(t *testing.T) (h *siteActionHost, own func(uid uint32), release string) {
	h = tenantLinkHost(t)
	release = h.dir(t, "srv/rootsite/bob/releases/1")
	h.link(t, release, "srv/rootsite/bob/current")
	own = func(uid uint32) {
		h.own(uid, "srv/rootsite/bob", "srv/rootsite/bob/releases", "srv/rootsite/bob/releases/1", "srv/rootsite/bob/current")
	}
	own(uidBob)
	h.serve(t, "srv/rootsite/bob/current")
	return h, own, release
}

func TestFindingInALinkedReleaseKeepsItsOwner(t *testing.T) {
	h, own, release := releaseHost(t)
	path := h.plant(t, release, "x.php")
	findings, _ := runParallel(h.cfg, nil, []namedCheck{reportFindings(true, path)}, "test", true)
	if len(findings) != 1 || !reflect.DeepEqual(findings[0].Site, diskBinding(t, release, uidBob)) {
		t.Errorf("findings %+v, want one bound to bob's release", findings)
	}
	own(uidAlice)
	res := h.operator(findings[0].Site).ApplyFix(context.Background(), "webshell", "", "", path)
	if res.Success || !strings.Contains(res.Error, "changed owner") {
		t.Errorf("result %+v, want a refusal", res)
	}
	assertPlanted(t, path)
}

func TestLiveReleaseIsNotQuarantined(t *testing.T) {
	h, _, release := releaseHost(t)
	path := h.plant(t, release, "x.php")
	if res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", release); res.Success {
		t.Errorf("result %+v, want a refusal", res)
	}
	assertPlanted(t, path)
}

// Discovery refuses a declared path that crosses two tenants, so this cannot
// come from a configuration today. forActions must not depend on that.
func TestLinkedSiteInAnotherTenantsSiteIsHidden(t *testing.T) {
	outer := SiteRoot{Path: "/srv/alice", UID: uidAlice, Sources: []SiteSource{{Uses: siteSourceUses(false)}}}
	inner := SiteRoot{Path: "/srv/alice/bob", UID: uidBob, Sources: []SiteSource{{Uses: siteSourceUses(false), chooser: uidBob}}}
	if got := (SiteRoots{Roots: []SiteRoot{outer, inner}}).forActions().Roots; len(got) != 1 || got[0].Path != outer.Path {
		t.Errorf("roots %+v, want only %s", got, outer.Path)
	}
}

// Purges still hold everything a refused link touched. Only the paths a fix
// may not touch leave out where a tenant's link leads, also when it moved
// during discovery.
func TestTenantLinkTargetsStayPurgeBoundaries(t *testing.T) {
	check := func(t *testing.T, h *siteActionHost, refused []string, boundaries []siteBoundary) {
		t.Helper()
		if !slices.Contains(refused, h.p("var/www/c")) || !slices.Contains(refused, h.p("srv/alice/current")) {
			t.Errorf("refused %q, want the link and its target", refused)
		}
		if want := (siteBoundary{path: h.p("srv/alice/current")}); !slices.Contains(boundaries, want) {
			t.Errorf("boundaries %v, want %v", boundaries, want)
		}
		if slices.ContainsFunc(boundaries, func(b siteBoundary) bool {
			return b.stops(SiteRoot{UID: uidBob}, h.p("var/www/c"))
		}) {
			t.Errorf("boundaries %v stop fixes in the target", boundaries)
		}
	}
	t.Run("declared", func(t *testing.T) {
		h := tenantLinkHost(t)
		h.aliceLink(t, "var/www/c", "srv/alice/current")
		h.serve(t, "srv/alice/current")
		snap := ResolveSiteRoots(context.Background(), h.cfg)
		check(t, h, snap.refused, snap.boundaries)
	})
	t.Run("site replaced by a link before account_roots", func(t *testing.T) {
		h := tenantLinkHost(t)
		h.aliceLink(t, "var/www/c", "srv/alice/current")
		m := h.p("srv/alice/current")
		r := siteRootsResolver{ctx: context.Background(), records: siteAccounts, roots: []SiteRoot{{Path: m}}, byPath: map[string]int{m: 0}}
		r.configuredMatch(m, map[siteDirectoryID]int{})
		check(t, h, r.refused, r.boundaries)
	})
	t.Run("directory swapped between two declarations", func(t *testing.T) {
		r := siteRootsResolver{byPath: map[string]int{}}
		own := SiteRoot{Path: "/srv/rootsite/own", Ino: 1, UID: uidAlice, Sources: []SiteSource{{chooser: uidAlice}}}
		r.discovered(own)
		own.Ino = 2
		r.discovered(own)
		if !slices.Equal(r.refused, []string{own.Path}) || len(r.boundaries) != 1 ||
			r.boundaries[0].stops(SiteRoot{UID: 0}, own.Path) || !r.boundaries[0].stops(SiteRoot{UID: uidAlice}, own.Path) {
			t.Errorf("refused %q boundaries %v, want a boundary for alice's sites only", r.refused, r.boundaries)
		}
	})
}

// The prefixes only stop fixes: a purge still sees the site as resolved.
func TestVariableRootPrefixIsNoPurgeBoundary(t *testing.T) {
	h := newSiteActionHost(t)
	h.conf(t, "etc/nginx/c.conf", plainSiteC+"server {\n root @/var/www/c/apps/$app;\n}\n")
	snap := ResolveSiteRoots(context.Background(), h.cfg)
	if want := []string{h.p("var/www/c/apps")}; !slices.Equal(snap.variable, want) {
		t.Errorf("variable prefixes %q, want %q", snap.variable, want)
	}
	if len(snap.refused) != 0 || len(snap.boundaries) != 0 {
		t.Errorf("refused %q boundaries %v, want none", snap.refused, snap.boundaries)
	}
	clone := snap.clone()
	clone.variable[0] = "/changed"
	if snap.variable[0] == "/changed" {
		t.Error("the clone shares the prefixes")
	}
}

// The answer for a site that is gone names the way out.
func TestOperatorFixOfAVanishedSiteNamesAccountRoots(t *testing.T) {
	h := newSiteActionHost(t)
	site := h.p("var/www/c")
	path, binding := h.plant(t, site, "x.php"), diskBinding(t, site, uidBob)
	h.conf(t, "etc/nginx/c.conf", "")
	res := h.operator(binding).ApplyFix(context.Background(), "webshell", "", "", path)
	want := "site discovery no longer finds a site in " + site + ". Nothing was changed. " + listSiteAdvice
	if res.Success || res.Error != want {
		t.Errorf("result %+v, want %q", res, want)
	}
	assertPlanted(t, path)
}

// A tenant names files and directories. A refusal must not send a terminal
// control or a text direction mark from one to the operator.
func TestSiteRefusalsEscapeNames(t *testing.T) {
	const raw, escaped = "bad\x1b[2J\u202edir", `bad\x1b[2J\u202edir`
	for name, arrange := range map[string]func(t *testing.T, h *siteActionHost) string{
		"link below the site": func(t *testing.T, h *siteActionHost) string {
			h.dir(t, "srv/outside")
			h.plant(t, h.p("srv/outside"), ".htaccess")
			h.link(t, h.p("srv/outside"), "var/www/c/"+raw)
			return h.p("var/www/c/" + raw + "/.htaccess")
		},
		"missing directory": func(_ *testing.T, h *siteActionHost) string { return h.p("var/www/c/" + raw + "/.htaccess") },
		"moved directory": func(t *testing.T, h *siteActionHost) string {
			dir := h.p("var/www/c/" + raw)
			withFixAfterPathResolved(t, func(string) {
				if err := os.Rename(dir, dir+".old"); err != nil {
					t.Error(err)
				}
			})
			return h.plant(t, dir, ".htaccess")
		},
		"unreadable site": func(t *testing.T, h *siteActionHost) string {
			site := h.dir(t, "srv/"+raw[7:])
			h.conf(t, "etc/nginx/c.conf", "server {\n root \"@/srv/"+raw[7:]+"\";\n}\n")
			prev := openConfiguredSite
			t.Cleanup(func() { openConfiguredSite = prev })
			openConfiguredSite = func(path string) (*safepath.Dir, os.FileInfo, error) {
				return nil, nil, fmt.Errorf("open %s: %w", site+raw, syscall.EACCES)
			}
			return h.plant(t, site, ".htaccess")
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSiteActionHost(t)
			path := arrange(t, h)
			res := h.operator(nil).ApplyFix(context.Background(), "htaccess_injection", "", "", path)
			if res.Success || strings.ContainsAny(res.Error, "\x1b\u202e") || !strings.Contains(res.Error, escaped) {
				t.Errorf("result %q, want the name as %q", res.Error, escaped)
			}
		})
	}
}

func TestOperatorQuarantineRefusesSiteDirectories(t *testing.T) {
	for _, tc := range []struct {
		name, target, want string
		arrange            func(t *testing.T, h *siteActionHost)
	}{
		{"the site itself", "var/www/c", "is itself a site directory", func(*testing.T, *siteActionHost) {}},
		{"the nested site itself", "var/www/a/b", "is itself a site directory", func(*testing.T, *siteActionHost) {}},
		{"a directory holding another site", "var/www/a/apps", "another site", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/a/apps/shop")
			h.conf(t, "etc/nginx/c.conf", "server {\n root @/var/www/a/apps/shop;\n}\n")
		}},
		{"a directory holding an unread site", "var/www/a/apps", "could not resolve", func(t *testing.T, h *siteActionHost) {
			h.fail[h.dir(t, "var/www/a/apps/shop")] = syscall.EACCES
			h.conf(t, "etc/nginx/c.conf", "server {\n root @/var/www/a/apps/shop;\n}\n")
		}},
		{"a directory holding a missing site", "var/www/a/apps", "could not resolve", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/a/apps")
			h.conf(t, "etc/nginx/c.conf", "server {\n root @/var/www/a/apps/shop;\n}\n")
		}},
		{"a directory holding the missing target of a site link", "var/www/a/apps", "could not resolve", func(t *testing.T, h *siteActionHost) {
			h.dir(t, "var/www/a/apps")
			h.link(t, h.p("var/www/a/apps/shop"), "srv/live")
			h.conf(t, "etc/nginx/c.conf", "server {\n root @/srv/live;\n}\n")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			tc.arrange(t, h)
			path := h.plant(t, h.p(tc.target), "index.php")
			res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", h.p(tc.target))
			if res.Success || !strings.Contains(res.Error, tc.want) {
				t.Errorf("result %+v, want a refusal with %q", res, tc.want)
			}
			assertPlanted(t, path)
			if left := h.quarantined(t); len(left) != 0 {
				t.Errorf("refused fix left %v", left)
			}
		})
	}
}

// A gap elsewhere does not take a resolved site's authority away.
func TestOperatorFixWorksDuringPartialDiscovery(t *testing.T) {
	h := newSiteActionHost(t)
	h.fail[h.p("var/www/a/b")] = syscall.EACCES
	path := h.plant(t, h.p("var/www/c"), "x.php")
	if ResolveSiteRoots(context.Background(), h.cfg).Complete {
		t.Fatal("fixture discovery is complete")
	}
	if res := h.operator(nil).ApplyFix(context.Background(), "webshell", "", "", path); !res.Success {
		t.Fatalf("%+v", res)
	}
}

func TestOperatorFixRefusedAfterCancellation(t *testing.T) {
	h := newSiteActionHost(t)
	path := h.plant(t, h.p("var/www/c"), "x.php")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	site := SiteTarget{Actions: NewSiteActions(ctx, h.cfg)}
	if res := site.ApplyFix(context.Background(), "webshell", "", "", path); res.Success {
		t.Fatalf("%+v", res)
	}
	assertPlanted(t, path)
}

// The owner acts right after the site was checked. Neither what a swapped
// name leads to nor the file that was checked may change, and no fix may
// report success.
func TestOperatorFixSwapAfterSiteCheck(t *testing.T) {
	for name, swap := range map[string]func(t *testing.T, h *siteActionHost, path, outside string){
		"parent moved away": func(t *testing.T, _ *siteActionHost, path, _ string) {
			dir := filepath.Dir(path)
			if err := os.Rename(dir, dir+".old"); err != nil {
				t.Error(err)
			}
		},
		"site moved away": func(t *testing.T, h *siteActionHost, _, _ string) {
			site := h.p("var/www/c")
			if err := os.Rename(site, site+".old"); err != nil {
				t.Error(err)
			}
		},
		"parent becomes a link": func(t *testing.T, _ *siteActionHost, path, outside string) {
			dir := filepath.Dir(path)
			if err := errors.Join(os.Rename(dir, dir+".old"), os.Symlink(outside, dir)); err != nil {
				t.Error(err)
			}
		},
		"parent becomes another directory": func(t *testing.T, _ *siteActionHost, path, outside string) {
			dir := filepath.Dir(path)
			if err := errors.Join(os.Rename(dir, dir+".old"), os.Rename(outside, dir), os.Symlink(dir, outside)); err != nil {
				t.Error(err)
			}
		},
		"site becomes a link": func(t *testing.T, h *siteActionHost, _, outside string) {
			site := h.p("var/www/c")
			deep := filepath.Join(filepath.Dir(outside), "site")
			if err := errors.Join(os.Mkdir(deep, 0o755), os.Symlink(outside, filepath.Join(deep, "deep")),
				os.Rename(site, site+".old"), os.Symlink(deep, site)); err != nil {
				t.Error(err)
			}
		},
		"file becomes a link": func(t *testing.T, _ *siteActionHost, path, outside string) {
			if err := errors.Join(os.Rename(path, path+".old"), os.Symlink(filepath.Join(outside, filepath.Base(path)), path)); err != nil {
				t.Error(err)
			}
		},
		"file becomes a hard link": func(t *testing.T, _ *siteActionHost, path, outside string) {
			if err := errors.Join(os.Rename(path, path+".old"), os.Link(filepath.Join(outside, filepath.Base(path)), path)); err != nil {
				t.Error(err)
			}
		},
	} {
		for _, fix := range siteFixes {
			t.Run(name+"/"+fix.name, func(t *testing.T) {
				h := newSiteActionHost(t)
				outside := h.dir(t, "srv/victim/dir")
				victim := h.plant(t, outside, fix.file)
				path := h.plant(t, h.p("var/www/c/deep"), fix.file)
				swapped := false
				withFixAfterPathResolved(t, func(string) {
					if !swapped {
						swapped = true
						swap(t, h, path, outside)
					}
				})
				res := h.operator(nil).ApplyFix(context.Background(), fix.check, "", "", path)
				if !swapped {
					t.Fatal("the swap never ran")
				}
				assertPlanted(t, victim)
				if res.Success {
					t.Errorf("fix reports success after the swap: %+v", res)
				}
				checked := path + ".old"
				switch {
				case strings.HasPrefix(name, "parent"):
					checked = filepath.Join(filepath.Dir(path)+".old", fix.file)
				case strings.HasPrefix(name, "site"):
					checked = h.p("var/www/c.old/deep/" + fix.file)
				}
				assertPlanted(t, checked)
				if left := h.quarantined(t); len(left) != 0 {
					t.Errorf("refused fix left %v", left)
				}
			})
		}
	}
}

// One bulk request discovers once. Every file still checks its own site.
func TestSiteActionsRecheckEachFile(t *testing.T) {
	h := newSiteActionHost(t)
	h.dir(t, "srv/r1")
	h.dir(t, "srv/r2")
	h.link(t, "r1", "srv/current")
	h.conf(t, "etc/nginx/c.conf", plainSiteC+"server {\n root @/srv/current;\n}\n")
	site := h.operator(nil)
	fix := func(rel string) RemediationResult {
		return site.ApplyFix(context.Background(), "world_writable_php", "", "", h.plant(t, h.p(rel), "x.php"))
	}
	start := h.detections
	for _, rel := range []string{"var/www/c", "srv/r1", "var/www/a", "var/www/a/b"} {
		if res := fix(rel); !res.Success {
			t.Fatalf("%s: %+v", rel, res)
		}
	}
	if err := os.Remove(h.p("srv/current")); err != nil {
		t.Fatal(err)
	}
	h.link(t, "r2", "srv/current")
	h.own(uidAlice, "var/www/c")
	if err := errors.Join(os.Rename(h.p("var/www/a/b"), h.p("var/www/b.gone")), os.Mkdir(h.p("var/www/a/b"), 0o755)); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"srv/r1", "srv/r2", "var/www/c", "var/www/a/b"} {
		if res := fix(rel); res.Success {
			t.Errorf("%s changed after its site did: %+v", rel, res)
		}
		assertPlanted(t, filepath.Join(h.p(rel), "x.php"))
	}
	if n := h.detections - start; n != 1 {
		t.Fatalf("%d discoveries for one request", n)
	}
}

func TestSiteReadOnlyMountStopsBeforeAnyCopy(t *testing.T) {
	for _, fix := range siteFixes {
		t.Run(fix.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			prev := siteWriteAccess
			t.Cleanup(func() { siteWriteAccess = prev })
			siteWriteAccess = func(*safepath.Dir) error { return syscall.EROFS }
			path := h.plant(t, h.p("var/www/c"), fix.file)
			res := h.operator(nil).ApplyFix(context.Background(), fix.check, "", "", path)
			if res.Success || !res.Refused || !strings.Contains(res.Error, "no write access to this site") {
				t.Errorf("result %+v", res)
			}
			assertPlanted(t, path)
			if left := h.quarantined(t); len(left) != 0 {
				t.Errorf("read-only site left copies %v", left)
			}
		})
	}
}

func TestPreviewCleanHtaccessInDiscoveredSite(t *testing.T) {
	h := newSiteActionHost(t)
	path := h.plant(t, h.p("var/www/c"), ".htaccess")
	h.noDiscovery(t, func() {
		if _, err := (SiteTarget{}).PreviewCleanHtaccessFile(path); err == nil {
			t.Fatal("preview without authority")
		}
	})
	diff, err := h.operator(nil).PreviewCleanHtaccessFile(path)
	if err != nil || !strings.Contains(diff, "-AddHandler cgi-script .alfa") {
		t.Fatalf("preview %q, %v", diff, err)
	}
	assertPlanted(t, path)
}

// Files the fix roots of 4.21.0 cover take today's path: no discovery, no
// binding check and a record without a site, even where a site was found.
func TestOperatorFixInsideFixRootsNeedsNoSite(t *testing.T) {
	h := newSiteActionHost(t)
	roots := []string{h.p("var/www")}
	fixPermissionsAllowedRoots, fixQuarantineAllowedRoots, fixHtaccessAllowedRoots = roots, roots, roots
	stale := &alert.SiteBinding{Root: h.p("var/www/c"), Dev: 1, Ino: 1, UID: 1}
	for _, fix := range siteFixes {
		path := h.plant(t, h.p("var/www/c"), fix.file)
		h.noDiscovery(t, func() {
			if res := h.operator(stale).ApplyFix(context.Background(), fix.check, "", "", path); !res.Success {
				t.Errorf("%s: %+v", fix.name, res)
			}
		})
	}
	for _, path := range h.quarantined(t) {
		if data, err := os.ReadFile(path); err != nil || strings.Contains(string(data), "site_binding") {
			t.Errorf("%s names a site: %s, %v", path, data, err)
		}
	}
}

// Discovery adds no automatic action. Every automatic entry point meets
// files in a discovered site, each reported with a matching binding: the
// ones refused outside the fix roots stay refused, the ones that never had
// a root check act as before, and none of them runs a discovery.
func TestAutomaticResponsesGetNoSiteAuthority(t *testing.T) {
	cfg, _ := fileResponseFixture(t, "  fix_wp_cron: true\n")
	h := newSiteActionHost(t)
	cfg.PHPShield.Enabled = true
	cfg.AutoResponse.EnforcePermissions = true
	cfg.AutoResponse.VirtualPatchExposedFiles = string(config.VirtualPatchAuto)
	live := false
	cfg.AutoResponse.DryRun = &live
	site := h.p("var/www/c")
	binding := diskBinding(t, site, uidBob)
	finding := func(check, path string) alert.Finding {
		return alert.Finding{Check: check, Severity: alert.Critical, Message: check + ": " + path, FilePath: path, Site: binding}
	}
	wpConfig := h.wordpress(t, "var/www/c", "bob_wp", "")
	wpBefore, err := os.ReadFile(wpConfig)
	if err != nil {
		t.Fatal(err)
	}
	cron := finding("perf_wp_cron", wpConfig)
	cron.Details = "File: " + wpConfig + " - add define('DISABLE_WP_CRON', true)"
	userINI := h.plant(t, site, ".user.ini")
	if err := os.WriteFile(userINI, []byte("auto_prepend_file = none\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	refused := map[string]func(path string) int{
		"permissions": func(path string) int {
			actions, keys := AutoFixPermissions(cfg, []alert.Finding{finding("world_writable_php", path)})
			return len(actions) + len(keys)
		},
		"htaccess": func(path string) int {
			return len(AutoCleanHtaccess(cfg, []alert.Finding{finding("htaccess_handler_abuse", path)}))
		},
		"htaccess with policy": func(path string) int {
			return len(AutoCleanHtaccessWithPolicy(cfg, []alert.Finding{finding("htaccess_handler_abuse", path)}, func(alert.Finding) bool { return true }))
		},
		"wp-cron": func(string) int {
			actions, keys := AutoFixWPCron(cfg, []alert.Finding{cron})
			return len(actions) + len(keys)
		},
		"shell loaders": func(path string) int {
			return len(AutoCleanShellLoaders(cfg, []alert.Finding{finding("shell_startup_backdoor", path)}))
		},
		"virtual patch": func(path string) int {
			AutoVirtualPatchExposedFiles(cfg, []alert.Finding{finding("web_exposed_db_dump", path)})
			if _, err := os.Lstat(filepath.Join(filepath.Dir(path), ".htaccess")); err == nil {
				return 1
			}
			return 0
		},
		"shield restore": func(string) int {
			n, _ := RestoreShieldOverrides(userINI)
			return n
		},
		"content sweep": func(path string) int {
			st, err := state.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			st.SetLatestFindings([]alert.Finding{finding("suspicious_php_content", path)})
			changed, stats, _ := ReverifyStaleFindingsStats(context.Background(), st)
			if stats.Considered != 1 || stats.Unchecked != 1 {
				t.Errorf("sweep %+v, want one finding it cannot check", stats)
			}
			return len(changed)
		},
	}
	for name, run := range refused {
		t.Run(name, func(t *testing.T) {
			file := "x.php"
			if strings.HasPrefix(name, "htaccess") {
				file = ".htaccess"
			}
			path := h.plant(t, filepath.Join(site, "refused", name), file)
			h.noDiscovery(t, func() {
				if n := run(path); n != 0 {
					t.Errorf("%d automatic actions in a discovered site", n)
				}
			})
			assertPlanted(t, path)
			if data, readErr := os.ReadFile(wpConfig); readErr != nil || string(data) != string(wpBefore) {
				t.Errorf("wp-config.php changed: %v", readErr)
			}
			if left := h.quarantined(t); len(left) != 0 {
				t.Errorf("refused response left %v", left)
			}
			// The same call acts on the same file once a fix root covers it.
			if slices.Contains([]string{"permissions", "htaccess", "htaccess with policy", "virtual patch"}, name) {
				perms, htaccess := fixPermissionsAllowedRoots, fixHtaccessAllowedRoots
				defer func() { fixPermissionsAllowedRoots, fixHtaccessAllowedRoots = perms, htaccess }()
				fixPermissionsAllowedRoots, fixHtaccessAllowedRoots = []string{site}, []string{site}
				if run(path) == 0 {
					t.Error("control: no action below a fix root")
				}
				if err := os.RemoveAll(h.quarantine); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	t.Run("shield overrides", func(t *testing.T) {
		h.noDiscovery(t, func() {
			actions, keys := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{finding("php_shield_override", userINI)})
			if len(keys) != 0 {
				t.Errorf("shield override fixed: %+v", actions)
			}
		})
		if data, readErr := os.ReadFile(userINI); readErr != nil || string(data) != "auto_prepend_file = none\n" {
			t.Errorf(".user.ini changed: %q, %v", data, readErr)
		}
	})
	t.Run("quarantine needs no root", func(t *testing.T) {
		path := h.plant(t, site, "drop.php")
		h.noDiscovery(t, func() {
			if actions := AutoQuarantineFiles(cfg, []alert.Finding{finding("backdoor_binary", path)}); quarantinedActions(actions) != 1 {
				t.Errorf("actions %+v", actions)
			}
		})
	})
	t.Run("clean needs no root", func(t *testing.T) {
		path := filepath.Join(site, "wp-content/plugins/example/main.php")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("<?php\n@include('/tmp/payload.php');\necho 'site';\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		h.noDiscovery(t, func() {
			if actions := AutoQuarantineFiles(cfg, []alert.Finding{finding("backdoor_binary", path)}); len(actions) != 1 || actions[0].RemediationStatus != "cleaned" {
				t.Errorf("actions %+v", actions)
			}
		})
	})
	t.Run("read-only site", func(t *testing.T) {
		path := h.plant(t, site, "kept.php")
		withSiteWriteAccess(t, func() error { return syscall.EROFS })
		h.noDiscovery(t, func() {
			if actions := AutoQuarantineFiles(cfg, []alert.Finding{finding("backdoor_binary", path)}); len(actions) != 1 || actions[0].DedupKey != "read_only" {
				t.Errorf("actions %+v, want one refusal", actions)
			}
		})
		assertPlanted(t, path)
	})
	t.Run("inline quarantine needs no root", func(t *testing.T) {
		f := realtimeDropper(t, filepath.Join(site, "inline.php"))
		scanned, statErr := os.Lstat(f.FilePath)
		data, readErr := os.ReadFile(f.FilePath)
		if err := errors.Join(statErr, readErr); err != nil {
			t.Fatal(err)
		}
		h.noDiscovery(t, func() {
			if _, moved, _ := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, data, scanned); !moved {
				t.Error("inline quarantine refused")
			}
		})
	})
	t.Run("whole scan", func(t *testing.T) {
		path := h.plant(t, filepath.Join(site, "scan"), ".htaccess")
		before := h.detections
		check := namedCheck{"site_auto_test", func(ctx context.Context, c *config.Config, _ *state.Store) []alert.Finding {
			siteRootsFrom(ctx, c)
			return []alert.Finding{{Check: "htaccess_handler_abuse", Severity: alert.Critical, Message: "abuse", FilePath: path}}
		}}
		findings, _ := runParallel(cfg, nil, []namedCheck{check}, "test", false)
		if !slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.Site != nil }) {
			t.Error("the scan did not bind its finding")
		}
		if h.detections != before+1 {
			t.Errorf("%d discoveries, want the check's own", h.detections-before)
		}
		assertPlanted(t, path)
	})
}

// Site authority leaves every other refusal as it was.
func TestSiteTargetKeepsOtherRefusals(t *testing.T) {
	h := newSiteActionHost(t)
	jail := h.dir(t, "var/www/c/jail")
	path := h.plant(t, jail, "x.php")
	withJailMountRoots(t, jail)
	h.noDiscovery(t, func() {
		for _, target := range []string{"", " ", "relative/x.php", path} {
			_, _, plain := resolveExistingFixPath(target, fixQuarantineAllowedRoots)
			_, _, _, got := h.operator(nil).resolve(target, fixQuarantineAllowedRoots)
			if plain == nil || got == nil || got.Error() != plain.Error() {
				t.Errorf("%q: %v, want %v", target, got, plain)
			}
		}
	})
	assertPlanted(t, path)
}

// The parent can also leave between the last read and the write.
func TestOperatorFixRefusesParentMovedBeforeTheWrite(t *testing.T) {
	moveAway := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.Rename(dir, dir+".old"); err != nil {
			t.Error(err)
		}
	}
	t.Run("htaccess", func(t *testing.T) {
		h := newSiteActionHost(t)
		path := h.plant(t, h.p("var/www/c/deep"), ".htaccess")
		withCleanAfterTempCreated(t, func(string) { moveAway(t, filepath.Dir(path)) })
		res := h.operator(nil).ApplyFix(context.Background(), "htaccess_injection", "", "", path)
		if res.Success || !strings.Contains(res.Error, "moved or replaced") {
			t.Errorf("result %+v, want a refusal for the moved directory", res)
		}
		assertPlanted(t, h.p("var/www/c/deep.old/.htaccess"))
		if entries, err := os.ReadDir(h.p("var/www/c/deep.old")); err != nil || len(entries) != 1 {
			t.Errorf("directory holds %v, %v; want only the file", entries, err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		h := newSiteActionHost(t)
		dir := h.p("var/www/c/deep/phish")
		h.plant(t, dir, "x.php")
		prev := syncQuarantineTree
		t.Cleanup(func() { syncQuarantineTree = prev })
		syncQuarantineTree = func(path string, info os.FileInfo) error {
			err := prev(path, info)
			moveAway(t, filepath.Dir(dir))
			return err
		}
		res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", dir)
		if res.Success || !strings.Contains(res.Error, "moved or replaced") {
			t.Errorf("result %+v, want a refusal for the moved directory", res)
		}
		assertPlanted(t, h.p("var/www/c/deep.old/phish/x.php"))
		if left := h.quarantined(t); len(left) != 0 {
			t.Errorf("refused fix left %v", left)
		}
	})
}

// swapAfterParentCheck runs swap once, right after an action opened the
// parent again to compare it and before the comparison's result is used.
func swapAfterParentCheck(t *testing.T, swap func() error) {
	t.Helper()
	prev, done := openSiteParent, false
	t.Cleanup(func() {
		openSiteParent = prev
		if !done {
			t.Error("the parent was never compared")
		}
	})
	openSiteParent = func(path string) (*safepath.Dir, error) {
		dir, err := prev(path)
		if !done {
			done = true
			if swapErr := swap(); swapErr != nil {
				t.Error(swapErr)
			}
		}
		return dir, err
	}
}

// After the comparison only the pinned directory is used. In each case the
// path leads to another directory by then that holds the very same inode, so
// no identity check can tell a second lookup from the first.
func TestSitePinActsInThePinnedParent(t *testing.T) {
	linkedCopy := func(path string) func() error {
		return func() error {
			dir := filepath.Dir(path)
			return errors.Join(os.Rename(dir, dir+".old"), os.Mkdir(dir, 0o755),
				os.Link(filepath.Join(dir+".old", filepath.Base(path)), path))
		}
	}
	t.Run("open", func(t *testing.T) {
		h := newSiteActionHost(t)
		path := h.plant(t, h.p("var/www/c/deep"), "x.php")
		resolved, info, pin, err := h.operator(nil).resolve(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer pin.close()
		swapAfterParentCheck(t, linkedCopy(path))
		target, err := pin.open(resolved, info)
		if err != nil {
			t.Fatal(err)
		}
		defer target.Close()
		if same, err := target.Dir.SameFile(pin.parent); err != nil || !same {
			t.Errorf("opened through another directory than the pinned one: %v, %v", same, err)
		}
	})
	t.Run("file move", func(t *testing.T) {
		h := newSiteActionHost(t)
		path := h.plant(t, h.p("var/www/c/deep"), "x.php")
		swapAfterParentCheck(t, linkedCopy(path))
		res := h.operator(nil).ApplyFix(context.Background(), "webshell", "", "", path)
		if res.Success {
			t.Errorf("result %+v, want a refusal", res)
		}
		assertPlanted(t, path)
		assertPlanted(t, h.p("var/www/c/deep.old/x.php"))
	})
	t.Run("directory move", func(t *testing.T) {
		h := newSiteActionHost(t)
		dir := h.p("var/www/c/deep/phish")
		path := h.plant(t, dir, "x.php")
		swapAfterParentCheck(t, func() error {
			parent := filepath.Dir(dir)
			return errors.Join(os.Rename(parent, parent+".old"), os.Mkdir(parent, 0o755), os.Rename(filepath.Join(parent+".old", "phish"), dir))
		})
		res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", dir)
		if res.Success {
			t.Errorf("result %+v, want a refusal", res)
		}
		assertPlanted(t, path)
	})
}

// The site can be replaced after its declaration was followed again and
// before it is opened.
func TestOperatorFixRefusesSiteReplacedBeforeOpen(t *testing.T) {
	for _, fix := range siteFixes {
		t.Run(fix.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			site := h.p("var/www/c")
			path := h.plant(t, filepath.Join(site, "deep"), fix.file)
			prev, swapped := openConfiguredSite, false
			t.Cleanup(func() { openConfiguredSite = prev })
			openConfiguredSite = func(root string) (*safepath.Dir, os.FileInfo, error) {
				if root == site && !swapped {
					swapped = true
					if err := os.Rename(site, site+".old"); err != nil {
						t.Error(err)
					}
					h.plant(t, filepath.Join(site, "deep"), fix.file)
				}
				return prev(root)
			}
			res := h.operator(nil).ApplyFix(context.Background(), fix.check, "", "", path)
			if !swapped {
				t.Fatal("the swap never ran")
			}
			if res.Success || !strings.Contains(res.Error, "was replaced, moved or changed owner") {
				t.Errorf("result %+v, want a refusal for the replaced site", res)
			}
			assertPlanted(t, path)
			assertPlanted(t, h.p("var/www/c.old/deep/"+fix.file))
			if left := h.quarantined(t); len(left) != 0 {
				t.Errorf("refused fix left %v", left)
			}
		})
	}
}

func TestOperatorQuarantineDirectorySwapAfterSiteCheck(t *testing.T) {
	h := newSiteActionHost(t)
	victim := h.plant(t, h.dir(t, "srv/victim/phish"), "x.php")
	dir := h.p("var/www/c/deep/phish")
	h.plant(t, dir, "x.php")
	withFixAfterPathResolved(t, func(string) {
		parent := filepath.Dir(dir)
		if err := errors.Join(os.Rename(parent, parent+".old"), os.Symlink(h.p("srv/victim"), parent)); err != nil {
			t.Error(err)
		}
	})
	res := h.operator(nil).ApplyFix(context.Background(), "phishing_directory", "", "", dir)
	assertPlanted(t, victim)
	if res.Success {
		t.Errorf("swapped directory reported as quarantined: %+v", res)
	}
	assertPlanted(t, h.p("var/www/c/deep.old/phish/x.php"))
}

// A site declared later inside the recorded one takes over the file. Nobody
// replaced a directory, so the refusal must not say that.
func TestBindingOfAnotherSiteSaysSo(t *testing.T) {
	for _, tc := range []struct{ name, recorded, file, now string }{
		{"declared later inside", "var/www/a", "var/www/a/b/deep", "var/www/a/b"},
		{"inner site gone", "var/www/c/shop", "var/www/c/shop", "var/www/c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			recorded := h.dir(t, tc.recorded)
			path := h.plant(t, h.p(tc.file), "x.php")
			target := h.operator(diskBinding(t, recorded, uidAlice))
			res := target.ApplyFix(context.Background(), "world_writable_php", "", "", path)
			_, restoreErr := target.OpenRestoreTarget(filepath.Join(filepath.Dir(path), "back.php"), errOutsideFixRoots)
			if restoreErr == nil {
				t.Fatal("restore accepted the record of another site")
			}
			for action, text := range map[string]string{"fix": res.Error, "restore": restoreErr.Error()} {
				for _, want := range []string{"recorded for the site " + recorded + ",", "now in the site " + h.p(tc.now) + ". ", "Nothing was changed", "Scan again"} {
					if !strings.Contains(text, want) {
						t.Errorf("%s: %q, want %q", action, text, want)
					}
				}
				if strings.Contains(text, "replaced") {
					t.Errorf("%s blames a replaced directory: %q", action, text)
				}
			}
			assertPlanted(t, path)
		})
	}
}

// The owner moves the file while its permissions are fixed. The file that is
// at the path afterwards was not fixed, so the finding must not clear.
func TestSitePermissionFixOfAMovedFileIsNoSuccess(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		replaced   bool
	}{
		{"moved before chmod", "Nothing was changed", false},
		{"moved during chmod", "from 666 to 644", false},
		{"replaced during chmod", "from 666 to 644", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			path := h.plant(t, h.p("var/www/c/deep"), "x.php")
			other := h.p("var/www/c/other.php")
			move := func() {
				if err := os.Rename(path, other); err != nil {
					t.Error(err)
				}
				if tc.replaced {
					h.plant(t, filepath.Dir(path), "x.php")
				}
			}
			if tc.name == "moved before chmod" {
				prev := siteWriteAccess
				t.Cleanup(func() { siteWriteAccess = prev })
				siteWriteAccess = func(*safepath.Dir) error { move(); return nil }
			} else {
				withChmodFunc(t, func(f *os.File, mode os.FileMode) error { move(); return f.Chmod(mode) })
			}
			res := h.operator(nil).ApplyFix(context.Background(), "world_writable_php", "", "", path)
			if res.Success || !strings.Contains(res.Error, tc.want) || !strings.Contains(res.Error, path) {
				t.Errorf("result %+v, want an error with %q and the path", res, tc.want)
			}
			if tc.replaced {
				assertPlanted(t, path)
			}
			if tc.want == "Nothing was changed" {
				assertPlanted(t, other)
			}
		})
	}
}
