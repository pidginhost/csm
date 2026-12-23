//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

// accountSiteHost is a siteActionHost with homes. Every planted file has a
// known name and content the YARA fixture matches.
type accountSiteHost struct {
	*siteActionHost
	yara *countingYARABackend
}

func newAccountSiteHost(t *testing.T) *accountSiteHost {
	t.Helper()
	h := &accountSiteHost{siteActionHost: newSiteActionHost(t)}
	h.dir(t, "home")
	withAccountHomeRoots(t, h.p("home"))
	h.yara = useCountingYARABackend(t)
	h.cfg.StatePath = t.TempDir()
	return h
}

func (h *accountSiteHost) drop(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		h.dir(t, dir)
		if err := os.WriteFile(h.p(dir+"/c99.php"), []byte("dormant malware"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// declare serves the usual sites and one server for every further root.
func (h *accountSiteHost) declare(t *testing.T, roots ...string) {
	t.Helper()
	body := plainSiteC
	for _, root := range roots {
		body += "server {\n root @/" + root + ";\n}\n"
	}
	h.conf(t, "etc/nginx/c.conf", body)
}

func (h *accountSiteHost) scan(ctx context.Context, account string) []alert.Finding {
	return RunAccountScanWithOptions(ctx, h.cfg, nil, account, FullScanOptions(h.cfg, false))
}

// rows renders the findings. A file row is "check path tenant [site]".
func (h *accountSiteHost) rows(findings []alert.Finding) []string {
	var out []string
	for _, f := range findings {
		row := f.Check + " " + f.FilePath + " " + f.TenantID
		if f.FilePath == "" {
			row = f.Check + ": " + f.Message
		}
		if f.Site != nil {
			row += " [" + f.Site.Root + "]"
		}
		out = append(out, strings.ReplaceAll(row, h.root, "@"))
	}
	slices.Sort(out)
	return out
}

// put writes one file and the directories above it.
func (h *accountSiteHost) put(t *testing.T, rel, body string) string {
	t.Helper()
	path := h.p(rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const pluginFile = "/wp-content/plugins/shop/load.php"

// overlapHost has sites of two owners and of none, inside and outside homes,
// in every nesting discovery accepts.
func overlapHost(t *testing.T) *accountSiteHost {
	h := newAccountSiteHost(t)
	h.drop(t, "var/www/a", "var/www/a/b", "var/www/c", "srv/bob", "srv/none",
		"home/alice/public_html", "home/alice/public_html/blog", "home/alice/bobsite", "home/alice/plain", "home/alice/none", "home/bob")
	h.own(uidAlice, "home/alice/public_html", "home/alice/public_html/blog")
	h.own(uidBob, "srv/bob", "home/alice/bobsite", "home/bob")
	h.declare(t, "srv/bob", "srv/none", "home/alice/public_html", "home/alice/public_html/blog", "home/alice/bobsite", "home/alice/none", "home/bob")
	return h
}

// homeScanLayouts are hosts where a site and a home meet.
var homeScanLayouts = []struct {
	name    string
	arrange func(t *testing.T) *accountSiteHost
}{
	{"document root links into a site without an owner", func(t *testing.T) *accountSiteHost {
		h := newAccountSiteHost(t)
		h.drop(t, "srv/www/alice")
		h.put(t, "srv/www/alice"+pluginFile, wholeFileShell)
		h.dir(t, "home/alice")
		h.own(uidAlice, "srv/www/alice", "home/alice")
		h.aliceLink(t, "srv/www/alice", "home/alice/public_html")
		h.declare(t, "srv/www")
		return h
	}},
	{"document root links to a site of another owner", func(t *testing.T) *accountSiteHost {
		h := newAccountSiteHost(t)
		h.drop(t, "srv/shop", "srv/shop/deep")
		h.put(t, "srv/shop/deep"+pluginFile, wholeFileShell)
		h.own(uidBob, "srv/shop", "srv/shop/deep")
		h.dir(t, "home/alice")
		h.link(t, h.p("srv/shop/deep"), "home/alice/public_html")
		h.declare(t, "srv/shop")
		return h
	}},
	{"document root links deep into the own site", func(t *testing.T) *accountSiteHost {
		h := newAccountSiteHost(t)
		deep := "srv/shop/a/b/c/d/e/f/g/h"
		h.drop(t, deep)
		h.put(t, deep+"/login.html", officePhishHTML+strings.Repeat(" ", 3500))
		h.dir(t, "home/alice")
		h.own(uidAlice, "srv/shop", "home/alice")
		h.link(t, h.p(deep), "home/alice/public_html")
		h.declare(t, "srv/shop")
		return h
	}},
	{"home is a site", func(t *testing.T) *accountSiteHost {
		h := newAccountSiteHost(t)
		h.drop(t, "home/alice/public_html/1/2/3/4/5/6", "home/alice/public_html/1/2/3/4/5/6/7")
		h.put(t, "home/alice/public_html/1/2/3/4/5/6/7/login.html", officePhishHTML+strings.Repeat(" ", 3500))
		h.own(uidAlice, "home/alice")
		h.declare(t, "home/alice")
		return h
	}},
	{"site of another owner in a plugin directory", func(t *testing.T) *accountSiteHost {
		h := newAccountSiteHost(t)
		h.put(t, "home/alice/public_html"+pluginFile, wholeFileShell)
		h.own(uidBob, "home/alice/public_html/wp-content/plugins/shop")
		h.declare(t, "home/alice/public_html/wp-content/plugins/shop")
		return h
	}},
	{"linked home", func(t *testing.T) *accountSiteHost {
		h := newAccountSiteHost(t)
		h.drop(t, "data/alice/none", "data/alice/public_html")
		h.own(uidAlice, "data/alice/public_html")
		h.link(t, h.p("data/alice"), "home/alice")
		h.declare(t, "data/alice/none", "data/alice/public_html")
		return h
	}},
	{"site around the homes", func(t *testing.T) *accountSiteHost {
		h := newAccountSiteHost(t)
		h.drop(t, "srv/homes", "srv/homes/alice/public_html", "srv/homes/alice/none", "srv/homes/bob/www")
		h.declare(t, "srv/homes", "srv/homes/alice/none")
		withAccountHomeRoots(t, h.p("srv/homes"))
		return h
	}},
	{"linked account root", func(t *testing.T) *accountSiteHost {
		h := newAccountSiteHost(t)
		h.drop(t, "srv/homes", "srv/homes/alice/public_html", "srv/homes/alice/none")
		h.declare(t, "srv/homes", "srv/homes/alice/none")
		withAccountHomeRoots(t, h.link(t, h.p("srv/homes"), "accounts"))
		return h
	}},
	{"site named by conditional configuration", func(t *testing.T) *accountSiteHost {
		h := conditionalSiteHost(t, "home/bob/public_html")
		h.drop(t, "home/bob/public_html")
		return h
	}},
	{"overlapping sites", overlapHost},
	{"files only the checks of a home look at", func(t *testing.T) *accountSiteHost {
		h := overlapHost(t)
		for _, dir := range []string{"home/alice/public_html", "home/alice/bobsite", "home/alice/none", "home/alice/bobsite/sub"} {
			h.plant(t, h.p(dir), ".htaccess")
			h.put(t, dir+"/wp-content/uploads/load.php", wholeFileShell)
			h.put(t, dir+pluginFile, wholeFileShell)
		}
		return h
	}},
}

// conditionalSiteHost serves site, a directory of bob, only inside IfModule.
func conditionalSiteHost(t *testing.T, site string) *accountSiteHost {
	t.Helper()
	h := newAccountSiteHost(t)
	h.dir(t, site)
	h.own(uidBob, site)
	h.conf(t, "etc/nginx/c.conf", "")
	h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/a\n<IfModule mod_ssl.c>\n<VirtualHost *:443>\nDocumentRoot @/"+site+"\n</VirtualHost>\n</IfModule>\n")
	h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	return h
}
