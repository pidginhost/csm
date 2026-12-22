//go:build linux

package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

// siteDiscovery is a plain host behind the discovery seams: injected
// platform facts, a trusted configuration input that counts file reads,
// and the modelled site tree of siteRootFixture.
type siteDiscovery struct {
	*siteRootFixture
	mu         sync.Mutex
	info       platform.Info
	reads      map[string]int
	detections int
}

func newSiteDiscovery(t *testing.T) *siteDiscovery {
	t.Helper()
	d := &siteDiscovery{siteRootFixture: newSiteRootFixture(t), reads: map[string]int{}}
	trustWebConfigTree(t, d.root)
	d.info = platform.Info{OS: platform.OSDebian, WebServer: platform.WSApache,
		ApacheConfigDir: d.p("etc/apache2"), NginxConfigDir: d.p("etc/nginx"),
		ApacheState: platform.ServiceInactive, NginxState: platform.ServiceInactive}
	prevPlatform, prevInput := siteRootsPlatform, siteConfigInput
	t.Cleanup(func() { siteRootsPlatform, siteConfigInput = prevPlatform, prevInput })
	siteRootsPlatform = func() platform.Info {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.detections++
		return d.info
	}
	siteConfigInput = func() webConfigInput { return countedWebConfigInput{newTrustedWebConfigInput(), d} }
	return d
}

// Match the web walk's owner and bind mount model at both stat and open.
func (d *siteDiscovery) modelConfiguredPaths(t *testing.T, as map[string]string) {
	t.Helper()
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = sameAsOS{OS: prev, as: as, owners: d.siteRootFixture}
	d.modelConfiguredOpens(t, as)
}

func (d *siteDiscovery) modelConfiguredOpens(t *testing.T, as map[string]string) {
	t.Helper()
	prev := openConfiguredSite
	t.Cleanup(func() { openConfiguredSite = prev })
	openConfiguredSite = func(path string) (*safepath.Dir, os.FileInfo, error) {
		if other, ok := as[path]; ok {
			path = other
		}
		dir, info, err := prev(path)
		return dir, d.modelOwner(path, info), err
	}
}

func (d *siteDiscovery) set(fn func(*platform.Info)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fn(&d.info)
}

// countedWebConfigInput counts every configuration file read. One read of
// a main file per run is one read of its family.
type countedWebConfigInput struct {
	webConfigInput
	d *siteDiscovery
}

func (c countedWebConfigInput) ReadFile(path string) ([]byte, error) {
	c.d.mu.Lock()
	c.d.reads[path]++
	c.d.mu.Unlock()
	return c.webConfigInput.ReadFile(path)
}

// takeReads returns the reads so far, relative to the fixture, and resets them.
func (d *siteDiscovery) takeReads() map[string]int {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]int, len(d.reads))
	for path, n := range d.reads {
		out[strings.ReplaceAll(path, d.root, "@")] = n
	}
	d.reads = map[string]int{}
	return out
}

// conf writes a configuration file; "@" stands for the fixture root.
func (d *siteDiscovery) conf(t *testing.T, rel, body string) {
	t.Helper()
	d.dir(t, filepath.Dir(rel))
	if err := os.WriteFile(d.p(rel), []byte(strings.ReplaceAll(body, "@", d.root)), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	siteApacheMain = "@/etc/apache2/apache2.conf"
	siteNginxMain  = "@/etc/nginx/nginx.conf"
)

func siteUsesString(u SiteUse) string {
	b := []byte("----")
	for i, c := range "SGFA" {
		if u&(1<<i) != 0 {
			b[i] = byte(c)
		}
	}
	return string(b)
}

func siteFamilyString(f platform.WebServer) string {
	if f == platform.WSNone {
		return "-"
	}
	return string(f)
}

// rows renders a snapshot with fixture paths as "@". It also checks that
// every root carries the identity of the directory at its path and that
// every issue says what to do.
func (d *siteDiscovery) rows(t *testing.T, s SiteRoots) []string {
	t.Helper()
	rel := func(p string) string { return strings.ReplaceAll(p, d.root, "@") }
	var rows []string
	for _, r := range s.Roots {
		info, err := os.Stat(r.Path)
		if err != nil {
			t.Fatalf("root %s: %v", r.Path, err)
		}
		if st := info.Sys().(*syscall.Stat_t); r.Dev != uint64(st.Dev) || r.Ino != st.Ino {
			t.Errorf("root %s identity %d/%d, want %d/%d", r.Path, r.Dev, r.Ino, st.Dev, st.Ino)
		}
		rows = append(rows, fmt.Sprintf("root %s uid=%d account=%s", rel(r.Path), r.UID, r.Account))
		for _, src := range r.Sources {
			rows = append(rows, fmt.Sprintf("  %s %s %s:%d %s links=%s cond=%t %s", siteFamilyString(src.Family), src.Kind,
				rel(src.File), src.Line, rel(src.Path), rel(strings.Join(src.Links, ",")), src.Conditional, siteUsesString(src.Uses)))
		}
	}
	for _, i := range s.Issues {
		if i.Remedy == "" {
			t.Errorf("issue without remedy: %+v", i)
		}
		sev := "gap"
		if i.Severity == SiteIssueWarn {
			sev = "warn"
		}
		rows = append(rows, fmt.Sprintf("%s %s %s %s:%d %s: %s", sev, siteFamilyString(i.Source.Family), i.Source.Kind,
			rel(i.Source.File), i.Source.Line, rel(i.Path), rel(i.Reason)))
	}
	return append(rows, fmt.Sprintf("complete=%t", s.Complete))
}

func (d *siteDiscovery) expect(t *testing.T, got SiteRoots, want ...string) {
	t.Helper()
	if rows := d.rows(t, got); !slices.Equal(rows, want) {
		t.Fatalf("snapshot\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
}

func bothActive(i *platform.Info) {
	i.ApacheState, i.NginxState = platform.ServiceActive, platform.ServiceActive
}

// Both servers and a glob name one site and an alias adds a nested one:
// two roots, three sources for the parent, each read once.
func TestResolveSiteRootsMergesSources(t *testing.T) {
	d := newSiteDiscovery(t)
	d.modelConfiguredPaths(t, nil)
	d.dir(t, "var/www/shop/blog")
	d.own(uidAlice, "var/www/shop", "var/www/shop/blog")
	d.conf(t, "etc/apache2/apache2.conf", "<VirtualHost *:80>\nDocumentRoot @/var/www/shop\nAlias /blog @/var/www/shop/blog\n</VirtualHost>\n")
	d.conf(t, "etc/nginx/nginx.conf", "http {\n server {\n  root @/var/www/shop;\n }\n}\n")
	d.set(bothActive)
	cfg := &config.Config{AccountRoots: []string{d.p("var/www/s*")}}

	d.expect(t, ResolveSiteRoots(context.Background(), cfg),
		"root @/var/www/shop uid=1001 account=alice",
		"  apache DocumentRoot "+siteApacheMain+":2 @/var/www/shop links= cond=false SGFA",
		"  nginx root "+siteNginxMain+":3 @/var/www/shop links= cond=false SGFA",
		"  - account_roots :0 @/var/www/shop links= cond=false SGFA",
		"root @/var/www/shop/blog uid=1001 account=alice",
		"  apache Alias "+siteApacheMain+":3 @/var/www/shop/blog links= cond=false SGFA",
		"complete=true")
	if reads := d.takeReads(); !reflect.DeepEqual(reads, map[string]int{siteApacheMain: 1, siteNginxMain: 1}) {
		t.Fatalf("reads %v, want each main file once", reads)
	}
}

// Duplicate virtual hosts and a link to the same directory each stay a
// source of the one root. A root-owned site keeps no account authority.
func TestResolveSiteRootsDuplicateSources(t *testing.T) {
	d := newSiteDiscovery(t)
	d.dir(t, "var/www/shop")
	d.link(t, "shop", "var/www/live")
	d.conf(t, "etc/apache2/apache2.conf", "<VirtualHost *:80>\nDocumentRoot @/var/www/shop\n</VirtualHost>\n"+
		"<VirtualHost *:443>\nDocumentRoot @/var/www/shop\n</VirtualHost>\n<VirtualHost *:8080>\nDocumentRoot @/var/www/live\n</VirtualHost>\n")
	d.conf(t, "etc/nginx/nginx.conf", "http {\n server {\n  root @/var/www/live;\n }\n server {\n  root @/var/www/shop;\n }\n}\n")
	d.set(bothActive)

	d.expect(t, ResolveSiteRoots(context.Background(), nil),
		"root @/var/www/shop uid=0 account=",
		"  apache DocumentRoot "+siteApacheMain+":2 @/var/www/shop links= cond=false SGF-",
		"  apache DocumentRoot "+siteApacheMain+":5 @/var/www/shop links= cond=false SGF-",
		"  apache DocumentRoot "+siteApacheMain+":8 @/var/www/live links=@/var/www/live cond=false SGF-",
		"  nginx root "+siteNginxMain+":3 @/var/www/live links=@/var/www/live cond=false SGF-",
		"  nginx root "+siteNginxMain+":6 @/var/www/shop links= cond=false SGF-",
		"complete=true")
}

// Conditional and owner-limited sources keep their own uses: merging never
// lends one source's authority to another.
func TestResolveSiteRootsUsesStayPerSource(t *testing.T) {
	d := newSiteDiscovery(t)
	d.dir(t, "var/www/shop")
	d.own(uidAlice, "var/www/shop")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/shop\n<IfModule mod_ssl.c>\nDocumentRoot @/var/www/shop\n</IfModule>\n")
	d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })

	got := ResolveSiteRoots(context.Background(), nil)
	d.expect(t, got,
		"root @/var/www/shop uid=1001 account=alice",
		"  apache DocumentRoot "+siteApacheMain+":1 @/var/www/shop links= cond=false SGFA",
		"  apache DocumentRoot "+siteApacheMain+":3 @/var/www/shop links= cond=true S---",
		"complete=true")
	if u := got.Roots[0].Uses(); u != siteSourceUses(false) {
		t.Fatalf("root uses %s, want the union of its sources", siteUsesString(u))
	}
}

func TestResolveSiteRootsServiceStates(t *testing.T) {
	const (
		apacheConf = "DocumentRoot @/var/www/a\n"
		nginxConf  = "http {\n server {\n  root @/var/www/n;\n }\n}\n"
		apacheRoot = "root @/var/www/a uid=0 account="
		apacheSrc  = "  apache DocumentRoot " + siteApacheMain + ":1 @/var/www/a links= cond=false SGF-"
		nginxRoot  = "root @/var/www/n uid=0 account="
		nginxSrc   = "  nginx root " + siteNginxMain + ":3 @/var/www/n links= cond=false SGF-"
	)
	A, I, U := platform.ServiceActive, platform.ServiceInactive, platform.ServiceUnknown
	for _, tc := range []struct {
		name          string
		apache, nginx platform.ServiceState
		primary       platform.WebServer
		// broken replaces the nginx main file with a missing include.
		broken, noNginx, unknownOS bool
		cfg                        *config.Config
		reads                      map[string]int
		want                       []string
	}{
		{name: "no servers nil config", apache: I, nginx: I, want: []string{"complete=true"}},
		{name: "no servers empty config", apache: I, nginx: I, cfg: &config.Config{}, want: []string{"complete=true"}},
		{name: "apache", apache: A, nginx: I, reads: map[string]int{siteApacheMain: 1},
			want: []string{apacheRoot, apacheSrc, "complete=true"}},
		{name: "nginx", apache: I, nginx: A, primary: platform.WSNginx, reads: map[string]int{siteNginxMain: 1},
			want: []string{nginxRoot, nginxSrc, "complete=true"}},
		{name: "both behind a proxy", apache: A, nginx: A, primary: platform.WSNginx, reads: map[string]int{siteApacheMain: 1, siteNginxMain: 1},
			want: []string{apacheRoot, apacheSrc, nginxRoot, nginxSrc, "complete=true"}},
		{name: "stopped broken leftover", apache: A, nginx: I, broken: true, reads: map[string]int{siteApacheMain: 1},
			want: []string{apacheRoot, apacheSrc, "complete=true"}},
		{name: "stopped missing leftover", apache: A, nginx: I, noNginx: true, reads: map[string]int{siteApacheMain: 1},
			want: []string{apacheRoot, apacheSrc, "complete=true"}},
		{name: "unknown nginx", apache: A, nginx: U, reads: map[string]int{siteApacheMain: 1},
			want: []string{apacheRoot, apacheSrc, "gap nginx  :0 : nginx service state is unknown", "complete=false"}},
		{name: "missing active main file", apache: A, nginx: A, noNginx: true, reads: map[string]int{siteApacheMain: 1},
			want: []string{apacheRoot, apacheSrc, "gap nginx  " + siteNginxMain + ":0 " + siteNginxMain + ": nginx main configuration: stat " + siteNginxMain + ": no such file or directory", "complete=false"}},
		{name: "unknown main path", apache: A, nginx: A, unknownOS: true, reads: map[string]int{siteNginxMain: 1},
			want: []string{nginxRoot, nginxSrc, "gap apache  :0 : apache main configuration path is unknown on this platform", "complete=false"}},
		{name: "broken active include", apache: I, nginx: A, broken: true, reads: map[string]int{siteNginxMain: 1, "@/etc/nginx/missing.conf": 1},
			want: []string{nginxRoot, nginxSrc, "gap nginx  " + siteNginxMain + ":6 @/etc/nginx/missing.conf: unreadable: fstatat @/etc/nginx/missing.conf: no such file or directory", "complete=false"}},
		{name: "litespeed alone", apache: I, nginx: I, primary: platform.WSLiteSpeed,
			want: []string{"gap litespeed  :0 : native LiteSpeed configuration is not read yet", "complete=false"}},
		{name: "litespeed with configured roots", apache: I, nginx: I, primary: platform.WSLiteSpeed, cfg: &config.Config{AccountRoots: []string{"@/var/www/a"}},
			want: []string{"root @/var/www/a uid=0 account=", "  - account_roots :0 @/var/www/a links= cond=false SGF-",
				"gap litespeed  :0 : native LiteSpeed configuration is not read yet", "complete=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newSiteDiscovery(t)
			d.modelConfiguredPaths(t, nil)
			d.dir(t, "var/www/a")
			d.dir(t, "var/www/n")
			d.conf(t, "etc/apache2/apache2.conf", apacheConf)
			switch {
			case tc.noNginx:
			case tc.broken:
				d.conf(t, "etc/nginx/nginx.conf", nginxConf+"include @/etc/nginx/missing.conf;\n")
			default:
				d.conf(t, "etc/nginx/nginx.conf", nginxConf)
			}
			d.set(func(i *platform.Info) {
				i.ApacheState, i.NginxState = tc.apache, tc.nginx
				if tc.primary != platform.WSNone {
					i.WebServer = tc.primary
				}
				if tc.unknownOS {
					i.OS = platform.OSUnknown
				}
			})
			cfg := tc.cfg
			if cfg != nil {
				cfg = &config.Config{}
				for _, root := range tc.cfg.AccountRoots {
					cfg.AccountRoots = append(cfg.AccountRoots, strings.ReplaceAll(root, "@", d.root))
				}
			}
			d.expect(t, ResolveSiteRoots(context.Background(), cfg), tc.want...)
			want := tc.reads
			if want == nil {
				want = map[string]int{}
			}
			if reads := d.takeReads(); !reflect.DeepEqual(reads, want) {
				t.Fatalf("reads %v, want %v", reads, want)
			}
		})
	}
}

// Panels keep their own resolution: no discovery read, no configured
// expansion, no issue.
func TestResolveSiteRootsPanelNeutral(t *testing.T) {
	for _, panel := range []platform.Panel{platform.PanelCPanel, platform.PanelPlesk, platform.PanelDA} {
		t.Run(string(panel), func(t *testing.T) {
			d := newSiteDiscovery(t)
			d.dir(t, "var/www/shop")
			d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/shop\n")
			d.conf(t, "etc/nginx/nginx.conf", "http {\n server {\n  root @/var/www/shop;\n }\n}\n")
			d.set(func(i *platform.Info) { bothActive(i); i.Panel = panel })
			got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("var/www/*")}})
			// Incomplete without issues: a consumer that reads it by mistake
			// holds purges back instead of retiring panel findings.
			if !reflect.DeepEqual(got, SiteRoots{}) {
				t.Fatalf("panel %s snapshot %+v, want neutral and incomplete", panel, got)
			}
			if reads := d.takeReads(); len(reads) != 0 {
				t.Fatalf("panel %s read %v", panel, reads)
			}
		})
	}
}

func TestResolveSiteRootsDistroLayouts(t *testing.T) {
	for _, tc := range []struct {
		os   platform.OSFamily
		dir  string
		main string
	}{
		{platform.OSDebian, "etc/apache2", "etc/apache2/apache2.conf"},
		{platform.OSUbuntu, "etc/apache2", "etc/apache2/apache2.conf"},
		{platform.OSAlma, "etc/httpd", "etc/httpd/conf/httpd.conf"},
		{platform.OSRocky, "etc/httpd", "etc/httpd/conf/httpd.conf"},
	} {
		t.Run(string(tc.os), func(t *testing.T) {
			d := newSiteDiscovery(t)
			d.dir(t, "var/www/a")
			d.conf(t, tc.main, "DocumentRoot @/var/www/a\n")
			d.set(func(i *platform.Info) {
				i.OS, i.ApacheConfigDir, i.ApacheState = tc.os, d.p(tc.dir), platform.ServiceActive
			})
			d.expect(t, ResolveSiteRoots(context.Background(), nil),
				"root @/var/www/a uid=0 account=",
				"  apache DocumentRoot @/"+tc.main+":1 @/var/www/a links= cond=false SGF-",
				"complete=true")
		})
	}
}

// fakeSiteSystemctl answers is-active for the listed units as active and
// reports every other unit as absent.
func fakeSiteSystemctl(t *testing.T, active ...string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\nfor a; do unit=$a; done\ncase \"$unit\" in\n"
	for _, unit := range active {
		script += unit + ") echo active; exit 0;;\n"
	}
	script += "esac\nexit 4\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

// The production entry point applies the daemon's overrides to fresh
// detection: a type pin selects the family a config dir override moves.
func TestResolveSiteRootsPinnedConfigDir(t *testing.T) {
	d := newSiteDiscovery(t)
	siteRootsPlatform = platform.DetectFreshWithOverrides
	fakeSiteSystemctl(t, "nginx")
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	panel, pin := platform.PanelNone, platform.WSNginx
	if !platform.SetOverrides(platform.Overrides{Panel: &panel, WebServer: &pin, NginxConfigDir: d.p("opt/nginx")}) {
		t.Fatal("overrides not installed")
	}
	d.dir(t, "var/www/n")
	d.conf(t, "opt/nginx/nginx.conf", "http {\n server {\n  root @/var/www/n;\n }\n}\n")
	d.expect(t, ResolveSiteRoots(context.Background(), nil),
		"root @/var/www/n uid=0 account=",
		"  nginx root @/opt/nginx/nginx.conf:3 @/var/www/n links= cond=false SGF-",
		"complete=true")
	if reads := d.takeReads(); !reflect.DeepEqual(reads, map[string]int{"@/opt/nginx/nginx.conf": 1}) {
		t.Fatalf("reads %v, want the pinned main file once", reads)
	}
}

// eaccesOS denies listing or stat of the named paths.
type eaccesOS struct {
	OS
	deny map[string]bool
}

func (o eaccesOS) ReadDir(name string) ([]os.DirEntry, error) {
	if o.deny[name] {
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EACCES}
	}
	return o.OS.ReadDir(name)
}

func (o eaccesOS) Stat(name string) (os.FileInfo, error) {
	if o.deny[name] {
		return nil, &os.PathError{Op: "stat", Path: name, Err: syscall.EACCES}
	}
	return o.OS.Stat(name)
}

func denySitePaths(t *testing.T, paths ...string) {
	t.Helper()
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	deny := map[string]bool{}
	for _, p := range paths {
		deny[p] = true
	}
	osFS = eaccesOS{OS: prev, deny: deny}
}

func TestResolveSiteRootsConfiguredRoots(t *testing.T) {
	t.Run("without servers", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "srv/a")
		d.dir(t, "srv/b")
		d.file(t, "srv/c.txt")
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/*"), d.p("data/*/public")}}),
			"root @/srv/a uid=0 account=",
			"  - account_roots :0 @/srv/a links= cond=false SGF-",
			"root @/srv/b uid=0 account=",
			"  - account_roots :0 @/srv/b links= cond=false SGF-",
			"warn - account_roots :0 @/data/*/public: account_roots pattern matches no directory",
			"complete=true")
	})

	t.Run("partial enumeration keeps matches", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "srv/one/a")
		d.dir(t, "srv/two/b")
		denySitePaths(t, d.p("srv/two"))
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/*/*")}}),
			"root @/srv/one/a uid=0 account=",
			"  - account_roots :0 @/srv/one/a links= cond=false SGF-",
			"gap - account_roots :0 @/srv/*/*: account_roots pattern could not be fully expanded",
			"complete=false")
	})

	t.Run("unreadable match", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "srv/a")
		d.dir(t, "srv/b")
		denySitePaths(t, d.p("srv/b"))
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/*")}}),
			"root @/srv/a uid=0 account=",
			"  - account_roots :0 @/srv/a links= cond=false SGF-",
			"gap - account_roots :0 @/srv/b: stat @/srv/b: permission denied",
			"complete=false")
	})

	t.Run("links in any component stay scan only", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "data/site")
		d.dir(t, "data/tree/x")
		d.link(t, d.p("data/site"), "srv/alias")
		d.link(t, d.p("data/tree"), "srv/via")
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/alias"), d.p("srv/via/x")}}),
			"root @/data/site uid=0 account=",
			"  - account_roots :0 @/srv/alias links= cond=false S---",
			"root @/data/tree/x uid=0 account=",
			"  - account_roots :0 @/srv/via/x links= cond=false S---",
			"complete=true")
	})

	t.Run("alias of a discovered site", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "var/www/shop")
		d.own(uidAlice, "var/www/shop")
		d.link(t, d.p("var/www/shop"), "srv/alias")
		d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/shop\n")
		d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
		// The alias may not authorize the target; only the discovered path does.
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/alias")}}),
			"root @/var/www/shop uid=1001 account=alice",
			"  apache DocumentRoot "+siteApacheMain+":1 @/var/www/shop links= cond=false SGFA",
			"  - account_roots :0 @/srv/alias links= cond=false S---",
			"complete=true")
	})

	t.Run("alias of a refused discovery", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "var/www/shop")
		d.own(uidAlice, "var/www/shop")
		d.own(uidBob, "var/www/bob")
		d.link(t, d.p("var/www/shop"), "var/www/bob")
		d.link(t, d.p("var/www/shop"), "srv/alias")
		d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/bob\n")
		d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
		// A rejected discovery link confers nothing on the configured alias.
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/alias")}}),
			"root @/var/www/shop uid=1001 account=alice",
			"  - account_roots :0 @/srv/alias links= cond=false S---",
			"gap apache DocumentRoot "+siteApacheMain+":1 @/var/www/bob: link target has a different owner",
			"complete=false")
	})

	t.Run("jail mounts are never descended", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "home/alice/www/site")
		d.dir(t, "home/virtfs/alice/site")
		jail := d.p("home/virtfs")
		withJailMountRoots(t, jail)
		rec := recordSitePaths(t)
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("home/*/*/site"), d.p("home/virtfs/*")}}),
			"root @/home/alice/www/site uid=0 account=",
			"  - account_roots :0 @/home/alice/www/site links= cond=false SGF-",
			"warn - account_roots :0 @/home/virtfs/*: account_roots pattern matches no directory",
			"complete=true")
		for _, p := range rec.paths() {
			if isPathWithinOrEqual(p, jail) {
				t.Errorf("expansion touched jail path %s", p)
			}
		}
	})

	t.Run("jail mounts are pruned", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "home/alice/site")
		d.dir(t, "home/virtfs/alice/site")
		withJailMountRoots(t, d.p("home/virtfs"))
		d.link(t, d.p("home/virtfs/alice/site"), "srv/jailed")
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("home/*/site"), d.p("srv/jailed")}}),
			"root @/home/alice/site uid=0 account=",
			"  - account_roots :0 @/home/alice/site links= cond=false SGF-",
			"complete=true")
	})
}

// A cancelled discovery is never a complete empty snapshot.
func TestResolveSiteRootsCancelled(t *testing.T) {
	d := newSiteDiscovery(t)
	d.dir(t, "var/www/a")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/a\n")
	d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.expect(t, ResolveSiteRoots(ctx, &config.Config{AccountRoots: []string{d.p("var/www/*")}}),
		"gap -  :0 : discovery cancelled: context canceled",
		"complete=false")
	if reads := d.takeReads(); len(reads) != 0 {
		t.Fatalf("cancelled discovery read %v", reads)
	}
}

// One run reads once, even when the result is incomplete, and parallel
// callers share it without seeing each other's changes.
func TestSiteRootsRunSnapshotSharedOnce(t *testing.T) {
	d := newSiteDiscovery(t)
	d.dir(t, "var/www/a")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/a\n")
	d.set(func(i *platform.Info) { i.ApacheState, i.NginxState = platform.ServiceActive, platform.ServiceUnknown })
	ctx := WithSiteRoots(context.Background(), nil)
	var wg sync.WaitGroup
	got := make([]SiteRoots, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i] = siteRootsFrom(ctx, nil)
			got[i].Roots[0].Sources[0].Uses = 0
			got[i].Roots[0].Path = "changed"
			got[i].Issues[0].Reason = "changed"
		}()
	}
	wg.Wait()
	d.expect(t, siteRootsFrom(ctx, nil),
		"root @/var/www/a uid=0 account=",
		"  apache DocumentRoot "+siteApacheMain+":1 @/var/www/a links= cond=false SGF-",
		"gap nginx  :0 : nginx service state is unknown",
		"complete=false")
	if reads := d.takeReads(); d.detections != 1 || !reflect.DeepEqual(reads, map[string]int{siteApacheMain: 1}) {
		t.Fatalf("%d detections, reads %v; want one discovery for the run", d.detections, reads)
	}
	// Without a run every call starts afresh.
	siteRootsFrom(context.Background(), nil)
	if d.detections != 2 || d.takeReads()[siteApacheMain] != 1 {
		t.Fatalf("standalone call reused the run: %d detections", d.detections)
	}
}

// A run cancelled before first use publishes an incomplete snapshot.
func TestSiteRootsRunSnapshotCancelled(t *testing.T) {
	d := newSiteDiscovery(t)
	ctx, cancel := context.WithCancel(context.Background())
	run := WithSiteRoots(ctx, nil)
	cancel()
	if got := siteRootsFrom(run, nil); got.Complete || len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap {
		t.Fatalf("cancelled run snapshot %+v, want an incomplete gap", got)
	}
	if d.detections != 0 {
		t.Fatalf("cancelled run detected the platform %d times", d.detections)
	}
}

// Consecutive runs within the same minute each see the host as it is.
func TestSiteRootsConsecutiveRunsObserveChanges(t *testing.T) {
	d := newSiteDiscovery(t)
	d.dir(t, "var/www/a")
	d.dir(t, "srv/r1")
	d.dir(t, "srv/r2")
	d.link(t, "r1", "srv/current")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/a\nAlias /c @/srv/current\n")
	d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	run := func() SiteRoots { return siteRootsFrom(WithSiteRoots(context.Background(), nil), nil) }
	alias := func(target string) []string {
		return []string{"root @/srv/" + target + " uid=0 account=", "  apache Alias " + siteApacheMain + ":2 @/srv/current links=@/srv/current cond=false SGF-"}
	}
	rootA := []string{"root @/var/www/a uid=0 account=", "  apache DocumentRoot " + siteApacheMain + ":1 @/var/www/a links= cond=false SGF-"}
	steps := []struct {
		name   string
		change func(t *testing.T)
		want   []string
	}{
		{"initial", func(*testing.T) {}, slices.Concat(alias("r1"), rootA, []string{"complete=true"})},
		{"config edit", func(t *testing.T) {
			d.dir(t, "var/www/b")
			d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/b\nAlias /c @/srv/current\n")
		}, slices.Concat(alias("r1"), []string{"root @/var/www/b uid=0 account=", "  apache DocumentRoot " + siteApacheMain + ":1 @/var/www/b links= cond=false SGF-", "complete=true"})},
		{"link rotation", func(t *testing.T) {
			if err := os.Remove(d.p("srv/current")); err != nil {
				t.Fatal(err)
			}
			d.link(t, "r2", "srv/current")
		}, slices.Concat(alias("r2"), []string{"root @/var/www/b uid=0 account=", "  apache DocumentRoot " + siteApacheMain + ":1 @/var/www/b links= cond=false SGF-", "complete=true"})},
		{"new owner", func(*testing.T) { d.own(uidAlice, "var/www/b") }, slices.Concat(alias("r2"),
			[]string{"root @/var/www/b uid=1001 account=alice", "  apache DocumentRoot " + siteApacheMain + ":1 @/var/www/b links= cond=false SGFA", "complete=true"})},
		{"EACCES", func(*testing.T) { d.fail[d.p("var/www/b")] = syscall.EACCES }, slices.Concat(alias("r2"),
			[]string{"gap apache DocumentRoot " + siteApacheMain + ":1 @/var/www/b: permission denied", "complete=false"})},
		{"recovery", func(*testing.T) { delete(d.fail, d.p("var/www/b")) }, slices.Concat(alias("r2"),
			[]string{"root @/var/www/b uid=1001 account=alice", "  apache DocumentRoot " + siteApacheMain + ":1 @/var/www/b links= cond=false SGFA", "complete=true"})},
		{"deletion", func(t *testing.T) {
			if err := os.Remove(d.p("var/www/b")); err != nil {
				t.Fatal(err)
			}
		}, slices.Concat(alias("r2"), []string{"warn apache DocumentRoot " + siteApacheMain + ":1 @/var/www/b: directory does not exist", "complete=true"})},
		{"server stop", func(*testing.T) { d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceInactive }) }, []string{"complete=true"}},
		{"server start", func(t *testing.T) {
			d.dir(t, "var/www/n")
			d.conf(t, "etc/nginx/nginx.conf", "http {\n server {\n  root @/var/www/n;\n }\n}\n")
			d.set(func(i *platform.Info) { i.NginxState = platform.ServiceActive })
		}, []string{"root @/var/www/n uid=0 account=", "  nginx root " + siteNginxMain + ":3 @/var/www/n links= cond=false SGF-", "complete=true"}},
	}
	for n, step := range steps {
		step.change(t)
		t.Run(step.name, func(t *testing.T) { d.expect(t, run(), step.want...) })
		if d.detections != n+1 {
			t.Fatalf("after %s: %d detections, want one per run", step.name, d.detections)
		}
	}
}

// sameAsOS answers Stat of each key with the directory named by its value,
// as if the key had been replaced by that directory.
type sameAsOS struct {
	OS
	as     map[string]string
	owners *siteRootFixture
}

func (o sameAsOS) Stat(name string) (os.FileInfo, error) {
	if other, ok := o.as[name]; ok {
		name = other
	}
	info, err := o.OS.Stat(name)
	if err != nil || o.owners == nil {
		return info, err
	}
	path, err := filepath.EvalSymlinks(name)
	if err != nil {
		return nil, err
	}
	return o.owners.modelOwner(path, info), nil
}

func replaceSitePaths(t *testing.T, as map[string]string) {
	t.Helper()
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = sameAsOS{OS: prev, as: as}
}

func TestResolveSiteRootsConfiguredOwnersAndChanges(t *testing.T) {
	self := uint32(os.Geteuid())
	selfUID := strconv.Itoa(os.Geteuid())
	// ownerAs maps the test user's UID through the fixture's owner model.
	ownerAs := func(t *testing.T, name string, err error) {
		prev := siteOwner
		t.Cleanup(func() { siteOwner = prev })
		siteOwner = func(uid uint32) (string, bool, error) {
			if uid == self {
				return name, name != "", err
			}
			return prev(uid)
		}
	}

	t.Run("eligible owner", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.dir(t, "srv/a")
		ownerAs(t, "carol", nil)
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/a")}}),
			"root @/srv/a uid="+selfUID+" account=carol",
			"  - account_roots :0 @/srv/a links= cond=false SGFA",
			"complete=true")
	})

	t.Run("owner lookup failure", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.dir(t, "srv/a")
		ownerAs(t, "", errors.New("read local accounts: permission denied"))
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/a")}}),
			"root @/srv/a uid="+selfUID+" account=",
			"  - account_roots :0 @/srv/a links= cond=false SG--",
			"gap - account_roots :0 @/srv/a: owner lookup failed: read local accounts: permission denied",
			"complete=false")
	})

	t.Run("owner renamed after discovery", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.modelConfiguredPaths(t, nil)
		d.dir(t, "var/www/shop")
		d.own(uidAlice, "var/www/shop")
		d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/shop\n")
		d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
		prev := siteOwner
		t.Cleanup(func() { siteOwner = prev })
		calls := 0
		siteOwner = func(uid uint32) (string, bool, error) {
			if calls++; calls > 1 {
				return "mallory", true, nil
			}
			return prev(uid)
		}
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("var/www/shop")}}),
			"root @/var/www/shop uid=1001 account=alice",
			"  apache DocumentRoot "+siteApacheMain+":1 @/var/www/shop links= cond=false SGFA",
			"  - account_roots :0 @/var/www/shop links= cond=false SGF-",
			"complete=true")
	})

	t.Run("replaced after discovery", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.dir(t, "var/www/shop")
		d.dir(t, "var/www/other")
		d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/shop\n")
		d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
		replaceSitePaths(t, map[string]string{d.p("var/www/shop"): d.p("var/www/other")})
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("var/www/shop")}}),
			"root @/var/www/shop uid=0 account=",
			"  apache DocumentRoot "+siteApacheMain+":1 @/var/www/shop links= cond=false SGF-",
			"gap - account_roots :0 @/var/www/shop: site directory changed during discovery",
			"complete=false")
	})

	t.Run("second path to a discovered directory", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.dir(t, "var/www/shop")
		d.dir(t, "srv/bind")
		d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/shop\n")
		d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
		// Like a bind mount: a real directory, accepted for writes at its
		// own path, that is the discovered one.
		bind := map[string]string{d.p("srv/bind"): d.p("var/www/shop")}
		d.modelConfiguredPaths(t, bind)
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/bind")}}),
			"root @/var/www/shop uid=0 account=",
			"  apache DocumentRoot "+siteApacheMain+":1 @/var/www/shop links= cond=false SGF-",
			"  - account_roots :0 @/srv/bind links= cond=false S---",
			"complete=true")
	})

	t.Run("link retargeted while resolving", func(t *testing.T) {
		d := newSiteDiscovery(t)
		d.dir(t, "data/site")
		d.dir(t, "data/other")
		d.link(t, d.p("data/site"), "srv/alias")
		replaceSitePaths(t, map[string]string{d.p("srv/alias"): d.p("data/other")})
		d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/alias")}}),
			"gap - account_roots :0 @/srv/alias: site directory changed during discovery",
			"complete=false")
	})
}

// Two sources of one path that disagree about the directory leave the
// first one standing and the snapshot incomplete.
func TestResolveSiteRootsSourcesDisagree(t *testing.T) {
	d := newSiteDiscovery(t)
	d.dir(t, "var/www/shop")
	d.own(uidAlice, "var/www/shop")
	d.link(t, "shop", "var/www/live")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/shop\n")
	d.conf(t, "etc/nginx/nginx.conf", "http {\n server {\n  root @/var/www/live;\n }\n}\n")
	d.set(bothActive)
	// The nginx walk alone passes the link; the owner changes just before.
	d.before[d.p("var/www/live")] = func() { d.own(uidBob, "var/www/shop") }
	d.expect(t, ResolveSiteRoots(context.Background(), nil),
		"root @/var/www/shop uid=1001 account=alice",
		"  apache DocumentRoot "+siteApacheMain+":1 @/var/www/shop links= cond=false SGFA",
		"gap nginx root "+siteNginxMain+":3 @/var/www/shop: site directory changed during discovery",
		"complete=false")
}

// Cancellation during discovery keeps what was resolved and stays incomplete.
func TestResolveSiteRootsCancelledMidway(t *testing.T) {
	for _, tc := range []struct {
		at   string
		want []string
	}{
		{"var/www/a", []string{"root @/var/www/a uid=0 account=",
			"  apache DocumentRoot " + siteApacheMain + ":2 @/var/www/a links= cond=false SGF-"}},
		{"var/www/b", []string{"root @/var/www/a uid=0 account=",
			"  apache DocumentRoot " + siteApacheMain + ":2 @/var/www/a links= cond=false SGF-",
			"root @/var/www/b uid=0 account=",
			"  apache DocumentRoot " + siteApacheMain + ":5 @/var/www/b links= cond=false SGF-"}},
	} {
		t.Run(tc.at, func(t *testing.T) {
			d := newSiteDiscovery(t)
			d.dir(t, "var/www/a")
			d.dir(t, "var/www/b")
			d.conf(t, "etc/apache2/apache2.conf", "<VirtualHost *:80>\nDocumentRoot @/var/www/a\n</VirtualHost>\n<VirtualHost *:81>\nDocumentRoot @/var/www/b\n</VirtualHost>\n")
			d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			d.before[d.p(tc.at)] = cancel
			d.expect(t, ResolveSiteRoots(ctx, nil), append(tc.want,
				"gap -  :0 : discovery cancelled: context canceled", "complete=false")...)
		})
	}
}

// pathRecordOS records every path the scan filesystem is asked about.
type pathRecordOS struct {
	OS
	mu   *sync.Mutex
	seen *[]string
}

func (o pathRecordOS) note(name string) {
	o.mu.Lock()
	*o.seen = append(*o.seen, name)
	o.mu.Unlock()
}

func (o pathRecordOS) ReadDir(name string) ([]os.DirEntry, error) {
	o.note(name)
	return o.OS.ReadDir(name)
}

func (o pathRecordOS) Stat(name string) (os.FileInfo, error) { o.note(name); return o.OS.Stat(name) }

func (o pathRecordOS) Lstat(name string) (os.FileInfo, error) { o.note(name); return o.OS.Lstat(name) }

func (o pathRecordOS) paths() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(*o.seen)
}

func recordSitePaths(t *testing.T) pathRecordOS {
	t.Helper()
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	rec := pathRecordOS{OS: prev, mu: &sync.Mutex{}, seen: &[]string{}}
	osFS = rec
	return rec
}

// Remedies the operator can act on: which directory to change, what an
// invalid pattern disables and what LiteSpeed hosts can still do.
func TestSiteIssueRemediesNameTheChange(t *testing.T) {
	d := newSiteDiscovery(t)
	d.modelConfiguredPaths(t, nil)
	d.dir(t, "var/www/shop/public")
	d.own(uidSystem, "var/www")
	d.own(uidAlice, "var/www/shop", "var/www/shop/public")
	d.conf(t, "etc/nginx/nginx.conf", "http {\n server {\n  root @/var/www/shop/public;\n }\n}\n")
	d.set(func(i *platform.Info) {
		i.NginxState, i.WebServer = platform.ServiceActive, platform.WSLiteSpeed
	})
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{"srv/relative"}})
	for _, tc := range []struct{ reason, path, remedy string }{
		{"path crosses directory owners", d.p("var/www/shop"), "/var/www"},
		{"native LiteSpeed configuration is not read yet", "", "account_roots"},
		{`account root must be an absolute, clean path: "srv/relative"`, "srv/relative", "every account_roots entry"},
	} {
		i := slices.IndexFunc(got.Issues, func(i SiteIssue) bool { return i.Reason == tc.reason })
		if i < 0 {
			t.Fatalf("no %q issue in %+v", tc.reason, got.Issues)
		}
		if issue := got.Issues[i]; issue.Path != tc.path || !strings.Contains(issue.Remedy, tc.remedy) {
			t.Errorf("issue = %+v, want path %q and a remedy naming %q", issue, tc.path, tc.remedy)
		}
	}
	if len(got.Issues) != 3 || got.Complete {
		t.Fatalf("snapshot = %+v, want exactly the three gaps", got)
	}
}
