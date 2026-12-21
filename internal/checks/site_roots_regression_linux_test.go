//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

func TestSiteRootsCancelledRunAfterDiscovery(t *testing.T) {
	d := newSiteDiscovery(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run := WithSiteRoots(ctx, nil)
	if !siteRootsFrom(run, nil).Complete {
		t.Fatal("inactive services should give a complete empty snapshot")
	}
	cancel()
	d.expect(t, siteRootsFrom(run, nil), "gap -  :0 : discovery cancelled: context canceled", "complete=false")
}

func TestSiteRootsDiscoveryPanic(t *testing.T) {
	d := newSiteDiscovery(t)
	siteRootsPlatform = func() platform.Info { panic("internal failure") }
	for _, ctx := range []context.Context{WithSiteRoots(context.Background(), nil), context.Background()} {
		d.expect(t, siteRootsFrom(ctx, nil), "gap -  :0 : site discovery panicked", "complete=false")
	}
}

func TestSiteRootsDeepestUsesCurrentPaths(t *testing.T) {
	r := siteRootsResolver{ctx: context.Background(), roots: []SiteRoot{
		{Path: "/srv/a"}, {Path: "/srv/b"}, {Path: "/srv/c"},
	}}
	s := r.snapshot()
	c := s.clone()
	c.Roots[1].Path = "/srv/a/blog"
	c.Roots[2].Path = "/srv/d"
	for _, path := range []string{"/srv/a/blog", "/srv/d"} {
		if got, ok := c.Deepest(path + "/file"); !ok || got.Path != path {
			t.Errorf("changed copy returned %q, want %q", got.Path, path)
		}
	}
	if got, ok := s.Deepest("/srv/a/blog/file"); !ok || got.Path != "/srv/a" {
		t.Fatalf("original returned %q", got.Path)
	}
	if got := s.Nested("/"); !slices.Equal(got, []string{"/srv/a", "/srv/b", "/srv/c"}) {
		t.Errorf("Nested(/) = %q", got)
	}
}

func TestSiteRootsConfiguredCancellation(t *testing.T) {
	d := newSiteDiscovery(t)
	d.dir(t, "srv/a")
	d.dir(t, "srv/b")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	siteOwner = func(uint32) (string, bool, error) {
		cancel()
		return "", false, nil
	}
	d.expect(t, ResolveSiteRoots(ctx, &config.Config{AccountRoots: []string{d.p("srv/*")}}),
		"root @/srv/a uid="+strconv.Itoa(os.Geteuid())+" account=",
		"  - account_roots :0 @/srv/a links= cond=false SGF-",
		"gap -  :0 : discovery cancelled: context canceled", "complete=false")
}

func TestSiteRootsInvalidPatternIsolated(t *testing.T) {
	d := newSiteDiscovery(t)
	d.modelConfiguredPaths(t, nil)
	good := d.dir(t, "srv/site")
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{"relative/path", good}})
	if got.Complete || len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap || got.Issues[0].Path != "relative/path" ||
		len(got.Roots) != 1 || got.Roots[0].Path != good || got.Roots[0].Uses() != SiteUseScan|SiteUseGrant|SiteUseFileAction {
		t.Fatalf("invalid pattern affected the valid root: %+v", got)
	}
}

func TestSiteRootsConfiguredReplacementDuringLookup(t *testing.T) {
	for _, alias := range []bool{false, true} {
		t.Run(strconv.FormatBool(alias), func(t *testing.T) {
			d := newSiteDiscovery(t)
			site := d.dir(t, "srv/site")
			other := d.dir(t, "srv/other")
			match := site
			if alias {
				match = d.link(t, site, "srv/current")
			}
			siteOwner = func(uint32) (string, bool, error) {
				if err := os.Rename(match, d.p("srv/old")); err != nil {
					t.Fatal(err)
				}
				d.link(t, other, "srv/"+filepath.Base(match))
				return "alice", true, nil
			}
			got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{match}})
			if got.Complete || len(got.Roots) != 0 || len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap || got.Issues[0].Path != match {
				t.Fatalf("changed configured mapping: %+v", got)
			}
		})
	}
}

func TestSiteRootsConfiguredAliasIntoJail(t *testing.T) {
	d := newSiteDiscovery(t)
	d.dir(t, "home/jail/site")
	withJailMountRoots(t, d.p("home/jail"))
	alias := d.link(t, d.p("home/jail"), "srv/jail")
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = siteGlobReadOS{OS: prev, read: func(name string) {
		t.Errorf("expanded jail alias through %q", name)
	}}
	d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{alias + "/*"}}),
		"warn - account_roots :0 @/srv/jail/*: account_roots pattern matches no directory", "complete=true")
}

func TestSiteRootsConfiguredReplacementByAnotherSite(t *testing.T) {
	d := newSiteDiscovery(t)
	a := d.dir(t, "var/www/a")
	b := d.dir(t, "var/www/b")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/a\nAlias /b @/var/www/b\n")
	d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	before := ResolveSiteRoots(context.Background(), nil)
	if len(before.Roots) != 2 || !before.Complete {
		t.Fatalf("initial roots %+v", before)
	}
	as := map[string]string{a: b}
	d.modelConfiguredPaths(t, as)
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{a}})
	if got.Complete || !reflect.DeepEqual(got.Roots, before.Roots) || len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap || got.Issues[0].Path != a {
		t.Fatalf("merged a changed path into another root: %+v", got)
	}
}

func TestSiteRootsConfiguredOwnerChanged(t *testing.T) {
	d := newSiteDiscovery(t)
	p := d.dir(t, "var/www/shop")
	uid := uidAlice
	if os.Geteuid() == uid {
		uid = uidBob
	}
	d.own(uint32(uid), "var/www/shop")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/var/www/shop\n")
	d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	// The configured lookup observes the real UID, unlike the earlier web walk.
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{p}})
	if got.Complete || len(got.Roots) != 1 || len(got.Roots[0].Sources) != 1 || len(got.Issues) != 1 ||
		got.Issues[0].Severity != SiteIssueGap || got.Issues[0].Path != p {
		t.Fatalf("merged a configured root after its owner changed: %+v", got)
	}
}

func TestSiteRootsCancelledDuringGlob(t *testing.T) {
	d := newSiteDiscovery(t)
	for _, sub := range []string{"a", "b", "c"} {
		d.dir(t, "srv/"+sub+"/site")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	var dirs []string
	osFS = siteGlobReadOS{OS: prev, read: func(name string) {
		dirs = append(dirs, name)
		if name == d.p("srv/a") {
			cancel()
		}
	}}
	got := ResolveSiteRoots(ctx, &config.Config{AccountRoots: []string{d.p("srv/*/*")}})
	if got.Complete || len(got.Roots) != 0 || !slices.Equal(dirs, []string{d.p("srv"), d.p("srv/a")}) {
		t.Fatalf("cancelled glob read %q, snapshot %+v", dirs, got)
	}
}

type siteGlobReadOS struct {
	OS
	read func(string)
}

func (fs siteGlobReadOS) ReadDir(path string) ([]os.DirEntry, error) {
	fs.read(path)
	return fs.OS.ReadDir(path)
}

func TestSiteRootsConfiguredOwnerChangesDuringLookup(t *testing.T) {
	d := newSiteDiscovery(t)
	p := d.dir(t, "srv/site")
	d.own(uidAlice, "srv/site")
	d.modelConfiguredPaths(t, nil)
	siteOwner = func(uid uint32) (string, bool, error) {
		if uid != uidAlice {
			t.Fatalf("lookup for UID %d, want the pinned owner", uid)
		}
		d.own(uidBob, "srv/site")
		return "alice", true, nil
	}
	d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{p}}),
		"gap - account_roots :0 @/srv/site: site directory changed during discovery", "complete=false")
}

func TestSiteRootsConfiguredAliasAndConditionalSource(t *testing.T) {
	d := newSiteDiscovery(t)
	p := d.dir(t, "srv/site")
	alias := d.link(t, p, "srv/current")
	d.own(uidAlice, "srv/site")
	d.modelConfiguredPaths(t, nil)
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/srv/main\n<IfModule mod_ssl.c>\nDocumentRoot @/srv/site\n</IfModule>\n")
	d.dir(t, "srv/main")
	d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{alias}})
	d.expect(t, got, "root @/srv/main uid=0 account=",
		"  apache DocumentRoot "+siteApacheMain+":1 @/srv/main links= cond=false SGF-",
		"root @/srv/site uid=1001 account=alice",
		"  apache DocumentRoot "+siteApacheMain+":3 @/srv/site links= cond=true S---",
		"  - account_roots :0 @/srv/current links= cond=false S---",
		"complete=true")
	if got.Roots[1].Uses() != SiteUseScan {
		t.Fatal("two scan-only sources authorized a response")
	}
}

func TestSiteRootsConfiguredOwnerChangedBeforePin(t *testing.T) {
	d := newSiteDiscovery(t)
	p := d.dir(t, "srv/site")
	d.own(uint32(os.Geteuid())+1, "srv/site")
	d.modelConfiguredOpens(t, nil)
	d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{p}}),
		"gap - account_roots :0 @/srv/site: site directory changed during discovery", "complete=false")
}

type rotatingSiteGlobOS struct {
	OS
	afterRead func(string)
}

func (fs rotatingSiteGlobOS) ReadDir(path string) ([]os.DirEntry, error) {
	entries, err := fs.OS.ReadDir(path)
	fs.afterRead(path)
	return entries, err
}

func TestSiteRootsConfiguredGlobChangesDuringEnumeration(t *testing.T) {
	for _, change := range []string{"parent", "match", "intermediate"} {
		t.Run(change, func(t *testing.T) {
			d := newSiteDiscovery(t)
			stable := d.dir(t, "srv/stable/site")
			parent := d.dir(t, "srv/changing")
			if change == "match" {
				d.dir(t, "srv/changing/site")
			}
			prev := osFS
			t.Cleanup(func() { osFS = prev })
			osFS = rotatingSiteGlobOS{OS: prev, afterRead: func(path string) {
				if change == "intermediate" && path == d.p("srv") {
					if err := os.Rename(parent, d.p("old")); err != nil {
						t.Fatal(err)
					}
					return
				}
				if path != parent {
					return
				}
				if change == "parent" {
					if err := os.Rename(parent, d.p("old")); err != nil {
						t.Fatal(err)
					}
					d.dir(t, "srv/changing/new")
				} else if err := os.Rename(d.p("srv/changing/site"), d.p("old")); err != nil {
					t.Fatal(err)
				}
			}}
			got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/*/*")}})
			if got.Complete || len(got.Roots) != 1 || got.Roots[0].Path != stable ||
				len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap {
				t.Fatalf("changed glob lost coverage without a gap: %+v", got)
			}
		})
	}
}

func TestSiteRootsConfiguredDanglingLinksAreAbsent(t *testing.T) {
	d := newSiteDiscovery(t)
	link := d.link(t, "missing", "srv/current")
	d.expect(t, ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{link, link + "/*"}}),
		"warn - account_roots :0 @/srv/current: account_roots pattern matches no directory",
		"warn - account_roots :0 @/srv/current/*: account_roots pattern matches no directory",
		"complete=true")
}

func TestSiteRootsConfiguredPathBecameLink(t *testing.T) {
	d := newSiteDiscovery(t)
	d.modelConfiguredPaths(t, nil)
	site := d.dir(t, "srv/site")
	other := d.dir(t, "data/other")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/srv/site\n")
	d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = rotatingSiteGlobOS{OS: prev, afterRead: func(path string) {
		if path == d.p("srv") {
			if err := os.Rename(site, d.p("old")); err != nil {
				t.Fatal(err)
			}
			d.link(t, other, "srv/site")
		}
	}}
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/*")}})
	if got.Complete || len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap || got.Issues[0].Path != site {
		t.Fatalf("missed replacement of a discovered path by an alias: %+v", got)
	}
}

func TestSiteRootsConfiguredGlobRechecksEarlierParents(t *testing.T) {
	d := newSiteDiscovery(t)
	parent := d.dir(t, "srv/a")
	stable := d.dir(t, "srv/b/site")
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = rotatingSiteGlobOS{OS: prev, afterRead: func(path string) {
		if path == d.p("srv/b") {
			if err := os.Rename(parent, d.p("old")); err != nil {
				t.Fatal(err)
			}
			d.dir(t, "srv/a/site")
		}
	}}
	pattern := d.p("srv/*/site")
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{pattern}})
	if got.Complete || len(got.Roots) != 1 || got.Roots[0].Path != stable ||
		len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap || got.Issues[0].Path != pattern {
		t.Fatalf("replaced glob parent went unnoticed: %+v", got)
	}
}

func TestSiteRootsConfiguredGlobDropsMatchesFromReplacedParent(t *testing.T) {
	d := newSiteDiscovery(t)
	parent := d.dir(t, "srv/a")
	d.dir(t, "srv/a/site")
	stable := d.dir(t, "srv/b/site")
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = rotatingSiteGlobOS{OS: prev, afterRead: func(path string) {
		if path == parent {
			if err := os.Rename(parent, d.p("old")); err != nil {
				t.Fatal(err)
			}
			d.dir(t, "srv/a/site")
		}
	}}
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{d.p("srv/*/site")}})
	if got.Complete || len(got.Roots) != 1 || got.Roots[0].Path != stable ||
		len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap {
		t.Fatalf("used a listing from a different directory: %+v", got)
	}
}

type disappearingSiteOS struct {
	OS
	path string
}

func (fs disappearingSiteOS) Lstat(path string) (os.FileInfo, error) {
	if path == fs.path {
		return nil, os.ErrNotExist
	}
	return fs.OS.Lstat(path)
}

func TestSiteRootsConfiguredLiteralDisappeared(t *testing.T) {
	d := newSiteDiscovery(t)
	site := d.dir(t, "srv/site")
	d.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/srv/site\n")
	d.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = disappearingSiteOS{OS: prev, path: site}
	got := ResolveSiteRoots(context.Background(), &config.Config{AccountRoots: []string{site}})
	if got.Complete || len(got.Roots) != 1 || len(got.Roots[0].Sources) != 1 ||
		len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap || got.Issues[0].Path != site {
		t.Fatalf("confirmed site disappeared before configured expansion: %+v", got)
	}
}
