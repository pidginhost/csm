//go:build linux

package checks

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

// siteRootFixture is a temporary tree behind the resolver's seams. Every
// entry below root is modelled as owned by uids[path], root by default, and
// every entry the walk looks up is recorded.
type siteRootFixture struct {
	root    string
	uids    map[string]uint32
	gids    map[string]uint32
	fail    map[string]error
	before  map[string]func()
	mu      sync.Mutex // concurrent discoveries share visited and before
	visited []string
}

// Owner model: 1001 alice and 1003 bob are regular accounts, 4242 fails
// the lookup, everything else (root, 998) has no eligible account.
const (
	uidAlice  = 1001
	uidBob    = 1003
	uidSystem = 998
	uidBroken = 4242
)

func newSiteRootFixture(t *testing.T) *siteRootFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &siteRootFixture{root: root, uids: map[string]uint32{}, fail: map[string]error{}, before: map[string]func(){}}
	f.gids = make(map[string]uint32)
	withJailMountRoots(t)
	prevEntry, prevReopen, prevOwner := siteRootEntry, siteRootReopen, siteOwner
	t.Cleanup(func() { siteRootEntry, siteRootReopen, siteOwner = prevEntry, prevReopen, prevOwner })
	siteRootEntry = f.entry
	siteRootReopen = func(path string) (os.FileInfo, error) {
		info, err := prevReopen(path)
		return f.modelOwner(path, info), err
	}
	siteOwner = func(uid uint32) (string, bool, error) {
		switch uid {
		case uidAlice:
			return "alice", true, nil
		case uidBob:
			return "bob", true, nil
		case uidBroken:
			return "", false, errors.New("read local accounts: permission denied")
		}
		return "", false, nil
	}
	return f
}

type modelledSiteInfo struct {
	os.FileInfo
	st   *syscall.Stat_t
	mode os.FileMode
}

func (m modelledSiteInfo) Sys() any { return m.st }

func (m modelledSiteInfo) Mode() os.FileMode { return m.mode }

func (f *siteRootFixture) entry(parent *safepath.Dir, path, name string, judge func(string, os.FileInfo) error) (*safepath.Dir, *os.File, string, os.FileInfo, error) {
	f.mu.Lock()
	f.visited = append(f.visited, path)
	f.mu.Unlock()
	if err := f.fail[path]; err != nil {
		return nil, nil, "", nil, err
	}
	hooked := func(p string, info os.FileInfo) error {
		f.mu.Lock()
		fn := f.before[p]
		delete(f.before, p)
		f.mu.Unlock()
		if fn != nil {
			fn()
		}
		return judge(p, info)
	}
	dir, file, target, info, err := openPinnedEntry(parent, path, name, hooked)
	return dir, file, target, f.modelOwner(path, info), err
}

func (f *siteRootFixture) modelOwner(path string, info os.FileInfo) os.FileInfo {
	if info == nil {
		return nil
	}
	st := *info.Sys().(*syscall.Stat_t)
	st.Uid = f.uids[path]
	st.Gid = f.gids[path]
	mode := info.Mode()
	// The host under test starts at the root of the fixture. A CI checkout can
	// lie below a directory that everybody may write to.
	if mode&os.ModeSticky == 0 && strings.HasPrefix(f.root, path+"/") {
		mode &^= 0o022
		st.Mode &^= 0o022
	}
	return modelledSiteInfo{info, &st, mode}
}

func (f *siteRootFixture) p(rel string) string { return filepath.Join(f.root, rel) }

func (f *siteRootFixture) dir(t *testing.T, rel string) string {
	t.Helper()
	if err := os.MkdirAll(f.p(rel), 0o755); err != nil {
		t.Fatal(err)
	}
	return f.p(rel)
}

func (f *siteRootFixture) file(t *testing.T, rel string) string {
	t.Helper()
	f.dir(t, filepath.Dir(rel))
	if err := os.WriteFile(f.p(rel), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f.p(rel)
}

func (f *siteRootFixture) link(t *testing.T, target, rel string) string {
	t.Helper()
	mustSymlink(t, target, f.p(rel))
	return f.p(rel)
}

func (f *siteRootFixture) own(uid uint32, rels ...string) {
	for _, rel := range rels {
		f.uids[f.p(rel)] = uid
	}
}

func (f *siteRootFixture) rels(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = strings.TrimPrefix(p, f.root+"/")
	}
	return out
}

func siteCandidate(kind, path string) siteRootCandidate {
	fam := platform.WSApache
	if kind == "root" || kind == "alias" {
		fam = platform.WSNginx
	}
	return siteRootCandidate{Path: path, Source: SiteSource{Family: fam, Kind: kind, File: "/etc/httpd/conf.d/site.example.test.conf", Line: 7, Path: path, Uses: siteSourceUses(false)}}
}

// siteIssueRow is severity|path|reason|links with fixture paths relative.
func (f *siteRootFixture) issueRows(issues []SiteIssue) []string {
	var rows []string
	for _, i := range issues {
		sev := "gap"
		if i.Severity == SiteIssueWarn {
			sev = "warn"
		}
		if i.Remedy == "" {
			sev += "-no-remedy"
		}
		rows = append(rows, sev+"|"+strings.TrimPrefix(i.Path, f.root+"/")+"|"+i.Reason+"|"+strings.Join(f.rels(i.Source.Links), ","))
	}
	return rows
}

func TestResolveSiteRootPathRejectsMalformedAndRefused(t *testing.T) {
	f := newSiteRootFixture(t)
	for _, tc := range []struct{ path, issuePath, reason string }{
		{"", "", "empty path"},
		{"srv/site", "srv/site", "relative path"},
		{"/srv/site\x1b[2J", `/srv/site\x1b[2J`, "control characters in path"},
		{"/srv/a\x00b", `/srv/a\x00b`, "control characters in path"},
		{"/", "/", "refused site root"},
		{"//srv//", "/srv", "refused site root"},
		{"/etc/nginx/html", "/etc/nginx/html", "refused site root"},
		{"/usr/share/", "/usr/share", "refused site root"},
		{"/srv/a/../b", "/srv/a/../b", "refused site root"},
		{"/proc/self/root/srv/site", "/proc/self/root/srv/site", "refused site root"},
	} {
		root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", tc.path))
		want := []string{"gap|" + tc.issuePath + "|" + tc.reason + "|"}
		if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), want) {
			t.Errorf("%q: ok=%t root=%q issues %q, want %q", tc.path, ok, root.Path, f.issueRows(issues), want)
		}
	}
	if len(f.visited) != 0 {
		t.Fatalf("refused paths were looked up: %q", f.visited)
	}

	// Repeated separators, trailing slashes and "." are normalized.
	f.dir(t, "site")
	for _, p := range []string{"/" + f.root + "//site///", f.root + "/./site/."} {
		root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", p))
		if !ok || root.Path != f.p("site") || len(issues) != 0 {
			t.Fatalf("normalized %q: ok=%t root=%q issues %q", p, ok, root.Path, f.issueRows(issues))
		}
	}
}

// Root-owned links resolve in filesystem order, relative ones at their
// pinned parent and absolute ones from /.
func TestResolveSiteRootPathFollowsLinks(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "app/releases/2/public")
	f.link(t, "releases/2", "app/current")
	f.link(t, "./releases/./2/", "app/dotted")
	f.dir(t, "data/site")
	f.link(t, f.p("data/site"), "web")
	f.dir(t, "real/c")
	f.link(t, "real", "b")
	f.link(t, "b/c", "a")
	f.dir(t, "far/a/b")
	f.dir(t, "top")
	f.link(t, "../far/a/b", "top/lnk")
	// Lexically lnk/.. is top. Resolved in order it is far/a.
	f.link(t, "lnk/..", "top/l")
	f.dir(t, "hops/site")
	f.link(t, "site", "hops/h40")
	for i := 39; i >= 1; i-- {
		f.link(t, "h"+strconv.Itoa(i+1), "hops/h"+strconv.Itoa(i))
	}
	var forty []string
	for i := 1; i <= 40; i++ {
		forty = append(forty, "hops/h"+strconv.Itoa(i))
	}
	for _, tc := range []struct {
		name, cand, want string
		links            []string
	}{
		{"current with suffix", "app/current/public", "app/releases/2/public", []string{"app/current"}},
		{"dot components", "app/dotted/public", "app/releases/2/public", []string{"app/dotted"}},
		{"absolute", "web", "data/site", []string{"web"}},
		{"nested", "a", "real/c", []string{"a", "b"}},
		{"link then dotdot", "top/l", "far/a", []string{"top/l", "top/lnk"}},
		{"exactly 40 hops", "hops/h1", "hops/site", forty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := siteCandidate("DocumentRoot", f.p(tc.cand))
			root, issues, ok := resolveSiteRootPath(c)
			if !ok || len(issues) != 0 {
				t.Fatalf("ok=%t issues %q", ok, f.issueRows(issues))
			}
			if root.Path != f.p(tc.want) || len(root.Sources) != 1 || !slices.Equal(f.rels(root.Sources[0].Links), tc.links) {
				t.Fatalf("root %q sources %+v, want %q links %q", root.Path, root.Sources, tc.want, tc.links)
			}
			// A root-owned site has no account to respond against.
			src, want := root.Sources[0], c.Source
			src.Links, want.Uses = nil, want.Uses&^SiteUseAccountResponse
			if !reflect.DeepEqual(src, want) {
				t.Fatalf("source %+v, want %+v", src, want)
			}
		})
	}
}

// A link not owned by root needs a regular owner who also owns the
// directory it resolves to and the final site directory.
func TestResolveSiteRootPathLinkOwners(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "alice/www/public")
	f.dir(t, "alice/www/bobpart")
	f.dir(t, "bob/www")
	f.own(uidAlice, "alice/www", "alice/www/public")
	f.own(uidBob, "alice/www/bobpart", "bob/www")
	f.dir(t, "links")
	for name, uid := range map[string]uint32{"alice": uidAlice, "system": uidSystem, "broken": uidBroken} {
		f.link(t, "../alice/www", "links/"+name)
		f.own(uid, "links/"+name)
	}
	f.link(t, "../bob/www", "links/alice-bob")
	f.own(uidAlice, "links/alice-bob")
	f.link(t, "../bob/www", "links/root-bob")
	// A root-owned link back out of bob's tree: the final directory is
	// alice's, but the alice link still targets bob's directory.
	f.link(t, "../../alice/www", "bob/www/up")
	f.link(t, "alice", "links/root-alice")
	for _, tc := range []struct {
		name, cand, want, account string
		links, issues             []string
	}{
		{"same owner", "links/alice", "alice/www", "alice", []string{"links/alice"}, nil},
		{"nested suffix", "links/alice/public", "alice/www/public", "alice", []string{"links/alice"}, nil},
		{"root link to a user link", "links/root-alice", "alice/www", "alice", []string{"links/root-alice", "links/alice"}, nil},
		{"root link to another tenant", "links/root-bob", "bob/www", "bob", []string{"links/root-bob"}, nil},
		{"mixed tenants", "links/alice/bobpart", "", "", nil, []string{"gap|links/alice|site directory has a different owner|links/alice"}},
		{"foreign target", "links/alice-bob", "", "", nil, []string{"gap|links/alice-bob|link target has a different owner|links/alice-bob"}},
		{"foreign target, own final", "links/alice-bob/up", "", "", nil, []string{"gap|links/alice-bob|link target has a different owner|links/alice-bob,bob/www/up"}},
		{"system owner", "links/system", "", "", nil, []string{"gap|links/system|link owner is not a regular account|links/system"}},
		{"failed lookup", "links/broken", "", "", nil, []string{"gap|links/broken|link owner lookup failed: read local accounts: permission denied|links/broken"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p(tc.cand)))
			if !slices.Equal(f.issueRows(issues), tc.issues) {
				t.Fatalf("issues %q, want %q", f.issueRows(issues), tc.issues)
			}
			if tc.want == "" {
				if ok || root.Path != "" {
					t.Fatalf("ok=%t root %+v, want none", ok, root)
				}
				return
			}
			if !ok || root.Path != f.p(tc.want) || root.Account != tc.account || !slices.Equal(f.rels(root.Sources[0].Links), tc.links) {
				t.Fatalf("ok=%t root %+v, want %q account %q links %q", ok, root, tc.want, tc.account, tc.links)
			}
		})
	}
}

// A tenant can rename even a root-owned link under its directory, so such
// a link carries the tenant's authority. A same-owner link may still leave
// the tenant directory.
func TestResolveSiteRootPathTenantTree(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "alice/releases/live")
	f.dir(t, "alice/nested")
	f.dir(t, "alice/foreign/live")
	f.dir(t, "alice-other/live")
	f.dir(t, "bob/drop")
	f.dir(t, "system/site")
	f.own(uidAlice, "alice", "alice/releases", "alice/releases/live", "alice/nested", "alice/foreign/live", "alice-other/live", "bob/drop")
	f.own(uidBob, "bob", "alice/foreign")
	f.link(t, "../system/site", "alice/moved")
	f.link(t, "../bob", "alice/other")
	f.link(t, "../alice-other/live", "alice/sibling")
	f.link(t, f.p("bob/drop"), "alice/drop")
	f.link(t, "foreign/live", "alice/mixed")
	f.link(t, "../releases/live", "alice/nested/current")
	f.link(t, f.p("alice/releases/live"), "alice/absolute")
	f.own(uidAlice, "alice/sibling", "alice/drop", "alice/mixed", "alice/nested/current", "alice/absolute")
	for _, path := range []string{"alice/moved", "alice/moved/absent", "alice/other", "alice/drop", "alice/mixed", "alice/foreign", "bob/drop"} {
		root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p(path)))
		if ok || root.Path != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap {
			t.Errorf("%s: got %+v, issues %q, want a gap and no root", path, root, f.issueRows(issues))
		}
	}
	// The root-owned link moved into alice's tree is judged as alice's.
	root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p("alice/moved")))
	if want := []string{"gap|alice/moved|link target has a different owner|alice/moved"}; ok || !slices.Equal(f.issueRows(issues), want) {
		t.Errorf("moved root link: got %+v, issues %q, want %q", root, f.issueRows(issues), want)
	}
	if slices.Contains(f.visited, f.p("alice/foreign/live")) {
		t.Errorf("walk continued past a foreign directory: %q", f.rels(f.visited))
	}
	for path, want := range map[string]string{
		"alice/nested/current": "alice/releases/live",
		"alice/absolute":       "alice/releases/live",
		"alice/sibling":        "alice-other/live",
	} {
		root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p(path)))
		if !ok || root.Path != f.p(want) || root.Account != "alice" || len(issues) != 0 {
			t.Errorf("%s: got %+v, issues %q, want alice's %s", path, root, f.issueRows(issues), want)
		}
	}
}

// Same-owner links out of the home tree are the operator-approved layout.
// Past such a link the final directory must still be the tenant's.
func TestResolveSiteRootPathSameOwnerLinkOutOfTree(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "home/alice")
	f.dir(t, "var/www/alice/blog")
	f.dir(t, "var/www/html")
	f.link(t, f.p("var/www/alice"), "home/alice/public_html")
	f.link(t, "../../html", "var/www/alice/blog/system")
	f.own(uidAlice, "home/alice", "home/alice/public_html", "var/www/alice", "var/www/alice/blog")
	root, issues, ok := resolveSiteRootPath(siteCandidate("UserDir", f.p("home/alice/public_html")))
	if !ok || root.Path != f.p("var/www/alice") || root.Account != "alice" || len(issues) != 0 {
		t.Fatalf("public_html -> /var/www/alice: got %+v, issues %q", root, f.issueRows(issues))
	}
	root, issues, ok = resolveSiteRootPath(siteCandidate("DocumentRoot", f.p("home/alice/public_html/blog/system")))
	if want := []string{"gap|home/alice/public_html|site directory has a different owner|home/alice/public_html,var/www/alice/blog/system"}; ok || !slices.Equal(f.issueRows(issues), want) {
		t.Fatalf("root link in alice's directory: got %+v, issues %q, want %q", root, f.issueRows(issues), want)
	}
}

func TestResolveSiteRootPathSecondTenantTree(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "home/alice")
	f.dir(t, "deploy/alice/container")
	f.dir(t, "shared/site")
	f.link(t, "../../deploy/alice", "home/alice/current")
	f.link(t, "../../shared", "deploy/alice/moved")
	f.link(t, "../../../shared", "deploy/alice/container/moved")
	f.link(t, "shared", "trusted")
	f.link(t, "../../trusted/site", "deploy/alice/release")
	f.own(uidAlice, "home/alice", "home/alice/current", "deploy/alice", "shared/site", "deploy/alice/release")
	for _, link := range []string{"moved", "container/moved"} {
		c := siteCandidate("root", f.p("home/alice/current/"+link+"/site"))
		root, issues, ok := resolveSiteRootPath(c)
		want := []string{"gap|deploy/alice/" + link + "|link target has a different owner|home/alice/current,deploy/alice/" + link}
		if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), want) {
			t.Errorf("%s: got %+v, issues %q, want %q", link, root, f.issueRows(issues), want)
		}
	}
	// The root-owned link above both tenant trees keeps its authority.
	root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p("home/alice/current/release")))
	if !ok || root.Path != f.p("shared/site") || root.Account != "alice" || len(issues) != 0 {
		t.Fatalf("trusted mapping: got %+v, issues %q", root, f.issueRows(issues))
	}
}

// Group write is the default for user private groups and shared web
// groups. Only other-write lets an unrelated account swap an entry.
func TestResolveSiteRootPathGroupWritableTrees(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "var/www/example.test/public")
	f.dir(t, "var/www/html")
	f.own(uidAlice, "var/www/example.test", "var/www/example.test/public")
	for _, mode := range []os.FileMode{0o775, 0o775 | os.ModeSetgid} {
		for _, rel := range []string{"var/www", "var/www/example.test", "var/www/example.test/public", "var/www/html"} {
			if err := os.Chmod(f.p(rel), mode); err != nil {
				t.Fatal(err)
			}
		}
		for cand, account := range map[string]string{"var/www/example.test/public": "alice", "var/www/html": ""} {
			root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p(cand)))
			if !ok || root.Path != f.p(cand) || root.Account != account || len(issues) != 0 {
				t.Errorf("mode %v %s: got %+v, issues %q, want account %q", mode, cand, root, f.issueRows(issues), account)
			}
		}
	}
}

// Any member of a non-root group that can write a root-owned directory can
// rename a root-owned link into it, so such a link carries no authority
// there. Plain directories in the same folder stay accepted.
func TestResolveSiteRootPathRootLinkInGroupWritableDir(t *testing.T) {
	f := newSiteRootFixture(t)
	www := f.dir(t, "var/www")
	f.dir(t, "var/www/plain")
	f.dir(t, "usr/share/nginx/html")
	f.dir(t, "alice/www")
	f.own(uidAlice, "alice", "alice/www")
	f.link(t, f.p("usr/share/nginx/html"), "var/www/html")
	f.link(t, "../../alice/www", "var/www/tenant")
	f.gids[www] = 1001
	for _, tc := range []struct {
		mode    os.FileMode
		cand    string
		want    string
		account string
	}{
		{0o775, "var/www/html", "", ""},
		{0o775, "var/www/tenant", "", ""},
		{0o775 | os.ModeSetgid, "var/www/html", "", ""},
		{0o775, "var/www/plain", "var/www/plain", ""},
		{0o775 | os.ModeSticky, "var/www/html", "usr/share/nginx/html", ""},
		{0o755, "var/www/html", "usr/share/nginx/html", ""},
		{0o755, "var/www/tenant", "alice/www", "alice"},
	} {
		if err := os.Chmod(www, tc.mode); err != nil {
			t.Fatal(err)
		}
		root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p(tc.cand)))
		if tc.want == "" {
			want := []string{"gap|" + tc.cand + "|entry can be replaced in a shared directory|" + tc.cand}
			if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), want) {
				t.Errorf("mode %v %s: got %+v, issues %q, want %q", tc.mode, tc.cand, root, f.issueRows(issues), want)
			}
			continue
		}
		if !ok || root.Path != f.p(tc.want) || root.Account != tc.account || len(issues) != 0 {
			t.Errorf("mode %v %s: got %+v, issues %q, want %s", tc.mode, tc.cand, root, f.issueRows(issues), tc.want)
		}
	}
	f.gids[www] = 0
	if err := os.Chmod(www, 0o775); err != nil {
		t.Fatal(err)
	}
	root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p("var/www/html")))
	if !ok || root.Path != f.p("usr/share/nginx/html") || root.Account != "" || len(issues) != 0 {
		t.Fatalf("root group: got %+v, issues %q", root, f.issueRows(issues))
	}
}

// Each remedy names a change that works in every case it is shown for. The
// sticky bit does not help a link another user owns, so only the group
// case offers it.
func TestResolveSiteRootPathSharedDirectoryRemedies(t *testing.T) {
	const others, group = "write access for other users", "group write access"
	for _, tc := range []struct {
		name         string
		mode, fixed  os.FileMode
		cand, remedy string
	}{
		{"directory", 0o777, 0o775, "var/www/plain", others},
		{"root link", 0o777, 0o755, "var/www/html", others},
		{"foreign link in a sticky directory", 0o777 | os.ModeSticky, 0o755, "var/www/tenant", others},
		{"root link and group", 0o775, 0o755, "var/www/html", group},
		{"root link and group, sticky", 0o775, 0o775 | os.ModeSticky, "var/www/html", "sticky bit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSiteRootFixture(t)
			www := f.dir(t, "var/www")
			f.dir(t, "var/www/plain")
			f.dir(t, "usr/share/nginx/html")
			f.dir(t, "alice/www")
			f.own(uidAlice, "alice", "alice/www", "var/www/tenant")
			f.link(t, f.p("usr/share/nginx/html"), "var/www/html")
			f.link(t, "../../alice/www", "var/www/tenant")
			f.gids[www] = 1001
			if err := os.Chmod(www, tc.mode); err != nil {
				t.Fatal(err)
			}
			_, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p(tc.cand)))
			if ok || len(issues) != 1 || issues[0].Reason != "entry can be replaced in a shared directory" {
				t.Fatalf("issues %q, want the shared directory gap", f.issueRows(issues))
			}
			if r := issues[0].Remedy; !strings.Contains(r, tc.remedy) || strings.Contains(r, others) && strings.Contains(r, "sticky") {
				t.Errorf("remedy = %q, want %q", r, tc.remedy)
			}
			if err := os.Chmod(www, tc.fixed); err != nil {
				t.Fatal(err)
			}
			if _, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p(tc.cand))); !ok {
				t.Errorf("still refused after the change: %q", f.issueRows(issues))
			}
		})
	}
}

func TestResolveSiteRootPathUserDirHomeSwap(t *testing.T) {
	f := newSiteRootFixture(t)
	userDirHomes("alice")(t, f.root)
	home := f.p("home/alice")
	f.own(uint32(os.Getuid()), "home/alice", "home/alice/public_html")
	accounts, err := siteAccounts()
	if err != nil {
		t.Fatal(err)
	}
	candidates, extractionIssues := apacheSiteRoots(apacheAssembly{Lines: []apacheConfigLine{
		{Line: 1, Text: "DocumentRoot /var/www/html"},
		{Line: 2, Text: "UserDir public_html"},
	}}, nil)
	if len(extractionIssues) != 0 || len(candidates) != 2 || candidates[1].Path != filepath.Join(home, "public_html") {
		t.Fatalf("candidates %+v, extractionIssues %+v", candidates, extractionIssues)
	}
	if root, issues, ok := resolveSiteRootPath(candidates[1]); !ok || root.Path != candidates[1].Path || root.Account != "alice" || len(issues) != 0 {
		t.Fatalf("unchanged home: got %+v, issues %q", root, f.issueRows(issues))
	}
	accounts[0].Name = "bob"
	if root, issues, ok := resolveSiteRootPath(candidates[1]); ok || root.Account != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap {
		t.Errorf("reassigned UID: got %+v, issues %q, want a gap and no attribution", root, f.issueRows(issues))
	}
	accounts[0].Name = "alice"
	if err := os.Rename(home, f.p("home/old")); err != nil {
		t.Fatal(err)
	}
	f.dir(t, "home/alice/public_html")
	f.own(uidBob, "home/alice", "home/alice/public_html")
	root, issues, ok := resolveSiteRootPath(candidates[1])
	if ok || root.Path != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap || issues[0].Path != home {
		t.Fatalf("changed home: got %+v, issues %q, want a gap and no root", root, f.issueRows(issues))
	}
}

func TestResolveSiteRootPathUserDirRegistration(t *testing.T) {
	f := newSiteRootFixture(t)
	userDirHomes("alice")(t, f.root)
	f.own(uint32(os.Getuid()), "home/alice", "home/alice/public_html")
	candidates, problems := apacheSiteRoots(apacheAssembly{Lines: []apacheConfigLine{
		{Line: 1, Text: "DocumentRoot /var/www/html"},
		{Line: 2, Text: "UserDir public_html"},
	}}, nil)
	if len(problems) != 0 || len(candidates) != 2 || candidates[1].home == nil {
		t.Fatalf("candidates %+v, issues %+v", candidates, problems)
	}
	accounts, err := siteAccounts()
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"moved home", "removed account", "lookup failure"} {
		switch change {
		case "moved home":
			accounts[0].Home = f.p("home/elsewhere")
		case "removed account":
			siteAccounts = func() ([]platform.SiteAccount, error) { return nil, nil }
		case "lookup failure":
			siteAccounts = func() ([]platform.SiteAccount, error) { return nil, syscall.EACCES }
		}
		root, issues, ok := resolveSiteRootPath(candidates[1])
		if ok || root.Path != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap {
			t.Errorf("%s: got %+v, issues %q, want a gap and no stale mapping", change, root, f.issueRows(issues))
		}
	}
}

func TestResolveSiteRootPathSharedTenantDirectory(t *testing.T) {
	f := newSiteRootFixture(t)
	parent := f.dir(t, "alice/shared")
	f.dir(t, "alice/private")
	f.link(t, "../private", "alice/shared/current")
	f.own(uidAlice, "alice", "alice/shared", "alice/private", "alice/shared/current")
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p("alice/shared/current")))
	if ok || root.Path != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap || issues[0].Path != f.p("alice/shared/current") {
		t.Fatalf("replaceable link: got %+v, issues %q, want a gap", root, f.issueRows(issues))
	}
}

func TestResolveSiteRootPathApacheCleanedArgument(t *testing.T) {
	f := newSiteRootFixture(t)
	site := f.dir(t, "site")
	for _, name := range []string{"unused", "bad\x1b"} {
		arg := f.p(name) + "/../site"
		candidates, problems := apacheSiteRoots(apacheAssembly{Lines: []apacheConfigLine{
			{Line: 1, Text: "DocumentRoot " + arg},
			{Line: 2, Text: "Alias /site " + arg},
		}}, nil)
		if len(candidates) != 2 || len(problems) != 0 {
			t.Fatalf("candidates %+v, issues %q", candidates, f.issueRows(problems))
		}
		for _, c := range candidates {
			root, issues, ok := resolveSiteRootPath(c)
			if name == "unused" {
				if !ok || root.Path != site || len(issues) != 0 {
					t.Errorf("%s: got %+v, issues %q, want cleaned site", c.Source.Kind, root, f.issueRows(issues))
				}
			} else if ok || root.Path != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap || issues[0].Path != EscapeSiteText(arg) {
				t.Errorf("%s: got %+v, issues %q, want escaped control character gap", c.Source.Kind, root, f.issueRows(issues))
			}
		}
	}
}

func TestResolveSiteRootPathIneligibleLinkBeforeMissingSuffix(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "service")
	f.link(t, "service", "current")
	f.own(uidSystem, "service", "current")
	root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p("current/missing")))
	want := []string{"gap|current|link owner is not a regular account|current"}
	if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), want) {
		t.Fatalf("got %+v, issues %q, want %q", root, f.issueRows(issues), want)
	}
}

func TestResolveSiteRootPathMovableRootLink(t *testing.T) {
	f := newSiteRootFixture(t)
	parent := f.dir(t, "shared")
	f.dir(t, "other")
	f.link(t, "../other", "shared/current")
	for _, tc := range []struct {
		mode os.FileMode
		want bool
	}{{0o777, false}, {0o777 | os.ModeSticky, true}} {
		if err := os.Chmod(parent, tc.mode); err != nil {
			t.Fatal(err)
		}
		root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p("shared/current")))
		if ok != tc.want || ok && (root.Path != f.p("other") || len(issues) != 0) ||
			!ok && (root.Path != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap) {
			t.Errorf("mode %v: got %+v, issues %q, want ok=%t", tc.mode, root, f.issueRows(issues), tc.want)
		}
	}
}

func TestResolveSiteRootPathControlInLink(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "bad\n")
	f.dir(t, "site")
	f.link(t, "bad\n/../site", "current")
	root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p("current")))
	if ok || root.Path != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap || slices.Contains(f.visited, f.p("bad\n")) {
		t.Fatalf("got %+v, issues %q, want rejection before entering the control-bearing path", root, f.issueRows(issues))
	}
}

func TestResolveSiteRootPathLinkFailures(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "dang")
	f.link(t, "missing", "dang/l")
	f.link(t, "l", "dang/l2")
	f.dir(t, "loop")
	f.link(t, "b", "loop/a")
	f.link(t, "a", "loop/b")
	f.dir(t, "hops/site")
	f.link(t, "site", "hops/h40")
	for i := 39; i >= 0; i-- {
		f.link(t, "h"+strconv.Itoa(i+1), "hops/h"+strconv.Itoa(i))
	}
	f.dir(t, "ok")
	for _, tc := range []struct {
		kind, cand string
		issues     []string
	}{
		{"DocumentRoot", "dang/l", []string{"gap|dang/l|link target does not exist|dang/l"}},
		{"DocumentRoot", "dang/l2/www", []string{"gap|dang/l|link target does not exist|dang/l2,dang/l"}},
		{"root", "loop/a", []string{"gap|loop/a|link loop or more than 40 links|" + strings.TrimSuffix(strings.Repeat("loop/a,loop/b,", 21), ",loop/b,")}},
		{"DocumentRoot", "hops/h0", []string{"gap|hops/h40|link loop or more than 40 links|" + hopChain(0, 40)}},
		// A tenant's own folder link cannot make discovery incomplete.
		{"UserDir", "dang/l", nil},
		{"UserDir", "loop/a", nil},
	} {
		root, issues, ok := resolveSiteRootPath(siteCandidate(tc.kind, f.p(tc.cand)))
		if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), tc.issues) {
			t.Errorf("%s %s: ok=%t root %q issues %q, want %q", tc.kind, tc.cand, ok, root.Path, f.issueRows(issues), tc.issues)
		}
	}
	// Failed siblings leave a valid root alone.
	if root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p("ok"))); !ok || root.Path != f.p("ok") || len(issues) != 0 {
		t.Fatalf("sibling: ok=%t root %q issues %q", ok, root.Path, f.issueRows(issues))
	}
}

func hopChain(from, to int) string {
	var s []string
	for i := from; i <= to; i++ {
		s = append(s, "hops/h"+strconv.Itoa(i))
	}
	return strings.Join(s, ",")
}

func TestResolveSiteRootPathAbsenceAndFiles(t *testing.T) {
	f := newSiteRootFixture(t)
	f.file(t, "files/robots.txt")
	f.link(t, "robots.txt", "files/robots.link")
	if err := syscall.Mkfifo(f.p("files/fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	type tc struct {
		kind, cand string
		issues     []string
	}
	cases := []tc{
		{"DocumentRoot", "missing/www", []string{"warn|missing|directory does not exist|"}},
		{"root", "files/missing", []string{"warn|files/missing|directory does not exist|"}},
		{"UserDir", "files/public_html", nil},
		{"DocumentRoot", "files/robots.txt", []string{"gap|files/robots.txt|not a directory|"}},
		{"root", "files/robots.link", []string{"gap|files/robots.txt|not a directory|files/robots.link"}},
		{"Alias", "files/robots.txt/sub", []string{"gap|files/robots.txt|not a directory|"}},
		{"DocumentRoot", "files/fifo", []string{"gap|files/fifo|special file|"}},
	}
	// A file alias is an ordinary mapping: no root and never its parent.
	for _, kind := range []string{"Alias", "ScriptAlias", "AliasMatch", "ScriptAliasMatch", "alias"} {
		cases = append(cases, tc{kind, "files/robots.txt", nil}, tc{kind, "files/robots.link", nil})
	}
	for _, tc := range cases {
		root, issues, ok := resolveSiteRootPath(siteCandidate(tc.kind, f.p(tc.cand)))
		if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), tc.issues) {
			t.Errorf("%s %s: ok=%t root %q issues %q, want %q", tc.kind, tc.cand, ok, root.Path, f.issueRows(issues), tc.issues)
		}
	}
	if root, _, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p("files"))); !ok || root.Path != f.p("files") {
		t.Fatalf("sibling directory: ok=%t root %q", ok, root.Path)
	}
}

// Links into the forbidden trees are refused before the walk enters them,
// and jail mounts stay pruned.
func TestResolveSiteRootPathForbiddenTrees(t *testing.T) {
	f := newSiteRootFixture(t)
	jail := f.dir(t, "jail")
	f.dir(t, "jail/site")
	withJailMountRoots(t, jail)
	depth := strings.Count(f.root, "/") + 1
	f.link(t, "/etc", "fb/etc")
	f.link(t, "/proc/self/root", "fb/proc")
	f.link(t, strings.Repeat("../", depth)+"run/lock", "fb/run")
	f.link(t, "/usr/share", "fb/usr")
	f.link(t, "../jail/site", "fb/jail")
	for _, tc := range []struct {
		cand  string
		issue string
	}{
		{"fb/etc/nginx", "gap|/etc|forbidden system tree|fb/etc"},
		{"fb/proc/srv", "gap|/proc|forbidden system tree|fb/proc"},
		{"fb/run", "gap|/run|forbidden system tree|fb/run"},
		{"fb/usr", "gap|/usr/share|refused site root|fb/usr"},
		{"fb/jail", "gap|jail|inside a jailed-shell mount|fb/jail"},
		{"jail/site", "gap|jail|inside a jailed-shell mount|"},
	} {
		root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p(tc.cand)))
		if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), []string{tc.issue}) {
			t.Errorf("%s: ok=%t root %q issues %q, want %q", tc.cand, ok, root.Path, f.issueRows(issues), tc.issue)
		}
	}
	for _, p := range f.visited {
		if platform.InForbiddenSiteTree(p) || isPathWithinOrEqual(p, jail) {
			t.Errorf("walk entered %q", p)
		}
	}
	if !slices.Contains(f.visited, "/usr/share") {
		t.Fatalf("intermediate /usr/share was not walked: %q", f.visited)
	}
}

func TestResolveSiteRootPathPermissionDenied(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "deny/www")
	f.fail[f.p("deny")] = &os.PathError{Op: "fstatat", Path: f.p("deny"), Err: syscall.EACCES}
	for _, kind := range []string{"DocumentRoot", "UserDir"} {
		root, issues, ok := resolveSiteRootPath(siteCandidate(kind, f.p("deny/www")))
		want := []string{"gap|deny|permission denied|"}
		if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), want) {
			t.Errorf("%s: ok=%t root %q issues %q, want %q", kind, ok, root.Path, f.issueRows(issues), want)
		}
	}
}

// Identity changes during the walk and between the walk and the final
// reopen are gaps.
func TestResolveSiteRootPathSwaps(t *testing.T) {
	f := newSiteRootFixture(t)
	// os.Rename refuses to replace a directory; the kernel does not.
	rename := func(from, to string) func() {
		return func() {
			if err := syscall.Rename(f.p(from), f.p(to)); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.dir(t, "s1/site")
	f.dir(t, "s1/other")
	f.before[f.p("s1/site")] = rename("s1/other", "s1/site")
	f.dir(t, "s2/site")
	f.dir(t, "s2/other")
	f.link(t, "site", "s2/l")
	f.link(t, "other", "s2/l2")
	f.before[f.p("s2/l")] = rename("s2/l2", "s2/l")
	f.dir(t, "s3/site")
	f.dir(t, "s4/site")
	f.dir(t, "s5/a/site")
	f.dir(t, "s5/b/site")

	prevReopen := siteRootReopen
	siteRootReopen = func(path string) (os.FileInfo, error) {
		switch strings.TrimPrefix(path, f.root+"/") {
		case "s3/site":
			rename("s3/site", "s3/gone")()
		case "s4/site":
			rename("s4/site", "s4/old")()
			f.dir(t, "s4/site")
		case "s5/a/site":
			rename("s5/a", "s5/moved")()
			f.link(t, "b", "s5/a")
		}
		return prevReopen(path)
	}
	for _, tc := range []struct{ cand, issue string }{
		{"s1/site", "gap|s1/site|replaced during resolution|"},
		{"s2/l", "gap|s2/l|replaced during resolution|"},
		{"s3/site", "gap|s3/site|disappeared after validation|"},
		{"s4/site", "gap|s4/site|replaced after validation|"},
		{"s5/a/site", "gap|s5/a/site|replaced after validation|"},
	} {
		root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p(tc.cand)))
		if ok || root.Path != "" || !slices.Equal(f.issueRows(issues), []string{tc.issue}) {
			t.Errorf("%s: ok=%t root %q issues %q, want %q", tc.cand, ok, root.Path, f.issueRows(issues), tc.issue)
		}
	}
	if len(f.before) != 0 {
		t.Fatalf("swaps not exercised: %d left", len(f.before))
	}
}

// The canonical directory still has its original device and inode in
// every case. The mapping or the owner that authorized it has changed.
func TestResolveSiteRootPathRechecksMapping(t *testing.T) {
	for _, change := range []string{"link", "ancestor", "owner", "link owner", "late link", "late ancestor", "late site"} {
		t.Run(change, func(t *testing.T) {
			f := newSiteRootFixture(t)
			f.dir(t, "app/releases/site")
			f.dir(t, "app/other")
			f.link(t, "releases/site", "app/current")
			f.own(uidAlice, "app/current", "app/releases/site")
			reopen := siteRootReopen
			siteRootReopen = func(path string) (os.FileInfo, error) {
				switch change {
				case "late site":
					f.before[f.p("app/current")] = func() {
						if err := os.Rename(path, f.p("app/old")); err != nil {
							t.Fatal(err)
						}
						f.link(t, "../other", "app/releases/site")
					}
				case "late link", "late ancestor":
					f.before[path] = func() {
						name := "app/current"
						if change == "late ancestor" {
							name = "app/releases"
						}
						if err := os.Rename(f.p(name), f.p("app/old")); err != nil {
							t.Fatal(err)
						}
						f.link(t, "other", name)
					}
				case "link":
					f.link(t, "other", "app/new")
					if err := os.Rename(f.p("app/new"), f.p("app/current")); err != nil {
						t.Fatal(err)
					}
				case "ancestor":
					if err := os.Rename(f.p("app/releases"), f.p("app/old")); err != nil {
						t.Fatal(err)
					}
					f.dir(t, "app/releases")
					if err := os.Rename(f.p("app/old/site"), f.p("app/releases/site")); err != nil {
						t.Fatal(err)
					}
				case "owner":
					f.own(uidBob, "app/releases/site")
				case "link owner":
					f.own(uidBob, "app/current")
				}
				return reopen(path)
			}
			root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p("app/current")))
			if ok || root.Path != "" || len(issues) != 1 || issues[0].Severity != SiteIssueGap || issues[0].Remedy != remedySiteRootChanged {
				t.Fatalf("got %+v, issues %q, want a change gap and no root", root, f.issueRows(issues))
			}
		})
	}
}

// The final directory's own owner decides the account and the uses.
func TestResolveSiteRootPathAttribution(t *testing.T) {
	f := newSiteRootFixture(t)
	for _, name := range []string{"alice", "root", "system", "broken"} {
		f.dir(t, "own/"+name)
	}
	f.own(uidAlice, "own/alice")
	f.own(uidSystem, "own/system")
	f.own(uidBroken, "own/broken")
	all := siteSourceUses(false)
	for _, tc := range []struct {
		name, account string
		conditional   bool
		uid           uint32
		uses          SiteUse
		issues        []string
	}{
		{"alice", "alice", false, uidAlice, all, nil},
		{"alice", "alice", true, uidAlice, SiteUseScan, nil},
		{"root", "", false, 0, all &^ SiteUseAccountResponse, nil},
		{"system", "", false, uidSystem, all &^ SiteUseAccountResponse, nil},
		{"broken", "", false, uidBroken, SiteUseScan | SiteUseGrant, []string{"gap|own/broken|owner lookup failed: read local accounts: permission denied|"}},
	} {
		c := siteCandidate("DocumentRoot", f.p("own/"+tc.name))
		c.Source.Conditional = tc.conditional
		c.Source.Uses = siteSourceUses(tc.conditional)
		root, issues, ok := resolveSiteRootPath(c)
		var st syscall.Stat_t
		if err := syscall.Stat(f.p("own/"+tc.name), &st); err != nil {
			t.Fatal(err)
		}
		if !ok || !slices.Equal(f.issueRows(issues), tc.issues) {
			t.Errorf("%s: ok=%t issues %q, want %q", tc.name, ok, f.issueRows(issues), tc.issues)
			continue
		}
		if root.Path != f.p("own/"+tc.name) || root.Account != tc.account || root.UID != tc.uid ||
			root.Dev != st.Dev || root.Ino != st.Ino || len(root.Sources) != 1 || root.Sources[0].Uses != tc.uses {
			t.Errorf("%s conditional=%t: root %+v, want account %q uid %d dev %d ino %d uses %b", tc.name, tc.conditional, root, tc.account, tc.uid, st.Dev, st.Ino, tc.uses)
		}
	}
}

// A link inside site content confers nothing: the walk stops at the root.
func TestResolveSiteRootPathContentLinks(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "content/www")
	f.own(uidAlice, "content/www")
	f.link(t, "/etc", "content/www/etc")
	f.link(t, "../../missing", "content/www/dangling")
	root, issues, ok := resolveSiteRootPath(siteCandidate("DocumentRoot", f.p("content/www")))
	if !ok || len(issues) != 0 || root.Account != "alice" || len(root.Sources[0].Links) != 0 {
		t.Fatalf("ok=%t issues %q root %+v", ok, f.issueRows(issues), root)
	}
	var want []string
	for path := f.p("content/www"); path != "/"; path = filepath.Dir(path) {
		want = append(want, path)
	}
	forward := slices.Clone(want)
	slices.Reverse(forward)
	want = append(forward, want...)
	if !slices.Equal(f.visited, want) {
		t.Fatalf("visited %q, want only the root and its ancestors %q", f.visited, want)
	}
}

// Every exit closes the handles it opened.
func TestResolveSiteRootPathClosesHandles(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "ok/www")
	f.link(t, "missing", "dang")
	f.link(t, "loop", "loop")
	f.link(t, "/etc", "etc")
	f.file(t, "file")
	f.dir(t, "deny/www")
	f.fail[f.p("deny")] = &os.PathError{Op: "fstatat", Path: f.p("deny"), Err: syscall.EACCES}
	run := func() {
		for _, c := range []string{"ok/www", "dang", "loop", "etc/x", "file", "file/x", "missing/x", "deny/www"} {
			resolveSiteRootPath(siteCandidate("DocumentRoot", f.p(c)))
		}
	}
	run()
	before := openFDs(t)
	for range 20 {
		run()
	}
	if after := openFDs(t); after > before {
		t.Fatalf("open descriptors grew from %d to %d", before, after)
	}
}

func TestResolveSiteRootPathRetracedParents(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "app/dir")
	f.dir(t, "app/site")
	f.link(t, strings.Repeat("dir/../", 128)+"site", "app/current")
	before := openFDs(t)
	peak := before
	entry := siteRootEntry
	siteRootEntry = func(parent *safepath.Dir, path, name string, judge func(string, os.FileInfo) error) (*safepath.Dir, *os.File, string, os.FileInfo, error) {
		peak = max(peak, openFDs(t))
		return entry(parent, path, name, judge)
	}
	root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p("app/current")))
	if !ok || root.Path != f.p("app/site") || len(issues) != 0 {
		t.Fatalf("got %+v, issues %q", root, f.issueRows(issues))
	}
	if peak-before > strings.Count(root.Path, "/")+4 {
		t.Fatalf("open handles grew by %d for a path of depth %d", peak-before, strings.Count(root.Path, "/"))
	}
}

func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// A grant must not follow where a tenant points a link, so the source says
// which of its links a tenant controls: also root's link in a tenant tree.
func TestResolveSiteRootPathTenantLinks(t *testing.T) {
	f := newSiteRootFixture(t)
	f.dir(t, "alice/releases/live")
	f.dir(t, "alice/nested")
	f.own(uidAlice, "alice", "alice/releases", "alice/releases/live", "alice/nested")
	f.link(t, "../releases/live", "alice/nested/current")
	f.link(t, "releases/live", "alice/root-made")
	f.link(t, "alice/nested/current", "entry")
	f.link(t, "alice/releases/live", "direct")
	f.own(uidAlice, "alice/nested/current")
	for path, want := range map[string][]string{
		"alice/releases/live":  {},
		"direct":               {},
		"alice/nested/current": {"alice/nested/current"},
		"alice/root-made":      {"alice/root-made"},
		"entry":                {"alice/nested/current"},
	} {
		root, issues, ok := resolveSiteRootPath(siteCandidate("root", f.p(path)))
		if !ok || len(issues) != 0 || root.Path != f.p("alice/releases/live") {
			t.Fatalf("%s: ok=%t root %+v issues %q", path, ok, root, f.issueRows(issues))
		}
		if got := f.rels(root.Sources[0].TenantLinks); !slices.Equal(got, want) {
			t.Errorf("%s: tenant links %q, want %q", path, got, want)
		}
	}
}

// Unchanged compares the owner too: a chown keeps the device and inode.
func TestSiteRootUnchangedComparesIdentity(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	prev := siteRootReopen
	t.Cleanup(func() { siteRootReopen = prev })
	siteRootReopen = func(string) (os.FileInfo, error) { return os.Lstat(dir) }
	same := SiteRoot{Path: dir, Dev: uint64(st.Dev), Ino: st.Ino, UID: st.Uid, Sources: []SiteSource{{Kind: "root"}}}
	if !same.Unchanged() {
		t.Error("the same directory counts as changed")
	}
	for name, change := range map[string]func(*SiteRoot){
		"owner":  func(r *SiteRoot) { r.UID++ },
		"inode":  func(r *SiteRoot) { r.Ino++ },
		"device": func(r *SiteRoot) { r.Dev++ },
	} {
		other := same
		change(&other)
		if other.Unchanged() {
			t.Errorf("another %s counts as unchanged", name)
		}
	}
}
