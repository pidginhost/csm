package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// symlinkHost is a home root with the accounts alice and victim.
type symlinkHost struct {
	t                         *testing.T
	home, alice, web, victims string
}

func newSymlinkHost(t *testing.T) symlinkHost {
	t.Helper()
	home := shellTestDir(t)
	withAccountHomeRoots(t, home)
	withJailMountRoots(t)
	h := symlinkHost{t: t, home: home, alice: filepath.Join(home, "alice"), web: filepath.Join(home, "alice", "public_html"), victims: filepath.Join(home, "victim", "public_html")}
	h.file(filepath.Join(h.victims, "wp-config.php"), "SECRET")
	h.file(filepath.Join(h.alice, "x", "ok"), "OWN")
	if err := os.MkdirAll(h.web, 0755); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h symlinkHost) file(path, content string) {
	h.t.Helper()
	writeShellTestFile(h.t, path, content, 0644)
}

func (h symlinkHost) link(target, at string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(at), 0755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Symlink(target, at); err != nil {
		h.t.Fatal(err)
	}
	// Root's own links outside the account do not count.
	if os.Getuid() == 0 {
		if err := os.Lchown(at, 1000, 1000); err != nil {
			h.t.Fatal(err)
		}
	}
}

// want scans and compares the flagged links, given relative to the home root.
func (h symlinkHost) want(links ...string) {
	h.t.Helper()
	got := []string{}
	for _, f := range CheckSymlinkAttacks(context.Background(), nil, nil) {
		if f.Check != "symlink_attack" || f.Severity != alert.Critical || f.TenantID != "alice" {
			h.t.Errorf("finding = %+v", f)
		}
		rel, err := filepath.Rel(h.home, f.FilePath)
		if err != nil {
			h.t.Fatal(err)
		}
		got = append(got, rel)
	}
	slices.Sort(got)
	if !slices.Equal(got, append([]string{}, links...)) {
		h.t.Errorf("flagged links = %q, want %q", got, links)
	}
}

// Every link here opens the victim's file through alice's document root.
func TestSymlinkAttackFollowsChain(t *testing.T) {
	outside := shellTestDir(t)
	for name, tc := range map[string]struct {
		links [][2]string // target, link below alice's home
		read  string
		want  string
	}{
		"direct":                {[][2]string{{"VICTIM/wp-config.php", "public_html/a"}}, "a", "alice/public_html/a"},
		"two hops":              {[][2]string{{"VICTIM/wp-config.php", "x/b"}, {"../x/b", "public_html/a"}}, "a", "alice/public_html/a"},
		"link inside the path":  {[][2]string{{"VICTIM", "x/d"}, {"../x/d/wp-config.php", "public_html/a"}}, "a", "alice/public_html/a"},
		"parent of a link":      {[][2]string{{"VICTIM/../public_html", "x/d"}, {"../x/d/../public_html/wp-config.php", "public_html/a"}}, "a", "alice/public_html/a"},
		"linked directory":      {[][2]string{{"VICTIM/wp-config.php", "x/b"}, {"../x", "public_html/dir"}}, "dir/b", "alice/x/b"},
		"through its own home":  {[][2]string{{"VICTIM/wp-config.php", "x/b"}, {"..", "public_html/dir"}}, "dir/x/b", "alice/x/b"},
		"second root":           {[][2]string{{"/proc/self/root/VICTIM/wp-config.php", "x/b"}, {"../x/b", "public_html/a"}}, "a", "alice/public_html/a"},
		"directory elsewhere":   {[][2]string{{"VICTIM/wp-config.php", "OUTSIDE/one/b"}, {"OUTSIDE/one", "public_html/dir"}}, "dir/b", "OUTSIDE/one/b"},
		"above that directory":  {[][2]string{{"VICTIM/wp-config.php", "OUTSIDE/two/t/b"}, {"OUTSIDE/two", "public_html/dir"}}, "dir/t/b", "OUTSIDE/two/t/b"},
		"document root":         {[][2]string{{"VICTIM", "public_html"}}, "wp-config.php", "alice/public_html"},
		"document root, 2 hops": {[][2]string{{"VICTIM", "x/web"}, {"x/web", "public_html"}}, "wp-config.php", "alice/public_html"},
		"relative to its root":  {[][2]string{{"app/www", "public_html"}, {"../../../victim/public_html/wp-config.php", "app/www/a"}}, "a", "alice/app/www/a"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSymlinkHost(t)
			expand := func(s string) string {
				s = strings.Replace(s, "/VICTIM", h.victims, 1)
				return strings.NewReplacer("VICTIM", h.victims, "OUTSIDE", outside).Replace(s)
			}
			for _, l := range tc.links {
				at := expand(l[1])
				if !filepath.IsAbs(at) {
					at = filepath.Join(h.alice, at)
				}
				if at == h.web {
					if err := os.Remove(h.web); err != nil {
						t.Fatal(err)
					}
				}
				h.link(expand(l[0]), at)
			}
			if b, err := os.ReadFile(filepath.Join(h.web, tc.read)); err != nil || string(b) != "SECRET" {
				t.Fatalf("read %q, %v", b, err)
			}
			want := expand(tc.want)
			if filepath.IsAbs(want) {
				want, _ = filepath.Rel(h.home, want)
			}
			h.want(want)
		})
	}
}

func TestSymlinkChainsWithinTheAccountAreSilent(t *testing.T) {
	h := newSymlinkHost(t)
	h.link("ok", filepath.Join(h.alice, "x", "b"))
	h.link("../x/b", filepath.Join(h.web, "chain"))
	h.link("releases/5", filepath.Join(h.alice, "app", "current"))
	h.file(filepath.Join(h.alice, "app", "releases", "5", "public", "index.php"), "<?php")
	h.file(filepath.Join(h.alice, "app", "shared", "uploads", "a.png"), "x")
	h.link("../../../shared/uploads", filepath.Join(h.alice, "app", "releases", "5", "public", "uploads"))
	h.link("../app/current/public", filepath.Join(h.web, "app"))
	h.link(h.alice, filepath.Join(h.web, "home"))
	h.link("loop2", filepath.Join(h.web, "loop1"))
	h.link("loop1", filepath.Join(h.web, "loop2"))
	h.link("../gone/for/good", filepath.Join(h.web, "dangling"))
	h.link("/usr/share", filepath.Join(h.web, "share"))
	h.link("/proc/cpuinfo", filepath.Join(h.web, "cpu"))
	h.want()

	// The same document root as a link into the application.
	if err := os.RemoveAll(h.web); err != nil {
		t.Fatal(err)
	}
	h.link("app/current/public", h.web)
	h.want()
}

// Root links a home to a second volume whose layout has a level more.
func TestSymlinkScanOfHomeOnAnotherVolume(t *testing.T) {
	h := newSymlinkHost(t)
	volume := filepath.Join(h.home, "vol1", "alice")
	if err := os.MkdirAll(filepath.Dir(volume), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(h.alice, volume); err != nil {
		t.Fatal(err)
	}
	h.link(volume, h.alice)
	h.link("ok", filepath.Join(h.alice, "x", "b"))
	h.link(filepath.Join(h.alice, "x", "b"), filepath.Join(h.web, "own"))
	h.link(filepath.Join(h.victims, "wp-config.php"), filepath.Join(h.alice, "x", "v"))
	h.link(filepath.Join(h.alice, "x", "v"), filepath.Join(h.web, "theirs"))

	var findings []alert.Finding
	scanForMaliciousSymlinks(context.Background(), h.web, "alice", h.alice, 4, &findings)
	if len(findings) != 1 || findings[0].FilePath != filepath.Join(h.web, "theirs") {
		t.Errorf("findings = %+v, want only the link to the victim", findings)
	}
}

func TestSymlinkPathTooLongToFollowIsReported(t *testing.T) {
	h := newSymlinkHost(t)
	h.link(filepath.Join(h.victims, "wp-config.php"), filepath.Join(h.alice, "x", "b"))
	h.link(strings.Repeat("./", symlinkMaxSteps)+"../x/b", filepath.Join(h.web, "a"))
	h.want("alice/public_html/a")
}

// linkedOS serves links with their owner. Every other path is a plain file.
type linkedOS struct {
	mockOS
	links map[string]string
	owner map[string]uint32
	dirs  map[string]string // directory -> the link it holds
}

func (o *linkedOS) ReadDir(name string) ([]os.DirEntry, error) {
	if entry, ok := o.dirs[name]; ok {
		return []os.DirEntry{symlinkDirEntry{name: entry}}, nil
	}
	return o.mockOS.ReadDir(name)
}

func (o *linkedOS) Stat(name string) (os.FileInfo, error) { return o.Lstat(name) }

func (o *linkedOS) Readlink(name string) (string, error) {
	if target, ok := o.links[name]; ok {
		return target, nil
	}
	return "", &os.PathError{Op: "readlink", Path: name, Err: syscall.EINVAL}
}

func (o *linkedOS) Lstat(name string) (os.FileInfo, error) {
	_, dir := o.dirs[name]
	return mockOwnerInfo{FileInfo: &fakeFileInfoMtime{name: filepath.Base(name), dir: dir}, uid: o.owner[name]}, nil
}

func TestSymlinkThroughSystemDirectories(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t)
	for name, tc := range map[string]struct {
		target string
		links  map[string]string
		owner  map[string]uint32
		want   int
	}{
		"database moved to a home partition": {"/var/lib/mysql/mysql.sock", map[string]string{"/var/lib/mysql": "/home/mysql"}, nil, 0},
		"log directory moved by root":        {"/etc/apache2/logs/domlogs/alice", map[string]string{"/etc/apache2/logs": "/var/log/apache2"}, nil, 0},
		"account's link in a run directory":  {"/var/run/lock/b", map[string]string{"/var/run": "/run", "/run/lock/b": "/home/bob/f"}, map[string]uint32{"/run/lock/b": 1001}, 1},
		"root's link to the whole tree":      {"/usr/lib/host/home/bob/f", map[string]string{"/usr/lib/host": "/"}, nil, 1},
		"up from the moved database":         {"/var/lib/mysql/../../../x/../var/lib/mysql/../bob/f", map[string]string{"/var/lib/mysql": "/home/mysql"}, nil, 1},
		"root's link outside those places":   {"/srv/www/f", map[string]string{"/srv/www": "/home/bob/public_html"}, nil, 1},
		"directory of a running process":     {"/proc/123/cwd/home/bob/f", map[string]string{"/proc/123/cwd": "/"}, nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			links := map[string]string{"/home/alice/public_html/a": tc.target}
			for at, target := range tc.links {
				links[at] = target
			}
			withMockOS(t, &linkedOS{links: links, owner: tc.owner, mockOS: mockOS{
				readDir: func(string) ([]os.DirEntry, error) { return []os.DirEntry{symlinkDirEntry{name: "a"}}, nil },
			}})
			var findings []alert.Finding
			scanForMaliciousSymlinks(context.Background(), "/home/alice/public_html", "alice", "/home/alice", 4, &findings)
			if len(findings) != tc.want {
				t.Errorf("findings = %+v, want %d", findings, tc.want)
			}
		})
	}
}

// The kernel resolves a link from the directory it is in, so a chain can reach
// a place whose absolute path no system call accepts.
func TestSymlinkBelowPathMaxIsReported(t *testing.T) {
	far := strings.Repeat("e", 250)
	for name, tc := range map[string]struct {
		near string // what the document root links to, below a 3900 byte path
		far  string // the link to the victim, below the same path
		read string
	}{
		"second link":                      {"M", far + "/L", "a"},
		"link in a linked directory":       {"", far, "a/" + far},
		"directory in a linked directory":  {"", far + "/L", "a/" + far + "/L"},
		"directory linked from outside it": {"N", far + "/L", "a/L"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSymlinkHost(t)
			deep := filepath.Join(h.alice, "x")
			for len(deep) < 3900 {
				deep += "/" + strings.Repeat("d", min(250, 3900-len(deep)))
			}
			if err := os.MkdirAll(deep, 0755); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(deep)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			if err := root.MkdirAll(filepath.Dir(tc.far), 0755); err != nil {
				t.Fatal(err)
			}
			if err := root.Symlink(filepath.Join(h.victims, "wp-config.php"), tc.far); err != nil {
				t.Fatal(err)
			}
			h.link(far+"/L", filepath.Join(deep, "M"))
			h.link(far, filepath.Join(deep, "N"))
			h.link(filepath.Join(deep, tc.near), filepath.Join(h.web, "a"))
			if b, err := os.ReadFile(filepath.Join(h.web, tc.read)); err != nil || string(b) != "SECRET" {
				t.Fatalf("read %q, %v", b, err)
			}
			got := CheckSymlinkAttacks(context.Background(), nil, nil)
			if len(got) == 0 || got[0].Severity != alert.Critical || got[0].TenantID != "alice" {
				t.Errorf("%d findings, want the path reported", len(got))
			}
		})
	}
}

// What a process link opens depends on the process that follows it.
func TestSymlinkThroughProcessDirectories(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t)
	for target, want := range map[string]int{
		"/proc": 1, "/proc/self": 1, "/proc/thread-self": 1, "/proc/123": 1, "/proc/self/task": 1, "/proc/123/task/123": 1,
		"/proc/self/root/proc": 1, "/dev/fd/..": 1, "/proc/thread-self/../../../self": 1,
		"/proc/self/cwd": 1, "/proc/self/cwd/home/bob/f": 1, "/proc/self/cwd/../../bob/f": 1, "/proc/self/task/12/cwd/f": 1,
		"/proc/thread-self/cwd/f": 1, "/proc/123/cwd/f": 1, "/dev/fd/../cwd/f": 1, "/proc/thread-self/../../cwd/home/bob/f": 1,
		"/proc/self/root/../home/bob/f": 1, "/proc/thread-self/../../../self/root/home/bob/f": 1,
		"/proc/self/fd": 1, "/dev/fd": 1, "/proc/123/task/123/fd": 1, "/proc/self/fd/5": 1, "/proc/self/fd/1/../5/bob/f": 1,
		"/proc/self/fd/1/bob/f": 1, "/proc/self/root/dev/fd/12/../bob/f": 1,

		"/proc/cpuinfo": 0, "/proc/self/mounts": 0, "/proc/self/fd/1": 0, "/dev/fd/1": 0, "/proc/self/cwdx": 0,
		"/proc/123/fd/2": 0, "/proc/thread-self/fd/0": 0, "/proc/self/fdinfo/5": 0,
		"/proc/self/root/../home/alice/x": 0, "/process": 0,
	} {
		links := map[string]string{"/home/alice/public_html/a": target, "/dev/fd": "/proc/self/fd"}
		withMockOS(t, &linkedOS{links: links, mockOS: mockOS{
			readDir: func(string) ([]os.DirEntry, error) { return []os.DirEntry{symlinkDirEntry{name: "a"}}, nil },
		}})
		var findings []alert.Finding
		scanForMaliciousSymlinks(context.Background(), "/home/alice/public_html", "alice", "/home/alice", 4, &findings)
		if len(findings) != want {
			t.Errorf("target %q: findings = %+v, want %d", target, findings, want)
		}
	}
}

// A web server that has a folder above the accounts open lends it to every link
// it follows.
func TestSymlinkThroughOpenDirectoryOfAProcess(t *testing.T) {
	const below = "/victim/public_html/wp-config.php"
	pid := os.Getpid()
	for name, tc := range map[string]struct{ target, request string }{
		"own process":          {"/proc/self/fd/N" + below, ""},
		"device name":          {"/dev/fd/N" + below, ""},
		"thread":               {"/proc/thread-self/fd/N" + below, ""},
		"process number":       {fmt.Sprintf("/proc/%d/fd/N%s", pid, below), ""},
		"thread number":        {fmt.Sprintf("/proc/%d/task/%d/fd/N%s", pid, pid, below), ""},
		"directory alone":      {"/proc/self/fd/N", below},
		"list of what is open": {"/proc/self/fd", "/N" + below},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSymlinkHost(t)
			dir, err := os.Open(h.home)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			number := strings.NewReplacer("/N", fmt.Sprint("/", dir.Fd()))
			at := filepath.Join(h.web, "a")
			h.link(number.Replace(tc.target), at)
			if b, err := os.ReadFile(at + number.Replace(tc.request)); err != nil || string(b) != "SECRET" {
				t.Fatalf("read %q, %v", b, err)
			}
			h.want("alice/public_html/a")
		})
	}
}

// The process can start after the scan.
func TestSymlinkThroughProcessThatIsNotRunning(t *testing.T) {
	h := newSymlinkHost(t)
	want := []string{}
	for i, place := range []string{"cwd/home/bob/f", "fd/5/bob/f", "task/999999999/cwd/f", "fd", "task", "root" + h.victims} {
		h.link("/proc/999999999/"+place, filepath.Join(h.web, fmt.Sprint(i)))
		want = append(want, fmt.Sprint("alice/public_html/", i))
	}
	h.link("/proc/999999999/fd/1", filepath.Join(h.web, "log"))
	h.link("/proc/999999999/status", filepath.Join(h.web, "status"))
	h.want(want...)
}

// Only root's own links in a linked directory outside the account are ordinary.
func TestSymlinkInLinkedDirectoryCountsForEveryOwner(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t)
	for name, tc := range map[string]struct{ home, link uint32 }{
		"the account's":           {1000, 1000},
		"another account's":       {1000, 1001},
		"account in a root home":  {0, 1000},
		"root's, in a system dir": {1000, 0},
	} {
		t.Run(name, func(t *testing.T) {
			withMockOS(t, &linkedOS{
				links: map[string]string{"/home/alice/public_html/a": "/srv/d", "/srv/d/b": "/home/bob/f"},
				owner: map[string]uint32{"/home/alice": tc.home, "/srv/d/b": tc.link},
				dirs:  map[string]string{"/home/alice/public_html": "a", "/srv/d": "b"},
			})
			var findings []alert.Finding
			scanForMaliciousSymlinks(context.Background(), "/home/alice/public_html", "alice", "/home/alice", 4, &findings)
			if want := min(int(tc.link), 1); len(findings) != want {
				t.Errorf("findings = %+v, want %d", findings, want)
			}
		})
	}
}

// Links that are slow to follow use up only their own account's share of the
// check.
func TestSlowSymlinksDoNotHoldUpOtherAccounts(t *testing.T) {
	for name, slow := range map[string]func(h symlinkHost){
		"deep directory": func(h symlinkHost) {
			deep := "x" + strings.Repeat("/p", 900)
			h.file(filepath.Join(h.alice, deep, "f"), "x")
			for i := range 100 {
				h.link("../"+deep+"/f", filepath.Join(h.web, fmt.Sprint(i)))
			}
		},
		"long targets": func(h symlinkHost) {
			for i := range 30 {
				h.link(fmt.Sprintf("%d/%s", i+1, strings.Repeat("p/", 2000)), filepath.Join(h.web, fmt.Sprint(i)))
			}
		},
		"large directory outside": func(h symlinkHost) {
			outside := shellTestDir(h.t)
			for i := range 2000 {
				h.file(filepath.Join(outside, fmt.Sprint(i)), "")
			}
			h.link(outside, filepath.Join(h.web, "a"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			old := symlinkMaxWork
			symlinkMaxWork = 50_000
			t.Cleanup(func() { symlinkMaxWork = old })
			h := newSymlinkHost(t)
			slow(h)
			h.file(filepath.Join(h.home, "zoe", "public_html", "index.html"), "x")
			for i := range 20 {
				h.link("index.html", filepath.Join(h.home, "zoe", "public_html", fmt.Sprint(i)))
			}
			h.link(filepath.Join(h.victims, "wp-config.php"), filepath.Join(h.home, "zoe", "public_html", "z"))
			var got []string
			for _, f := range CheckSymlinkAttacks(context.Background(), nil, nil) {
				got = append(got, f.TenantID+": "+strings.SplitAfter(f.Message, ":")[0])
			}
			want := []string{"alice: Symlinks take too long to follow, the rest were not checked:", "zoe: Symlink to another user's directory:"}
			if !slices.Equal(got, want) {
				t.Errorf("findings = %q, want %q", got, want)
			}
		})
	}
}

func (h symlinkHost) remove(path string) {
	h.t.Helper()
	if err := os.Remove(path); err != nil {
		h.t.Fatal(err)
	}
}

// stored scans through the runner and returns the findings that st then holds.
func (h symlinkHost) stored(st *state.Store) []alert.Finding {
	h.t.Helper()
	ctx, gaps := WithCoverageGaps(context.Background())
	found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"symlink_attacks", CheckSymlinkAttacks}}, "test", true)
	StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
	return st.LatestFindings()
}

func (h symlinkHost) wantStored(st *state.Store, when string, want ...string) {
	h.t.Helper()
	got := []string{}
	for _, f := range h.stored(st) {
		got = append(got, f.TenantID+": "+strings.SplitAfter(f.Message, ":")[0])
	}
	slices.Sort(got)
	if !slices.Equal(got, append([]string{}, want...)) {
		h.t.Errorf("%s: findings = %q, want %q", when, got, want)
	}
}

// The rest of an account is not checked once its links take too long, so what
// was found there before stays until it is. No other account's findings do.
func TestSlowSymlinksKeepTheAccountsFindings(t *testing.T) {
	old := symlinkMaxWork
	symlinkMaxWork = 50_000
	t.Cleanup(func() { symlinkMaxWork = old })
	h := newSymlinkHost(t)
	evil, zoe := filepath.Join(h.web, "z-evil"), filepath.Join(h.home, "zoe", "public_html", "z")
	h.link(filepath.Join(h.victims, "wp-config.php"), evil)
	h.link(filepath.Join(h.victims, "wp-config.php"), zoe)
	st := newCrontabTestStore(t)
	slow := func(i int) string { return filepath.Join(h.web, fmt.Sprint(i)) }
	const reaches, stopped = ": Symlink to another user's directory:", ": Symlinks take too long to follow, the rest were not checked:"
	h.wantStored(st, "first scan", "alice"+reaches, "zoe"+reaches)

	for i := 10; i < 50; i++ {
		h.link(fmt.Sprintf("%d/%s", i+1, strings.Repeat("p/", 2000)), slow(i))
	}
	h.remove(zoe)
	h.wantStored(st, "slow links", "alice"+reaches, "alice"+stopped)
	h.remove(slow(10))
	h.wantStored(st, "stopped at another link", "alice"+reaches, "alice"+stopped)

	for i := 11; i < 50; i++ {
		h.remove(slow(i))
	}
	h.wantStored(st, "slow links gone", "alice"+reaches)
	h.remove(evil)
	h.wantStored(st, "all links gone")
}

// The list of findings is shared, so an account must not be able to fill it
// with links that it removes or changes after they were reported.
func TestChangingSymlinksDoNotPileUp(t *testing.T) {
	const links = 60
	bad := func(h symlinkHost, round, i int) (string, string) {
		return filepath.Join(h.victims, fmt.Sprint(round)), filepath.Join(h.web, fmt.Sprintf("b%d-%d", round, i))
	}
	slow := func(h symlinkHost, prefix string) {
		for i := range 100 {
			h.link(fmt.Sprintf("%s%d/%s", prefix, i+1, strings.Repeat("p/", 2000)), filepath.Join(h.web, prefix+fmt.Sprint(i)))
		}
	}
	rename := func(h symlinkHost, round, i int) {
		_, at := bad(h, round-1, i)
		h.remove(at)
		h.link(bad(h, round, i))
	}
	retarget := func(h symlinkHost, round, i int) {
		target, _ := bad(h, round, i)
		_, at := bad(h, 0, i)
		h.remove(at)
		h.link(target, at)
	}
	tooLong := strings.Repeat("./", symlinkMaxSteps) + "x"
	for name, tc := range map[string]struct {
		work   int
		block  func(h symlinkHost) // what keeps the account from being checked
		change func(h symlinkHost, round, i int)
		left   int // findings about that
	}{
		"renamed, one link too long": {
			symlinkMaxWork, func(h symlinkHost) { h.link(tooLong, filepath.Join(h.web, "a")) }, rename, 1,
		},
		"renamed, all too long": {
			symlinkMaxWork, func(symlinkHost) {},
			func(h symlinkHost, round, i int) {
				_, at := bad(h, round-1, i)
				h.remove(at)
				_, at = bad(h, round, i)
				h.link(tooLong, at)
			}, 0,
		},
		"renamed, slow links after them":       {300_000, func(h symlinkHost) { slow(h, "z") }, rename, 1},
		"other target, slow links after them":  {300_000, func(h symlinkHost) { slow(h, "z") }, retarget, 1},
		"other target, slow links before them": {300_000, func(h symlinkHost) { slow(h, "a") }, retarget, 1},
	} {
		t.Run(name, func(t *testing.T) {
			old := symlinkMaxWork
			symlinkMaxWork = tc.work
			t.Cleanup(func() { symlinkMaxWork = old })
			h := newSymlinkHost(t)
			st := newCrontabTestStore(t)
			for i := range links {
				h.link(bad(h, 0, i))
			}
			if got := len(h.stored(st)); got != links {
				t.Fatalf("%d findings, want %d", got, links)
			}
			tc.block(h)
			for round := 1; round < 4; round++ {
				for i := range links {
					tc.change(h, round, i)
				}
				if got, want := len(h.stored(st)), links+tc.left; got != want {
					t.Errorf("round %d: %d findings, want %d", round, got, want)
				}
			}
			changed, err := filepath.Glob(filepath.Join(h.web, "b*"))
			if err != nil || len(changed) != links {
				t.Fatalf("links = %d, %v", len(changed), err)
			}
			for _, at := range changed {
				h.remove(at)
			}
			if got := len(h.stored(st)); got != tc.left {
				t.Errorf("%d findings after the links are gone, want %d", got, tc.left)
			}
		})
	}
}

// New bad links cannot take the place of one that was reported before.
func TestManySymlinksKeepTheFirstAlerts(t *testing.T) {
	h := newSymlinkHost(t)
	st := newCrontabTestStore(t)
	evil, other := filepath.Join(h.web, "z-evil"), filepath.Join(h.home, "aaron", "public_html", "a")
	h.link(filepath.Join(h.victims, "wp-config.php"), evil)
	h.link(filepath.Join(h.victims, "wp-config.php"), other)
	if got := len(h.stored(st)); got != 2 {
		t.Fatalf("%d findings, want 2", got)
	}
	reported := func(rows []alert.Finding, path, user string) bool {
		return slices.ContainsFunc(rows, func(f alert.Finding) bool { return f.FilePath == path && f.TenantID == user })
	}
	for round, prefix := range []string{"c", "b", "a"} {
		for i := range 2 * symlinkMaxFindings {
			h.link(h.victims, filepath.Join(h.web, fmt.Sprint(prefix, i)))
		}
		rows := h.stored(st)
		// The new ones, the earlier ones, the reason that not all are there and
		// the other account's.
		if want := symlinkMaxFindings + min(1+round*symlinkMaxFindings, symlinkMaxFindings) + 2; len(rows) != want {
			t.Errorf("round %d: %d findings, want %d", round, len(rows), want)
		}
		if !reported(rows, evil, "alice") || !reported(rows, other, "aaron") {
			t.Errorf("round %d: a first link is no longer reported", round)
		}
	}
	h.remove(evil)
	h.file(evil, "x")
	if reported(h.stored(st), evil, "alice") {
		t.Error("the first link is still reported after a file replaced it")
	}
}
