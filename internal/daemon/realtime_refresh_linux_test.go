//go:build linux

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

func realtimeDropperConfig(t *testing.T) *config.Config {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Thresholds.DropperDetection = true
	return cfg
}

func TestRealtimeSingleStartupDiscovery(t *testing.T) {
	s := newPlainSites(t, "/srv/a")
	fm := newFileMonitorCore(realtimeDropperConfig(t), nil)
	if n := s.take(); n != 1 || !fm.underDocRoot("/srv/a/x") || fm.dropperDocroots.Load().Lookup("/srv/a/x") != "/srv/a" {
		t.Fatalf("startup ran %d discoveries, want one shared by admission and dropper", n)
	}
}

func TestRealtimePartialRefresh(t *testing.T) {
	newPlainSites(t)
	snap := checks.SiteRoots{Complete: true, Roots: []checks.SiteRoot{{Path: "/srv/a/"}, {Path: "/srv/a/b"}}}
	t.Cleanup(checks.StubSiteDiscoveryForTest(func() checks.SiteRoots { return snap }))
	cfg := realtimeDropperConfig(t)
	m := newDocrootExecMonitor(cfg, nil)
	fm := newFileMonitorCore(cfg, nil)
	old := m.roots.Load()
	verify := func(path, want string) {
		t.Helper()
		if a, b := m.roots.Load().Lookup(path), fm.dropperDocroots.Load().Lookup(path); a != want || b != want {
			t.Errorf("%s exec %q dropper %q, want %q", path, a, b, want)
		}
	}
	verify("/srv/a/b/x", "/srv/a/b")
	verify("/srv/ab/x", "")
	snap = checks.SiteRoots{Roots: []checks.SiteRoot{{Path: "/srv/c"}}}
	m.refreshRoots()
	fm.refreshDropperDocroots()
	verify("/srv/a/x", "/srv/a")
	verify("/srv/a/b/x", "/srv/a/b")
	verify("/srv/c/x", "/srv/c")
	if old.Lookup("/srv/c/x") != "" {
		t.Fatal("refresh mutated the published index")
	}
	snap = checks.SiteRoots{}
	m.refreshRoots()
	fm.refreshDropperDocroots()
	verify("/srv/c/x", "/srv/c")
	snap.Complete = true
	m.refreshRoots()
	fm.refreshDropperDocroots()
	verify("/srv/a/x", "")
	verify("/srv/c/x", "")
}

func TestRealtimeIncompleteStartupKeepsHomeCoverage(t *testing.T) {
	newPlainSites(t)
	t.Cleanup(checks.StubSiteDiscoveryForTest(func() checks.SiteRoots { return checks.SiteRoots{Roots: []checks.SiteRoot{{Path: "/srv/known"}}} }))
	fm := newFileMonitorCore(realtimeDropperConfig(t), nil)
	for _, p := range []string{"/home/user/public_html/login.html", "/srv/known/login.html"} {
		if !fm.isInteresting(p) || !fm.underDocRoot(p) {
			t.Errorf("incomplete discovery lost %s", p)
		}
	}
}

func TestRealtimePanelSkipsDiscovery(t *testing.T) {
	for _, panel := range []platform.Panel{platform.PanelCPanel, platform.PanelPlesk, platform.PanelDA} {
		platform.ResetForTest()
		t.Cleanup(platform.ResetForTest)
		if !platform.SetOverrides(platform.Overrides{Panel: &panel}) {
			t.Fatal("panel fixture refused")
		}
		calls := 0
		restore := checks.StubSiteDiscoveryForTest(func() checks.SiteRoots { calls++; return checks.SiteRoots{} })
		cfg := realtimeDropperConfig(t)
		cfg.AccountRoots = []string{t.TempDir()}
		fm := newFileMonitorCore(cfg, nil)
		m := newDocrootExecMonitor(cfg, nil)
		fm.refreshDropperDocroots()
		m.refreshRoots()
		restore()
		p := filepath.Join(cfg.AccountRoots[0], "f")
		if calls != 0 || !fm.underDocRoot(p) || m.roots.Load().Lookup(p) != cfg.AccountRoots[0] || fm.dropperDocroots.Load().Lookup(p) != cfg.AccountRoots[0] {
			t.Errorf("panel %v made %d discovery reads or lost configured coverage", panel, calls)
		}
	}
}

func TestRealtimeQueuedExecKeepsRoots(t *testing.T) {
	s := newPlainSites(t, "/srv/a")
	m := newDocrootExecMonitor(&config.Config{}, nil)
	m.observe(ExecEvent{UID: 1001, Filename: "/srv/a/x"})
	s.set("/srv/b")
	m.refreshRoots()
	m.observe(ExecEvent{UID: 1001, Filename: "/srv/b/x"})
	got := make(chan string, 2)
	stubDocrootInspect(t, func(_ int, name, _ string, roots *checks.DocrootIndex) *alert.Finding {
		got <- roots.Lookup(name)
		return nil
	})
	stop := m.start(context.Background(), func(*alert.Finding, ExecEvent) {})
	defer stop()
	for _, want := range []string{"/srv/a", "/srv/b"} {
		select {
		case root := <-got:
			if root != want {
				t.Errorf("exec saw root %q, want %q at admission", root, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("start lost")
		}
	}
}

func TestRealtimeQueuedDropperKeepsRoot(t *testing.T) {
	root := t.TempDir()
	s := newPlainSites(t, root)
	fm := newFileMonitorCore(realtimeDropperConfig(t), nil)
	path := filepath.Join(root, "index.php")
	if err := os.WriteFile(path, []byte("<?php echo 1;"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ev, ok := fm.classifyEvent(path, int(f.Fd()))
	if !ok {
		t.Fatal("write not admitted")
	}
	s.set()
	fm.refreshDropperDocroots()
	if fm.dropperDocroots.Load().Lookup(path) != "" {
		t.Fatal("retained removed site")
	}
	if c := fm.observeDropperCandidate(ev, ""); c == nil || c.Docroot != root {
		t.Fatal("lost queued candidate across refresh")
	}
}

func TestRealtimeRefreshRechecksHandlerAfterReplacement(t *testing.T) {
	root := filepath.Join(t.TempDir(), "site")
	newPlainSites(t, root)
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	fm := newFileMonitorCore(realtimeDropperConfig(t), nil)
	if fm.dropperPHPHandlerFor(root, root).Executes("x.custom") {
		t.Fatal("unexpected mapping")
	}
	if err := os.Rename(root, root+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".htaccess"), []byte("AddHandler application/x-httpd-php .custom\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fm.refreshDropperDocroots()
	if !fm.dropperPHPHandlerFor(root, root).Executes("x.custom") {
		t.Fatal("replacement inherited cached mapping")
	}
}

func TestRealtimeSlowRefreshDoesNotBlockInspection(t *testing.T) {
	newPlainSites(t, "/srv/a")
	synctest.Test(t, func(t *testing.T) {
		m := newDocrootExecMonitor(&config.Config{}, nil)
		inspected := false
		stubDocrootInspect(t, func(_ int, name, _ string, roots *checks.DocrootIndex) *alert.Finding {
			inspected = roots.Lookup(name) == "/srv/a"
			return nil
		})
		started := false
		release := make(chan struct{})
		restore := checks.StubSiteDiscoveryForTest(func() checks.SiteRoots {
			started = true
			<-release
			return checks.SiteRoots{Complete: true}
		})
		defer restore()
		stop := m.start(context.Background(), func(*alert.Finding, ExecEvent) {})
		defer stop()
		defer close(release)
		time.Sleep(docrootRefreshInterval + time.Second)
		synctest.Wait()
		if !started {
			t.Fatal("periodic refresh did not run")
		}
		m.observe(ExecEvent{UID: 1001, Filename: "/srv/a/x"})
		synctest.Wait()
		if !inspected {
			t.Fatal("discovery blocked inspection of a queued start")
		}
	})
}

func TestRealtimeMovedParentContainsWatchedSite(t *testing.T) {
	base := t.TempDir()
	root := siteDirs(t, base, "bundle/site")[0]
	dev, err := statDevice(base)
	if err != nil {
		t.Fatal(err)
	}
	fm := placementTestMonitor(make(chan alert.Finding, 1))
	fm.watchRoots = []watchRootMark{{path: root, device: dev, discovered: true}}
	p := newPlacementFID(fm, -1, make(map[unix.Fsid][]fidMount))
	defer p.close()
	_, err = p.markFilesystemsWith([]mountEntry{{Dev: dev, Root: "/", MountPoint: base}}, func(int, uint, uint64, int, string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	p.openDir = func(fd int, _ unix.FileHandle, _ int) (int, error) { return unix.Dup(fd) }
	resolved := 0
	for _, mounts := range p.mounts {
		for _, mount := range mounts {
			ev, ok, err := p.resolve(fidRecord{Mask: unix.FAN_MOVED_TO | unix.FAN_ONDIR, Name: "bundle"}, mount, time.Now())
			if err != nil || !ok || !ev.IsDir || ev.Path != filepath.Dir(root) {
				t.Fatalf("missed moved parent %v, %v, %v", ev, ok, err)
			}
			// A replacement before the lookup can turn the reported
			// directory into a file outside every site.
			if err = os.Rename(filepath.Dir(root), filepath.Dir(root)+".old"); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Dir(root), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, keep, resolveErr := p.resolve(fidRecord{Mask: unix.FAN_MOVED_TO | unix.FAN_ONDIR, Name: "bundle"}, mount, time.Now()); resolveErr != nil || keep {
				t.Fatalf("replacement outside site admitted=%v, err=%v", keep, resolveErr)
			}
			resolved++
		}
	}
	if resolved != 1 {
		t.Fatalf("resolved %d placements, want 1", resolved)
	}
}

func TestRealtimeDiscoveredMarkPinsDirectory(t *testing.T) {
	site := siteDirs(t, t.TempDir(), "site")[0]
	var st unix.Stat_t
	if err := unix.Stat(site, &st); err != nil {
		t.Fatal(err)
	}
	roots := map[string]checks.SiteRoot{site: {Path: site, Dev: uint64(st.Dev), Ino: st.Ino, UID: st.Uid}}
	var calls int
	mark := func(_ int, _ uint, _ uint64, dir int, path string) error {
		calls++
		var got unix.Stat_t
		if path != "" || unix.Fstat(dir, &got) != nil || got.Dev != st.Dev || got.Ino != st.Ino {
			t.Fatal("mark did not use the verified directory")
		}
		return nil
	}
	marks, err := markMonitorRoots(3, []string{site}, mark, statDevice, roots)
	if err != nil || len(marks) != 1 || calls != 1 {
		t.Fatalf("marks=%v calls=%d err=%v", marks, calls, err)
	}
	if err = os.Rename(site, site+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(t.TempDir(), site); err != nil {
		t.Fatal(err)
	}
	again, err := markMonitorRoots(3, []string{site}, mark, statDevice, roots)
	if err == nil || len(again) != 0 || calls != 1 {
		t.Fatalf("marked replacement %v calls=%d err=%v", again, calls, err)
	}
	resolved, err := resolveWatchRootLinks(marks)
	if err != nil || len(resolved) != 1 || resolved[0].path != site {
		t.Fatalf("placement followed replacement %v %v", resolved, err)
	}
}

func TestRealtimePlacementRootBoundaries(t *testing.T) {
	idx := indexPlacementRoots([]watchRootMark{{path: "/srv/a/", discovered: true}, {path: "/srv/a/b", discovered: true}}, false)
	for _, tc := range []struct {
		path      string
		dir, want bool
	}{
		{"/srv/a", true, true}, {"/srv/a/x", false, true}, {"/srv/a/b/x", false, true},
		{"/srv", true, true}, {"/srv", false, false}, {"/srv/ab", true, false}, {"/srv/ab/x", false, false},
	} {
		if got := idx.contains(tc.path, tc.dir); got != tc.want {
			t.Errorf("%s dir=%v got %v, want %v", tc.path, tc.dir, got, tc.want)
		}
	}
	if !indexPlacementRoots([]watchRootMark{{path: "/"}}, false).contains("/index.php", false) {
		t.Fatal("filesystem root missed")
	}
}
