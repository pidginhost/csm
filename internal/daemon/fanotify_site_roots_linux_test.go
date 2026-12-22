//go:build linux

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// plainSites is a host without a panel whose web servers declare roots.
// calls counts the discoveries made.
type plainSites struct {
	mu    sync.Mutex
	roots []string
	calls int
}

func newPlainSites(t *testing.T, roots ...string) *plainSites {
	t.Helper()
	panel := platform.PanelNone
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	if !platform.SetOverrides(platform.Overrides{Panel: &panel}) {
		t.Fatal("panel fixture refused")
	}
	s := &plainSites{}
	s.set(roots...)
	t.Cleanup(checks.StubSiteDiscoveryForTest(func() checks.SiteRoots {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.calls++
		snap := checks.SiteRoots{Complete: true}
		for _, root := range s.roots {
			snap.Roots = append(snap.Roots, checks.SiteRoot{Path: root, Sources: []checks.SiteSource{{Family: platform.WSNginx, Kind: "root", Path: root}}})
		}
		return snap
	}))
	return s
}

func (s *plainSites) set(roots ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roots = slices.Sorted(slices.Values(roots))
}

func (s *plainSites) take() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.calls
	s.calls = 0
	return n
}

func siteDirs(t *testing.T, base string, rels ...string) []string {
	t.Helper()
	out := make([]string, len(rels))
	for i, rel := range rels {
		out[i] = filepath.Join(base, rel)
		if err := os.MkdirAll(out[i], 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

var globCharSites = []string{"[br", "a*b", `back\slash`, "q?x", "plain", "plain/nested"}

// One startup discovery supplies both pattern sets and the marked paths.
// Each discovered site is marked by its literal path and admits writes by
// whole components; the event path makes no discovery of its own.
func TestRealtimeMonitorCoversDiscoveredSites(t *testing.T) {
	base := t.TempDir()
	sites := siteDirs(t, base, globCharSites...)
	stub := newPlainSites(t, sites...)
	cfg := &config.Config{StatePath: t.TempDir()}

	php, doc := checks.RealtimeRootPatterns(cfg)
	if n := stub.take(); n != 1 {
		t.Fatalf("startup capture ran %d discoveries, want 1", n)
	}
	mounts := fanotifyMountPaths(php)
	if len(php) != len(sites) || !slices.Equal(php, doc) {
		t.Fatalf("php %q doc %q, want one pattern per site", php, doc)
	}
	for _, pattern := range php {
		if anchor := fanotifyMountAnchor(pattern); !slices.Contains(sites, anchor) {
			t.Errorf("anchor of %q = %q, want its literal site", pattern, anchor)
		}
	}
	for _, site := range sites {
		if !slices.Contains(mounts, site) {
			t.Errorf("mount paths %q miss the literal site %q", mounts, site)
		}
	}

	// The fixture lives under a temporary root, which admits every write on
	// its own, so test the root predicates the event filter applies.
	fm := newFileMonitorCore(cfg, make(chan alert.Finding, 1))
	stub.take()
	for _, site := range sites {
		for _, name := range []string{"x.cgi", "deep/x.pl"} {
			if path := filepath.Join(site, name); !fm.isInteresting(path) || !fm.underAccountOrConfiguredDocRoot(path) || !fm.underDocRoot(path) {
				t.Errorf("write %s in a discovered site is outside its document root", path)
			}
		}
		if path := filepath.Join(site, "php.ini"); !fm.webRootPatterns.matches(path) {
			t.Errorf("%s not admitted as PHP configuration", path)
		}
	}
	siteDirs(t, base, "a*bc", "axb", "plainx", "q")
	for _, rel := range []string{"a*bc/x.cgi", "axb/x.cgi", "plainx/x.cgi", "q/x.cgi", "x.cgi", "a*bc/php.ini"} {
		if path := filepath.Join(base, rel); fm.underAccountOrConfiguredDocRoot(path) || fm.webRootPatterns.matches(path) {
			t.Errorf("lookalike %s admitted", rel)
		}
	}
	for _, path := range []string{"/home/alice/x.pl", "/tmp/x.php", "/var/tmp/x"} {
		if !fm.isInteresting(path) {
			t.Errorf("home or temporary write %s lost its monitoring", path)
		}
	}
	if n := stub.take(); n != 0 {
		t.Fatalf("event decisions ran %d discoveries, want 0", n)
	}
}

// A configured glob keeps matching as a glob beside the literal sites.
func TestRealtimeMonitorKeepsConfiguredGlobs(t *testing.T) {
	base := t.TempDir()
	sites := siteDirs(t, base, "a*b")
	siteDirs(t, base, "tenant/htdocs")
	newPlainSites(t, sites...)
	glob := filepath.Join(base, "*", "htdocs")
	fm := newFileMonitorCore(&config.Config{StatePath: t.TempDir(), AccountRoots: []string{glob}}, make(chan alert.Finding, 1))
	if !slices.Contains(fm.docRootPatterns.patterns, glob) || !slices.Contains(fanotifyMountPaths(fm.webRootPatterns.patterns), base) {
		t.Fatalf("configured glob lost: doc %q php %q", fm.docRootPatterns.patterns, fm.webRootPatterns.patterns)
	}
	for _, rel := range []string{"tenant/htdocs/x.cgi", "a*b/x.cgi"} {
		if !fm.underDocRoot(filepath.Join(base, rel)) {
			t.Errorf("%s not admitted", rel)
		}
	}
	if fm.underDocRoot(filepath.Join(base, "tenant/x.cgi")) {
		t.Error("a configured glob matched its parent")
	}
}

// Real-time monitoring keeps the conventional public_html rule beside what
// discovery found, complete or not. Configured account_roots replace it, as
// they always have.
func TestRealtimePublicHTMLFallback(t *testing.T) {
	const guessed = "/srv/site/public_html/login.html"
	for _, tc := range []struct {
		name  string
		sites []string
		roots []string
		want  bool
	}{
		{"nothing discovered", nil, nil, true},
		{"beside a discovered site", []string{"/srv/other"}, nil, true},
		{"account_roots configured", []string{"/srv/other"}, []string{"/srv/mine"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newPlainSites(t, tc.sites...)
			fm := newFileMonitorCore(&config.Config{StatePath: t.TempDir(), AccountRoots: tc.roots}, make(chan alert.Finding, 1))
			if got := fm.underDocRoot(guessed); got != tc.want {
				t.Errorf("%s under a document root = %t, want %t", guessed, got, tc.want)
			}
			for _, root := range append(tc.sites, tc.roots...) {
				if !fm.underDocRoot(root + "/login.html") {
					t.Errorf("site %s not monitored", root)
				}
			}
			if !fm.isInteresting("/home/alice/public_html/x.pl") {
				t.Error("home monitoring lost")
			}
		})
	}
}

// A panel host that reports no home root has no pattern to match, and keeps
// the conventional rule. One that has patterns uses only those.
func TestRealtimePanelPublicHTMLFallback(t *testing.T) {
	const guessed = "/srv/site/public_html/login.html"
	var fm FileMonitor
	for _, tc := range []struct {
		name     string
		patterns []string
		want     bool
	}{
		{"unset", nil, true},
		{"no home roots", []string{}, true},
		{"home roots", []string{"/home/*/public_html"}, false},
	} {
		fm.docRootPatterns = newWebRootSet(tc.patterns)
		if got := fm.underDocRoot(guessed); got != tc.want {
			t.Errorf("%s: under a document root = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// A separately mounted site gets its own mark, and a mark that fails is
// reported with its path.
func TestRealtimeMountsMarkSeparateSitesAndReportFailures(t *testing.T) {
	base := t.TempDir()
	sites := siteDirs(t, base, "a*b", "q?x")
	stub := newPlainSites(t, sites...)
	php, _ := checks.RealtimeRootPatterns(&config.Config{})
	stub.take()
	devices := map[string]uint64{"/home": 1, "/tmp": 1, "/var/tmp": 1, "/dev/shm": 2, sites[0]: 3, sites[1]: 4}
	var marked []string
	mark := func(_ int, _ uint, _ uint64, _ int, path string) error {
		if path == sites[1] {
			return unix.EACCES
		}
		marked = append(marked, path)
		return nil
	}
	marks, err := markWatchRoots(3, fanotifyMountPaths(php), mark, fakeDevStat(devices))
	if !errors.Is(err, unix.EACCES) || !strings.Contains(err.Error(), sites[1]) {
		t.Fatalf("failed site mark not reported: %v", err)
	}
	if !slices.Contains(marked, sites[0]) || slices.ContainsFunc(marks, func(m watchRootMark) bool { return m.path == sites[1] }) {
		t.Fatalf("marked %q, marks %+v", marked, marks)
	}
}

// The exec and dropper indexes read a fresh discovery on their periodic
// refresh. Admission patterns change only when the monitor is recreated.
func TestRealtimeIndexesRefreshFromFreshDiscovery(t *testing.T) {
	base := t.TempDir()
	sites := siteDirs(t, base, "a*b", "new")
	stub := newPlainSites(t, sites[0])
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Thresholds.DropperDetection = true

	exec := newDocrootExecMonitor(cfg, make(chan alert.Finding, 1))
	fm := newFileMonitorCore(cfg, make(chan alert.Finding, 1))
	old, added := filepath.Join(sites[0], "x"), filepath.Join(sites[1], "x")
	if exec.roots.Load().Lookup(old) != sites[0] || fm.dropperDocroots.Load().Lookup(old) != sites[0] {
		t.Fatal("indexes miss the literal site at startup")
	}
	stub.set(sites[1])
	stub.take()
	exec.refreshRoots()
	fm.refreshDropperDocroots()
	if n := stub.take(); n != 2 {
		t.Fatalf("two refreshes ran %d discoveries, want 2", n)
	}
	if exec.roots.Load().Lookup(added) != sites[1] || exec.roots.Load().Lookup(old) != "" ||
		fm.dropperDocroots.Load().Lookup(added) != sites[1] || fm.dropperDocroots.Load().Lookup(old) != "" {
		t.Fatal("refresh kept the retargeted site")
	}
	if fm.underDocRoot(added) {
		t.Fatal("a running monitor took a new site without being recreated")
	}
	if !newFileMonitorCore(cfg, make(chan alert.Finding, 1)).underDocRoot(added) {
		t.Fatal("a recreated monitor misses the new site")
	}
}
