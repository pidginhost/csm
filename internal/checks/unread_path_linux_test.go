package checks

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"golang.org/x/sys/unix"
)

// unreadPathHost runs one check through the runner and the store.
type unreadPathHost struct {
	check string
	fn    CheckFunc
	st    *state.Store
}

func newUnreadPathHost(t *testing.T, check string, fn CheckFunc) *unreadPathHost {
	t.Helper()
	// The counters live as long as the process, so other tests can fill them.
	sites, runs := unreadSiteRuns.runs, incompleteRuns.runs
	unreadSiteRuns.runs, incompleteRuns.runs = nil, nil
	t.Cleanup(func() { unreadSiteRuns.runs, incompleteRuns.runs = sites, runs })
	return &unreadPathHost{check, fn, newCrontabTestStore(t)}
}

// scan stores a finding for each file, scans and returns the files that still
// have one.
func (h *unreadPathHost) scan(t *testing.T, finding string, files ...string) []string {
	t.Helper()
	var stored []alert.Finding
	for _, file := range files {
		stored = append(stored, alert.Finding{Check: finding, Message: "stored " + file, FilePath: file, Severity: alert.High})
	}
	h.st.SetLatestFindings(stored)
	ctx, gaps := WithCoverageGaps(t.Context())
	found, purge := runParallelWithContext(ctx, &config.Config{}, h.st, []namedCheck{{h.check, h.fn}}, "deep", false)
	StoreLatestScanFindingsWithCoverage(h.st, purge, found, gaps.Snapshot())
	var got []string
	for _, f := range h.st.LatestFindings() {
		if strings.HasPrefix(f.Message, "stored ") {
			got = append(got, f.FilePath)
		}
	}
	slices.Sort(got)
	return got
}

func wantFiles(t *testing.T, got []string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
}

// One path of an account that cannot be read keeps the findings of that path.
// What was fixed elsewhere clears, in the same account and in others.
func TestUnreadPhishingPathKeepsOnlyItsFindings(t *testing.T) {
	for name, tc := range map[string]struct{ broken, unread string }{
		"home":      {"list alice", "alice"},
		"directory": {"list alice/public_html/kit", "alice/public_html/kit"},
		"page":      {"open alice/public_html/kit/login.html", "alice/public_html/kit/login.html"},
		"archive":   {"open alice/public_html/office365.zip", "alice/public_html/office365.zip"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			withAccountHomeRoots(t, root)
			path := func(rel string) string { return filepath.Join(root, rel) }
			mustWrite(t, path("alice/public_html/kit/login.html"), strings.Repeat("<p>clean</p>\n", 400))
			mustWrite(t, path("alice/public_html/office365.zip"), strings.Repeat("x", 2000))
			mustWrite(t, path("bob/public_html/index.html"), "<p>clean</p>")
			fail := func(op, name string) error {
				if op+" "+strings.TrimPrefix(name, root+"/") == tc.broken {
					return &os.PathError{Op: op, Path: name, Err: syscall.EIO}
				}
				return nil
			}
			withMockOS(t, &mockOS{
				readDir: func(name string) ([]os.DirEntry, error) {
					if err := fail("list", name); err != nil {
						return nil, err
					}
					return os.ReadDir(name)
				},
				open: func(name string) (*os.File, error) {
					if err := fail("open", name); err != nil {
						return nil, err
					}
					return os.Open(name)
				},
				stat: os.Stat, lstat: os.Lstat,
			})
			useZipLister(t, zipListerFunc(func(context.Context, *os.File, int64, uint64, func(string, bool) error) error { return nil }))
			files := []string{
				path("alice/public_html/kit/login.html"), path("alice/public_html/office365.zip"),
				path("alice/public_html/fixed.html"), path("bob/public_html/fixed.html"),
			}
			want := slices.DeleteFunc(slices.Clone(files), func(file string) bool {
				return file != path(tc.unread) && !strings.HasPrefix(file, path(tc.unread)+"/")
			})
			h := newUnreadPathHost(t, "phishing", CheckPhishing)
			for range stuckCheckRuns {
				wantFiles(t, h.scan(t, "phishing_page", files...), want...)
			}
			if got := SitesStayingUnread(); !slices.Equal(got[path(tc.unread)], []string{"phishing"}) || len(got) != 1 {
				t.Errorf("reported %v, want %s", got, path(tc.unread))
			}
			if got := ChecksStayingIncomplete(); len(got) != 0 {
				t.Errorf("the whole check counts as incomplete: %v", got)
			}
		})
	}
}

// The finding of a suspected phishing directory names the directory, but its
// proof is a page inside. An account that keeps the page from being read must
// not clear it.
func TestUnreadPageKeepsItsPhishingDirectory(t *testing.T) {
	for _, tc := range []string{"open", "read", "lease"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			withAccountHomeRoots(t, root)
			dir := filepath.Join(root, "alice/public_html/WashingtonGolf")
			page := filepath.Join(dir, "invite.html")
			mustWrite(t, page, `<form action="https://collect.example.net/p"><input type="email"><input type="password"></form>`)
			fixed := filepath.Join(root, "alice/public_html/WashingtonTennis")
			mustWrite(t, filepath.Join(fixed, "invite.html"), "<p>clean</p>")
			h := newUnreadPathHost(t, "phishing", CheckPhishing)
			// Without the failure the scan reports the directory again.
			wantFiles(t, h.scan(t, "phishing_directory", dir, fixed))
			if !hasFindingPath(h.st.LatestFindings(), "phishing_directory", dir) {
				t.Fatal("the page is not a phishing page")
			}
			if tc == "lease" {
				holdLease(t, page)
			} else {
				withMockOS(t, &mockOS{
					readDir: os.ReadDir, stat: os.Stat, lstat: os.Lstat,
					open: func(name string) (*os.File, error) {
						switch {
						case name != page:
							return os.Open(name)
						case tc == "read":
							// A write-only file opens, but does not read.
							return os.OpenFile(name, os.O_WRONLY, 0)
						}
						return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EIO}
					},
				})
			}
			for range stuckCheckRuns {
				wantFiles(t, h.scan(t, "phishing_directory", dir, fixed, filepath.Join(root, "bob/public_html/WashingtonGolf")), dir)
			}
			if got := SitesStayingUnread(); len(got) != 1 || len(got[page]) != 1 {
				t.Errorf("reported %v, want %s", got, page)
			}
		})
	}
}

// holdLease keeps nonblocking opens of path out until the test ends.
func holdLease(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	signal.Ignore(unix.SIGIO)
	t.Cleanup(func() {
		_, _ = unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
		_ = f.Close()
		signal.Reset(unix.SIGIO)
	})
	if _, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skipf("no lease support: %v", err)
	}
}

// Without the list of homes nothing can clear, and the operator learns which
// directory is missing.
func TestUnreadHomeRootIsNamed(t *testing.T) {
	root := t.TempDir()
	withAccountHomeRoots(t, root)
	withMockOS(t, &mockOS{readDir: func(name string) ([]os.DirEntry, error) {
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EIO}
	}})
	h := newUnreadPathHost(t, "phishing", CheckPhishing)
	file := filepath.Join(root, "bob/public_html/login.html")
	for range stuckCheckRuns {
		wantFiles(t, h.scan(t, "phishing_page", file), file)
	}
	if got := SitesStayingUnread(); len(got[root]) != 1 || len(got) != 1 {
		t.Errorf("reported %v, want %s", got, root)
	}
	if got := ChecksStayingIncomplete(); got["phishing"] != stuckCheckRuns {
		t.Errorf("incomplete checks = %v", got)
	}
}

// The findings of an account with very many unread paths stay with the
// account, and so does the memory they take.
func TestManyUnreadPathsStayWithTheirRoot(t *testing.T) {
	ctx, whole := withIncompleteCheckCollector(t.Context())
	ctx, paths := withCoveragePathCollector(ctx)
	alice, bob := withUnreadPaths(ctx, "/home/alice"), withUnreadPaths(ctx, "/home/bob")
	for i := range 10 * maxUnreadPathsPerRoot {
		markUnreadPath(alice, "phishing", fmt.Sprintf("/home/alice/public_html/%d.zip", i))
	}
	markUnreadPath(bob, "phishing", "/home/bob/public_html/a.zip")
	got := paths.unreadSites("phishing")
	if len(got) != maxUnreadPathsPerRoot+2 || !got["/home/alice"] || !got["/home/bob/public_html/a.zip"] || got["/home/bob"] {
		t.Errorf("%d unread paths, home of alice %v, home of bob %v", len(got), got["/home/alice"], got["/home/bob"])
	}
	if whole.contains("phishing") {
		t.Error("one account made the whole check incomplete")
	}
}

type exposureHost struct {
	*unreadPathHost
	root string
	// answers are the probe results by URL path. The rest gets no answer.
	answers map[string]probeResult
	probes  map[string]int
	delay   time.Duration
}

func (h *exposureHost) probe(_ context.Context, domain, _, urlPath string) probeResult {
	h.probes[domain+urlPath]++
	time.Sleep(h.delay)
	return h.answers[domain+urlPath]
}

func (h *exposureHost) probeComplete(ctx context.Context, domain, host, urlPath string) probeResult {
	return h.probe(ctx, domain, host, urlPath)
}

func (h *exposureHost) path(rel string) string { return filepath.Join(h.root, rel) }

var (
	blockedProbe = probeResult{status: 403, contentType: "text/html", reachable: true}
	servedProbe  = probeResult{status: 200, contentType: "text/plain", reachable: true}
)

// newExposureHost has the sites of alice and bob. Each run is due at once.
func newExposureHost(t *testing.T) *exposureHost {
	t.Helper()
	h := &exposureHost{root: t.TempDir(), answers: map[string]probeResult{}, probes: map[string]int{}}
	h.unreadPathHost = newUnreadPathHost(t, "exposed_files", CheckExposedFiles)
	h.addSite(t, "alice", "192.0.2.10:443")
	h.addSite(t, "bob", "192.0.2.10:443")
	previous := userdataDomainsPath
	userdataDomainsPath = h.path("userdatadomains")
	interval := checkThrottleMin["exposed_files"]
	checkThrottleMin["exposed_files"] = 0
	t.Cleanup(func() { userdataDomainsPath, checkThrottleMin["exposed_files"] = previous, interval })
	withFakeProbe(t, h)
	return h
}

func (h *exposureHost) addSite(t *testing.T, user, address string) {
	t.Helper()
	h.addVhost(t, user, user, user+"/public_html", address)
}

// addRoot gives user a further document root, served as <name>.example.com.
func (h *exposureHost) addRoot(t *testing.T, user, name string) {
	t.Helper()
	h.addVhost(t, user, name, user+"/"+name, "192.0.2.10:443")
}

func (h *exposureHost) addVhost(t *testing.T, user, name, dir, address string) {
	t.Helper()
	docroot := h.path(dir)
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(h.path("userdatadomains"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fmt.Fprintf(f, "%[1]s.example.com: %[4]s==root==main==%[1]s.example.com==%[2]s====%[3]s\n", name, docroot, address, user)
	if err = errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestUnreadExposurePathKeepsOnlyItsFindings(t *testing.T) {
	for name, tc := range map[string]struct {
		setup  func(t *testing.T, h *exposureHost)
		unread string
	}{
		"no answer": {func(t *testing.T, h *exposureHost) {
			delete(h.answers, "alice.example.com/dir/a.sql")
		}, "alice/public_html/dir/a.sql"},
		"no phpinfo answer": {func(t *testing.T, h *exposureHost) {
			mustWrite(t, h.path("alice/public_html/phpinfo.php"), "<?php")
			h.answers["alice.example.com/phpinfo.php"] = servedProbe
			previous := fetchPHPInfoBody
			fetchPHPInfoBody = func(context.Context, string, string, string, string) ([]byte, bool) { return nil, false }
			t.Cleanup(func() { fetchPHPInfoBody = previous })
		}, "alice/public_html/phpinfo.php"},
		"directory": {func(t *testing.T, h *exposureHost) {
			withMockOS(t, &mockOS{
				readFile: os.ReadFile, stat: os.Stat, lstat: os.Lstat, open: os.Open,
				readDir: func(name string) ([]os.DirEntry, error) {
					if name == h.path("alice/public_html/dir") {
						return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EIO}
					}
					return os.ReadDir(name)
				},
			})
		}, "alice/public_html/dir"},
		"repository marker": {func(t *testing.T, h *exposureHost) {
			mustWrite(t, h.path("alice/public_html/.git/HEAD"), "ref")
			withMockOS(t, &mockOS{
				readFile: os.ReadFile, readDir: os.ReadDir, lstat: os.Lstat, open: os.Open,
				stat: func(name string) (os.FileInfo, error) {
					if name == h.path("alice/public_html/.git/HEAD") {
						return nil, &os.PathError{Op: "stat", Path: name, Err: syscall.EIO}
					}
					return os.Stat(name)
				},
			})
		}, "alice/public_html/.git/HEAD"},
		"document root link": {func(t *testing.T, h *exposureHost) {
			if err := os.RemoveAll(h.path("alice/public_html")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("public_html", h.path("alice/public_html")); err != nil {
				t.Fatal(err)
			}
		}, "alice/public_html"},
		"archive": {func(t *testing.T, h *exposureHost) {
			raw := make([]byte, zipDirectoryEndLen)
			binary.LittleEndian.PutUint32(raw[0:4], zipDirectoryEndSignature)
			binary.LittleEndian.PutUint16(raw[8:10], 1)
			binary.LittleEndian.PutUint16(raw[10:12], 1)
			binary.LittleEndian.PutUint32(raw[12:16], archiveDirectoryScanByteLimit+1)
			mustWrite(t, h.path("alice/public_html/site.zip"), string(raw))
		}, "alice/public_html/site.zip"},
		"no address": {func(t *testing.T, h *exposureHost) {
			if err := os.Remove(h.path("userdatadomains")); err != nil {
				t.Fatal(err)
			}
			h.addSite(t, "alice", "")
			h.addSite(t, "bob", "192.0.2.10:443")
		}, "alice/public_html"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newExposureHost(t)
			for _, user := range []string{"alice", "bob"} {
				for _, rel := range []string{"/b.sql", "/dir/a.sql"} {
					mustWrite(t, h.path(user+"/public_html"+rel), "-- dump")
					h.answers[user+".example.com"+rel] = blockedProbe
				}
			}
			tc.setup(t, h)
			files := []string{
				h.path("alice/public_html/b.sql"), h.path("alice/public_html/dir/a.sql"), h.path("alice/public_html/phpinfo.php"),
				h.path("alice/public_html/site.zip"), h.path("alice/public_html/.git/HEAD"),
				h.path("bob/public_html/b.sql"), h.path("bob/public_html/dir/a.sql"), h.path("bob/public_html/gone.sql"),
			}
			want := slices.DeleteFunc(slices.Clone(files), func(file string) bool {
				return file != h.path(tc.unread) && !strings.HasPrefix(file, h.path(tc.unread)+"/")
			})
			for range stuckCheckRuns {
				wantFiles(t, h.scan(t, "web_exposed_db_dump", files...), want...)
			}
			if got := SitesStayingUnread(); !slices.Equal(got[h.path(tc.unread)], []string{"exposed_files"}) || len(got) != 1 {
				t.Errorf("reported %v, want %s", got, h.path(tc.unread))
			}
			if got := ChecksStayingIncomplete(); len(got) != 0 {
				t.Errorf("the whole check counts as incomplete: %v", got)
			}
		})
	}
}

// Other domains of a document root do not matter once one can be asked.
func TestAliasWithoutAddressDoesNotHoldItsDocumentRoot(t *testing.T) {
	h := newExposureHost(t)
	mustWrite(t, h.path("userdatadomains"), fmt.Sprintf(
		"alias.example.com: alice==root==parked==alice.example.com==%[1]s====\nalice.example.com: alice==root==main==alice.example.com==%[1]s====192.0.2.10:443\n",
		h.path("alice/public_html")))
	wantFiles(t, h.scan(t, "web_exposed_db_dump", h.path("alice/public_html/gone.sql")))
}

func TestBrokenDomainMapIsNamed(t *testing.T) {
	h := newExposureHost(t)
	mustWrite(t, h.path("userdatadomains"), "no map\n")
	file := h.path("bob/public_html/b.sql")
	for range stuckCheckRuns {
		wantFiles(t, h.scan(t, "web_exposed_db_dump", file), file)
	}
	if got := SitesStayingUnread(); len(got) != 1 || len(got[userdataDomainsPath]) != 1 {
		t.Errorf("reported %v, want %s", got, userdataDomainsPath)
	}
}

// A site too large for one scan is reported, but each of its earlier findings
// is still judged on its own.
func TestExposureLimitsDoNotHoldFixedFindings(t *testing.T) {
	h := newExposureHost(t)
	docroot := h.path("alice/public_html")
	for i := range exposureMaxFilesPerRoot {
		mustWrite(t, filepath.Join(docroot, "a", fmt.Sprintf("%d.txt", i)), "")
	}
	mustWrite(t, h.path("carol/x.sql"), "-- dump")
	for _, name := range []string{"served.sql", "blocked.sql", "silent.sql"} {
		mustWrite(t, filepath.Join(docroot, "b", name), "-- dump")
	}
	if err := os.Symlink(h.path("carol"), filepath.Join(docroot, "c")); err != nil {
		t.Fatal(err)
	}
	h.answers["alice.example.com/b/served.sql"] = servedProbe
	h.answers["alice.example.com/b/blocked.sql"] = blockedProbe
	h.answers["alice.example.com/c/x.sql"] = servedProbe
	silent := filepath.Join(docroot, "b/silent.sql")
	for range stuckCheckRuns {
		wantFiles(t, h.scan(t, "web_exposed_db_dump", filepath.Join(docroot, "b/served.sql"), filepath.Join(docroot, "b/blocked.sql"), silent,
			filepath.Join(docroot, "b/gone.sql"), filepath.Join(docroot, "c/x.sql"), docroot+"2/x.sql", h.path("bob/public_html/gone.sql")), silent)
		if !hasFindingPath(slices.DeleteFunc(h.st.LatestFindings(), func(f alert.Finding) bool {
			return strings.HasPrefix(f.Message, "stored ")
		}), "web_exposed_db_dump", filepath.Join(docroot, "b/served.sql")) {
			t.Error("a file that is still served lost its finding")
		}
	}
	for asked := range h.probes {
		if strings.Contains(asked, "/c/") || strings.Contains(asked, "gone") {
			t.Errorf("asked for %s, which the walk would not reach", asked)
		}
	}
	// The path without an answer is more specific than its site.
	if got := slices.Sorted(maps.Keys(SitesStayingUnread())); !slices.Equal(got, []string{silent}) {
		t.Errorf("reported %q", got)
	}
	h.answers["alice.example.com/b/silent.sql"] = blockedProbe
	wantFiles(t, h.scan(t, "web_exposed_db_dump", silent))
	if got := slices.Sorted(maps.Keys(SitesStayingUnread())); !slices.Equal(got, []string{docroot}) {
		t.Errorf("reported %q, want the site that is too large", got)
	}
}

// The web server of an account decides how long each probe waits. It must not
// use up the time of the other accounts.
func TestSlowSiteDoesNotHoldOtherAccounts(t *testing.T) {
	h := newExposureHost(t)
	previous := exposureAccountTime
	exposureAccountTime = 20 * time.Millisecond
	t.Cleanup(func() { exposureAccountTime = previous })
	h.delay = 30 * time.Millisecond
	var files []string
	for i := range 5 {
		file := h.path(fmt.Sprintf("alice/public_html/%d.sql", i))
		mustWrite(t, file, "-- dump")
		files = append(files, file)
	}
	mustWrite(t, h.path("bob/public_html/b.sql"), "-- dump")
	h.answers["alice.example.com/0.sql"] = blockedProbe
	h.answers["bob.example.com/b.sql"] = servedProbe
	fixed := h.path("bob/public_html/fixed.sql")
	wantFiles(t, h.scan(t, "web_exposed_db_dump", append(files, fixed)...), files[1:]...)
	if len(h.probes) != 2 {
		t.Errorf("asked %v, want one file of each account", h.probes)
	}
	if !hasFindingPath(h.st.LatestFindings(), "web_exposed_db_dump", h.path("bob/public_html/b.sql")) {
		t.Error("the other account was not checked")
	}
}

// An account also decides how many archives there are and how long it takes to
// read them.
func TestManyArchivesDoNotHoldOtherAccounts(t *testing.T) {
	h := newExposureHost(t)
	previous := exposureAccountTime
	exposureAccountTime = 20 * time.Millisecond
	t.Cleanup(func() { exposureAccountTime = previous })
	opened := map[string]int{}
	withMockOS(t, &mockOS{
		readFile: os.ReadFile, readDir: os.ReadDir, stat: os.Stat, lstat: os.Lstat,
		open: func(name string) (*os.File, error) {
			if strings.HasSuffix(name, ".zip") {
				opened[filepath.Base(name)]++
				time.Sleep(30 * time.Millisecond)
			}
			return os.Open(name)
		},
	})
	var files []string
	for i := range 5 {
		file := h.path(fmt.Sprintf("alice/public_html/%d.zip", i))
		mustWrite(t, file, "no archive")
		files = append(files, file)
	}
	mustWrite(t, h.path("alice/public_html/z.txt"), "text")
	mustWrite(t, h.path("alice/public_html/z.sql"), "-- dump")
	files = append(files, h.path("alice/public_html/z.sql"))
	mustWrite(t, h.path("bob/public_html/bob.zip"), "no archive")
	other := []string{h.path("alice/public_html/z.txt"), h.path("bob/public_html/bob.zip")}
	wantFiles(t, h.scan(t, "web_exposed_backup_archive", append(slices.Clone(files), other...)...), files[1:]...)
	if want := map[string]int{"0.zip": 1, "bob.zip": 1}; !maps.Equal(opened, want) || len(h.probes) != 0 {
		t.Errorf("read %v and asked %v, want one archive of each account", opened, h.probes)
	}
}

// A site that takes long to list still gets its files checked, but it uses the
// time of the other sites of its account.
func TestSlowListingCountsForItsAccount(t *testing.T) {
	h := newExposureHost(t)
	h.addRoot(t, "alice", "second")
	previous := exposureAccountTime
	exposureAccountTime = 20 * time.Millisecond
	t.Cleanup(func() { exposureAccountTime = previous })
	withMockOS(t, &mockOS{
		readFile: os.ReadFile, stat: os.Stat, lstat: os.Lstat, open: os.Open,
		readDir: func(name string) ([]os.DirEntry, error) {
			if strings.HasPrefix(name, h.path("alice")) {
				time.Sleep(30 * time.Millisecond)
			}
			return os.ReadDir(name)
		},
	})
	fixed, second := h.path("alice/public_html/a.sql"), h.path("alice/second/a.sql")
	mustWrite(t, fixed, "-- dump")
	mustWrite(t, second, "-- dump")
	h.answers["alice.example.com/a.sql"] = blockedProbe
	h.answers["second.example.com/a.sql"] = blockedProbe
	wantFiles(t, h.scan(t, "web_exposed_db_dump", fixed, second, h.path("bob/public_html/gone.sql")), second)
}

// Whatever one scan of a slow account leaves out, a later one gets to, also
// when the daemon restarts in between.
func TestLaterScansReachTheRestOfASlowAccount(t *testing.T) {
	h := newExposureHost(t)
	for _, name := range []string{"second", "third"} {
		h.addRoot(t, "alice", name)
	}
	previous := exposureAccountTime
	exposureAccountTime = 20 * time.Millisecond
	t.Cleanup(func() { exposureAccountTime = previous })
	h.delay = 30 * time.Millisecond
	want := map[string]int{}
	for i := range 3 {
		mustWrite(t, h.path(fmt.Sprintf("alice/public_html/%d.sql", i)), "-- dump")
		mustWrite(t, h.path(fmt.Sprintf("alice/second/%d.sql", i)), "-- dump")
		want[fmt.Sprintf("alice.example.com/%d.sql", i)] = 1
		want[fmt.Sprintf("second.example.com/%d.sql", i)] = 1
	}
	leak := h.path("alice/third/leak.sql")
	mustWrite(t, leak, "-- dump")
	want["third.example.com/leak.sql"] = 3
	h.answers["third.example.com/leak.sql"] = servedProbe
	dir, asked := t.TempDir(), map[string]int{}
	for scan := range 9 {
		st, err := state.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		run := func(dryRun bool) []alert.Finding {
			clear(h.probes)
			found, _ := runParallelWithContext(t.Context(), &config.Config{}, st, []namedCheck{{h.check, h.fn}}, "deep", dryRun)
			return found
		}
		if scan == 0 {
			// The findings of a preview are not kept, so it must not count.
			run(true)
		}
		found := run(false)
		for path := range h.probes {
			asked[path]++
		}
		if scan == 2 && !hasFindingPath(found, "web_exposed_db_dump", leak) {
			t.Error("the third site was not checked by the third scan")
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !maps.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
}

// Several slow accounts together must not use up the time of the check. The
// ones left out keep their findings and go first in the next scan, wherever
// the panel lists them.
func TestSlowAccountsShareTheTimeOfTheCheck(t *testing.T) {
	h := newExposureHost(t)
	h.addSite(t, "carol", "192.0.2.10:443")
	h.addRoot(t, "carol", "shop")
	previous := exposureScanTime
	exposureScanTime = 20 * time.Millisecond
	t.Cleanup(func() { exposureScanTime = previous })
	h.delay = 30 * time.Millisecond
	fixed := map[string][]string{}
	for _, user := range []string{"alice", "bob", "carol"} {
		mustWrite(t, h.path(user+"/public_html/a.sql"), "-- dump")
		h.answers[user+".example.com/a.sql"] = servedProbe
		fixed[user] = []string{h.path(user + "/public_html/gone.sql")}
	}
	fixed["carol"] = append(fixed["carol"], h.path("carol/shop/gone.sql"))
	every := slices.Concat(fixed["alice"], fixed["bob"], fixed["carol"])
	sites, err := os.ReadFile(h.path("userdatadomains"))
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.SplitAfter(strings.TrimSuffix(string(sites), "\n")+"\n", "\n")
	for _, user := range []string{"alice", "bob", "carol", "alice", "bob"} {
		clear(h.probes)
		wantFiles(t, h.scan(t, "web_exposed_db_dump", every...), slices.DeleteFunc(slices.Clone(every), func(file string) bool {
			return slices.Contains(fixed[user], file)
		})...)
		if want := map[string]int{user + ".example.com/a.sql": 1}; !maps.Equal(h.probes, want) {
			t.Errorf("asked %v, want %v", h.probes, want)
		}
		if got := ChecksStayingIncomplete(); len(got) != 0 {
			t.Errorf("the whole check counts as incomplete: %v", got)
		}
		slices.Reverse(rows)
		mustWrite(t, h.path("userdatadomains"), strings.Join(rows, ""))
	}
	// With time for all of them, no account is left out.
	exposureScanTime = time.Minute
	wantFiles(t, h.scan(t, "web_exposed_db_dump", every...))
	if left, ok := h.st.GetRaw(exposureCursorKey); ok {
		t.Errorf("position %s is left", left)
	}
}

// The last account may start just before the time is up, and its last site
// may still take one listing and one file.
func TestExposureScanEndsBeforeItsTimeout(t *testing.T) {
	file := 4 * exposureProbeTotalTimeout
	if longest := exposureScanTime + 2*exposureAccountTime + file; longest >= timeoutFor("exposed_files") {
		t.Errorf("a scan can take %s, but the check stops after %s", longest, timeoutFor("exposed_files"))
	}
}

// An account decides how many folders there are to list.
func TestSlowListingStops(t *testing.T) {
	h := newExposureHost(t)
	previous := exposureAccountTime
	exposureAccountTime = 20 * time.Millisecond
	t.Cleanup(func() { exposureAccountTime = previous })
	docroot, listed := h.path("alice/public_html"), 0
	withMockOS(t, &mockOS{
		readFile: os.ReadFile, stat: os.Stat, lstat: os.Lstat, open: os.Open,
		readDir: func(name string) ([]os.DirEntry, error) {
			if strings.HasPrefix(name, docroot) {
				listed++
				time.Sleep(30 * time.Millisecond)
			}
			return os.ReadDir(name)
		},
	})
	mustWrite(t, filepath.Join(docroot, "a.sql"), "-- dump")
	h.answers["alice.example.com/a.sql"] = servedProbe
	for i := range 10 {
		mustWrite(t, filepath.Join(docroot, fmt.Sprint(i), "b.sql"), "-- dump")
	}
	deep := filepath.Join(docroot, "9/b.sql")
	for range stuckCheckRuns {
		listed = 0
		wantFiles(t, h.scan(t, "web_exposed_db_dump", deep, filepath.Join(docroot, "9/gone.sql")), deep)
		if listed != 1 {
			t.Errorf("listed %d folders, want 1", listed)
		}
		if !hasFindingPath(h.st.LatestFindings(), "web_exposed_db_dump", filepath.Join(docroot, "a.sql")) {
			t.Error("a listed file was not checked")
		}
	}
	h.answers["alice.example.com/9/b.sql"] = blockedProbe
	wantFiles(t, h.scan(t, "web_exposed_db_dump", deep))
	if got := slices.Sorted(maps.Keys(SitesStayingUnread())); !slices.Equal(got, []string{docroot}) {
		t.Errorf("reported %q, want the site that takes too long", got)
	}
}

// Without a store no later scan takes over, so one scan has to get to
// everything, and slow accounts must not keep it from the others.
func TestExposureScanWithoutStoreLeavesNothingOut(t *testing.T) {
	h := newExposureHost(t)
	h.addSite(t, "carol", "192.0.2.10:443")
	h.addRoot(t, "alice", "second")
	previousScan, previousAccount := exposureScanTime, exposureAccountTime
	exposureScanTime, exposureAccountTime = 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { exposureScanTime, exposureAccountTime = previousScan, previousAccount })
	h.delay = 30 * time.Millisecond
	withMockOS(t, &mockOS{
		readFile: os.ReadFile, stat: os.Stat, lstat: os.Lstat, open: os.Open,
		readDir: func(name string) ([]os.DirEntry, error) {
			if strings.HasPrefix(name, h.path("bob")) {
				time.Sleep(15 * time.Millisecond)
			}
			return os.ReadDir(name)
		},
	})
	want := map[string]int{}
	add := func(user, dir, rel string) {
		mustWrite(t, h.path(dir+rel), "-- dump")
		h.answers[user+".example.com"+rel] = servedProbe
		want[user+".example.com"+rel] = 1
	}
	for i := range 5 {
		add("alice", "alice/public_html", fmt.Sprintf("/%d.sql", i))
		add("second", "alice/second", fmt.Sprintf("/%d.sql", i))
		add("bob", "bob/public_html", fmt.Sprintf("/%d/b.sql", i))
	}
	add("carol", "carol/public_html", "/a.sql")
	found := CheckExposedFiles(t.Context(), &config.Config{}, nil)
	if !maps.Equal(h.probes, want) || len(found) != len(want) {
		t.Errorf("asked %v with %d findings, want each of %v once", h.probes, len(found), want)
	}

	// An account that uses up the whole time is the only one not finished.
	for i := range 200 {
		add("alice", "alice/public_html", fmt.Sprintf("/%d.sql", i))
	}
	clear(h.probes)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	found = CheckExposedFiles(ctx, &config.Config{}, nil)
	if ctx.Err() == nil {
		t.Error("the scan ended without its time being up")
	}
	if !hasFindingPath(found, "web_exposed_db_dump", h.path("bob/public_html/4/b.sql")) ||
		!hasFindingPath(found, "web_exposed_db_dump", h.path("carol/public_html/a.sql")) {
		t.Errorf("a slow account kept the scan from the others: asked %v", h.probes)
	}
}

// The operator who runs one scan by hand has to learn what it left out.
func TestExposureScanByHandNamesWhatItLeftOut(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(t *testing.T, h *exposureHost)
		want  []string
	}{
		"nothing": {func(*testing.T, *exposureHost) {}, nil},
		"damaged map": {func(t *testing.T, h *exposureHost) {
			mustWrite(t, h.path("userdatadomains"), "no map\n")
		}, []string{"userdatadomains"}},
		"no map": {func(t *testing.T, h *exposureHost) {
			if err := os.Remove(h.path("userdatadomains")); err != nil {
				t.Fatal(err)
			}
		}, []string{"userdatadomains"}},
		"no address": {func(t *testing.T, h *exposureHost) {
			h.addSite(t, "carol", "")
		}, []string{"carol/public_html"}},
		"wildcard without an address": {func(t *testing.T, h *exposureHost) {
			h.addVhost(t, "alice", "*.alice", "alice/wild", "")
		}, []string{"alice/wild"}},
		"no answer": {func(t *testing.T, h *exposureHost) {
			delete(h.answers, "alice.example.com/dir/a.sql")
		}, []string{"alice/public_html/dir/a.sql"}},
		"no answer, but nothing suspicious": {func(t *testing.T, h *exposureHost) {
			h.addSite(t, "carol", "192.0.2.99:443")
			mustWrite(t, h.path("carol/public_html/index.html"), "parked")
		}, nil},
		"too many files": {func(t *testing.T, h *exposureHost) {
			for i := range exposureMaxFilesPerRoot {
				mustWrite(t, h.path(fmt.Sprintf("alice/public_html/%d.txt", i)), "")
			}
			mustWrite(t, h.path("alice/public_html/0.sql"), "-- dump")
		}, []string{"alice/public_html", "alice/public_html/0.sql"}},
		"many files without an answer": {func(t *testing.T, h *exposureHost) {
			withAccountHomeRoots(t, h.root)
			for i := range maxUnreadSitesPerAccount + 1 {
				mustWrite(t, h.path(fmt.Sprintf("alice/public_html/%d.sql", i)), "-- dump")
			}
		}, []string{"alice"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newExposureHost(t)
			for _, user := range []string{"alice", "bob"} {
				mustWrite(t, h.path(user+"/public_html/dir/a.sql"), "-- dump")
				h.answers[user+".example.com/dir/a.sql"] = blockedProbe
			}
			tc.setup(t, h)
			_, left := ScanExposedFiles(t.Context(), &config.Config{})
			var want []string
			for _, rel := range tc.want {
				want = append(want, h.path(rel))
			}
			if !slices.Equal(left, want) {
				t.Errorf("left out %q, want %q", left, want)
			}
		})
	}
}

// A wildcard subdomain is a site of its own when it has its own document root.
func TestExposureScanCoversWildcardSites(t *testing.T) {
	h := newExposureHost(t)
	h.addVhost(t, "alice", "*.alice", "alice/wild", "192.0.2.10:443")
	mustWrite(t, h.path("alice/wild/backup.sql"), "-- dump")
	const page = "_.alice.example.com/backup.sql"
	h.answers[page] = servedProbe
	found, left := ScanExposedFiles(t.Context(), &config.Config{})
	if len(found) != 1 || found[0].FilePath != h.path("alice/wild/backup.sql") || len(left) != 0 {
		t.Fatalf("found %+v, left out %q", found, left)
	}
	for _, tc := range []struct {
		answer   probeResult
		resolved bool
	}{{servedProbe, false}, {blockedProbe, true}} {
		h.answers[page] = tc.answer
		got := verifyExposedFile(VerifyInput{Check: found[0].Check, Message: found[0].Message, Path: found[0].FilePath})
		if !got.Checked || got.Resolved != tc.resolved {
			t.Errorf("verify after HTTP %d = %+v", tc.answer.status, got)
		}
	}
	delete(h.answers, page)
	if _, left = ScanExposedFiles(t.Context(), &config.Config{}); !slices.Equal(left, []string{h.path("alice/wild/backup.sql")}) {
		t.Errorf("left out %q without an answer", left)
	}
}

// An account must not damage the map for everyone with a name of full length.
func TestLongestWildcardNameKeepsTheMapWhole(t *testing.T) {
	h := newExposureHost(t)
	name := "*." + strings.Repeat("a", 253-len("*..example.com"))
	h.addVhost(t, "alice", name, "alice/wild", "192.0.2.10:443")
	if _, left := ScanExposedFiles(t.Context(), &config.Config{}); len(left) != 0 {
		t.Errorf("left out %q", left)
	}
	if !loadExposureVhostIndex().complete {
		t.Error("no finding of any account can be checked again")
	}
}

// Most wildcards share the main document root. The site keeps its own name.
func TestExposureScanAsksSharedRootByItsOwnName(t *testing.T) {
	h := newExposureHost(t)
	mustWrite(t, h.path("userdatadomains"), "")
	h.addVhost(t, "alice", "*.alice", "alice/public_html", "192.0.2.10:443")
	h.addSite(t, "alice", "192.0.2.10:443")
	mustWrite(t, h.path("alice/public_html/backup.sql"), "-- dump")
	h.answers["alice.example.com/backup.sql"] = servedProbe
	found, left := ScanExposedFiles(t.Context(), &config.Config{})
	if len(found) != 1 || found[0].Domain != "alice.example.com" || len(left) != 0 || len(h.probes) != 1 {
		t.Errorf("found %+v, left out %q, asked %v", found, left, h.probes)
	}
}

// What an account had no time for in its first turn is checked in a later one
// and so is not left out. A file without an answer is, whichever turn asked.
func TestExposureScanByHandForgetsWhatLaterTurnsChecked(t *testing.T) {
	h := newExposureHost(t)
	h.addRoot(t, "alice", "second")
	previous := exposureAccountTime
	exposureAccountTime = 20 * time.Millisecond
	t.Cleanup(func() { exposureAccountTime = previous })
	h.delay = 30 * time.Millisecond
	for i := range 5 {
		mustWrite(t, h.path(fmt.Sprintf("alice/public_html/%d.sql", i)), "-- dump")
		h.answers[fmt.Sprintf("alice.example.com/%d.sql", i)] = blockedProbe
	}
	mustWrite(t, h.path("alice/second/a.sql"), "-- dump")
	h.answers["second.example.com/a.sql"] = servedProbe
	delete(h.answers, "alice.example.com/0.sql")
	found, left := ScanExposedFiles(t.Context(), &config.Config{})
	if want := []string{h.path("alice/public_html/0.sql")}; len(found) != 1 || !slices.Equal(left, want) {
		t.Errorf("%d findings, left out %q, want %q", len(found), left, want)
	}
	if h.probes["alice.example.com/0.sql"] != 1 {
		t.Errorf("asked %v, want each once", h.probes)
	}
}

// When the time is up, the accounts that are not finished are named.
func TestExposureScanByHandNamesAccountsWithoutTime(t *testing.T) {
	h := newExposureHost(t)
	h.addSite(t, "carol", "192.0.2.10:443")
	h.delay = 50 * time.Millisecond
	mustWrite(t, h.path("alice/public_html/a.sql"), "-- dump")
	h.answers["alice.example.com/a.sql"] = servedProbe
	for i := range 100 {
		mustWrite(t, h.path(fmt.Sprintf("bob/public_html/%d.sql", i)), "-- dump")
		h.answers[fmt.Sprintf("bob.example.com/%d.sql", i)] = servedProbe
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	found, left := ScanExposedFiles(ctx, &config.Config{})
	want := []string{h.path("bob/public_html"), h.path("carol/public_html")}
	if len(found) < 2 || !slices.Equal(left, want) {
		t.Errorf("%d findings, left out %q, want %q", len(found), left, want)
	}
}

// A damaged or outdated position must not leave anything out.
func TestExposureCursorThatDoesNotFit(t *testing.T) {
	h := newExposureHost(t)
	docroot := h.path("alice/public_html")
	mustWrite(t, filepath.Join(docroot, "a.sql"), "-- dump")
	for _, raw := range []string{"null", "[]", "{", `{"account": "zoe"}`, fmt.Sprintf(`{"at": {"alice": 7, %q: -1, "gone": 2}}`, docroot), fmt.Sprintf(`{"at": {%q: 1}}`, docroot)} {
		clear(h.probes)
		h.st.SetRaw(exposureCursorKey, raw)
		h.scan(t, "web_exposed_db_dump")
		if h.probes["alice.example.com/a.sql"] != 1 {
			t.Errorf("%s: asked %v", raw, h.probes)
		}
		if left, ok := h.st.GetRaw(exposureCursorKey); ok && left != `{"at":{"alice":7}}` {
			t.Errorf("%s: position %s is left", raw, left)
		}
	}
}

// The runner drops what an interrupted scan found, so the next one has to
// start where this one did.
func TestInterruptedExposureScanKeepsItsStart(t *testing.T) {
	h := newExposureHost(t)
	docroot := h.path("alice/public_html")
	mustWrite(t, filepath.Join(docroot, "a.sql"), "-- dump")
	mustWrite(t, filepath.Join(docroot, "b.sql"), "-- dump")
	want := fmt.Sprintf(`{"at":{%q:1}}`, docroot)
	h.st.SetRaw(exposureCursorKey, want)
	h.delay = 300 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer time.AfterFunc(200*time.Millisecond, cancel).Stop()
	CheckExposedFiles(ctx, &config.Config{}, h.st)
	if got, _ := h.st.GetRaw(exposureCursorKey); got != want {
		t.Errorf("position %s, want %s", got, want)
	}
}

// A folder that takes longer to list than the whole check may take holds up
// its own account only.
func TestExposureTimeoutDoesNotRepeatForOtherAccounts(t *testing.T) {
	h := newExposureHost(t)
	previous := timeoutForFunc
	timeoutForFunc = func(string) time.Duration { return time.Second }
	t.Cleanup(func() { timeoutForFunc = previous })
	withMockOS(t, &mockOS{
		readFile: os.ReadFile, stat: os.Stat, lstat: os.Lstat, open: os.Open,
		readDir: func(name string) ([]os.DirEntry, error) {
			if strings.HasPrefix(name, h.path("alice")) {
				time.Sleep(1200 * time.Millisecond)
			}
			return os.ReadDir(name)
		},
	})
	leak := h.path("bob/public_html/a.sql")
	mustWrite(t, leak, "-- dump")
	h.answers["bob.example.com/a.sql"] = servedProbe
	h.scan(t, "web_exposed_db_dump")
	if len(h.probes) != 0 {
		t.Fatalf("asked %v, want no time for it", h.probes)
	}
	h.scan(t, "web_exposed_db_dump")
	if !hasFindingPath(h.st.LatestFindings(), "web_exposed_db_dump", leak) {
		t.Error("the other account was never checked")
	}
}

func TestFixedExposureOfEveryKindClears(t *testing.T) {
	h := newExposureHost(t)
	file := h.path("alice/public_html/gone")
	for _, check := range exposedVerifiableChecks {
		h.scan(t, check, file)
		if hasFindingPath(h.st.LatestFindings(), check, file) {
			t.Errorf("%s stays listed after a complete scan", check)
		}
	}
}
