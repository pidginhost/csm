package checks

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

func TestExposureWildcardPreservesConcreteRoutes(t *testing.T) {
	h := newExposureHost(t)
	root := h.path("alice/public_html")
	mustWrite(t, userdataDomainsPath, fmt.Sprintf(
		"*.alice.example.com: alice==root==sub==example.com==%[1]s====192.0.2.10:443\n"+
			"alice.example.com: alice==root==parked==example.com==%[1]s====192.0.2.10:443\n", root))
	mustWrite(t, filepath.Join(root, "a.sql"), "-- dump")
	h.answers["alice.example.com/a.sql"] = servedProbe
	h.answers["_.alice.example.com/a.sql"] = blockedProbe
	found, left := ScanExposedFiles(t.Context(), nil)
	if len(found) != 1 || found[0].Domain != "alice.example.com" || len(left) != 0 {
		t.Errorf("found %v, left %q, probes %v", found, left, h.probes)
	}
}

func TestExposureWildcardCannotBorrowConcreteName(t *testing.T) {
	h := newExposureHost(t)
	h.addVhost(t, "alice", "*.alice", "alice/wild", "192.0.2.10:443")
	h.addVhost(t, "alice", "_.alice", "alice/explicit", "192.0.2.10:443")
	mustWrite(t, h.path("alice/wild/a.sql"), "-- dump")
	h.answers["_.alice.example.com/a.sql"] = servedProbe
	found, left := ScanExposedFiles(t.Context(), nil)
	if len(found) != 0 || !slices.Equal(left, []string{h.path("alice/wild")}) || len(h.probes) != 0 {
		t.Errorf("found %v, left %q, probes %v", found, left, h.probes)
	}
	h.answers["_.alice.example.com/a.sql"] = blockedProbe
	got := verifyExposedFile(VerifyInput{Check: "web_exposed_db_dump", Message: "Web-exposed database dump reachable at https://_.alice.example.com/a.sql"})
	if got.Checked || got.Resolved || len(h.probes) != 0 {
		t.Errorf("recheck used an ambiguous name: %+v, probes %v", got, h.probes)
	}
}

func TestExposureWildcardWithoutIPDoesNotBlockOtherRechecks(t *testing.T) {
	h := newExposureHost(t)
	h.addVhost(t, "alice", "*.alice", "alice/wild", "")
	h.answers["bob.example.com/a.sql"] = blockedProbe
	for _, domain := range []string{"bob.example.com", "_.alice.example.com"} {
		got := verifyExposedFile(VerifyInput{Check: "web_exposed_db_dump", Message: "Web-exposed database dump reachable at https://" + domain + "/a.sql"})
		want := domain == "bob.example.com"
		if got.Checked != want || got.Resolved != want {
			t.Errorf("%s recheck = %+v, want checked and resolved %v", domain, got, want)
		}
	}
	if !maps.Equal(h.probes, map[string]int{"bob.example.com/a.sql": 1}) {
		t.Errorf("probes = %v", h.probes)
	}
}

func TestExposureManualScanReportsMissingMapAtReadTime(t *testing.T) {
	h := newExposureHost(t)
	// The panel replaces the map before a second lookup.
	withMockOS(t, &mockOS{
		readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		stat: func(path string) (os.FileInfo, error) {
			if path == cpanelInstallPath {
				return nil, os.ErrNotExist
			}
			return os.Stat(path)
		},
	})
	if _, left := ScanExposedFiles(t.Context(), nil); !slices.Equal(left, []string{h.path("userdatadomains")}) {
		t.Errorf("left out %q, want the missing map", left)
	}
}

func TestExposureCursorSurvivesReorderedSites(t *testing.T) {
	h := newExposureHost(t)
	h.addRoot(t, "alice", "second")
	previous := exposureAccountTime
	exposureAccountTime = 10 * time.Millisecond
	t.Cleanup(func() { exposureAccountTime = previous })
	h.delay = 20 * time.Millisecond
	for _, site := range []string{"public_html", "second"} {
		mustWrite(t, h.path("alice/"+site+"/a.sql"), "-- dump")
	}
	CheckExposedFiles(t.Context(), nil, h.st)
	data, err := os.ReadFile(userdataDomainsPath)
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSpace(string(data)), "\n")
	slices.Reverse(rows)
	mustWrite(t, userdataDomainsPath, strings.Join(rows, "\n")+"\n")
	CheckExposedFiles(t.Context(), nil, h.st)
	if !maps.Equal(h.probes, map[string]int{"alice.example.com/a.sql": 1, "second.example.com/a.sql": 1}) {
		t.Errorf("probes = %v, want each site once", h.probes)
	}
	exposureAccountTime = previous
	h.delay = 0
	CheckExposedFiles(t.Context(), nil, h.st)
	if _, ok := h.st.GetRaw(exposureCursorKey); ok {
		t.Error("completed account kept a stale cursor")
	}
}

func TestExposureRevisitRespectsWalkBoundaries(t *testing.T) {
	h := newExposureHost(t)
	root := h.path("alice/public_html")
	withJailMountRoots(t, filepath.Join(root, "virtfs"))
	var earlier []string
	for _, name := range []string{"virtfs/a.sql", "node_modules/b.sql", "one/two/three/c.sql", "one/two/.git/HEAD"} {
		path := filepath.Join(root, name)
		mustWrite(t, path, "test")
		earlier = append(earlier, path)
		h.answers["alice.example.com/"+name] = servedProbe
	}
	// A failed listing elsewhere makes the scan revisit unlisted findings.
	withMockOS(t, &mockOS{readDir: func(path string) ([]os.DirEntry, error) {
		if path == filepath.Join(root, "one") {
			return nil, os.ErrPermission
		}
		return os.ReadDir(path)
	}, readFile: os.ReadFile, stat: os.Stat, lstat: os.Lstat})
	got := scanVhostsForExposure(t.Context(), []vhost{{domain: "alice.example.com", user: "alice", docroot: root, ip: "192.0.2.10"}}, nil, &exposureCursor{}, earlier...)
	if len(got) != 1 || got[0].FilePath != earlier[3] || len(h.probes) != 1 {
		t.Errorf("probes = %v, want only the repository marker at the depth limit", h.probes)
	}
}

func TestUnreadPathBudgetCountsDistinctFailures(t *testing.T) {
	ctx, gaps := withCoveragePathCollector(t.Context())
	ctx = withUnreadPaths(ctx, "/home/alice")
	for range maxUnreadPathsPerRoot + 1 {
		markUnreadPath(ctx, "phishing", "/home/alice/public_html/a.html")
	}
	if got := gaps.unreadSites("phishing"); !maps.Equal(got, map[string]bool{"/home/alice/public_html/a.html": true}) {
		t.Errorf("one unread file held %v", got)
	}
}

func TestExposureEmptyDomainMapIsIncomplete(t *testing.T) {
	h := newExposureHost(t)
	mustWrite(t, userdataDomainsPath, "# no domain rows\n")
	file := h.path("bob/public_html/backup.sql")
	mustWrite(t, file, "dump")
	wantFiles(t, h.scan(t, "web_exposed_db_dump", file), file)
	if _, left := ScanExposedFiles(t.Context(), nil); !slices.Equal(left, []string{userdataDomainsPath}) {
		t.Errorf("left out %q, want the empty map", left)
	}
}

// A new panel server has no sites yet. With no earlier finding to protect, its
// empty map is a finished scan, not a gap that holds back the first baseline.
func TestExposureEmptyDomainMapOnNewServer(t *testing.T) {
	h := newExposureHost(t)
	served, gone := h.path("bob/public_html/a.sql"), h.path("gone/public_html/a.sql")
	mustWrite(t, served, "dump")
	mustWrite(t, h.path("former"), "no longer a directory")
	if err := os.Mkdir(h.path("former.sql"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/cwd", h.path("linked")); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		content string
		earlier []alert.Finding
		gap     bool
	}{
		"no sites yet":    {content: "# no domain rows\n"},
		"other finding":   {content: "", earlier: []alert.Finding{{Check: "webshell", FilePath: "/home/bob/a.php"}}},
		"earlier finding": {content: "", earlier: []alert.Finding{{Check: "web_exposed_db_dump", FilePath: served}}, gap: true},
		"unknown file":    {content: "", earlier: []alert.Finding{{Check: "web_exposed_db_dump"}}, gap: true},
		// The last account is gone together with its files.
		"removed file":            {content: "", earlier: []alert.Finding{{Check: "web_exposed_db_dump", FilePath: gone}}},
		"removed directory":       {earlier: []alert.Finding{{Check: "web_exposed_db_dump", FilePath: h.path("former/a.sql")}}},
		"file is now a directory": {earlier: []alert.Finding{{Check: "web_exposed_db_dump", FilePath: h.path("former.sql")}}},
		"exact name in URL": {earlier: []alert.Finding{{
			Check: "web_exposed_db_dump", FilePath: h.path("gone/a\ufffd.sql"),
			Message: "Web-exposed database dump reachable at https://gone.example.com/a%EF%BF%BD.sql",
		}}},
		"worker relative directory": {earlier: []alert.Finding{{Check: "web_exposed_db_dump", FilePath: h.path("linked/missing.sql")}}, gap: true},
		"uncertain name":            {earlier: []alert.Finding{{Check: "web_exposed_db_dump", FilePath: h.path("gone/a\ufffd.sql")}}, gap: true},
		"one file remains":          {earlier: []alert.Finding{{Check: "web_exposed_db_dump", FilePath: gone, Message: "gone"}, {Check: "web_exposed_db_dump", FilePath: served}}, gap: true},
		"damaged row":               {content: "damaged\n", gap: true},
	} {
		t.Run(name, func(t *testing.T) {
			mustWrite(t, userdataDomainsPath, tc.content)
			st, err := state.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			st.SetLatestFindings(tc.earlier)
			ctx, gaps := withCoveragePathCollector(t.Context())
			CheckExposedFiles(ctx, nil, st)
			if got := gaps.reportedSites("exposed_files")[userdataDomainsPath]; got != tc.gap {
				t.Errorf("map reported as unread = %v, want %v", got, tc.gap)
			}
		})
	}
}

func TestExposureRemovedDomainDoesNotRequireFileLookup(t *testing.T) {
	h := newExposureHost(t)
	file := h.path("former/public_html/backup.sql")
	mustWrite(t, file, "dump")
	withMockOS(t, &mockOS{
		readFile: os.ReadFile, readDir: os.ReadDir, stat: os.Stat,
		open: func(path string) (*os.File, error) {
			if path == "/" {
				t.Error("started an absence check for a removed domain")
			}
			return os.Open(path)
		},
		lstat: func(path string) (os.FileInfo, error) {
			if path == file {
				t.Error("looked up a file outside the current domain map")
			}
			return os.Lstat(path)
		},
	})
	wantFiles(t, h.scan(t, "web_exposed_db_dump", file))
}

func TestExposureRevisitStopsAtDirectoryLink(t *testing.T) {
	h := newExposureHost(t)
	root := h.path("alice/public_html")
	link := filepath.Join(root, "shop")
	if err := os.Symlink(h.path("bob/public_html"), link); err != nil {
		t.Fatal(err)
	}
	earlier := filepath.Join(link, "a.sql")
	withMockOS(t, &mockOS{lstat: func(path string) (os.FileInfo, error) {
		if path == earlier {
			t.Error("looked up a file through a directory link")
		}
		return os.Lstat(path)
	}, readDir: func(string) ([]os.DirEntry, error) { return nil, os.ErrPermission }})
	got := scanVhostsForExposure(t.Context(), []vhost{{domain: "alice.example.com", user: "alice", docroot: root, ip: "192.0.2.10"}}, nil, &exposureCursor{}, earlier)
	if len(got) != 0 || len(h.probes) != 0 {
		t.Errorf("unexpected probes %v", h.probes)
	}
}

func TestUnreadPhishingPageDoesNotHoldCleanSibling(t *testing.T) {
	root := t.TempDir()
	withAccountHomeRoots(t, root)
	dir := filepath.Join(root, "alice/public_html/WashingtonGolf")
	page, clean := filepath.Join(dir, "invite.html"), filepath.Join(dir, "index.html")
	mustWrite(t, page, "<p>unread</p>")
	mustWrite(t, clean, "<p>clean</p>")
	withMockOS(t, &mockOS{readDir: os.ReadDir, stat: os.Stat, lstat: os.Lstat, open: func(path string) (*os.File, error) {
		if path == page {
			return nil, os.ErrPermission
		}
		return os.Open(path)
	}})
	h := newUnreadPathHost(t, "phishing", CheckPhishing)
	wantFiles(t, h.scan(t, "phishing_page", page, clean), page)
	wantFiles(t, h.scan(t, "phishing_directory", dir), dir, page)
}

func TestExposureRevisitRestoresFileNameAfterRestart(t *testing.T) {
	h := newExposureHost(t)
	root := h.path("alice/public_html")
	file := filepath.Join(root, "z\xff.sql")
	mustWrite(t, file, "-- dump")
	h.answers["alice.example.com/z\xff.sql"] = servedProbe
	found := CheckExposedFiles(t.Context(), nil, h.st)
	if len(found) != 1 || found[0].FilePath != file {
		t.Fatalf("initial findings %v", found)
	}
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetLatestFindings(found)
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for i := range exposureMaxFilesPerRoot {
		mustWrite(t, filepath.Join(root, fmt.Sprintf("%d.txt", i)), "")
	}
	clear(h.probes)
	found = CheckExposedFiles(t.Context(), nil, st)
	if len(found) != 1 || found[0].FilePath != file || h.probes["alice.example.com/z\xff.sql"] != 1 {
		t.Errorf("revisit findings %v, probes %v", found, h.probes)
	}
	mustWrite(t, userdataDomainsPath, "")
	for _, present := range []bool{true, false} {
		if !present {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}
		ctx, gaps := withCoveragePathCollector(t.Context())
		CheckExposedFiles(ctx, nil, st)
		if got := gaps.reportedSites("exposed_files")[userdataDomainsPath]; got != present {
			t.Errorf("recovered file present %v, map reported as unread %v", present, got)
		}
	}
}

func TestExposureRevisitCursorSurvivesFreshObservations(t *testing.T) {
	h := newExposureHost(t)
	root := h.path("alice/public_html")
	var earlier []string
	for _, name := range []string{"a.sql", "b.sql"} {
		path := filepath.Join(root, name)
		mustWrite(t, path, "-- dump")
		earlier = append(earlier, path)
	}
	// The store puts the most recently observed finding first.
	slices.Reverse(earlier)
	withMockOS(t, &mockOS{readDir: func(string) ([]os.DirEntry, error) { return nil, os.ErrPermission }, lstat: os.Lstat, stat: os.Stat})
	previous := exposureAccountTime
	exposureAccountTime = 10 * time.Millisecond
	t.Cleanup(func() { exposureAccountTime = previous })
	h.delay = 20 * time.Millisecond
	next := &exposureCursor{}
	for range 2 {
		scanVhostsForExposure(t.Context(), []vhost{{domain: "alice.example.com", user: "alice", docroot: root, ip: "192.0.2.10"}}, nil, next, earlier...)
		slices.Reverse(earlier)
	}
	if !maps.Equal(h.probes, map[string]int{"alice.example.com/a.sql": 1, "alice.example.com/b.sql": 1}) {
		t.Errorf("probes = %v, want each file once", h.probes)
	}
}
