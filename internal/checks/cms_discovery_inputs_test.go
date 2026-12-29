package checks

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCMSDiscoveryChecksOnlyRequestedMarkers(t *testing.T) {
	const root = "alice/addon/one/two"
	const settings = "sites/default/settings.php"
	base := writeConfigTree(t, map[string]string{
		root + "/wp-config.php":          "",
		root + "/configuration.php":      "",
		root + "/config.php":             "",
		root + "/admin/config.php":       "",
		root + "/app/etc/env.php":        "",
		root + "/config/defines.inc.php": "",
		root + "/" + settings:            "",
	})
	site := filepath.Join(base, root)
	m := nestedCMSFS(t, base, "")
	reads := 0
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if path == site {
			reads++
		}
		return os.ReadDir(path)
	}
	var probes []string
	m.lstat = func(path string) (os.FileInfo, error) {
		if isPathWithinOrEqual(path, site) && path != site {
			probes = append(probes, path)
		}
		if path == filepath.Join(site, settings) {
			return nil, os.ErrPermission
		}
		return os.Lstat(path)
	}
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
	ctx, gaps := withCoveragePathCollector(ctx)
	for _, tc := range []struct {
		marker string
		owner  string
		probes []string
	}{
		{"wp-config.php", "db_content", []string{"wp-config.php"}},
		{"configuration.php", "configuration.php", nil},
		{settings, settings, []string{"sites", "sites/default", settings}},
		{"config.php", "config.php", []string{"admin", "admin/config.php"}},
		{"config/defines.inc.php", "config/defines.inc.php", []string{"config", "config/defines.inc.php"}},
	} {
		probes = nil
		got := nestedCMSPaths(ctx, tc.marker)
		want := []string{filepath.Join(site, tc.marker)}
		var unread map[string]bool
		if tc.marker == settings {
			want = nil
			unread = map[string]bool{site: true}
		}
		if !slices.Equal(got, want) || whole.contains(tc.owner) || !maps.Equal(gaps.unreadSites(tc.owner), unread) {
			t.Errorf("%s found %v, unread %v, incomplete %t", tc.marker, got, gaps.unreadSites(tc.owner), whole.contains(tc.owner))
		}
		var expected []string
		for _, name := range tc.probes {
			expected = append(expected, filepath.Join(site, name))
		}
		if !slices.Equal(probes, expected) {
			t.Errorf("%s inspected %v, want %v", tc.marker, probes, expected)
		}
	}
	if reads != 1 {
		t.Errorf("listed the site %d times, want one shared walk", reads)
	}
}

func TestCMSDiscoveryCanceledMarkerProbeRetries(t *testing.T) {
	const marker = "sites/default/settings.php"
	base := writeConfigTree(t, map[string]string{"alice/addon/blog/" + marker: ""})
	m := nestedCMSFS(t, base, "")
	target := filepath.Join(base, "alice/addon/blog", marker)
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	m.lstat = func(path string) (os.FileInfo, error) {
		if path == target {
			cancel()
			return nil, os.ErrPermission
		}
		return os.Lstat(path)
	}
	_ = nestedCMSPaths(ctx, "configuration.php")
	if got := nestedCMSPaths(canceled, marker); len(got) != 0 || !whole.contains(marker) || canceled.Err() == nil {
		t.Fatalf("canceled discovery = %v, incomplete = %t", got, whole.contains(marker))
	}
	m.lstat = os.Lstat
	if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, []string{target}) {
		t.Errorf("retry = %v, want only %s", got, target)
	}
}

func TestCMSDiscoveryConcurrentMarkerRetry(t *testing.T) {
	const marker = "sites/default/settings.php"
	base := writeConfigTree(t, map[string]string{"alice/addon/blog/" + marker: ""})
	m := nestedCMSFS(t, base, "")
	site := filepath.Join(base, "alice/addon/blog")
	target := filepath.Join(site, marker)
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
	ctx, gaps := withCoveragePathCollector(ctx)
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	var reads, probes atomic.Int32
	entered := make(chan struct{})
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if path == site {
			reads.Add(1)
		}
		return os.ReadDir(path)
	}
	m.lstat = func(path string) (os.FileInfo, error) {
		if path == target && probes.Add(1) == 1 {
			close(entered)
			<-canceled.Done()
			return nil, canceled.Err()
		}
		return os.Lstat(path)
	}
	first := make(chan []string, 1)
	go func() { first <- nestedCMSPaths(canceled, marker) }()
	select {
	case <-entered:
	case <-first:
		t.Fatal("first scan never inspected the Drupal site")
	}

	const workers = 8
	results := make(chan []string, workers)
	var ready sync.WaitGroup
	ready.Add(workers)
	for range workers {
		go func() {
			ready.Done()
			results <- cmsDiscover(ctx, "db_content_drupal", "*/*/"+marker)
		}()
	}
	ready.Wait()
	cancel()
	if got := <-first; len(got) != 0 || !whole.contains(marker) {
		t.Errorf("canceled scan = %v, incomplete %t", got, whole.contains(marker))
	}
	for range workers {
		if got := <-results; !slices.Equal(got, []string{target}) {
			t.Errorf("concurrent result = %v, want only %s", got, target)
		}
	}
	if whole.contains("db_content_drupal") || len(gaps.unreadSites("db_content_drupal")) != 0 {
		t.Error("canceled scan left a gap for the concurrent readers")
	}
	if reads.Load() != 1 || probes.Load() != 2 {
		t.Errorf("site listings = %d, probes = %d, want one listing and two probes", reads.Load(), probes.Load())
	}
}

func TestCMSDiscoveryMissingPanelRootChecksWordPressOnlyOnRequest(t *testing.T) {
	const marker = "configuration.php"
	base := writeConfigTree(t, map[string]string{"alice/addon/" + marker: ""})
	missing := filepath.Join(base, "alice/sites/missing")
	m := nestedCMSFS(t, base, "missing.example: alice==alice==main==missing.example=="+missing+"\n")
	probes := 0
	m.lstat = func(path string) (os.FileInfo, error) {
		if path == filepath.Join(missing, "wp-config.php") {
			probes++
			return nil, os.ErrPermission
		}
		return os.Lstat(path)
	}
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
	ctx, paths := withCoveragePathCollector(ctx)
	got := nestedCMSPaths(ctx, marker)
	if !slices.Equal(got, []string{filepath.Join(base, "alice/addon", marker)}) || probes != 0 || whole.contains(marker) || len(paths.unreadSites(marker)) != 0 {
		t.Errorf("Joomla discovery = %v, unread %v, WordPress probes %d", got, paths.unreadSites(marker), probes)
	}
	if sites := wpInstalls(ctx, "db_content"); len(sites) != 0 || probes != 1 || !paths.unreadSites("db_content")[missing] {
		t.Errorf("WordPress discovery = %v, unread %v, probes %d", sites, paths.unreadSites("db_content"), probes)
	}
}

func TestCMSDiscoveryUnreadDirectAlias(t *testing.T) {
	const marker = "configuration.php"
	base := writeConfigTree(t, map[string]string{
		"alice/sites/region/web/live/" + marker: "",
		"alice/shop/" + marker:                  "",
	})
	alias := filepath.Join(base, "alice/www")
	wpDiscoverySymlink(t, filepath.Join(base, "alice/sites/region/web/live"), alias)
	m := nestedCMSFS(t, base, "")
	for _, failure := range []error{os.ErrPermission, os.ErrNotExist} {
		m.lstat = func(path string) (os.FileInfo, error) {
			if path == alias {
				return nil, failure
			}
			return os.Lstat(path)
		}
		ctx, whole := withIncompleteCheckCollector(t.Context())
		ctx, gaps := withCoveragePathCollector(ctx)
		want := []string{filepath.Join(base, "alice/shop", marker)}
		got := nestedCMSPaths(ctx, marker)
		if !slices.Equal(got, want) || whole.contains(marker) || !maps.Equal(gaps.unreadSites(marker), map[string]bool{alias: true}) {
			t.Errorf("%v returned %v, unread %v, incomplete %t", failure, got, gaps.unreadSites(marker), whole.contains(marker))
		}
	}
}

func TestCMSDiscoveryUnreadRootKeepsListedSite(t *testing.T) {
	const marker = "configuration.php"
	base := writeConfigTree(t, map[string]string{"alice/shop/" + marker: ""})
	site := filepath.Join(base, "alice/shop")
	m := nestedCMSFS(t, base, "")
	m.lstat = func(path string) (os.FileInfo, error) {
		if path == site {
			return nil, os.ErrPermission
		}
		return os.Lstat(path)
	}
	ctx, whole := withIncompleteCheckCollector(t.Context())
	ctx, gaps := withCoveragePathCollector(ctx)
	got := nestedCMSPaths(ctx, marker)
	if !slices.Equal(got, []string{filepath.Join(site, marker)}) || whole.contains(marker) || !maps.Equal(gaps.unreadSites(marker), map[string]bool{site: true}) {
		t.Errorf("listed site returned %v, unread %v, incomplete %t", got, gaps.unreadSites(marker), whole.contains(marker))
	}
}
