package checks

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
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
