package checks

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCMSNestedDiscoveryEntryLimit(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"a": "", "b": "", "c": ""})
	withMockOS(t, realOS{})
	for _, limit := range []int{2, 3} {
		entries, err := cmsReadDir(t.Context(), base, limit)
		if len(entries) != limit || (err != nil) != (limit < 3) {
			t.Errorf("limit %d returned %d entries with error %v", limit, len(entries), err)
		}
	}
}

func TestCMSNestedDiscoveryFanout(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/configuration.php": "",
		"alice/shop/x/y/configuration.php":    "",
	})
	m := nestedCMSFS(t, base, "")
	wide := filepath.Join(base, "alice/public_html")
	var children []os.DirEntry
	for i := range 3 * cmsRootDirLimit {
		children = append(children, fs.FileInfoToDirEntry(accountScanFakeInfo{
			name: fmt.Sprintf("sub%d", i), mode: os.ModeDir, isDir: true,
		}))
	}
	opened := 0
	m.readDir = func(path string) ([]os.DirEntry, error) {
		if path == wide {
			return children, nil
		}
		if filepath.Dir(path) == wide {
			opened++
			return nil, nil
		}
		return os.ReadDir(path)
	}
	ctx, gaps := withCoveragePathCollector(t.Context())
	const marker = "configuration.php"
	got := nestedCMSPaths(ctx, marker)
	slices.Sort(got)
	want := []string{filepath.Join(wide, marker), filepath.Join(base, "alice/shop/x/y", marker)}
	if !slices.Equal(got, want) || opened != cmsRootDirLimit-1 {
		t.Errorf("paths %v after opening %d children, want %v after %d", got, opened, want, cmsRootDirLimit-1)
	}
	if got := gaps.unreadSites(marker); !maps.Equal(got, map[string]bool{wide: true}) {
		t.Errorf("truncated walk retained %v, want only the wide root", got)
	}
}
