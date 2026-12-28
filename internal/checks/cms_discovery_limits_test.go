package checks

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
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

func TestCMSDirectAliasScopeLimit(t *testing.T) {
	const modern, legacy = "app/etc/env.php", "app/etc/local.xml"
	const owner, check = "db_content_magento", "magento_content_injection"
	const live = "alice/sites/home/bob/live"
	files := map[string]string{}
	for _, root := range []string{live, "alice/shop", "bob/shop"} {
		for _, marker := range []string{modern, legacy} {
			files[filepath.Join(root, marker)] = ""
		}
	}
	base := writeConfigTree(t, files)
	home, target := filepath.Join(base, "alice"), filepath.Join(base, live)
	sibling, other := filepath.Join(home, "shop"), filepath.Join(base, "bob/shop")
	aliases := []string{filepath.Join(home, "public_html")}
	for i := 1; i < maxUnreadPathsPerRoot; i++ {
		aliases = append(aliases, filepath.Join(home, fmt.Sprintf("site%03d", i)))
	}
	for _, alias := range aliases {
		wpDiscoverySymlink(t, target, alias)
	}
	cmsAliasFS(t, base, "")
	ctx, whole := withIncompleteCheckCollector(t.Context())
	ctx, gaps := withCoveragePathCollector(ctx)
	ctx = withCMSInventory(ctx)
	scan := func(marker, wantScope string) []alert.Finding {
		t.Helper()
		pattern := "*/public_html/" + marker
		configs := cmsDiscover(ctx, owner, pattern, "*/*/"+marker)
		var found []alert.Finding
		scopes := map[string]string{}
		for _, path := range configs {
			root := cmsSiteRoot(path, pattern)
			rows := scanSite(ctx, root, func(context.Context) []alert.Finding {
				return []alert.Finding{{Check: check, DedupKey: root, Severity: alert.High}}
			})
			scopes[root] = rows[0].CoverageScope
			found = append(found, rows...)
		}
		want := map[string]string{target: wantScope, sibling: state.SiteScopes(sibling), other: state.SiteScopes(other)}
		if len(found) != len(want) || !maps.Equal(scopes, want) || whole.contains(owner) || len(gaps.unreadSites(owner)) != 0 {
			t.Fatalf("%s produced %d findings and a target scope of length %d, want three findings and length %d with no gaps",
				marker, len(found), len(scopes[target]), len(wantScope))
		}
		return found
	}

	// Both markers and both globs name public_html. Count each alias once.
	exact := state.SiteScopes(append([]string{target}, aliases...)...)
	scan(modern, exact)
	scan(legacy, exact)
	extra := filepath.Join(home, "zz-extra")
	wpDiscoverySymlink(t, target, extra)
	account := state.AccountScopes(home)
	scan(modern, account)
	store := newTestStore(t)
	store.PurgeAndMergeFindings(nil, scan(legacy, account))
	store.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, &state.ScanCoverage{
		UnreadSites: map[string]map[string]bool{check: {extra: true}},
	}, nil, nil)
	if got := store.LatestFindings(); len(got) != 1 || got[0].DedupKey != target || got[0].CoverageScope != account {
		t.Errorf("kept %d findings, want only the site with the unread extra alias", len(got))
	}
}
