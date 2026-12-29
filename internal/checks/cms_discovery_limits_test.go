package checks

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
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
	// The root itself was read. Only the folders left out keep findings.
	if got := gaps.unreadSites(marker); len(got) != 0 {
		t.Errorf("truncated walk left %v unread", got)
	}
	skipped := gaps.skippedSites(marker)
	if len(skipped) != len(children)-opened || skipped[filepath.Join(wide, children[len(children)-1].Name())] != wide {
		t.Errorf("left out %d folders, want %d", len(skipped), len(children)-opened)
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

func TestCMSDirectAliasPartialMerge(t *testing.T) {
	const owner, check = "db_content_joomla", "joomla_content_injection"
	base := writeConfigTree(t, map[string]string{
		"alice/shop/configuration.php":  "",
		"alice/fixed/configuration.php": "",
		"bob/shop/configuration.php":    "",
	})
	home, target := filepath.Join(base, "alice"), filepath.Join(base, "alice/shop")
	sibling, other := filepath.Join(home, "fixed"), filepath.Join(base, "bob/shop")
	m := cmsAliasFS(t, base, "")
	store := newTestStore(t)
	scan := func(unread []string, fresh, merged string) {
		t.Helper()
		wantGaps := make(map[string]bool)
		for _, path := range unread {
			wantGaps[path] = true
		}
		m.lstat = func(path string) (os.FileInfo, error) {
			if wantGaps[path] {
				return nil, os.ErrPermission
			}
			return os.Lstat(path)
		}
		ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
		ctx, gaps := withCoveragePathCollector(ctx)
		found := scanCMSInstalls(ctx, &config.Config{}, store, owner, func(_ context.Context, path string, _ *state.Store) []alert.Finding {
			if filepath.Dir(path) != target {
				return nil
			}
			return []alert.Finding{{Check: check, DedupKey: target, Severity: alert.High}}
		}, "*/public_html/configuration.php", "*/*/configuration.php")
		gap := gaps.unreadSites(owner)
		if whole.contains(owner) || !maps.Equal(gap, wantGaps) || len(found) != 1 || found[0].CoverageScope != fresh {
			t.Fatalf("scan produced %d findings and %d gaps, want the fresh site and %d gaps", len(found), len(gap), len(wantGaps))
		}
		store.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, found, &state.ScanCoverage{
			UnreadSites: map[string]map[string]bool{check: gap},
		}, nil, nil)
		got := store.LatestFindings()
		if len(got) != 1 || got[0].DedupKey != target {
			t.Fatalf("merged %d findings, want only the reported site", len(got))
		}
		if got[0].CoverageScope != merged {
			t.Errorf("merged scope length %d, want %d", len(got[0].CoverageScope), len(merged))
		}
	}

	var aliases []string
	add := func(n int) []string {
		t.Helper()
		start := len(aliases)
		for range n {
			alias := filepath.Join(home, fmt.Sprintf("link%03d", len(aliases)))
			wpDiscoverySymlink(t, target, alias)
			aliases = append(aliases, alias)
		}
		return aliases[start:]
	}
	scope := func(names ...string) string {
		return state.SiteScopes(append([]string{target}, names...)...)
	}
	first := add(maxUnreadPathsPerRoot / 2)
	scan(nil, scope(first...), scope(first...))
	second := add(maxUnreadPathsPerRoot - len(first))
	scan(first, scope(second...), scope(slices.Concat(second, first)...))
	prior := aliases
	extra := add(1)
	account := state.AccountScopes(home)
	store.PurgeAndMergeFindings(nil, []alert.Finding{
		{Check: check, DedupKey: sibling, CoverageScope: state.SiteScopes(sibling), Severity: alert.High},
		{Check: check, DedupKey: other, CoverageScope: state.SiteScopes(other), Severity: alert.High},
	})
	scan(prior, scope(extra...), account)
	scan(nil, account, account)

	// Only the canonical site remains. An unread sibling still holds the
	// account until a complete scan can replace it with exact coverage.
	m.glob = func(pattern string) ([]string, error) {
		paths, err := filepath.Glob(pattern)
		return slices.DeleteFunc(paths, func(path string) bool {
			return strings.HasPrefix(filepath.Dir(path), filepath.Join(home, "link"))
		}), err
	}
	scan([]string{sibling}, scope(), account)
	scan(nil, scope(), scope())
}

func TestCMSSharedFindingHomes(t *testing.T) {
	base := t.TempDir()
	cmsAliasFS(t, base, "")
	ctx := context.WithValue(t.Context(), siteAliasScopesKey{}, new(siteAliasScopes))
	var rows []alert.Finding
	for _, root := range []string{"alice/shop", "bob/blog"} {
		rows = append(rows, scanSite(ctx, filepath.Join(base, root), func(context.Context) []alert.Finding {
			return []alert.Finding{{Check: "shared", DedupKey: "object"}, {Check: "independent", DedupKey: root}}
		})...)
	}
	alice, bob := filepath.Join(base, "alice"), filepath.Join(base, "bob")
	store := newTestStore(t)
	rows = shareScopes(rows)
	if len(rows) != 4 {
		t.Fatalf("shared scan returned %d rows, want four", len(rows))
	}
	for _, row := range rows {
		want := state.AccountScopes(alice, bob)
		if row.Check == "independent" {
			want = state.AccountScopes(filepath.Dir(filepath.Join(base, row.DedupKey)))
		}
		store.PurgeAndMergeFindings([]string{"shared", "independent"}, []alert.Finding{
			{Check: row.Check, DedupKey: row.DedupKey, CoverageScope: want},
		})
		store.PurgeAndMergeFindingsDerivedWithCoverage(nil, []alert.Finding{row}, &state.ScanCoverage{
			IncompleteChecks: map[string]bool{row.Check: true},
		}, nil, nil)
		if got := store.LatestFindings(); len(got) != 1 || got[0].CoverageScope != want {
			t.Errorf("%s changed the owners of the held account scope", row.Check)
		}
	}
}
