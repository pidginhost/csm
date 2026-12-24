package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/store"
)

// Recording an address writes to disk, and an account adds administrators
// without end.
func TestAdminOverlapBoundsTheAddressesOfOneSite(t *testing.T) {
	withFreshStore(t)
	const config = "/home/alice/public_html/wp-config.php"
	file := filepath.Join(t.TempDir(), "wp-config.php")
	if err := os.WriteFile(file, []byte("<?php\ndefine('DB_NAME', 'alice_wp');\n$table_prefix = 'wp_';\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/public_html/wp-config.php" {
				return []string{config}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) { return mockPathInfo(name, []string{config}) },
		open:  func(string) (*os.File, error) { return os.Open(file) },
	})
	var blankFirst bool
	mysqlclient.SetRootQueryForTest(func(context.Context, string, string, ...any) ([]string, error) {
		rows := make([]string, 5000)
		for i := range rows {
			rows[i] = fmt.Sprintf("a%d@site.example", i)
		}
		if blankFirst {
			rows[0] = " "
			return rows[:maxAdminEmailsPerSite+1], nil
		}
		return rows, nil
	})
	t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
	ctx, collector := withIncompleteCheckCollector(context.Background())
	CheckAdminEmailOverlap(ctx, nil, nil)
	owners := func(i int) int {
		t.Helper()
		entries, err := store.Global().AdminEmailOwners(fmt.Sprintf("a%d@site.example", i))
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	if owners(0) != 1 || owners(maxAdminEmailsPerSite-1) != 1 || owners(maxAdminEmailsPerSite) != 0 {
		t.Errorf("recorded %d, %d and %d", owners(0), owners(maxAdminEmailsPerSite-1), owners(maxAdminEmailsPerSite))
	}
	if !collector.contains("admin_overlap") {
		t.Error("the check counts as complete")
	}

	blankFirst = true
	ctx, collector = withIncompleteCheckCollector(context.Background())
	CheckAdminEmailOverlap(ctx, nil, nil)
	if !collector.contains("admin_overlap") {
		t.Error("discarding a blank address hid the extra SQL row")
	}
}
