package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A suspended account's database users are locked by cPanel, so every query
// against its installs fails with an access error. Those failures were counted
// as missing database coverage, which kept a warning open on every scan that
// no operator action could clear, and kept the check from ever completing.
func TestDatabaseScanSkipsSuspendedAccounts(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"parked/public_html/wp-config.php": "<?php\n$table_prefix = 'wp_';\n",
	})
	root := filepath.Join(base, "parked/public_html")
	fs := cmsAliasFS(t, base, undecodableHost+": parked==root==main==parked.example=="+root+"\n")
	stat := fs.stat
	fs.stat = func(name string) (os.FileInfo, error) {
		if name == "/var/cpanel/suspended/parked" {
			return fakeFileInfo{name: "parked"}, nil
		}
		return stat(name)
	}

	ctx, incomplete := withIncompleteCheckCollector(t.Context())
	if found := CheckDatabaseContent(ctx, nil, nil); len(found) != 0 || incomplete.contains("db_content") {
		t.Fatalf("suspended account left the scan incomplete or raised findings: %+v", found)
	}

	// With the suspension lifted, the very same site must be found.
	fs.stat = stat
	ctx, _ = withIncompleteCheckCollector(t.Context())
	details := databaseCoverageSummary(t, CheckDatabaseContent(ctx, nil, nil)).Details
	if !strings.HasPrefix(details, "1 of 1 discovered installs") || !strings.Contains(details, "missing_credentials=1") ||
		!strings.Contains(details, `"`+undecodableHost+`" (account: parked)`) {
		t.Errorf("active site should report both gaps once: %s", details)
	}
}
