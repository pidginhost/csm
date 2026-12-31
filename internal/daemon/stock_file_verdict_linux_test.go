//go:build linux

package daemon

import (
	"crypto/md5" // #nosec G501 -- wordpress.org publishes MD5 digests for core files
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/wpcheck"
)

// Scans judge a flagged file by the checksums the realtime monitor holds.
func TestMonitorSharesChecksumsWithScans(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)
	t.Cleanup(func() {
		checks.SetPackageListing(nil)
		checks.SetStockFileVerdict(nil)
	})
	fm := newFileMonitorCore(cfg, make(chan alert.Finding, 1))

	const version = "<?php\n$wp_version = '6.9.4';\n"
	const loader = "<?php\n@eval(base64_decode($_POST['x'])); system($_GET['c']);\n"
	site := filepath.Join(t.TempDir(), "public_html")
	path := filepath.Join(site, "wp-includes", "load.php")
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(site, "wp-includes", "version.php"), version)
	write(path, loader)
	sum := func(s string) string { return fmt.Sprintf("%x", md5.Sum([]byte(s))) } // #nosec G401 -- matches the published core digests
	if err := fm.wpCache.(*wpcheck.Cache).PersistChecksums("6.9.4", "en_US", []byte(`{}`), map[string]string{
		"wp-includes/version.php": sum(version),
		"wp-includes/load.php":    sum(loader),
	}); err != nil {
		t.Fatal(err)
	}
	realtime := []alert.Finding{{Check: "obfuscated_php_realtime", Severity: alert.Critical, FilePath: path}}

	if got := checks.EscalateRealtimePHP(cfg, realtime); len(got) != 0 {
		t.Errorf("official core file reported: %+v", got)
	}
	write(path, loader+"// modified\n")
	if got := checks.EscalateRealtimePHP(cfg, realtime); len(got) != 1 {
		t.Errorf("modified core file not reported: %+v", got)
	}
}
