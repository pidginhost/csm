package wpcheck

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A scan compares the digest of the bytes it scanned, so these tests pass
// that digest and change the file behind it.

const scannedPluginFile = "<?php eval( $loader );\n"

// scannedPlugin installs a plugin whose release manifest is cached and
// returns the path of its one library file.
func scannedPlugin(t *testing.T, c *Cache) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "public_html", "wp-content", "plugins", "gtm-kit")
	writeStaged(t, filepath.Join(root, "gtm-kit.php"), stagedPluginHeader)
	path := filepath.Join(root, "inc", "loader.php")
	writeStaged(t, path, scannedPluginFile)
	c.setPluginChecksums("gtm-kit", "2.18.1", map[string]string{
		"gtm-kit.php":    sha256Hex(stagedPluginHeader),
		"inc/loader.php": sha256Hex(scannedPluginFile),
	})
	return path
}

func scannedCore(t *testing.T, c *Cache, body string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "public_html")
	writeListingFile(t, filepath.Join(root, "wp-includes", "version.php"), coreVersionFile("6.9.4"))
	path := filepath.Join(root, "wp-includes", "load.php")
	writeListingFile(t, path, body)
	if err := c.PersistChecksums("6.9.4", "en_US", []byte(`{}`), map[string]string{
		"wp-includes/version.php": md5Hex(coreVersionFile("6.9.4")),
		"wp-includes/load.php":    md5Hex(body),
	}); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifyScannedPlugin(t *testing.T) {
	c := stoppedCache(t)
	path := scannedPlugin(t, c)
	planted := filepath.Join(filepath.Dir(path), "planted.php")
	writeStaged(t, planted, scannedPluginFile)
	for _, tc := range []struct {
		name, path, digest string
		want               Verdict
	}{
		{"stock", path, sha256Hex(scannedPluginFile), VerdictVerified},
		// The file on disk is stock again; what was scanned was not.
		{"modified content restored after the scan", path, sha256Hex(scannedPluginFile + "system($_GET[1]);"), VerdictMismatch},
		{"stock content under a name the release does not ship", planted, sha256Hex(scannedPluginFile), VerdictMismatch},
		{"no digest", path, "", VerdictUnverifiable},
		{"outside a package", filepath.Join(t.TempDir(), "loader.php"), sha256Hex(scannedPluginFile), VerdictUnknown},
	} {
		if got := c.VerifyScanned(tc.path, tc.digest); got != tc.want {
			t.Errorf("%s: verdict = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestVerifyScannedCore(t *testing.T) {
	c := stoppedCache(t)
	path := scannedCore(t, c, scannedPluginFile)
	if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictVerified {
		t.Fatalf("stock core file: verdict = %v, want verified", got)
	}
	// The manifest digest is of another algorithm, so the file is read again.
	// That read must be of the scanned bytes: putting the stock file back
	// after the scan proves nothing about them.
	if got := c.VerifyScanned(path, sha256Hex("<?php system($_GET[1]);")); got != VerdictUnverifiable {
		t.Errorf("stock file put back after the scan: verdict = %v, want unverifiable", got)
	}
	modified := scannedPluginFile + "system($_GET[1]);"
	writeListingFile(t, path, modified)
	if got := c.VerifyScanned(path, sha256Hex(modified)); got != VerdictMismatch {
		t.Errorf("modified core file: verdict = %v, want mismatch", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictUnverifiable {
		t.Errorf("removed core file: verdict = %v, want unverifiable", got)
	}
}

func TestVerifyScannedNeedsChecksums(t *testing.T) {
	c := stoppedCache(t)
	path := scannedPlugin(t, NewCache(t.TempDir()))
	if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictPending {
		t.Errorf("checksums not cached: verdict = %v, want pending", got)
	}
	c.markPluginNotFound("gtm-kit", "2.18.1", time.Hour)
	if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictUnavailable {
		t.Errorf("not on wordpress.org: verdict = %v, want unavailable", got)
	}
}

func TestVerifyScannedFetchesMissingChecksums(t *testing.T) {
	servePackages(t, map[string][]byte{
		"gtm-kit.2.18.1.zip": buildPluginZip(t, map[string][]byte{"gtm-kit/inc/loader.php": []byte(scannedPluginFile)}),
	}, nil)
	c := NewCache(t.TempDir())
	path := scannedPlugin(t, NewCache(t.TempDir()))
	waitVerdict(t, VerdictVerified, func() Verdict { return c.VerifyScanned(path, sha256Hex(scannedPluginFile)) })
}

// An account can declare any number of plugin releases next to files that
// raise a finding, and one scan meets all of them at once.
func TestVerifyScannedBoundsPluginFetches(t *testing.T) {
	c, _ := boundedCoreFetchCache(t, http.StatusServiceUnavailable)
	plugins := filepath.Join(t.TempDir(), "public_html", "wp-content", "plugins")
	for i := range 20 {
		slug := fmt.Sprintf("plugin%d", i)
		path := filepath.Join(plugins, slug, slug+".php")
		writeStaged(t, path, stagedPluginHeader)
		if got := c.VerifyScanned(path, sha256Hex(stagedPluginHeader)); got != VerdictPending {
			t.Fatalf("%s: verdict = %v, want pending", slug, got)
		}
	}
	c.mu.RLock()
	pending := len(c.fetching)
	c.mu.RUnlock()
	if pending != scanFetchMaxPending {
		t.Fatalf("scans started %d downloads, want %d", pending, scanFetchMaxPending)
	}
	// A realtime event of the same release is not held back by scans.
	c.Verify(Verification{Kind: KindPlugin, Slug: "plugin19", Version: "2.18.1"})
	if !isFetching(c, pluginKey("plugin19", "2.18.1")) {
		t.Error("scan downloads used up the realtime path's")
	}
}

func TestVerifyScannedAcceptsNoForgedReleaseName(t *testing.T) {
	c, hits := boundedCoreFetchCache(t, http.StatusNotFound)
	plugins := filepath.Join(t.TempDir(), "public_html", "wp-content", "plugins")
	for i, version := range []string{"1.0.zip?a", "../../theme/x.1.0", "1.0#a", "1%2e0", strings.Repeat("1", 129)} {
		slug := fmt.Sprintf("forged%d", i)
		path := filepath.Join(plugins, slug, slug+".php")
		writeStaged(t, path, "<?php\n/*\nPlugin Name: x\nVersion: "+version+"\n*/\n")
		if got := c.VerifyScanned(path, sha256Hex("x")); got == VerdictVerified {
			t.Fatalf("version %q verified", version)
		}
		if isFetching(c, pluginKey(slug, version)) || c.isPluginNotFound(slug, version) {
			t.Errorf("version %q was requested", version)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests for forged releases", n)
	}
}

func TestPluginZipURLKeepsReleaseInOnePathSegment(t *testing.T) {
	got := pluginZipURL("foo", "../../theme/foo.1.0.zip?x#y")
	want := "https://downloads.wordpress.org/plugin/foo...%2F..%2Ftheme%2Ffoo.1.0.zip%3Fx%23y.zip"
	if got != want {
		t.Errorf("pluginZipURL = %q, want %q", got, want)
	}
}
