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
	c, _ := boundedCoreFetchCache(t, http.StatusServiceUnavailable)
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
		"gtm-kit.2.18.1.zip": buildPluginZip(t, map[string][]byte{
			"gtm-kit/gtm-kit.php":    []byte(stagedPluginHeader),
			"gtm-kit/inc/loader.php": []byte(scannedPluginFile),
		}),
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
		want := VerdictPending
		if i >= scanFetchMaxPending/2 {
			want = VerdictUnavailable
		}
		if got := c.VerifyScanned(path, sha256Hex(stagedPluginHeader)); got != want {
			t.Fatalf("%s: verdict = %v, want %v", slug, got, want)
		}
	}
	c.mu.RLock()
	pending := len(c.fetching)
	c.mu.RUnlock()
	if pending != scanFetchMaxPending/2 {
		t.Fatalf("one owner started %d downloads, want %d", pending, scanFetchMaxPending/2)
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

func TestVerifyScannedRequiresCurrentReleaseHeader(t *testing.T) {
	c := stoppedCache(t)
	core := scannedCore(t, c, scannedPluginFile)
	plugin := scannedPlugin(t, c)
	for _, path := range []string{core, plugin} {
		if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictVerified {
			t.Fatalf("setup: %s: %v", path, got)
		}
	}
	writeStaged(t, filepath.Join(filepath.Dir(core), "version.php"), coreVersionFile("6.9.4")+"// edited")
	writeStaged(t, filepath.Join(filepath.Dir(filepath.Dir(plugin)), "gtm-kit.php"), stagedPluginHeader+"// edited")
	for _, path := range []string{core, plugin} {
		if c.VerifyScanned(path, sha256Hex(scannedPluginFile)) == VerdictVerified {
			t.Errorf("edited header vouched for %s", path)
		}
	}
	writeStaged(t, filepath.Join(filepath.Dir(core), "version.php"), coreVersionFile("7.0"))
	if c.VerifyScanned(core, sha256Hex(scannedPluginFile)) == VerdictVerified {
		t.Error("reused an old core version")
	}
	c.setPluginChecksums("gtm-kit", "2.18.1", map[string]string{"inc/loader.php": sha256Hex(scannedPluginFile)})
	writeStaged(t, filepath.Join(filepath.Dir(filepath.Dir(plugin)), "gtm-kit.php"), stagedPluginHeader)
	if c.VerifyScanned(plugin, sha256Hex(scannedPluginFile)) == VerdictVerified {
		t.Error("partial manifest accepted without the plugin header")
	}
}

func TestVerifyScannedRejectsLinksAndReplacements(t *testing.T) {
	for _, name := range []string{"plugin", "header", "ancestor", "core", "version", "hard link", "header hard link", "replacement"} {
		t.Run(name, func(t *testing.T) {
			c := stoppedCache(t)
			path := scannedPlugin(t, c)
			target := path
			switch name {
			case "core", "version":
				path = scannedCore(t, c, scannedPluginFile)
				target = path
				if name == "version" {
					target = filepath.Join(filepath.Dir(path), "version.php")
				}
			case "ancestor":
				target = filepath.Dir(path)
			case "header", "header hard link":
				target = filepath.Join(filepath.Dir(filepath.Dir(path)), "gtm-kit.php")
			}
			other := filepath.Join(t.TempDir(), "other")
			switch name {
			case "replacement":
				writeStaged(t, path, "changed")
			case "hard link", "header hard link":
				if err := os.Link(target, other); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.Rename(target, other); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, target); err != nil {
					t.Fatal(err)
				}
			}
			if c.VerifyScanned(path, sha256Hex(scannedPluginFile)) == VerdictVerified {
				t.Error("verified after link or replacement")
			}
		})
	}
}

func TestVerifyScannedRejectsMisplacedCopies(t *testing.T) {
	c := stoppedCache(t)
	scannedCore(t, c, scannedPluginFile)
	path := scannedPlugin(t, c)
	root := filepath.Dir(filepath.Dir(path))
	if c.VerifyScanned(root+"/uploads/../inc/loader.php", sha256Hex(scannedPluginFile)) == VerdictVerified {
		t.Error("cleaned an untrusted path into a release entry")
	}
	for _, dir := range []string{"wp-content/uploads", "wp-content/themes/site", "wp-content/languages", "wp-admin/cache", "uploads", ".config"} {
		site := filepath.Join(t.TempDir(), "public_html", dir, "copy")
		plugin := filepath.Join(site, "wp-content/plugins/gtm-kit")
		writeStaged(t, filepath.Join(plugin, "gtm-kit.php"), stagedPluginHeader)
		writeStaged(t, filepath.Join(site, "wp-includes/version.php"), coreVersionFile("6.9.4"))
		for _, file := range []string{filepath.Join(plugin, "inc/loader.php"), filepath.Join(site, "wp-includes/load.php")} {
			writeStaged(t, file, scannedPluginFile)
			if c.VerifyScanned(file, sha256Hex(scannedPluginFile)) == VerdictVerified {
				t.Errorf("verified misplaced copy %s", file)
			}
		}
	}
}

func TestVerifyScannedRejectsInvalidCachedRelease(t *testing.T) {
	c := stoppedCache(t)
	for _, tc := range []struct{ slug, version string }{{"bad:slug", "1.0"}, {"kit", "1.0?x"}, {"kit", "a:b"}, {"kit", "../../x"}} {
		header := strings.Replace(stagedPluginHeader, "2.18.1", tc.version, 1)
		main := tc.slug + ".php"
		path := filepath.Join(t.TempDir(), "wp-content/plugins", tc.slug, main)
		writeStaged(t, path, header)
		c.setPluginChecksums(tc.slug, tc.version, map[string]string{main: sha256Hex(header)})
		if c.VerifyScanned(path, sha256Hex(header)) == VerdictVerified {
			t.Errorf("verified %q %q", tc.slug, tc.version)
		}
	}
}

func TestVerifyScannedRejectsAmbiguousZipPath(t *testing.T) {
	servePackages(t, map[string][]byte{"gtm-kit.2.18.1.zip": buildPluginZip(t, map[string][]byte{
		"gtm-kit/gtm-kit.php":               []byte(stagedPluginHeader),
		"gtm-kit/uploads/../inc/loader.php": []byte(scannedPluginFile),
	})}, nil)
	manifest, err := FetchPluginChecksums("gtm-kit", "2.18.1")
	if err == nil && manifest["inc/loader.php"] != "" {
		t.Fatal("zip entry aliased a different path")
	}
}

func TestVerifyScannedReservesCoreCapacity(t *testing.T) {
	c, _ := boundedCoreFetchCache(t, http.StatusServiceUnavailable)
	for i := range coreFetchMaxPending {
		root := coreInstall(t, nil, fmt.Sprintf("99.0.%d", i))
		path := filepath.Join(root, "wp-includes/load.php")
		writeStaged(t, path, scannedPluginFile)
		want := VerdictPending
		if i >= scanFetchMaxPending/2 {
			want = VerdictUnavailable
		}
		if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != want {
			t.Fatalf("core scan request %d: got %v, want %v", i, got, want)
		}
	}
	c.startBackgroundFetch("6.9.4", "en_US")
	if !isFetching(c, cacheKey("6.9.4", "en_US")) {
		t.Fatal("one scan exhausted realtime core downloads")
	}
}

func TestVerifyScannedAlternatePluginMain(t *testing.T) {
	c := stoppedCache(t)
	root := filepath.Join(t.TempDir(), "wp-content/plugins/gtm-kit")
	path := filepath.Join(root, "inc/loader.php")
	writeStaged(t, path, scannedPluginFile)
	writeStaged(t, filepath.Join(root, "bootstrap.php"), stagedPluginHeader)
	c.setPluginChecksums("gtm-kit", "2.18.1", map[string]string{
		"bootstrap.php":  sha256Hex(stagedPluginHeader),
		"inc/loader.php": sha256Hex(scannedPluginFile),
	})
	if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictVerified {
		t.Fatalf("alternate main: %v", got)
	}
	// Some plugins use the slug for a library and put their header elsewhere.
	writeStaged(t, filepath.Join(root, "gtm-kit.php"), scannedPluginFile)
	if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictVerified {
		t.Fatalf("alternate main with library: %v", got)
	}
	writeStaged(t, filepath.Join(root, "other.php"), strings.Replace(stagedPluginHeader, "2.18.1", "1.0", 1))
	if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictNoVersion {
		t.Fatalf("ambiguous headers: %v", got)
	}
}

func TestScanFetchSharesCapacityAcrossOwners(t *testing.T) {
	c, _ := boundedCoreFetchCache(t, http.StatusServiceUnavailable)
	for i, owner := range []uint32{1, 1, 1, 2, 2, 3} {
		want := VerdictPending
		if i == 2 || i == 5 {
			want = VerdictUnavailable
		}
		v := Verification{Kind: KindPlugin, Slug: fmt.Sprintf("plugin%d", i), Version: "1.0"}
		if _, got := c.scanManifest(v, owner); got != want {
			t.Errorf("request %d from owner %d: %v, want %v", i, owner, got, want)
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.fetching) != scanFetchMaxPending {
		t.Errorf("started %d downloads, want %d", len(c.fetching), scanFetchMaxPending)
	}
}

func TestScanFetchSharesHistoryAcrossOwners(t *testing.T) {
	c, hits := boundedCoreFetchCache(t, http.StatusNotFound)
	for i := range coreFetchHistoryMax/2 + 1 {
		v := Verification{Kind: KindPlugin, Slug: fmt.Sprintf("plugin%d", i), Version: "1.0"}
		c.scanManifest(v, 1)
		waitForNotFetching(t, c, pluginKey(v.Slug, v.Version))
	}
	if got := hits.Load(); got != coreFetchHistoryMax/2 {
		t.Fatalf("one owner made %d requests", got)
	}
	v := Verification{Kind: KindPlugin, Slug: "other", Version: "1.0"}
	if _, got := c.scanManifest(v, 2); got != VerdictPending {
		t.Fatalf("different owner: %v", got)
	}
	waitForNotFetching(t, c, pluginKey(v.Slug, v.Version))
	if got := hits.Load(); got != coreFetchHistoryMax/2+1 {
		t.Errorf("second owner did not get a download, total %d", got)
	}
}

func TestVerifyScannedCoreNeedsBothChecksums(t *testing.T) {
	c := stoppedCache(t)
	path := scannedCore(t, c, scannedPluginFile)
	for _, manifest := range []map[string]string{
		{"wp-includes/load.php": md5Hex(scannedPluginFile)},
		{"wp-includes/version.php": md5Hex(coreVersionFile("6.9.4"))},
	} {
		if err := c.PersistChecksums("6.9.4", "en_US", []byte("{}"), manifest); err != nil {
			t.Fatal(err)
		}
		if c.VerifyScanned(path, sha256Hex(scannedPluginFile)) == VerdictVerified {
			t.Error("verified with incomplete core manifest")
		}
	}
}

func TestVerifyScannedDoesNotWaitOnStoppedCache(t *testing.T) {
	c := stoppedCache(t)
	root := coreInstall(t, nil, "6.9.4")
	path := filepath.Join(root, "wp-includes/load.php")
	writeStaged(t, path, scannedPluginFile)
	if got := c.VerifyScanned(path, sha256Hex(scannedPluginFile)); got != VerdictUnavailable {
		t.Errorf("inactive cache: got %v, want unavailable", got)
	}
}

func TestScanFetchDoesNotChargeAnExpiredRealtimeSlot(t *testing.T) {
	c, _ := boundedCoreFetchCache(t, http.StatusServiceUnavailable)
	v := Verification{Kind: KindCore, Version: "6.9.4", Locale: "en_US"}
	key := cacheKey(v.Version, v.Locale)
	c.coreFetchAfter[key] = time.Now().Add(-time.Hour)
	if _, got := c.scanManifest(v, 1); got != VerdictPending {
		t.Fatalf("scan: %v", got)
	}
	for i := range coreFetchMaxPending {
		version := fmt.Sprintf("99.0.%d", i)
		c.startBackgroundFetch(version, v.Locale)
		if !isFetching(c, cacheKey(version, v.Locale)) {
			t.Fatalf("scan consumed realtime slot %d", i)
		}
	}
}

func TestRealtimeFetchDoesNotChargeAnExpiredScanSlot(t *testing.T) {
	c, _ := boundedCoreFetchCache(t, http.StatusServiceUnavailable)
	c.scanFetchAfter[cacheKey("6.9.4", "en_US")] = scanAdmission{1, time.Now().Add(-time.Hour)}
	c.startBackgroundFetch("6.9.4", "en_US")
	for i := range scanFetchMaxPending / 2 {
		v := Verification{Kind: KindCore, Version: fmt.Sprintf("99.0.%d", i), Locale: "en_US"}
		if _, got := c.scanManifest(v, 1); got != VerdictPending {
			t.Fatalf("realtime consumed scan slot %d: %v", i, got)
		}
	}
}
