package wpcheck

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/zipdir"
)

// Plugin verification mirrors the core-file verification path: when an
// installed or update-staged plugin file matches the hash we computed from the
// plugin's official wordpress.org ZIP, signature/YARA rule matches on it are
// false positives and should not fire.

const (
	pluginsSegment = "/wp-content/plugins/"
	upgradeSegment = "/wp-content/upgrade/"
)

// DetectPluginRoot returns the plugin root directory and slug for a path that
// sits inside a plugin, either installed under /wp-content/plugins/<slug>/ or
// staged by an in-progress update under /wp-content/upgrade/<package>/<slug>/.
// Returns empty strings if the path is not inside a plugin.
func DetectPluginRoot(path string) (root, slug string) {
	if root, slug := detectInstalledPluginRoot(path); root != "" {
		return root, slug
	}
	return detectStagedPluginRoot(path)
}

func detectInstalledPluginRoot(path string) (root, slug string) {
	idx := strings.Index(path, pluginsSegment)
	if idx < 0 {
		return "", ""
	}
	tail := path[idx+len(pluginsSegment):]
	slashIdx := strings.Index(tail, "/")
	if slashIdx <= 0 {
		return "", ""
	}
	slug = tail[:slashIdx]
	if !safePluginPathComponent(slug) {
		return "", ""
	}
	root = path[:idx+len(pluginsSegment)] + slug
	return root, slug
}

// detectStagedPluginRoot resolves the layout WordPress unpacks an update into:
// wp-content/upgrade/<package>/<slug>/<rest>, moved into wp-content/plugins/
// only once the install succeeds. The staged tree carries the same files and
// plugin header, so the per-file hash comparison against the official ZIP also
// works before the move. Without this, a routine plugin update leaves every
// one of its files unverifiable while it is staged.
func detectStagedPluginRoot(path string) (root, slug string) {
	idx := strings.Index(path, upgradeSegment)
	if idx < 0 {
		return "", ""
	}
	pkg, tail, ok := strings.Cut(path[idx+len(upgradeSegment):], "/")
	if !ok || !safePluginPathComponent(pkg) {
		return "", ""
	}
	slug, tail, ok = strings.Cut(tail, "/")
	// A package directory with no file below <slug>/ is not a staged plugin.
	if !ok || tail == "" || !safePluginPathComponent(slug) {
		return "", ""
	}
	return path[:idx+len(upgradeSegment)] + pkg + "/" + slug, slug
}

// safePluginPathComponent rejects the components that would let a crafted path
// resolve a root outside the directory it appears to name.
func safePluginPathComponent(name string) bool {
	return name != "" && name != "." && name != ".."
}

const (
	pluginHeaderReadLimit = 8192
	maxPluginRootEntries  = 256
)

var (
	rePluginNameHeader    = regexp.MustCompile(`(?im)^[ \t/*#@]*Plugin Name:[ \t]*[^ \t\r\n]`)
	rePluginVersionHeader = regexp.MustCompile(`(?im)^[ \t/*#@]*Version:[ \t]*([^\s]+)`)
)

// ReadPluginVersion extracts the Version: header from the plugin's main
// file. Most plugins use <slug>.php, but WordPress permits any root-level PHP
// filename. The fallback directory scan is bounded and requires Plugin Name:
// as well as Version: so theme and core staging trees fail closed.
func ReadPluginVersion(pluginRoot, slug string) (string, error) {
	if !safePluginPathComponent(slug) {
		return "", errors.New("invalid plugin slug")
	}

	preferredName := slug + ".php"
	preferredPath := filepath.Join(pluginRoot, preferredName)
	version, found, err := readPluginVersionHeader(preferredPath)
	if err == nil && found {
		return version, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	// #nosec G304 -- pluginRoot is derived from a path the scanner received
	// from fanotify under a recognized plugin or update-staging layout.
	dir, err := os.OpenFile(pluginRoot, os.O_RDONLY|unix.O_NONBLOCK|unix.O_DIRECTORY, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = dir.Close() }()

	entries, err := dir.ReadDir(maxPluginRootEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading plugin root: %w", err)
	}
	if len(entries) > maxPluginRootEntries {
		return "", fmt.Errorf("plugin root has more than %d entries", maxPluginRootEntries)
	}

	versions := make(map[string]struct{})
	for _, entry := range entries {
		if entry.Name() == preferredName || filepath.Ext(entry.Name()) != ".php" {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return "", fmt.Errorf("stat plugin entry %s: %w", entry.Name(), infoErr)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		candidatePath := filepath.Join(pluginRoot, entry.Name())
		candidateVersion, candidateFound, readErr := readPluginVersionHeader(candidatePath)
		if readErr != nil {
			return "", readErr
		}
		if candidateFound {
			versions[candidateVersion] = struct{}{}
		}
	}

	if len(versions) == 0 {
		return "", errors.New("plugin header not found in root PHP files")
	}
	if len(versions) > 1 {
		return "", errors.New("ambiguous plugin versions in root PHP files")
	}
	for candidateVersion := range versions {
		return candidateVersion, nil
	}
	return "", errors.New("plugin version unavailable")
}

func readPluginVersionHeader(path string) (version string, found bool, err error) {
	buf, err := readPackageHeader(path)
	if err != nil {
		return "", false, err
	}
	if !rePluginNameHeader.Match(buf) {
		return "", false, nil
	}
	m := rePluginVersionHeader.FindSubmatch(buf)
	if m == nil {
		return "", false, nil
	}
	return string(m[1]), true, nil
}

// Header paths are account writable. Nonblocking opens followed by an fd stat
// reject FIFOs and devices, including ones reached through symlinks or swapped
// into place just before the open, without pinning an analyzer worker.
func readPackageHeader(path string) ([]byte, error) {
	// #nosec G304 -- callers construct path from a scanner-derived root and a
	// safe immediate child. Reads are bounded to WordPress's 8 KiB header limit.
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("package header is not a regular file")
	}
	buf, err := io.ReadAll(io.LimitReader(f, pluginHeaderReadLimit))
	if err != nil {
		return nil, fmt.Errorf("reading package header: %w", err)
	}
	return buf, nil
}

// pluginZipURL returns the canonical wordpress.org download URL for a given
// plugin slug and version.
func pluginZipURL(slug, version string) string {
	// The account writes both values. Escaped, they stay one file name of the
	// plugin directory instead of choosing another path or a query.
	return "https://downloads.wordpress.org/plugin/" + url.PathEscape(slug+"."+version+".zip")
}

// FetchPluginChecksums downloads the plugin ZIP from wordpress.org,
// extracts each file, and returns a map of relative path -> SHA256 hex.
// The returned paths are relative to the plugin root (the leading
// "<slug>/" prefix from the ZIP entries is stripped).
func FetchPluginChecksums(slug, version string) (map[string]string, error) {
	return fetchPluginChecksumsFromURL(pluginZipURL(slug, version), slug)
}

const maxPluginZipBytes = 100 << 20 // 100 MB ceiling

const (
	// maxPluginUnpackedBytes caps all entries together. Anyone can publish a
	// plugin, and entries below the entry cap can still add up to a bomb.
	maxPluginUnpackedBytes = 1 << 30
	// Apply the ratio across the archive. One repetitive file in a normal
	// release should not prevent verification of the whole plugin.
	maxPluginExpansionRatio = 100
	// maxPluginZipDirectoryBytes caps the listing, which zip.NewReader loads
	// into memory before the first entry is read.
	maxPluginZipDirectoryBytes = 16 << 20
)

// maxPluginDownloads bounds the archives held in memory at once. The other
// downloads wait for a slot; none is dropped.
const maxPluginDownloads = 4

var pluginDownloads = semaphore.NewWeighted(maxPluginDownloads)

// Use the same shutdown signal for queued attempts and retry timers.
type pluginDownloadContext struct {
	context.Context
	stop <-chan struct{}
}

func (c pluginDownloadContext) Done() <-chan struct{} { return c.stop }
func (c pluginDownloadContext) Err() error {
	if stopClosed(c.stop) {
		return context.Canceled
	}
	return nil
}

// ErrPluginNotInWPOrg is returned when wordpress.org responds with HTTP 404
// for a plugin slug+version. Plugins that are not in the wp.org repository
// (paid forks, custom internal plugins, slugs that simply do not exist) need
// to be distinguished from transient errors so the cache can suppress
// further fetch attempts for a TTL.
//
// 5xx responses, network errors, and malformed responses are NOT this
// error - those keep their normal retry behaviour because the plugin may
// still exist in the catalogue and wp.org may simply be having an outage.
var ErrPluginNotInWPOrg = errors.New("plugin not in wordpress.org repository")

func fetchPluginChecksumsFromURL(url, slug string) (map[string]string, error) {
	resp, err := httpClient.Get(url) //nolint:gosec,bodyclose // httpClient has a timeout; body is closed below.
	if err != nil {
		return nil, fmt.Errorf("plugin zip GET failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("plugin zip HTTP 404 from %s: %w", url, ErrPluginNotInWPOrg)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("plugin zip HTTP %d from %s", resp.StatusCode, url)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPluginZipBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading plugin zip: %w", err)
	}
	if len(body) > maxPluginZipBytes {
		return nil, errors.New("plugin zip exceeds download size limit")
	}
	return pluginZipChecksums(body, slug)
}

func pluginZipChecksums(body []byte, slug string) (map[string]string, error) {
	archive := bytes.NewReader(body)
	dir, err := zipdir.Read(archive, archive.Size(), maxPluginZipDirectoryBytes)
	if err == nil {
		err = zipdir.Validate(archive, archive.Size(), dir, maxPluginZipDirectoryBytes/zipdir.HeaderLen)
	}
	if err != nil {
		return nil, fmt.Errorf("reading plugin zip directory: %w", err)
	}
	zr, err := zip.NewReader(archive, archive.Size())
	if err != nil {
		return nil, fmt.Errorf("opening plugin zip: %w", err)
	}
	// The zip reader refuses an entry that is longer than it declares.
	// Records can share one compressed stream, so its size counts as well.
	remaining := uint64(maxPluginUnpackedBytes)
	for _, zf := range zr.File {
		cost := max(zf.CompressedSize64, zf.UncompressedSize64)
		if cost > remaining {
			return nil, fmt.Errorf("plugin zip exceeds the unpacked size limit of %d bytes", maxPluginUnpackedBytes)
		}
		remaining -= cost
	}
	// Use the actual download length. Multiple entries may refer to
	// the same compressed bytes, so their sizes cannot be summed here.
	if maxPluginUnpackedBytes-remaining > uint64(len(body))*maxPluginExpansionRatio {
		return nil, errors.New("plugin zip exceeds expansion ratio limit")
	}
	out := make(map[string]string, len(zr.File))
	prefix := slug + "/"
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		name := zf.Name
		if !strings.HasPrefix(name, prefix) {
			// Malformed ZIP (e.g. nested into a differently-named folder).
			// Skip; callers detect partial results by checking cache emptiness.
			continue
		}
		rel := strings.TrimPrefix(name, prefix)
		// Reject path-traversal and absolute paths: a crafted ZIP entry
		// named "<slug>/../../etc/passwd" would otherwise land in the
		// checksum map. Defense-in-depth against a compromised CDN.
		if rel == "." || !filepath.IsLocal(rel) || filepath.Clean(rel) != rel {
			continue
		}
		if _, duplicate := out[rel]; duplicate || !zf.Mode().IsRegular() {
			return nil, fmt.Errorf("ambiguous plugin zip entry %q", name)
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, fmt.Errorf("opening zip entry %s: %w", name, err)
		}
		// Cap decompressed size per entry. Without this, a zip-bomb whose
		// compressed body fits under maxPluginZipBytes can still exhaust
		// memory during io.Copy. +1 lets us detect overflow.
		limited := io.LimitReader(rc, maxPluginZipBytes+1)
		h := sha256.New()
		nCopied, err := io.Copy(h, limited)
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("hashing zip entry %s: %w", name, err)
		}
		if nCopied > maxPluginZipBytes {
			return nil, fmt.Errorf("zip entry %s exceeds per-entry size cap", name)
		}
		out[rel] = hex.EncodeToString(h.Sum(nil))
	}
	if len(out) == 0 {
		return nil, errors.New("plugin zip yielded no checksums")
	}
	return out, nil
}

// --- Cache plugin support ------------------------------------------------

func pluginKey(slug, version string) string {
	// Account-written plugin headers must not alias core version/locale keys
	// in the shared in-flight map.
	return "plugin:" + slug + ":" + version
}

func (c *Cache) setPluginChecksums(slug, version string, checksums map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pluginChecksums == nil {
		c.pluginChecksums = make(map[string]map[string]string)
	}
	c.pluginChecksums[pluginKey(slug, version)] = checksums
}

func (c *Cache) lookupPluginChecksum(slug, version, relPath string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.pluginChecksums[pluginKey(slug, version)]
	if !ok {
		return "", false
	}
	h, ok := m[relPath]
	return h, ok
}

func (c *Cache) hasPluginChecksums(slug, version string) bool {
	c.mu.RLock()
	_, ok := c.pluginChecksums[pluginKey(slug, version)]
	c.mu.RUnlock()
	return ok
}

// pluginNotFoundTTL bounds how long a wp.org 404 outcome suppresses
// re-fetches for the same slug+version. After expiry the next cache miss
// retries normally, so a plugin that wp.org publishes later will be
// picked up. 72 hours strikes a balance between not flooding wp.org with
// requests for non-existent plugins and propagating corrections in
// reasonable time.
const pluginNotFoundTTL = 72 * time.Hour

// markPluginNotFound records a wp.org 404 outcome so subsequent fetches
// short-circuit until ttl elapses. Caller passes ttl explicitly so tests
// can shorten or invert it; production code should use pluginNotFoundTTL.
func (c *Cache) markPluginNotFound(slug, version string, ttl time.Duration) {
	key := pluginKey(slug, version)
	c.mu.Lock()
	if c.pluginNotFoundUntil == nil {
		c.pluginNotFoundUntil = make(map[string]time.Time)
	}
	now := time.Now()
	for oldKey, until := range c.pluginNotFoundUntil {
		if !now.Before(until) {
			delete(c.pluginNotFoundUntil, oldKey)
		}
	}
	c.pluginNotFoundUntil[key] = now.Add(ttl)
	c.mu.Unlock()
}

// isPluginNotFound reports whether an unexpired wp.org 404 marker exists
// for slug+version. Markers are scoped to slug+version so a fork of a
// plugin under a new version number that DOES exist on wp.org is still
// fetched.
func (c *Cache) isPluginNotFound(slug, version string) bool {
	key := pluginKey(slug, version)
	c.mu.RLock()
	until, ok := c.pluginNotFoundUntil[key]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	return time.Now().Before(until)
}

func (c *Cache) startBackgroundPluginFetch(slug, version string) {
	if c.isStopped() {
		return
	}
	key := pluginKey(slug, version)
	c.mu.Lock()
	if c.fetching == nil {
		c.fetching = make(map[string]bool)
	}
	// Recheck both outcomes under the admission lock: another request may
	// have finished after the caller's cache lookup.
	if c.fetching[key] || c.pluginChecksums[key] != nil || time.Now().Before(c.pluginNotFoundUntil[key]) {
		c.mu.Unlock()
		return
	}
	delete(c.scanFetchAfter, key)
	c.fetching[key] = true
	c.mu.Unlock()
	go c.fetchPluginWithRetry(slug, version, 0)
}

// fetchPluginWithRetry mirrors the core-checksum fetchWithRetry: the
// fetching flag stays set across retries so cache-miss events for the
// same slug/version do not spawn new goroutines. On exhaustion the flag
// is cleared so a future event can retry fresh.
//
// Special case: an HTTP 404 from wordpress.org is treated as a definitive
// "this plugin is not in the wp.org repository" signal. We mark the
// slug+version not-found for pluginNotFoundTTL and skip the retry cycle
// entirely. Network errors and 5xx responses keep their normal retry
// behaviour - those are transient.
func (c *Cache) fetchPluginWithRetry(slug, version string, attempt int) {
	backoffs := []time.Duration{1 * time.Minute, 5 * time.Minute, 15 * time.Minute, 1 * time.Hour}
	key := pluginKey(slug, version)

	ctx := pluginDownloadContext{context.Background(), c.currentStopCh()}
	if err := pluginDownloads.Acquire(ctx, 1); err != nil {
		c.clearFetching(key)
		return
	}
	checksums, err := FetchPluginChecksums(slug, version)
	pluginDownloads.Release(1)
	if err == nil {
		c.setPluginChecksums(slug, version, checksums)
		c.clearFetching(key)
		fmt.Fprintf(os.Stderr, "wpcheck: cached %d checksums for plugin %s %s\n", len(checksums), slug, version)
		return
	}

	if errors.Is(err, ErrPluginNotInWPOrg) {
		c.markPluginNotFound(slug, version, pluginNotFoundTTL)
		c.clearFetching(key)
		fmt.Fprintf(os.Stderr, "wpcheck: plugin %s %s not in wp.org repository, suppressing retries for %s\n",
			slug, version, pluginNotFoundTTL)
		return
	}

	if attempt >= len(backoffs) {
		c.clearFetching(key)
		fmt.Fprintf(os.Stderr, "wpcheck: plugin fetch abandoned for %s %s after %d attempts: %v\n",
			slug, version, attempt+1, err)
		return
	}
	delay := backoffs[attempt]
	fmt.Fprintf(os.Stderr, "wpcheck: plugin fetch failed for %s %s, retry in %v: %v\n",
		slug, version, delay, err)
	c.scheduleRetry(delay, func() {
		c.fetchPluginWithRetry(slug, version, attempt+1)
	}, func() {
		c.clearFetching(key)
	})
}
