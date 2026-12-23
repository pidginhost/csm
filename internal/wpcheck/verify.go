package wpcheck

import (
	"crypto/md5" // #nosec G501 -- wordpress.org publishes MD5 digests for core files
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// PackageKind names the WordPress package family a path belongs to.
type PackageKind int

const (
	KindNone PackageKind = iota
	KindCore
	KindPlugin
	KindTheme
)

// Verdict is the outcome of locating a file inside a WordPress package and,
// when wordpress.org publishes checksums for that package version, comparing
// the file against them. The first four values describe the package; the
// last three are comparison results.
type Verdict int

const (
	// VerdictUnknown: the path is not inside a recognised package.
	VerdictUnknown Verdict = iota
	// VerdictNoVersion: the package is recognised but its version header is
	// not readable. During an unpack the header file may simply not exist
	// yet, so a caller should describe the path again later.
	VerdictNoVersion
	// VerdictPending: the checksums for this package version are being
	// fetched. A digest taken now can be verified once they arrive.
	VerdictPending
	// VerdictUnavailable: wordpress.org has no checksums for this package
	// version. Themes, premium plugins and private forks land here.
	VerdictUnavailable
	// VerdictReady: the checksums are cached and Verify can compare a digest.
	VerdictReady
	VerdictVerified
	// VerdictMismatch: the digest differs from the official file, or the
	// official package has no file at this relative path.
	VerdictMismatch
	// VerdictUnverifiable: checksums are cached but the file could not be
	// hashed (over the size cap, or not a regular file).
	VerdictUnverifiable
)

func (v Verdict) String() string {
	switch v {
	case VerdictUnknown:
		return "unknown"
	case VerdictNoVersion:
		return "no-version"
	case VerdictPending:
		return "pending"
	case VerdictUnavailable:
		return "unavailable"
	case VerdictReady:
		return "ready"
	case VerdictVerified:
		return "verified"
	case VerdictMismatch:
		return "mismatch"
	case VerdictUnverifiable:
		return "unverifiable"
	}
	return "verdict(" + strconv.Itoa(int(v)) + ")"
}

// Verification identifies one file inside a WordPress package. Root is the
// package root on disk, Rel the path below it as the checksum manifest keys
// it. Digest holds the hex digest of the file content in the algorithm
// wordpress.org publishes for the kind: SHA-256 for plugins, MD5 for core.
type Verification struct {
	Verdict Verdict
	Kind    PackageKind
	Root    string
	Slug    string
	Version string
	Locale  string
	Rel     string
	Digest  string
	// Staged pins a retained digest to this release instead of retrying it
	// against a later installed-core header. RootInfo identifies the package
	// directory observed while reading the header, before content analysis;
	// Root can name its installed location after a staged plugin was moved.
	Staged   bool
	RootInfo os.FileInfo
}

var reThemeVersionHeader = regexp.MustCompile(`(?im)^[ \t/*#@]*Version:[ \t]*([^\s]+)`)
var reThemeNameHeader = regexp.MustCompile(`(?im)^[ \t/*#@]*Theme Name:[ \t]*[^ \t\r\n]`)

// Describe locates path inside a WordPress core, plugin or theme tree and
// reports whether official checksums for that package version are cached,
// being fetched, or do not exist. It reads package headers only, never the
// file at path, and starts a background fetch on a cache miss.
func (c *Cache) Describe(path string) Verification {
	return c.describe(path, false)
}

// describe is Describe for either caller. scan rations the plugin downloads
// it may start.
func (c *Cache) describe(path string, scan bool) Verification {
	// The outer package owns every manifest path, including bundled plugins
	// in a core ZIP and plugin files with core-like names or subdirectories.
	stagedRoot, stagedSlug := detectStagedPluginRoot(path)
	installedRoot, installedSlug := detectInstalledPluginRoot(path)
	if installedRoot != "" && (stagedRoot == "" || len(installedRoot) < len(stagedRoot)) {
		return c.describePluginRoot(installedRoot, installedSlug, path, scan)
	}
	if root, slug := stagedRoot, stagedSlug; root != "" {
		return c.describeStagedRoot(root, slug, path, scan)
	}
	core := c.describeCore(path)
	if core.Verdict != VerdictUnknown && core.Verdict != VerdictNoVersion {
		return core
	}
	if theme := describeTheme(path); theme.Verdict != VerdictUnknown {
		return theme
	}
	return core
}

func (c *Cache) describeStagedRoot(root, slug, path string, scan bool) Verification {
	before, beforeErr := os.Lstat(root)
	var v Verification
	if slug == "wordpress" {
		v = c.describeCoreRoot(root, path, true)
	} else {
		v = c.describePluginRoot(root, slug, path, scan)
	}
	v.Staged = true
	after, afterErr := os.Lstat(root)
	if beforeErr == nil && afterErr == nil && before.IsDir() && os.SameFile(before, after) {
		v.RootInfo = before
	} else {
		// A header from a replacement tree cannot identify this event. Keep
		// its kind and relative path so its digest can still be retained.
		v.Version, v.Locale = "", ""
		v.Verdict = VerdictNoVersion
	}
	return v
}

func (c *Cache) describeCore(path string) Verification {
	root := DetectWPRoot(path)
	return c.describeCoreRoot(root, path, false)
}

func (c *Cache) describeCoreRoot(root, path string, staged bool) Verification {
	if root == "" {
		return Verification{Verdict: VerdictUnknown}
	}
	rel := RelativePath(root, path)
	if rel == "" {
		return Verification{Verdict: VerdictUnknown}
	}
	v := Verification{Kind: KindCore, Root: root, Rel: rel}

	if rel == filepath.Join("wp-includes", "version.php") {
		c.invalidateRoot(root)
	}
	// A staging pathname can be reused while its next header is still
	// missing. Only installed roots may reuse a cached version.
	var version, locale string
	var ok bool
	if !staged {
		version, locale, ok = c.getRoot(root)
	}
	if !ok {
		var err error
		version, locale, err = ReadVersionFile(root)
		if err != nil {
			v.Verdict = VerdictNoVersion
			return v
		}
		if !staged {
			c.setRoot(root, version, locale)
		}
	}
	v.Version, v.Locale = version, locale
	if c.hasChecksums(version, locale) {
		v.Verdict = VerdictReady
		return v
	}
	c.startBackgroundFetch(version, locale)
	v.Verdict = VerdictPending
	return v
}

func (c *Cache) describePluginRoot(root, slug, path string, scan bool) Verification {
	rel := RelativePath(root, path)
	if rel == "" {
		return Verification{Verdict: VerdictUnknown}
	}
	v := Verification{Kind: KindPlugin, Root: root, Slug: slug, Rel: rel}

	version, err := ReadPluginVersion(root, slug)
	if err != nil || version == "" {
		// The same staged layout carries themes. A style.css with a theme
		// header settles the kind, and a theme has no checksum source.
		if theme := describeThemeRoot(root, slug, rel); theme.Verdict != VerdictUnknown {
			return theme
		}
		v.Verdict = VerdictNoVersion
		return v
	}
	v.Version = version
	switch {
	case c.hasPluginChecksums(slug, version):
		v.Verdict = VerdictReady
	case c.isPluginNotFound(slug, version):
		v.Verdict = VerdictUnavailable
	default:
		c.startPluginFetch(slug, version, scan)
		v.Verdict = VerdictPending
	}
	return v
}

// describeTheme handles the installed theme layout. Staged themes share the
// staged plugin layout and are recognised from describePluginRoot.
func describeTheme(path string) Verification {
	const themesSegment = "/wp-content/themes/"
	idx := strings.Index(path, themesSegment)
	if idx < 0 {
		return Verification{Verdict: VerdictUnknown}
	}
	slug, rel, ok := strings.Cut(path[idx+len(themesSegment):], "/")
	if !ok || rel == "" || !safePluginPathComponent(slug) {
		return Verification{Verdict: VerdictUnknown}
	}
	return describeThemeRoot(path[:idx+len(themesSegment)]+slug, slug, rel)
}

func describeThemeRoot(root, slug, rel string) Verification {
	buf, err := readPackageHeader(filepath.Join(root, "style.css"))
	if err != nil || !reThemeNameHeader.Match(buf) {
		return Verification{Verdict: VerdictUnknown}
	}
	v := Verification{Verdict: VerdictUnavailable, Kind: KindTheme, Root: root, Slug: slug, Rel: rel}
	if m := reThemeVersionHeader.FindSubmatch(buf); m != nil {
		v.Version = string(m[1])
	}
	return v
}

// Digest hashes the complete content behind fd with the algorithm
// wordpress.org publishes for kind. It returns "" when the file cannot be
// hashed whole, so a partial read can never verify as stock.
func (c *Cache) Digest(kind PackageKind, fd int) string {
	switch kind {
	case KindPlugin, KindCore:
	default:
		return ""
	}
	data := readCompleteFileForHash(fd)
	if data == nil {
		return ""
	}
	if kind == KindPlugin {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	// #nosec G401 -- MD5 is required here: wordpress.org ships MD5 digests
	// as the canonical integrity reference for core files. We compare
	// against their published values, not derive authority from the hash.
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// Verify compares v.Digest against the official checksum for v. A
// description taken while the fetch was still running resolves here once
// the checksums are cached, so callers can hash at event time and compare
// later without holding the file open.
func (c *Cache) Verify(v Verification) Verdict {
	switch v.Kind {
	case KindPlugin:
		return c.verifyPlugin(v)
	case KindCore:
		return c.verifyCore(v)
	}
	return v.Verdict
}

func (c *Cache) verifyPlugin(v Verification) Verdict {
	if v.Version == "" {
		return VerdictNoVersion
	}
	if !c.hasPluginChecksums(v.Slug, v.Version) {
		if c.isPluginNotFound(v.Slug, v.Version) {
			return VerdictUnavailable
		}
		c.startBackgroundPluginFetch(v.Slug, v.Version)
		return VerdictPending
	}
	if v.Digest == "" {
		return VerdictUnverifiable
	}
	expected, ok := c.lookupPluginChecksum(v.Slug, v.Version, v.Rel)
	if !ok {
		return VerdictMismatch
	}
	if hexDigestEqual(v.Digest, expected) {
		return VerdictVerified
	}
	return VerdictMismatch
}

func (c *Cache) verifyCore(v Verification) Verdict {
	if v.Version == "" {
		return VerdictNoVersion
	}
	if !c.hasChecksums(v.Version, v.Locale) {
		c.startBackgroundFetch(v.Version, v.Locale)
		return VerdictPending
	}
	if v.Digest == "" {
		return VerdictUnverifiable
	}
	if expected, ok := c.lookupChecksum(v.Version, v.Locale, v.Rel); ok && hexDigestEqual(v.Digest, expected) {
		return VerdictVerified
	}
	if v.Staged {
		return VerdictMismatch
	}
	// A core update rewrites version.php part-way through. A file that fails
	// against the version cached for this root may be stock for the version
	// the root now declares.
	c.invalidateRoot(v.Root)
	version, locale, err := ReadVersionFile(v.Root)
	if err != nil || (version == v.Version && locale == v.Locale) {
		return VerdictMismatch
	}
	c.setRoot(v.Root, version, locale)
	if !c.hasChecksums(version, locale) {
		c.startBackgroundFetch(version, locale)
		return VerdictPending
	}
	if expected, ok := c.lookupChecksum(version, locale, v.Rel); ok && hexDigestEqual(v.Digest, expected) {
		return VerdictVerified
	}
	return VerdictMismatch
}

// VerifyFile describes path, hashes fd when the package kind has a checksum
// source, and resolves the comparison when the checksums are already cached.
func (c *Cache) VerifyFile(fd int, path string) Verification {
	v := c.Describe(path)
	if v.Staged && v.Kind == KindPlugin && v.Verdict == VerdictNoVersion {
		if moved, ok := c.describeMovedStagedPlugin(fd, v); ok {
			v = moved
		}
	}
	switch v.Verdict {
	case VerdictNoVersion, VerdictPending, VerdictReady:
		v.Digest = c.Digest(v.Kind, fd)
	}
	if v.Verdict == VerdictReady {
		v.Verdict = c.Verify(v)
	}
	return v
}

// describeMovedStagedPlugin identifies a staged plugin file that WordPress
// renamed into wp-content/plugins/ before the event was analyzed. The staging
// path is gone by then, but the event descriptor still holds the file. The
// installed header names its release only while the installed path is that
// same file: a copy, or an older release left by a failed update, says nothing
// about the bytes the event wrote.
func (c *Cache) describeMovedStagedPlugin(fd int, staged Verification) (Verification, bool) {
	idx := strings.Index(staged.Root, upgradeSegment)
	if idx < 0 {
		return Verification{}, false
	}
	root := staged.Root[:idx] + pluginsSegment + staged.Slug
	installed := filepath.Join(root, staged.Rel)
	var event unix.Stat_t
	if err := unix.Fstat(fd, &event); err != nil {
		return Verification{}, false
	}
	// Pin the directory during the header read as well as the event file.
	// Hard links can preserve a file across a tree swap, and an unpinned
	// directory inode can be reused before the final identity check.
	// #nosec G304 -- root is derived from the recognized staged plugin path.
	dir, err := os.OpenFile(root, os.O_RDONLY|unix.O_NONBLOCK|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return Verification{}, false
	}
	defer func() { _ = dir.Close() }()
	before, err := dir.Stat()
	if err != nil || !pathIsFile(installed, event) {
		return Verification{}, false
	}
	v := c.describePluginRoot(root, staged.Slug, installed, false)
	after, err := os.Lstat(root)
	if v.Kind != KindPlugin || v.Version == "" || err != nil || !after.IsDir() ||
		!os.SameFile(before, after) || !pathIsFile(installed, event) {
		return Verification{}, false
	}
	v.Staged, v.RootInfo = true, before
	return v, true
}

// VerifyScanned reports whether content read from path, with this SHA-256, is
// the official file of the release its package declares. The caller's digest
// names the bytes that were scanned, so a file swapped since then cannot
// stand in for them. The account chooses the release and the path, but only
// the bytes wordpress.org publishes for both can verify.
func (c *Cache) VerifyScanned(path, scannedSHA256 string) Verdict {
	v := c.describe(path, true)
	if v.Verdict != VerdictReady {
		return v.Verdict
	}
	switch v.Kind {
	case KindPlugin:
		v.Digest = scannedSHA256
	case KindCore:
		v.Digest = coreDigestOfScanned(path, scannedSHA256)
	}
	return c.Verify(v)
}

// coreDigestOfScanned returns the MD5 of the scanned bytes, or "" when path
// does not hold them any more.
func coreDigestOfScanned(path, scannedSHA256 string) string {
	// #nosec G304 -- a path a scan read; only bytes matching its digest count.
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	data := readCompleteFileForHash(int(f.Fd())) // #nosec G115 -- a descriptor fits an int
	sum := sha256.Sum256(data)
	if data == nil || hex.EncodeToString(sum[:]) != scannedSHA256 {
		return ""
	}
	core := md5.Sum(data) // #nosec G401 -- wordpress.org publishes MD5 digests for core files
	return hex.EncodeToString(core[:])
}

func pathIsFile(path string, file unix.Stat_t) bool {
	var st unix.Stat_t
	return unix.Lstat(path, &st) == nil && st.Dev == file.Dev && st.Ino == file.Ino
}

func hexDigestEqual(digest, expected string) bool {
	raw, err := hex.DecodeString(digest)
	if err != nil {
		return false
	}
	return constantTimeHexDigestEqual(raw, expected)
}

// resolve hashes fd when the checksums for v are cached and returns the
// comparison, or v's own verdict when there is nothing to compare against.
func (c *Cache) resolve(fd int, v Verification) Verdict {
	if v.Verdict != VerdictReady {
		return v.Verdict
	}
	v.Digest = c.Digest(v.Kind, fd)
	return c.Verify(v)
}

// IsVerifiedCoreFile reports whether path is an unmodified file of the
// WordPress core version its install declares.
func (c *Cache) IsVerifiedCoreFile(fd int, path string) bool {
	v := c.Describe(path)
	return v.Kind == KindCore && c.resolve(fd, v) == VerdictVerified
}

// IsVerifiedPluginFile reports whether path is an unmodified file of the
// wordpress.org release its plugin header declares, installed or staged.
func (c *Cache) IsVerifiedPluginFile(fd int, path string) bool {
	v := c.Describe(path)
	return v.Kind == KindPlugin && c.resolve(fd, v) == VerdictVerified
}

// PackageListing reports whether the official release of the WordPress core
// or wordpress.org plugin that path belongs to ships a file at that path.
// known is true only when that release's manifest is cached and the header
// naming the release, version.php or the plugin's main file, is the release's
// own copy: the account can edit either. Theme files, staged upgrades and core
// paths outside wp-admin and wp-includes, where sites add their own files, are
// never known. Only cached manifests are consulted; nothing is fetched.
func (c *Cache) PackageListing(path string) (listed, known bool) {
	if root, _ := detectStagedPluginRoot(path); root != "" {
		return false, false
	}
	if root, slug := detectInstalledPluginRoot(path); root != "" {
		main := slug + ".php"
		data, ok := readAuthenticHeader(filepath.Join(root, main))
		if !ok {
			return false, false
		}
		header := data[:min(len(data), pluginHeaderReadLimit)]
		m := rePluginVersionHeader.FindSubmatch(header)
		if m == nil || !rePluginNameHeader.Match(header) {
			return false, false
		}
		version := string(m[1])
		sum := sha256.Sum256(data)
		// Authenticate and test membership against one cache state. A refresh
		// must not turn a missing replacement manifest into a known absence.
		c.mu.RLock()
		defer c.mu.RUnlock()
		manifest := c.pluginChecksums[pluginKey(slug, version)]
		want, ok := manifest[main]
		if !ok || !hexDigestEqual(hex.EncodeToString(sum[:]), want) {
			return false, false
		}
		_, listed = manifest[RelativePath(root, path)]
		return listed, true
	}
	if strings.Contains(path, "/wp-content/themes/") {
		return false, false
	}
	root := DetectWPRoot(path)
	if root == "" {
		return false, false
	}
	rel := RelativePath(root, path)
	if !strings.HasPrefix(rel, "wp-admin/") && !strings.HasPrefix(rel, "wp-includes/") {
		return false, false
	}
	data, ok := readAuthenticHeader(filepath.Join(root, "wp-includes", "version.php"))
	if !ok {
		return false, false
	}
	version, locale, err := ParseVersionContent(data)
	if err != nil {
		return false, false
	}
	sum := md5.Sum(data) // #nosec G401 -- wordpress.org publishes MD5 digests for core files
	c.mu.RLock()
	defer c.mu.RUnlock()
	manifest := c.checksums[cacheKey(version, locale)]
	want, ok := manifest["wp-includes/version.php"]
	if !ok || !hexDigestEqual(hex.EncodeToString(sum[:]), want) {
		return false, false
	}
	_, listed = manifest[rel]
	return listed, true
}

// authenticHeaderMax bounds a header file read whole for hashing. Release
// copies of version.php and plugin main files are far smaller.
const authenticHeaderMax = 1 << 20

// readAuthenticHeader reads a whole header file, refusing special files and
// anything over authenticHeaderMax. The caller parses and hashes the same
// bytes, so a file swapped between the two cannot pass.
func readAuthenticHeader(path string) ([]byte, bool) {
	// #nosec G304 -- path is a header under a scanner-derived package root.
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > authenticHeaderMax {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, authenticHeaderMax+1))
	if err != nil || len(data) > authenticHeaderMax {
		return nil, false
	}
	return data, true
}
