package wpcheck

import (
	"crypto/md5" // #nosec G501 -- wordpress.org publishes MD5 for core
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/safepath"
	"golang.org/x/sys/unix"
)

// VerifyScanned requires both the header and the scanned file to belong to
// one release. Unlike a realtime event, a scan has no retained descriptor or
// evidence of an update in progress. Never reuse a cached install version.
func (c *Cache) VerifyScanned(path, scannedSHA256 string) Verdict {
	v := scannedPackage(path)
	if v.Kind == KindNone {
		return VerdictUnknown
	}
	if len(scannedSHA256) != sha256.Size*2 {
		return VerdictUnverifiable
	}
	root, err := safepath.OpenDirNoFollow(v.Root)
	if err != nil {
		return VerdictUnverifiable
	}
	defer func() { _ = root.Close() }()

	headerName := "wp-includes/version.php"
	if v.Kind == KindPlugin {
		headerName = pluginMainName(root, v.Slug)
		if headerName == "" {
			return VerdictNoVersion
		}
	}
	header, err := openScanSource(root, headerName, authenticHeaderMax)
	if err != nil {
		return VerdictNoVersion
	}
	defer header.close()
	data, err := io.ReadAll(io.LimitReader(header.file, header.stat.Size+1))
	if err != nil || int64(len(data)) != header.stat.Size {
		return VerdictNoVersion
	}
	if v.Kind == KindPlugin {
		v.Version = pluginHeaderVersion(data)
		if !scanReleaseName.MatchString(v.Version) {
			return VerdictNoVersion
		}
	} else {
		v.Version, v.Locale, err = ParseVersionContent(data)
		if err != nil {
			return VerdictNoVersion
		}
	}

	manifest, verdict := c.scanManifest(v, header.stat.Uid)
	if verdict != VerdictReady {
		return verdict
	}
	if !releaseMatches(v.Kind, data, manifest[headerName]) {
		return VerdictUnverifiable
	}
	expected, ok := manifest[v.Rel]
	if !ok {
		return VerdictMismatch
	}
	if v.Kind == KindPlugin && !hexDigestEqual(scannedSHA256, expected) {
		return VerdictMismatch
	}
	source := header
	if v.Rel == headerName {
		sum := sha256.Sum256(data)
		if !constantTimeHexDigestEqual(sum[:], scannedSHA256) {
			return VerdictUnverifiable
		}
	} else {
		limit := int64(maxFileSize)
		if v.Kind == KindPlugin {
			limit = maxPluginZipBytes
		}
		source, err = openScanSource(root, v.Rel, limit)
		if err != nil {
			return VerdictUnverifiable
		}
		defer source.close()
		if result := source.compare(v.Kind, scannedSHA256, expected); result != VerdictVerified {
			return result
		}
	}
	current, err := safepath.OpenDirNoFollow(v.Root)
	if err != nil {
		return VerdictUnverifiable
	}
	defer func() { _ = current.Close() }()
	if same, err := root.SameFile(current); err != nil || !same || !header.unchanged() || (source != header && !source.unchanged()) {
		return VerdictUnverifiable
	}
	return VerdictVerified
}

func releaseMatches(kind PackageKind, data []byte, expected string) bool {
	if kind == KindPlugin {
		sum := sha256.Sum256(data)
		return constantTimeHexDigestEqual(sum[:], expected)
	}
	sum := md5.Sum(data) // #nosec G401 -- matches the published core digests
	return constantTimeHexDigestEqual(sum[:], expected)
}

// Stream both hashes over the same read. A restored file can match the
// manifest but cannot stand in for different bytes the classifier saw.
func (s *scanSource) compare(kind PackageKind, scanned, expected string) Verdict {
	h := sha256.New()
	release := h
	var dst io.Writer = h
	if kind == KindCore {
		release = md5.New() // #nosec G401 -- matches the published core digests
		dst = io.MultiWriter(h, release)
	}
	n, err := io.Copy(dst, io.LimitReader(s.file, s.stat.Size+1))
	if err != nil || n != s.stat.Size || !constantTimeHexDigestEqual(h.Sum(nil), scanned) {
		return VerdictUnverifiable
	}
	if !constantTimeHexDigestEqual(release.Sum(nil), expected) {
		return VerdictMismatch
	}
	return VerdictVerified
}

var scanReleaseName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// A nested package layout cannot turn uploads, theme files or a staging
// directory into installed code. Never clean a tenant path into a match.
func scannedPackage(path string) Verification {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return Verification{}
	}
	for part := range strings.SplitSeq(filepath.Dir(path), "/") {
		switch strings.ToLower(part) {
		case "uploads", "upload", ".config", ".ssh", ".gnupg", ".cpanel", ".cagefs":
			return Verification{}
		}
	}
	root, slug := detectInstalledPluginRoot(path)
	if root != "" {
		site := strings.TrimSuffix(root, pluginsSegment+slug)
		if !scanReleaseName.MatchString(slug) || nestedSite(site) {
			return Verification{}
		}
		return Verification{Kind: KindPlugin, Root: root, Slug: slug, Rel: strings.TrimPrefix(path, root+"/")}
	}

	// DetectWPRoot stats index.php's sibling through the untrusted path.
	// Here only the pinned version.php read can establish a core install.
	dir, base := filepath.Split(path)
	switch {
	case strings.Contains(dir, "/wp-includes/"), strings.Contains(dir, "/wp-admin/"):
		root = DetectWPRoot(path)
	case base == "index.php", wpRootLevelFiles[base]:
		root = filepath.Dir(path)
	}
	if nestedSite(root) {
		return Verification{}
	}
	return Verification{Kind: KindCore, Root: root, Rel: RelativePath(root, path)}
}

func nestedSite(site string) bool {
	return site == "" || strings.Contains(site+"/", "/wp-content/") ||
		strings.Contains(site+"/", "/wp-admin/") || strings.Contains(site+"/", "/wp-includes/")
}

type scanSource struct {
	target *safepath.Target
	file   *os.File
	info   os.FileInfo
	stat   unix.Stat_t
}

func openScanSource(root *safepath.Dir, rel string, limit int64) (*scanSource, error) {
	target, err := safepath.OpenTargetIn(root, rel, false)
	if err != nil {
		return nil, err
	}
	f, err := target.Parent.OpenFile(target.Name, os.O_RDONLY, 0)
	if err != nil {
		target.Close()
		return nil, err
	}
	s := &scanSource{target: target, file: f}
	s.info, err = f.Stat()
	if err != nil || !s.info.Mode().IsRegular() || s.info.Size() > limit || !s.snapshot(&s.stat) {
		s.close()
		return nil, errors.New("invalid package file")
	}
	return s, nil
}

func (s *scanSource) snapshot(st *unix.Stat_t) bool {
	// #nosec G115 -- an open descriptor fits an int
	return unix.Fstat(int(s.file.Fd()), st) == nil && st.Nlink == 1 && st.Size == s.info.Size()
}

func (s *scanSource) unchanged() bool {
	var after unix.Stat_t
	info, err := s.target.Parent.Stat(s.target.Name)
	return err == nil && os.SameFile(s.info, info) && s.target.Check() == nil && s.snapshot(&after) && s.stat.Ctim == after.Ctim && s.stat.Mtim == after.Mtim
}

func (s *scanSource) close() {
	_ = s.file.Close()
	s.target.Close()
}

func pluginHeaderVersion(data []byte) string {
	buf := data[:min(len(data), pluginHeaderReadLimit)]
	m := rePluginVersionHeader.FindSubmatch(buf)
	if m == nil || !rePluginNameHeader.Match(buf) {
		return ""
	}
	return string(m[1])
}

// WordPress permits a different main filename. Resolve it only when
// unambiguous and authenticate the full file we ultimately open.
func pluginMainName(root *safepath.Dir, slug string) string {
	main := slug + ".php"
	if version, err := candidateVersion(root, main); err == nil && version != "" {
		return main
	} else if err != nil && !os.IsNotExist(err) {
		return ""
	}
	entries, err := root.ReadDirN(maxPluginRootEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > maxPluginRootEntries {
		return ""
	}
	var found string
	for _, entry := range entries {
		if entry.Name() == main || filepath.Ext(entry.Name()) != ".php" || !entry.Type().IsRegular() {
			continue
		}
		version, readErr := candidateVersion(root, entry.Name())
		if readErr != nil {
			return ""
		}
		if version != "" {
			if found != "" {
				return ""
			}
			found = entry.Name()
		}
	}
	return found
}

func candidateVersion(root *safepath.Dir, name string) (string, error) {
	f, err := root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("invalid plugin header")
	}
	buf, err := io.ReadAll(io.LimitReader(f, pluginHeaderReadLimit))
	if err != nil {
		return "", err
	}
	return pluginHeaderVersion(buf), nil
}

type scanAdmission struct {
	uid   uint32
	until time.Time
}

// Published maps are immutable. Take one snapshot for both entries and
// deduplicate with realtime under the same lock, without spending its slots.
func (c *Cache) scanManifest(v Verification, uid uint32) (map[string]string, Verdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := cacheKey(v.Version, v.Locale)
	manifest := c.checksums[key]
	if v.Kind == KindPlugin {
		key = pluginKey(v.Slug, v.Version)
		manifest = c.pluginChecksums[key]
	}
	if manifest != nil {
		return manifest, VerdictReady
	}
	now := time.Now()
	if now.Before(c.pluginNotFoundUntil[key]) {
		return nil, VerdictUnavailable
	}
	if c.isStopped() {
		return nil, VerdictUnavailable
	}
	if c.fetching[key] {
		return nil, VerdictPending
	}
	pending, ownPending, ownHistory := 0, 0, 0
	for k, admission := range c.scanFetchAfter {
		if c.fetching[k] {
			pending++
			if admission.uid == uid {
				ownPending++
			}
		} else if !now.Before(admission.until) {
			delete(c.scanFetchAfter, k)
			continue
		}
		if admission.uid == uid {
			ownHistory++
		}
	}
	// The header owner, unlike a slug or directory name, is kernel supplied.
	// Leave room for another owner even across fast failures.
	if pending >= scanFetchMaxPending || ownPending >= scanFetchMaxPending/2 ||
		len(c.scanFetchAfter) >= coreFetchHistoryMax || ownHistory >= coreFetchHistoryMax/2 ||
		now.Before(c.scanFetchAfter[key].until) || now.Before(c.coreFetchAfter[key]) {
		return nil, VerdictUnavailable
	}
	// Only the admitting history may own the shared in-flight flag.
	delete(c.coreFetchAfter, key)
	c.scanFetchAfter[key] = scanAdmission{uid, now.Add(coreFetchCooldown)}
	c.fetching[key] = true
	if v.Kind == KindPlugin {
		go c.fetchPluginWithRetry(v.Slug, v.Version, 0)
	} else {
		go c.fetchWithRetry(v.Version, v.Locale, 0)
	}
	return nil, VerdictPending
}
