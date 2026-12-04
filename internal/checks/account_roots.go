package checks

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// accountHomeRoots answers "where do hosting accounts live" for every
// account-scoped check, remediation and re-check: the platform's roots, then
// the further home partitions registered cPanel accounts live on. A seam so
// tests can point the package at a temp tree.
var accountHomeRoots = func() []string {
	roots := platformAccountHomeRoots()
	return append(append([]string(nil), roots...), registeredVolumes.get(roots, time.Now())...)
}

var platformAccountHomeRoots = func() []string { return platform.Detect().AccountHomeRoots() }

// homeVolumeTTL bounds how long a newly used home partition goes unseen.
// Per-path callers cannot afford a registry walk on every call.
const homeVolumeTTL = time.Minute

// homeVolumeCache holds registeredHomeVolumes for one set of roots.
type homeVolumeCache struct {
	mu      sync.Mutex
	key     string
	at      time.Time
	volumes []string
}

var registeredVolumes homeVolumeCache

func (c *homeVolumeCache) get(roots []string, now time.Time) []string {
	key := strings.Join(roots, "\x00")
	c.mu.Lock()
	defer c.mu.Unlock()
	if key == c.key && !c.at.IsZero() && !now.Before(c.at) && now.Sub(c.at) < homeVolumeTTL {
		return c.volumes
	}
	volumes, ok := registeredHomeVolumes(roots)
	if !ok && key == c.key {
		// An unreadable registry must not drop a volume: stateful scans would
		// retire the findings on it as if its files were gone.
		volumes = c.volumes
	}
	c.key, c.at, c.volumes = key, now, volumes
	return volumes
}

func (c *homeVolumeCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.key, c.at, c.volumes = "", time.Time{}, nil
}

// registeredHomeVolumes returns the sibling home volumes outside roots that
// hold a registered cPanel account, and whether the registry was readable.
func registeredHomeVolumes(roots []string) ([]string, bool) {
	entries, err := osFS.ReadDir("/var/cpanel/users")
	if err != nil {
		return nil, os.IsNotExist(err)
	}
	known := make(map[string]bool, len(roots))
	for _, root := range roots {
		known[filepath.Clean(root)] = true
	}
	var volumes []string
	for _, e := range entries {
		// Most accounts live under a root; skip them before any syscall.
		if known[filepath.Dir(defaultUIDCache.HomeDir(e.Name()))] {
			continue
		}
		if home, ok := registeredAccountHome(roots, e.Name()); ok && !known[filepath.Dir(home)] {
			known[filepath.Dir(home)] = true
			volumes = append(volumes, filepath.Dir(home))
		}
	}
	sort.Strings(volumes)
	return volumes, true
}

// accountHome is one account directory under one of the roots.
type accountHome struct {
	Root  string
	Entry os.DirEntry
}

// Path is the account's home directory.
func (h accountHome) Path() string { return filepath.Join(h.Root, h.Entry.Name()) }

// Name is the account name.
func (h accountHome) Name() string { return h.Entry.Name() }

// listAccountHomes provides a best-effort account inventory. Stateful scanners
// use readAccountHomes so a partial inventory cannot retire unseen findings.
func listAccountHomes() ([]accountHome, error) {
	homes, err := readAccountHomes()
	if len(homes) > 0 {
		return homes, nil
	}
	return homes, err
}

// readAccountHomes skips absent roots, but reports other read failures even
// when another root supplies accounts.
func readAccountHomes() ([]accountHome, error) {
	var homes []accountHome
	var firstErr error
	for _, root := range accountHomeRoots() {
		entries, err := osFS.ReadDir(root)
		if err != nil {
			if !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, e := range entries {
			homes = append(homes, accountHome{Root: root, Entry: e})
		}
	}
	return homes, firstErr
}

// AccountHomeRoots returns the directories hosting accounts live under on
// this platform: /home, or /var/www/vhosts on Plesk, plus any further home
// partition (/home2, /home3) holding a registered cPanel account.
func AccountHomeRoots() []string {
	return accountHomeRoots()
}

// protectHomeDirs are the trees ProtectHome=yes already hides from a unit.
var protectHomeDirs = []string{"/home", "/root", "/run/user"}

// AccountHomeVolumes returns the account roots that ProtectHome does not
// hide from a unit, such as /home2 or a Plesk vhosts root.
func AccountHomeVolumes() []string {
	var out []string
	for _, root := range accountHomeRoots() {
		dir := filepath.Clean(root)
		hidden := slices.ContainsFunc(protectHomeDirs, func(p string) bool {
			return dir == p || strings.HasPrefix(dir, p+"/")
		})
		if !hidden && !slices.Contains(out, dir) {
			out = append(out, dir)
		}
	}
	sort.Strings(out)
	return out
}

func accountContentDir(name string) bool {
	return !strings.HasPrefix(name, ".") && name != "mail" && name != "etc" &&
		name != "logs" && name != "ssl" && name != "tmp"
}

// accountHomeDir resolves an account's home directory: the first root that
// holds it, then a registered cPanel account's home on another partition,
// or the first root when it exists nowhere (callers that need existence
// check it themselves).
func accountHomeDir(account string) string {
	roots := accountHomeRoots()
	if home, ok := accountHomeUnder(roots, account); ok {
		return home
	}
	if home, ok := registeredAccountHome(roots, account); ok {
		return home
	}
	return defaultAccountHome(roots, account)
}

// AccountHomeDirIn is accountHomeDir over the given roots, without the
// registry lookup.
func AccountHomeDirIn(roots []string, account string) string {
	if home, ok := accountHomeUnder(roots, account); ok {
		return home
	}
	return defaultAccountHome(roots, account)
}

func accountHomeUnder(roots []string, account string) (string, bool) {
	for _, root := range roots {
		candidate := filepath.Join(root, account)
		if _, err := osFS.Stat(candidate); err == nil {
			return candidate, true
		}
	}
	return "", false
}

func defaultAccountHome(roots []string, account string) string {
	if len(roots) == 0 {
		return filepath.Join("/home", account)
	}
	return filepath.Join(roots[0], account)
}

// registeredAccountHome resolves a cPanel account that lives outside every
// account root: HOMEMATCH places new accounts on any matching partition
// (/home2, /home3, ...). The registry decides the name is an account and
// passwd names its home; the home must be a real directory named after the
// account, so a redirected or symlinked home is never scanned in its name.
func registeredAccountHome(roots []string, account string) (string, bool) {
	if !validAccountName.MatchString(account) {
		return "", false
	}
	if _, err := osFS.Stat(filepath.Join("/var/cpanel/users", account)); err != nil {
		return "", false
	}
	home := defaultUIDCache.HomeDir(account)
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || filepath.Base(home) != account {
		return "", false
	}
	// Only extend the configured home-volume boundary to a sibling volume.
	// A passwd entry alone must not authorize another account or system tree.
	volume := filepath.Dir(home)
	allowed := false
	for _, root := range roots {
		if isHomeVolumeName(filepath.Base(root)) && isHomeVolumeName(filepath.Base(volume)) &&
			filepath.Dir(root) == filepath.Dir(volume) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", false
	}
	volumeInfo, err := osFS.Lstat(volume)
	if err != nil || !volumeInfo.IsDir() || volumeInfo.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	info, err := osFS.Lstat(home)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	return filepath.Clean(home), true
}

// accountHomeGlob globs "<root>/<pattern>" under every root and returns the
// concatenated matches. pattern typically starts with "*" (any account).
func accountHomeGlob(pattern string) ([]string, error) {
	var out []string
	var firstErr error
	for _, root := range accountHomeRoots() {
		matches, err := osFS.Glob(filepath.Join(root, pattern))
		if err != nil && firstErr == nil {
			firstErr = err
		}
		out = append(out, matches...)
	}
	if out == nil {
		return nil, firstErr
	}
	return out, nil
}

// accountHomePatterns returns "<root>/*" for every account root: the glob
// form of "every account home".
func accountHomePatterns() []string {
	roots := accountHomeRoots()
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		out = append(out, filepath.Join(root, "*"))
	}
	return out
}

// accountHomeSubPatterns returns "<root>/*/<sub>" for every account root.
func accountHomeSubPatterns(sub string) []string {
	roots := accountHomeRoots()
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		out = append(out, filepath.Join(root, "*", sub))
	}
	return out
}

// accountRootOf reports the root and account a path belongs to. The path
// must lie strictly inside an account directory: a root or an account home
// itself is not "inside an account".
func accountRootOf(path string) (root, account string, ok bool) {
	return accountRootOfAt(path, accountHomeRoots())
}

func accountRootOfAt(path string, roots []string) (root, account string, ok bool) {
	clean := filepath.Clean(path)
	for _, r := range roots {
		r = filepath.Clean(r)
		rest, found := strings.CutPrefix(clean, r+string(filepath.Separator))
		if !found {
			continue
		}
		account, tail, hasTail := strings.Cut(rest, string(filepath.Separator))
		if account == "" || !hasTail || tail == "" {
			continue
		}
		return r, account, true
	}
	return "", "", false
}

// isAccountRoot reports whether dir is one of the account roots.
func isAccountRoot(dir string) bool {
	clean := filepath.Clean(dir)
	for _, r := range accountHomeRoots() {
		if filepath.Clean(r) == clean {
			return true
		}
	}
	return false
}

// underAccountRoot reports whether path is at or below any account root.
func underAccountRoot(path string) bool {
	clean := filepath.Clean(path)
	for _, r := range accountHomeRoots() {
		r = filepath.Clean(r)
		if clean == r || strings.HasPrefix(clean, r+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// accountRootPrefixes returns every account root with a trailing separator
// (the prefix form used to test "is this path inside an account") followed
// by extra prefixes verbatim.
func accountRootPrefixes(extra ...string) []string {
	roots := accountHomeRoots()
	out := make([]string, 0, len(roots)+len(extra))
	for _, root := range roots {
		out = append(out, filepath.Clean(root)+string(filepath.Separator))
	}
	return append(out, extra...)
}

// accountNameInTextAt returns the account named by the first
// "<root>/<account>/" reference in free text (a finding message or
// details), or "" when none is present.
func accountNameInTextAt(text string, roots []string) string {
	for _, root := range roots {
		prefix := filepath.Clean(root) + string(filepath.Separator)
		idx := strings.Index(text, prefix)
		if idx < 0 {
			continue
		}
		rest := text[idx+len(prefix):]
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			return rest[:slash]
		}
	}
	return ""
}

// effectiveFixRoots returns the allowed roots for a remediation: an
// explicit override (tests redirect under t.TempDir()) wins; otherwise the
// account roots plus any extra system directories the action may touch.
func effectiveFixRoots(override []string, extra ...string) []string {
	if override != nil {
		return override
	}
	roots := append([]string(nil), accountHomeRoots()...)
	if cfg := config.Active(); cfg != nil {
		// Failed roots are excluded; doctor reports the resolution errors.
		// One tenant's symlink must not disable fixes for other accounts.
		configured, _ := platform.ResolveAccountRoots(cfg.AccountRoots)
		roots = append(roots, configured...)
	}
	return append(roots, extra...)
}

// quarantineExtraRoots are the non-account directories a quarantine may
// take a file from: the world-writable temp trees droppers land in.
var quarantineExtraRoots = []string{"/tmp", "/dev/shm", "/var/tmp"}
