package checks

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// accountHomeRoots supplies the platform defaults, independently of any
// additional homes the cPanel registry may authorize.
var accountHomeRoots = func() []string { return platform.Detect().AccountHomeRoots() }

// jailMountRoots supplies the panel's jailed-shell trees.
var jailMountRoots = func() []string { return platform.Detect().JailMountRoots() }

// knownJailMountRoots is jailMountRoots for the attribution helpers that take
// explicit account roots. Those also replay another host's recording offline,
// so they must not start host detection: before it ran, no jail is known.
// Every live caller detects the host first to learn its account roots.
var knownJailMountRoots = func() []string {
	if info, ok := platform.Detected(); ok {
		return info.JailMountRoots()
	}
	return nil
}

func inKnownJailMount(path string) bool {
	return slices.ContainsFunc(knownJailMountRoots(), func(root string) bool { return isPathWithinOrEqual(path, root) })
}

// InJailMount reports whether path is a jailed-shell tree or lies inside
// one. Such a path aliases a host file, so it is neither an account home nor
// a target for a scan or a file response.
func InJailMount(path string) bool {
	for _, root := range jailMountRoots() {
		if isPathWithinOrEqual(path, root) {
			return true
		}
	}
	return false
}

// readScanDir prunes the mount entry before a walker can open it or spend
// its directory budget on it. Configured scan roots can also start inside it.
func readScanDir(dir string) ([]os.DirEntry, error) { return readScanDirIn(osFS, dir) }

func readScanDirIn(fs pathGlobFS, dir string) ([]os.DirEntry, error) {
	if InJailMount(dir) {
		return nil, nil
	}
	entries, err := fs.ReadDir(dir)
	for _, jail := range jailMountRoots() {
		if filepath.Dir(jail) == filepath.Clean(dir) {
			name := filepath.Base(jail)
			entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool { return e.Name() == name })
		}
	}
	return entries, err
}

const homeVolumeTTL = time.Minute

// The published slices are immutable. A partial read can supply scan targets
// but cannot establish that findings outside them have disappeared.
type registeredHomes struct {
	// CMS discovery can validate operator links. Keep the registry's
	// candidates separate from the real directories other checks require.
	candidates []string
	homes      []string
	volumes    []string
	err        error
}

type homeVolumeCache struct {
	mu     sync.RWMutex
	key    []string
	at     time.Time
	result registeredHomes
}

var registeredVolumes homeVolumeCache

func (c *homeVolumeCache) fresh(roots []string, now time.Time) bool {
	return !c.at.IsZero() && now.Sub(c.at) < homeVolumeTTL && slices.Equal(roots, c.key)
}

func (c *homeVolumeCache) get(roots []string, now time.Time) registeredHomes {
	c.mu.RLock()
	if c.fresh(roots, now) {
		result := c.result
		c.mu.RUnlock()
		return result
	}
	c.mu.RUnlock()
	return c.refresh(roots, now, false)
}

func (c *homeVolumeCache) refresh(roots []string, now time.Time, force bool) registeredHomes {
	c.mu.Lock()
	defer c.mu.Unlock()
	if force || !c.fresh(roots, now) {
		previous := c.result
		if !slices.Equal(roots, c.key) {
			previous = registeredHomes{}
		}
		c.result = discoverRegisteredHomes(roots, previous)
		c.key, c.at = slices.Clone(roots), now
	}
	return c.result
}

func (c *homeVolumeCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.key, c.at, c.result = nil, time.Time{}, registeredHomes{}
}

func discoverRegisteredHomes(roots []string, previous registeredHomes) registeredHomes {
	if !slices.ContainsFunc(roots, func(r string) bool { return isHomeVolumeName(filepath.Base(r)) }) {
		return registeredHomes{}
	}
	entries, err := osFS.ReadDir("/var/cpanel/users")
	if os.IsNotExist(err) || (err == nil && len(entries) == 0) {
		return registeredHomes{}
	}
	if err != nil {
		previous.err = err
		return previous
	}
	homes, err := defaultUIDCache.refreshHomes()
	if err != nil {
		previous.err = err
		return previous
	}

	var result registeredHomes
	volumes := make(map[string]bool)
	for _, entry := range entries {
		account := entry.Name()
		home := homes[account]
		if !entry.Type().IsRegular() || !siblingAccountHome(roots, account, home) {
			continue
		}
		result.candidates = append(result.candidates, home)
		_, valid, err := inspectHome(home)
		if err != nil {
			result.err = err
			_, valid = slices.BinarySearch(previous.homes, home)
		}
		if valid {
			result.homes = append(result.homes, home)
			volume := filepath.Dir(home)
			if !volumes[volume] {
				volumes[volume] = true
				result.volumes = append(result.volumes, volume)
			}
		}
	}
	sort.Strings(result.homes)
	sort.Strings(result.volumes)
	return result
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
	roots := accountHomeRoots()
	homes, err := readPlatformHomes(roots)
	additional, volumeErr := registeredVolumes.get(roots, time.Now()).presentHomes()
	if err == nil {
		err = volumeErr
	}
	return append(homes, additional...), err
}

func readPlatformHomes(roots []string) ([]accountHome, error) {
	var homes []accountHome
	var firstErr error
	for _, root := range roots {
		entries, err := readScanDir(root)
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

func (extra registeredHomes) presentHomes() ([]accountHome, error) {
	var homes []accountHome
	firstErr := extra.err
	for _, home := range extra.homes {
		info, valid, err := inspectHome(home)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if valid {
			homes = append(homes, accountHome{Root: filepath.Dir(home), Entry: fs.FileInfoToDirEntry(info)})
		}
	}
	return homes, firstErr
}

// AccountHomeRoots returns the directories hosting accounts live under on
// this platform: /home, or /var/www/vhosts on Plesk, plus any further home
// partition (/home2, /home3) holding a registered cPanel account.
func AccountHomeRoots() []string {
	roots, _ := AccountHomeRootsChecked()
	return roots
}

// AccountHomeRootsChecked also reports incomplete partition discovery.
func AccountHomeRootsChecked() ([]string, error) {
	roots := accountHomeRoots()
	extra := registeredVolumes.get(roots, time.Now())
	return slices.Concat(roots, extra.volumes), extra.err
}

// protectHomeDirs are the trees ProtectHome=yes already hides from a unit.
var protectHomeDirs = []string{"/home", "/root", "/run/user"}

// AccountHomeVolumes returns the account roots that ProtectHome does not
// hide from a unit, such as /home2 or a Plesk vhosts root.
func AccountHomeVolumes() []string {
	// A worker inherits its filesystem restrictions at launch. Include homes
	// provisioned since the last scan even while the scan cache is fresh.
	roots := accountHomeRoots()
	extra := registeredVolumes.refresh(roots, time.Now(), true)
	var out []string
	for _, root := range slices.Concat(roots, extra.volumes) {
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

// accountHomeDir resolves an account's home directory: a registered home on a
// sibling partition, then the first platform root that holds the account,
// or the first root when it exists nowhere (callers that need existence
// check it themselves). An excluded home returns an empty path.
func accountHomeDir(account string) string {
	roots := accountHomeRoots()
	if home, ok := registeredAccountHome(roots, account); ok {
		return home
	}
	return AccountHomeDirIn(roots, account)
}

// ResolveAccountHomeDir requires an existing home. An evidence collection
// must not fall back to a stale primary home when the partition is offline.
func ResolveAccountHomeDir(account string) (string, error) {
	if !filepath.IsLocal(account) || filepath.Base(account) != account || account == "." {
		return "", fmt.Errorf("invalid account name %q", account)
	}
	roots := accountHomeRoots()
	homes, err := defaultUIDCache.refreshHomes()
	if err != nil {
		return "", err
	}
	if InJailMount(homes[account]) {
		return "", os.ErrNotExist
	}
	if home := homes[account]; siblingAccountHome(roots, account, home) {
		if registryErr := validateRegisteredHome(account, home); registryErr != nil {
			return "", registryErr
		}
		return home, nil
	}
	home := AccountHomeDirIn(roots, account)
	if home == "" {
		return "", os.ErrNotExist
	}
	info, err := osFS.Lstat(home)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", home)
	}
	return home, nil
}

// AccountHomeDirIn is accountHomeDir over the given roots, without the
// registry lookup.
func AccountHomeDirIn(roots []string, account string) string {
	if home, ok := accountHomeUnder(roots, account); ok {
		return home
	}
	home := defaultAccountHome(roots, account)
	if InJailMount(home) {
		return ""
	}
	return home
}

func accountHomeUnder(roots []string, account string) (string, bool) {
	for _, root := range roots {
		candidate := filepath.Join(root, account)
		if InJailMount(candidate) {
			continue
		}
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
	home := defaultUIDCache.HomeDir(account)
	if !siblingAccountHome(roots, account, home) {
		return "", false
	}
	return home, validateRegisteredHome(account, home) == nil
}

func validateAccountRegistration(account string) error {
	info, err := osFS.Stat(filepath.Join("/var/cpanel/users", account))
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("invalid registry entry for %s", account)
	}
	return nil
}

func validateRegisteredHome(account, home string) error {
	if err := validateAccountRegistration(account); err != nil {
		return err
	}
	_, valid, err := inspectHome(home)
	if err != nil {
		return err
	}
	if !valid {
		return fmt.Errorf("%s is missing or is not a real account directory", home)
	}
	return nil
}

func siblingAccountHome(roots []string, account, home string) bool {
	if InJailMount(home) || !validAccountName.MatchString(account) || !filepath.IsAbs(home) || filepath.Clean(home) != home || filepath.Base(home) != account {
		return false
	}
	volume := filepath.Dir(home)
	return !slices.Contains(roots, volume) && siblingHomeVolume(roots, volume)
}

func siblingHomeVolume(roots []string, volume string) bool {
	return isHomeVolumeName(filepath.Base(volume)) && slices.ContainsFunc(roots, func(root string) bool {
		return isHomeVolumeName(filepath.Base(root)) && filepath.Dir(root) == filepath.Dir(volume)
	})
}

// A fix must keep the same tenant boundary if partition discovery refreshes
// after the caller has admitted its roots. This test only restricts a target.
func potentialAccountRoot(roots []string, dir string) bool {
	return slices.Contains(roots, dir) || siblingHomeVolume(roots, dir)
}

// RemediationAccountBoundary returns the enclosing account home for an
// already admitted path. Neither quarantine nor restore may cross it.
func RemediationAccountBoundary(path string) string {
	roots := accountHomeRoots()
	for dir := filepath.Dir(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if potentialAccountRoot(roots, filepath.Dir(dir)) {
			return dir
		}
	}
	return ""
}

// Recheck both components before using a cached home as a scan root.
func inspectHome(home string) (os.FileInfo, bool, error) {
	if InJailMount(home) {
		return nil, false, nil
	}
	var info os.FileInfo
	var err error
	for _, path := range []string{filepath.Dir(home), home} {
		info, err = osFS.Lstat(path)
		if err != nil {
			if webRootAbsent(err) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if !info.IsDir() {
			return nil, false, nil
		}
	}
	return info, true, nil
}

// accountScanPatterns expands only the account component. Platform roots keep
// their ordinary globs. On other volumes each home comes from the registry.
func accountScanPatterns(pattern string) ([]string, error) {
	roots := accountHomeRoots()
	account, suffix, _ := strings.Cut(pattern, "/")
	if account != "*" {
		if home, ok := registeredAccountHome(roots, account); ok {
			return []string{filepath.Join(home, suffix)}, nil
		}
	}
	patterns := make([]string, 0, len(roots))
	for _, root := range roots {
		patterns = append(patterns, filepath.Join(root, pattern))
	}
	if account != "*" {
		return patterns, nil
	}
	homes, err := registeredVolumes.get(roots, time.Now()).presentHomes()
	for _, home := range homes {
		patterns = append(patterns, filepath.Join(home.Path(), suffix))
	}
	return patterns, err
}

// accountHomeGlob globs a path starting with an account name or "*" across
// the account homes available for scanning.
func accountHomeGlob(pattern string) ([]string, error) {
	patterns, firstErr := accountScanPatterns(pattern)
	var out []string
	for _, p := range patterns {
		matches, err := scanGlob(p)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		out = append(out, matches...)
	}
	return out, firstErr
}

// accountHomePatterns returns "<root>/*" for every account root: the glob
// form of "every account home".
func accountHomePatterns() []string {
	roots := AccountHomeRoots()
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		out = append(out, filepath.Join(root, "*"))
	}
	return out
}

// accountRootOf reports the root and account a path belongs to. The path
// must lie strictly inside an account directory: a root or an account home
// itself is not "inside an account".
func accountRootOf(path string) (root, account string, ok bool) {
	return accountRootOfAt(path, AccountHomeRoots())
}

func accountRootOfAt(path string, roots []string) (root, account string, ok bool) {
	clean := filepath.Clean(path)
	if inKnownJailMount(clean) {
		return "", "", false
	}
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
	for _, r := range AccountHomeRoots() {
		if filepath.Clean(r) == clean {
			return true
		}
	}
	return false
}

// underAccountRoot reports whether path is at or below any account root.
func underAccountRoot(path string) bool {
	clean := filepath.Clean(path)
	for _, r := range AccountHomeRoots() {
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
	roots := AccountHomeRoots()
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
	text, _ = omitJailReferences(text)
	for _, root := range roots {
		prefix := filepath.Clean(root) + string(filepath.Separator)
		for remaining := text; ; {
			_, rest, found := strings.Cut(remaining, prefix)
			if !found {
				break
			}
			name, _, complete := strings.Cut(rest, "/")
			if complete && isHomeAccountName(name) {
				return name
			}
			remaining = rest
		}
	}
	return ""
}

// A jail path can itself contain /home/<account>. Remove the entire path
// before looking for account references in finding text.
var findingPathToken = regexp.MustCompile(`/[^[:space:],;"'()]*`)

func omitJailReferences(text string) (string, bool) {
	for _, jail := range knownJailMountRoots() {
		if strings.Contains(text, jail) {
			found := false
			remaining := findingPathToken.ReplaceAllStringFunc(text, func(path string) string {
				if inKnownJailMount(path) {
					found = true
					return ""
				}
				return path
			})
			return remaining, found
		}
	}
	return text, false
}

// MentionsAccountPath matches account-home prefixes in a finding's free text.
func MentionsAccountPath(text string, prefixes []string) bool {
	text, _ = omitJailReferences(text)
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.Contains(text, prefix) })
}

func isHomeAccountName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for i := range len(name) {
		if !isHomeAccountByte(name[i]) {
			return false
		}
	}
	return true
}

// effectiveFixRoots returns the allowed roots for a remediation: an
// explicit override (tests redirect under t.TempDir()) wins; otherwise the
// account roots plus any extra system directories the action may touch.
func effectiveFixRoots(override []string, extra ...string) []string {
	if override != nil {
		return override
	}
	roots := append([]string(nil), AccountHomeRoots()...)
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
