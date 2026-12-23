package checks

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

// ShieldPinAllowed reports whether the operator lets CSM switch off site
// settings that replace the Shield. Pinning has the same effect on a site, so
// it needs the same switches.
func ShieldPinAllowed(cfg *config.Config) bool {
	return cfg != nil && cfg.AutoResponse.Enabled && cfg.AutoResponse.CleanHtaccess && !cfg.ObserveMode()
}

// ShieldPinDirs returns the directories to pin the Shield for.
func ShieldPinDirs(cfg *config.Config) []string {
	paths := append(AccountHomeRoots(), WebRootPatterns(cfg)...)
	// Resolve aliases in operator-configured globs. Scan discovery alone
	// does not authorize changing a volume's PHP settings.
	if cfg != nil && len(cfg.AccountRoots) > 0 {
		paths = append(paths, ResolveFixWebRoots(cfg)...)
	}
	if platform.Detect().IsCPanel() {
		if data, err := osFS.ReadFile(userdataDomainsPath); err == nil {
			vhosts, _ := parseUserdataDomainRootsChecked(string(data))
			for _, vh := range vhosts {
				paths = append(paths, vh.docroot)
			}
		}
	}
	return phpshield.PinDirs(paths, filepath.EvalSymlinks)
}

// ShieldPinReport lists the setting files a pin affects.
type ShieldPinReport struct {
	// Kept name a plugin the Shield loads in place of the setting.
	Kept []string
	// Deferred name such a plugin over the account's limit. The daemon
	// registers them within its hourly limits.
	Deferred []string
	// Stopped have a setting that no longer takes effect.
	Stopped []string
	// Incomplete is set when some settings could not be read.
	Incomplete bool
}

// PrepareShieldPin registers the plugins that load through a site's own
// prepend setting, so they keep loading once PHP ignores it. Site files are
// not changed.
func PrepareShieldPin(ctx context.Context, cfg *config.Config) (ShieldPinReport, error) {
	var report ShieldPinReport
	if !ShieldPinAllowed(cfg) {
		return report, nil
	}
	scanCfg := *cfg
	scanCfg.PHPShield.Enabled = true
	ctx, incomplete := withIncompleteCheckCollector(ctx)
	options := DefaultAccountScanOptions(cfg)
	options.RespectIgnores = false
	ctx = ContextWithScanOptions(ctx, options)
	var paths []string
	for _, f := range append(CheckHtaccess(ctx, &scanCfg, nil), CheckPHPConfigChanges(ctx, &scanCfg, nil)...) {
		if f.Check == "php_shield_override" {
			paths = append(paths, f.FilePath)
		}
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	incomplete.mu.Lock()
	report.Incomplete = len(incomplete.names) > 0
	incomplete.mu.Unlock()

	release, err := lockShieldOverrides(cfg.StatePath)
	if err != nil {
		return report, err
	}
	defer release()
	recorded, err := readShieldPaths(cfg.StatePath, shieldPinRecordName)
	if err != nil {
		return report, err
	}
	// The limit is per account, so take the settings that reach most of a
	// site first, and never swap out one already registered.
	paths = append(paths, recorded...)
	slices.SortFunc(paths, func(a, b string) int {
		return cmp.Or(
			-cmp.Compare(boolInt(registeredPin(recorded, a)), boolInt(registeredPin(recorded, b))),
			cmp.Compare(strings.Count(a, "/"), strings.Count(b, "/")),
			cmp.Compare(a, b))
	})
	paths = slices.Compact(paths)
	_, limit, _ := fileResponseLimits(cfg)
	used := make(map[string]int)
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		content, info, err := readShieldConfig(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info == nil {
			report.Incomplete = true
			continue
		}
		parser := newShieldParser(path)
		overrides := parser.overrides(content)
		kept := len(parser.prelude(content, "")) > 0
		if !kept && slices.ContainsFunc(overrides, func(o ShieldOverride) bool { return !o.Cleared }) {
			report.Stopped = append(report.Stopped, path)
		}
		if !kept {
			continue
		}
		_, account, _ := accountRootOf(path)
		if used[account] >= limit {
			report.Deferred = append(report.Deferred, path)
			continue
		}
		used[account]++
		report.Kept = append(report.Kept, path)
	}
	for _, list := range [][]string{report.Kept, report.Deferred, report.Stopped} {
		slices.Sort(list)
	}
	return report, publishShieldPins(cfg.StatePath, recorded, report.Kept)
}

// Registration is a bounded snapshot, separate from the durable history of
// edits to restore. A tenant cannot collect slots by rotating settings.
const shieldPinRecordName = "shield_pins.json"

func registeredPin(paths []string, path string) bool {
	_, found := slices.BinarySearch(paths, path)
	return found
}

// The daemon treats the registration record as authoritative. A failed
// list write must not become a successful registration on its next sync.
func publishShieldPins(statePath string, previous, next []string) error {
	if slices.Equal(previous, next) {
		return syncPreludeListLocked(statePath)
	}
	write := func(paths []string) error {
		path := filepath.Join(statePath, shieldPinRecordName)
		if len(paths) == 0 {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		return atomicio.AtomicWriteJSON(path, 0600, paths)
	}
	if err := write(next); err != nil {
		return err
	}
	if err := syncPreludeListLocked(statePath); err != nil {
		return errors.Join(err, write(previous))
	}
	return nil
}

// ClearShieldPin drops live registrations after PHP accepts site settings
// again. Plugins CSM switched off still need their chain entries.
func ClearShieldPin(statePath string) error {
	record := filepath.Join(statePath, shieldPinRecordName)
	if _, err := os.Lstat(record); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	release, err := lockShieldOverrides(statePath)
	if err != nil {
		return err
	}
	defer release()
	pins, err := readShieldPaths(statePath, shieldPinRecordName)
	if err != nil {
		return err
	}
	return publishShieldPins(statePath, pins, nil)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const shieldOverrideLockName = "shield-overrides.lock"

// lockShieldOverrides orders changes to the override record and the prelude
// list within the daemon and against a csm command running beside it.
func lockShieldOverrides(statePath string) (release func(), err error) {
	if statePath == "" || !filepath.IsAbs(statePath) {
		return nil, errors.New("no state directory to record the change in")
	}
	shieldOverrideMu.Lock()
	lock, err := acquireFileResponseLock(filepath.Join(statePath, shieldOverrideLockName))
	if err != nil {
		shieldOverrideMu.Unlock()
		return nil, err
	}
	return func() {
		_ = lock.Close()
		shieldOverrideMu.Unlock()
	}, nil
}
