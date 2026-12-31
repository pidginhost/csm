package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

var (
	shieldPreludeListPath  = phpshield.PreludeListPath
	shieldPreludeListOwner = 0 // the installed list belongs to root
	shieldScriptPath       = phpshield.ScriptPath
	shieldIniDirGlobs      = phpshield.IniDirGlobs
	shieldProcRoot         = "/proc"
)

// shieldOverrideMu orders rewrites against rebuilding the chain list and
// restoring, so a rebuild never runs between a new entry and its file.
var shieldOverrideMu sync.Mutex

// shieldChainsPreludes reports whether the installed Shield loads listed
// plugin preludes and every installed PHP version loads that Shield.
// Otherwise switching a plugin's setting off would stop the plugin loading.
func shieldChainsPreludes() bool {
	f, err := os.Open(shieldScriptPath) // #nosec G304 -- the root-owned Shield path.
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	script, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil || !bytes.Contains(script, []byte("'"+phpshield.PreludeListPath+"'")) {
		return false
	}
	written, missing, installed := phpshield.IniCoverage(shieldIniDirGlobs, shieldScriptPath)
	if !installed || len(missing) != 0 {
		return false
	}
	masters, err := phpshield.FPMMasters(shieldProcRoot)
	return err == nil && len(phpshield.UncoveredFPM(masters, written, shieldIniDirGlobs)) == 0
}

// AutoNeutralizeShieldOverrides switches off the per-directory settings that
// replace PHP Shield's prepend value, and records a recognised plugin
// prelude so the Shield loads it after itself. It returns the actions taken
// and the keys of the findings it fixed.
func AutoNeutralizeShieldOverrides(cfg *config.Config, findings []alert.Finding) (actions []alert.Finding, fixedKeys []string) {
	if !ShieldPinAllowed(cfg) || !cfg.PHPShield.Enabled {
		return nil, nil
	}
	seen := make(map[string]bool)
	chains, checked := false, false
	for i, f := range findings {
		if f.Check != "php_shield_override" || f.FilePath == "" || f.AutoFileResponseEvaluated {
			continue
		}
		path := filepath.Clean(f.FilePath)
		if seen[path] {
			continue
		}
		seen[path] = true
		// The record cannot hold this path, so a rewrite always fails, and
		// a few failures pause the response for the whole host.
		if !utf8.ValidString(path) || skipResponse(cfg, &findings[i], path, &actions) {
			continue
		}
		dry := ResponseDryRun(cfg)
		if dry && !responsePreviews.mayJudge(cfg, "respond.clean_file", path, "", nil) {
			continue
		}
		// A file already switched back spends no response capacity.
		content, info, err := readShieldConfig(path)
		if err != nil || info == nil {
			continue
		}
		all := FindShieldOverrides(path, content)
		if len(all) == 0 {
			continue
		}
		if !checked {
			chains, checked = shieldChainsPreludes(), true
		}
		switchOff := shieldOverridesToSwitchOff(path, all, !chains)
		if len(switchOff) == 0 {
			continue
		}
		if dry {
			previewFileResponse(&findings[i], path, info, f.Check)
			continue
		}
		findings[i].AutoFileResponseEvaluated = true
		key := f.Key()
		_, account, _ := accountRootOf(path)
		paused, attemptErr := runFileResponseAttempt(cfg, shieldResponseBucket, path, info, account, false, func() error {
			release, err := lockShieldOverrides(cfg.StatePath)
			if err != nil {
				return err
			}
			defer release()
			pins, err := readShieldPaths(cfg.StatePath, shieldPinRecordName)
			if err != nil {
				return err
			}
			// Both admission and the Shield lock can wait for another writer.
			if skipResponse(cfg, &findings[i], path, &actions) || ResponseDryRun(cfg) {
				return errFileResponseSuppressed
			}
			listAttempted := false
			result, complete := neutralizeShieldOverrides(path, info, !chains, pins, func(resolved string, chain []phpshield.PreludeEntry) error {
				if ResponseDryRun(cfg) {
					return errFileResponseSuppressed
				}
				if err := recordShieldOverrideFile(cfg.StatePath, resolved); err != nil {
					return err
				}
				listAttempted = true
				return recordShieldPreludes(resolved, chain)
			})
			if result.suppressed {
				return errFileResponseSuppressed
			}
			if result.Success && result.Action == "" {
				return nil
			}
			if !result.Success && listAttempted {
				if err := recordShieldPreludes(path, recordedChain(path, true, registeredPin(pins, path))); err != nil {
					result.Error += "; could not reconcile the prelude list: " + err.Error()
				}
			}
			if result.Success {
				// A plugin setting left in place keeps the finding open.
				message := result.Action
				if complete {
					fixedKeys = append(fixedKeys, key)
					if chains {
						message = "PHP Shield restored for " + filepath.Dir(path)
					}
				}
				actions = append(actions, alert.Finding{
					Severity:  alert.Warning,
					Check:     "auto_response",
					Message:   "AUTO-RESPONSE: " + message,
					Details:   result.Description,
					Timestamp: time.Now(),
				})
				return nil
			}
			actions = append(actions, alert.Finding{
				Severity:  alert.High,
				Check:     "auto_response",
				Message:   fmt.Sprintf("AUTO-RESPONSE failed: PHP Shield still off for %s", filepath.Dir(path)),
				Details:   result.Error,
				Timestamp: time.Now(),
			})
			if result.Refused {
				return refuseFileResponse(errors.New(result.Error))
			}
			return errors.New(result.Error)
		})
		if errors.Is(attemptErr, errFileResponseSuppressed) {
			findings[i].AutoFileResponseEvaluated = false
		}
		if paused != nil {
			actions = append(actions, *paused)
		}
	}
	return actions, fixedKeys
}

// recordShieldPreludes adds the preludes to chain before their setting is
// switched off.
func recordShieldPreludes(path string, entries []phpshield.PreludeEntry) error {
	if len(entries) == 0 {
		if _, err := os.Lstat(shieldPreludeListPath); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	return phpshield.UpdatePreludeList(shieldPreludeListPath, shieldPreludeListOwner, func(current []phpshield.PreludeEntry) []phpshield.PreludeEntry {
		current = slices.DeleteFunc(current, func(e phpshield.PreludeEntry) bool {
			return e.Dir == filepath.Dir(path) && e.Kind == shieldPreludeKind(path)
		})
		return append(current, entries...)
	})
}

// SyncPreludeList rebuilds the chain list from the recorded files: for each,
// the last plugin setting that is still installed, whether CSM switched it
// off or only registered it. An entry lost with the list comes back; one
// whose plugin or setting is gone is dropped.
func SyncPreludeList(statePath string) error {
	release, err := lockShieldOverrides(statePath)
	if err != nil {
		return err
	}
	defer release()
	return syncPreludeListLocked(statePath)
}

func syncPreludeListLocked(statePath string) error {
	paths, err := readShieldOverrideRecord(statePath)
	if err != nil {
		return err
	}
	pins, err := readShieldPaths(statePath, shieldPinRecordName)
	if err != nil {
		return err
	}
	all := slices.Concat(paths, pins)
	slices.Sort(all)
	var want []phpshield.PreludeEntry
	for _, path := range slices.Compact(all) {
		_, edited := slices.BinarySearch(paths, path)
		want = append(want, recordedChain(path, edited, registeredPin(pins, path))...)
	}
	return phpshield.ReconcilePreludeList(shieldPreludeListPath, shieldPreludeListOwner, want)
}

func recordedChain(path string, edited, registered bool) []phpshield.PreludeEntry {
	content, _, err := readShieldConfig(path)
	if err != nil {
		return nil
	}
	parser := newShieldParser(path)
	if registered {
		if chain := parser.prelude(content, ""); len(chain) > 0 {
			return chain
		}
	}
	if edited {
		return switchedOffPrelude(path, content)
	}
	return nil
}

func readShieldConfig(path string) ([]byte, os.FileInfo, error) {
	if base := filepath.Base(path); base != ".htaccess" && base != ".user.ini" {
		return nil, nil, errors.New("unexpected PHP override filename")
	}
	target, err := openCleanTarget(path)
	if err != nil {
		return nil, nil, err
	}
	defer target.Close()
	content, ok, err := readHtaccessFileBounded(target.File)
	if !ok || err != nil {
		return nil, nil, err
	}
	return content, target.Info, nil
}

// shieldOverrideRecordName lists, in the state directory, every file CSM
// switched a setting off in. Restore reads it: realtime responses reach
// files deeper than any scheduled walk, and the state directory survives a
// reinstall of the Shield files.
const shieldOverrideRecordName = "shield_overrides.json"

func shieldOverrideRecord(statePath string) string {
	return filepath.Join(statePath, shieldOverrideRecordName)
}

func readShieldOverrideRecord(statePath string) ([]string, error) {
	return readShieldPaths(statePath, shieldOverrideRecordName)
}

func readShieldPaths(statePath, name string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(statePath, name)) // #nosec G304 -- fixed name in the root-only state directory.
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var paths []string
	if err := json.Unmarshal(data, &paths); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return paths, nil
}

// recordShieldOverrideFile adds path to the record; the caller holds
// shieldOverrideMu.
func recordShieldOverrideFile(statePath, path string) error {
	if !utf8.ValidString(path) {
		return errors.New("configuration path cannot be stored as JSON")
	}
	if statePath == "" || !filepath.IsAbs(statePath) {
		return errors.New("no state directory to record the change in")
	}
	paths, err := readShieldOverrideRecord(statePath)
	if err != nil {
		return err
	}
	if slices.Contains(paths, path) {
		return nil
	}
	paths = append(paths, path)
	slices.Sort(paths)
	return atomicio.AtomicWriteJSON(shieldOverrideRecord(statePath), 0o600, paths)
}

// ShieldOverridesRecorded reports whether CSM has settings to put back.
func ShieldOverridesRecorded(statePath string) bool {
	for _, name := range []string{shieldOverrideRecordName, shieldPinRecordName} {
		if _, err := os.Lstat(filepath.Join(statePath, name)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

var requireApacheShieldUnlocked = func() error {
	if webserver.ApacheShieldPresent(platform.Detect()) {
		return errors.New("cannot confirm removal of the Apache PHP Shield lock. Run csm disable --php-shield before restoring site settings")
	}
	return nil
}

// RestoreAllShieldOverrides puts back every setting CSM switched off and,
// when all of them are back, removes the record and the prelude list.
// The caller holds the PHP Shield lock through the check and restore.
func RestoreAllShieldOverrides(ctx context.Context, statePath string) (int, error) {
	if err := requireApacheShieldUnlocked(); err != nil {
		return 0, err
	}
	release, err := lockShieldOverrides(statePath)
	if errors.Is(err, os.ErrNotExist) {
		// Uninstall can outlive the state directory. No writer can
		// acquire its lock there, and no state files need removal.
		if removeErr := os.Remove(shieldPreludeListPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return 0, removeErr
		}
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer release()
	paths, err := readShieldOverrideRecord(statePath)
	if err != nil {
		return 0, err
	}
	restored := 0
	var failed []error
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return restored, err
		}
		n, err := RestoreShieldOverrides(path)
		restored += n
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = append(failed, fmt.Errorf("%s: %w", path, err))
		}
	}
	if len(failed) > 0 {
		return restored, errors.Join(failed...)
	}
	return restored, removeShieldRecords(statePath)
}

func removeShieldRecords(statePath string) error {
	for _, p := range []string{shieldPreludeListPath, filepath.Join(statePath, shieldPinRecordName), shieldOverrideRecord(statePath)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
