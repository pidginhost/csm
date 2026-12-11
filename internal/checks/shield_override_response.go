package checks

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
)

var (
	shieldPreludeListPath  = phpshield.PreludeListPath
	shieldPreludeListOwner = 0 // the installed list belongs to root
)

// AutoNeutralizeShieldOverrides switches off the per-directory settings that
// replace PHP Shield's prepend value, and records a recognised plugin
// prelude so the Shield loads it after itself. It returns the actions taken
// and the keys of the findings it fixed.
func AutoNeutralizeShieldOverrides(cfg *config.Config, findings []alert.Finding) (actions []alert.Finding, fixedKeys []string) {
	if cfg == nil || !cfg.AutoResponse.Enabled || !cfg.PHPShield.Enabled || cfg.ObserveMode() {
		return nil, nil
	}
	seen := make(map[string]bool)
	for i, f := range findings {
		if f.Check != "php_shield_override" || f.FilePath == "" || f.AutoFileResponseEvaluated {
			continue
		}
		path := filepath.Clean(f.FilePath)
		if seen[path] {
			continue
		}
		seen[path] = true
		info, err := osFS.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		// A file already switched back spends no response capacity.
		content, ok, err := readHtaccessBounded(path)
		if err != nil || !ok || len(FindShieldOverrides(path, content)) == 0 {
			continue
		}
		findings[i].AutoFileResponseEvaluated = true
		key := f.Key()
		paused := runAutoFileResponse(cfg, path, info, func() error {
			result := NeutralizeShieldOverrides(path, recordShieldPreludes)
			if result.Success {
				fixedKeys = append(fixedKeys, key)
				actions = append(actions, alert.Finding{
					Severity:  alert.Warning,
					Check:     "auto_response",
					Message:   fmt.Sprintf("AUTO-RESPONSE: PHP Shield restored for %s", filepath.Dir(path)),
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
				return nil
			}
			return errors.New(result.Error)
		})
		if paused != nil {
			actions = append(actions, *paused)
		}
	}
	return actions, fixedKeys
}

// recordShieldPreludes adds the preludes to chain before their setting is
// switched off.
func recordShieldPreludes(entries []phpshield.PreludeEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return phpshield.UpdatePreludeList(shieldPreludeListPath, shieldPreludeListOwner, func(current []phpshield.PreludeEntry) []phpshield.PreludeEntry {
		return append(current, entries...)
	})
}

// PrunePreludeList drops chain entries whose switched-off setting is gone or
// whose plugin is no longer installed.
func PrunePreludeList() error {
	current := phpshield.ReadPreludeList(shieldPreludeListPath, shieldPreludeListOwner)
	if !slices.ContainsFunc(current, func(e phpshield.PreludeEntry) bool { return !preludeEntryLive(e) }) {
		return nil
	}
	return phpshield.UpdatePreludeList(shieldPreludeListPath, shieldPreludeListOwner, func(entries []phpshield.PreludeEntry) []phpshield.PreludeEntry {
		return slices.DeleteFunc(entries, func(e phpshield.PreludeEntry) bool { return !preludeEntryLive(e) })
	})
}

func preludeEntryLive(e phpshield.PreludeEntry) bool {
	name, marker := ".htaccess", shieldOffMarkerHtaccess
	if e.Kind == phpshield.PreludeKindUserINI {
		name, marker = ".user.ini", shieldOffMarkerINI
	}
	file := filepath.Join(e.Dir, name)
	if prelude, ok := ChainablePrelude(file, e.Prelude); !ok || prelude != e.Prelude {
		return false
	}
	content, ok, err := readHtaccessBounded(file)
	if err != nil || !ok {
		return false
	}
	for _, line := range strings.Split(string(content), "\n") {
		if strings.HasPrefix(line, marker) && strings.Contains(line, e.Prelude) {
			return true
		}
	}
	return false
}
