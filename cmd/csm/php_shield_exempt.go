package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/phpshield"
)

var (
	// Shields before 2.2.0 honoured this file at /home/<account> only.
	phpShieldMarkerGlob        = "/home/*/.csm-shield-disable"
	phpShieldListOwner         = 0 // installed policy belongs to root
	phpShieldExemptListPath    = phpshield.ExemptListPath
	phpShieldPreludeListPath   = phpshield.PreludeListPath
	resolvePHPShieldExemptHome = checks.ResolveAccountHomeDir
)

var errShieldMigrationDeferred = errors.New("cannot migrate PHP Shield opt-outs without a readable config")

func (inst *Installer) loadPHPShieldConfig() (*config.Config, error) {
	confDir, err := resolveConfDirFromArgs(os.Args)
	if err != nil {
		return nil, fmt.Errorf("resolving conf.d: %w", err)
	}
	return config.LoadWithDirOptions(inst.ConfigPath, confDir, secretFreeLoadOptions)
}

func (inst *Installer) deployPHPShield(cfg *config.Config, redeploy bool) error {
	markers, err := inst.preparePHPShieldExemptions(cfg, redeploy)
	if err != nil {
		return err
	}
	// Every PHP pool loads this file via auto_prepend_file.
	if err := writeFileAtomic(phpShieldPath, []byte(shieldContent), 0644); err != nil {
		return fmt.Errorf("writing Shield file: %w", err)
	}
	removePHPShieldMarkers(markers)
	return nil
}

// preparePHPShieldExemptions runs before a Shield that ignores account
// marker files is written. Accounts that opted out with a marker move into
// php_shield.exempt_accounts, and the exempt list the new Shield reads is
// written. It returns the markers to remove once the new Shield is in place.
func (inst *Installer) preparePHPShieldExemptions(cfg *config.Config, redeploy bool) ([]string, error) {
	// Only the transition from a Shield that actually honoured markers
	// imports them. A fresh install or later update must ignore them.
	previous, err := readBoundedFile(phpShieldPath, 1<<20)
	if err != nil && (redeploy || !os.IsNotExist(err)) {
		return nil, fmt.Errorf("reading installed Shield: %w", err)
	}
	var markers []string
	if bytes.Contains(previous, []byte("file_exists('/home/' . $csm_m[1] . '/.csm-shield-disable')")) {
		markers, err = legacyPHPShieldMarkers()
		if err != nil {
			return nil, err
		}
	}
	// Without the policy, keep the installed list intact. Replacing a
	// legacy Shield would strand any opt-outs it still honors.
	if cfg == nil {
		if len(markers) > 0 {
			return nil, errShieldMigrationDeferred
		}
		return nil, phpshield.EnsureExemptDir(filepath.Dir(phpShieldExemptListPath))
	}
	if len(markers) > 0 {
		var added []string
		for _, marker := range markers {
			name := filepath.Base(filepath.Dir(marker))
			if !slices.Contains(cfg.PHPShield.ExemptAccounts, name) {
				added = append(added, name)
			}
		}
		if len(added) > 0 {
			// Older deploy scripts call --php-shield-only before rehash.
			// A rollback at that point would restore a binary unable to load the new key.
			if redeploy {
				hash, err := integrity.HashFile(inst.BinaryPath)
				if err != nil {
					return nil, fmt.Errorf("checking installed binary: %w", err)
				}
				if hash != cfg.Integrity.BinaryHash {
					return nil, fmt.Errorf("finish the upgrade and rehash before migrating PHP Shield opt-outs")
				}
			}
			if err := inst.addPHPShieldExemptAccounts(cfg.ConfigDir, added); err != nil {
				return nil, fmt.Errorf("saving PHP Shield exemptions: %w", err)
			}
			cfg.PHPShield.ExemptAccounts = append(cfg.PHPShield.ExemptAccounts, added...)
			fmt.Printf("  PHP Shield: %s had opted out with a file in their home; now listed in php_shield.exempt_accounts (review the list)\n", strings.Join(added, ", "))
		}
	}

	homes, unresolved := phpshield.ExemptHomes(cfg.PHPShield.ExemptAccounts, resolvePHPShieldExemptHome)
	for _, name := range unresolved {
		fmt.Fprintf(os.Stderr, "  Warning: php_shield.exempt_accounts entry %q has no account home; the Shield keeps blocking it\n", name)
	}
	for _, marker := range markers {
		if !slices.Contains(homes, filepath.Dir(marker)) {
			return nil, fmt.Errorf("account home changed while migrating %s", marker)
		}
	}
	if err := phpshield.WriteExemptList(phpShieldExemptListPath, homes); err != nil {
		return nil, fmt.Errorf("writing PHP Shield exempt list: %w", err)
	}
	return markers, nil
}

func legacyPHPShieldMarkers() ([]string, error) {
	var markers []string
	matches, err := filepath.Glob(phpShieldMarkerGlob)
	if err != nil {
		return nil, err
	}
	for _, marker := range matches {
		name := filepath.Base(filepath.Dir(marker))
		if !phpshield.ValidAccountName(name) {
			continue
		}
		// PHP file_exists ignores links that cannot resolve to a file.
		if _, err := os.Stat(marker); os.IsNotExist(err) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			continue
		} else if err != nil {
			return nil, fmt.Errorf("checking opt-out for %s: %w", name, err)
		}
		home, err := resolvePHPShieldExemptHome(name)
		if err != nil {
			return nil, fmt.Errorf("resolving opt-out for %s: %w", name, err)
		}
		if home != filepath.Dir(marker) {
			continue
		}
		markers = append(markers, marker)
	}
	return markers, nil
}

// addPHPShieldExemptAccounts appends the names not yet exempt to the main
// config's php_shield.exempt_accounts and re-signs it.
func (inst *Installer) addPHPShieldExemptAccounts(confDir string, added []string) error {
	// #nosec G304 -- installer operates on the operator-selected CSM config.
	data, err := os.ReadFile(inst.ConfigPath)
	if err != nil {
		return fmt.Errorf("reading config: %w", err)
	}
	main, err := config.LoadBytesWithOptions(data, secretFreeLoadOptions)
	if err != nil {
		return fmt.Errorf("parsing config: %w", err)
	}
	accounts := slices.Concat(main.PHPShield.ExemptAccounts, added)
	change := config.YAMLChange{Path: []string{"php_shield", "exempt_accounts"}, Value: accounts}
	hasPHPShield, err := yamlHasTopLevelKey(data, "php_shield")
	if err != nil {
		return err
	}
	if !hasPHPShield {
		change = config.YAMLChange{Path: []string{"php_shield"}, Value: map[string][]string{"exempt_accounts": accounts}}
	}
	edited, err := config.YAMLEdit(data, []config.YAMLChange{change})
	if err != nil {
		return fmt.Errorf("editing config: %w", err)
	}
	merged, err := config.MergeBytesWithDir(edited, confDir)
	if err != nil {
		return err
	}
	effective, err := config.LoadBytesWithOptions(merged, secretFreeLoadOptions)
	if err != nil {
		return err
	}
	for _, name := range added {
		if !slices.Contains(effective.PHPShield.ExemptAccounts, name) {
			return fmt.Errorf("a config drop-in overrides the exemption for %s", name)
		}
	}
	clone, err := config.LoadBytesWithOptions(edited, secretFreeLoadOptions)
	if err != nil {
		return fmt.Errorf("loading edited config: %w", err)
	}
	clone.ConfigFile = inst.ConfigPath
	clone.ConfigDir = confDir
	if err := integrity.SignAndSavePreserving(inst.ConfigPath, confDir, edited, clone, clone.Integrity.BinaryHash); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	return nil
}

// removePHPShieldMarkers deletes the opt-out files once a Shield that ignores
// them is in place. A file left behind has no effect.
func removePHPShieldMarkers(markers []string) {
	for _, marker := range markers {
		if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "  Warning: could not remove %s: %v\n", marker, err)
		}
	}
}
