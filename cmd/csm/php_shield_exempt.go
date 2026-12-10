package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/phpshield"
)

var (
	// Shields before 2.2.0 honoured this file at /home/<account> only.
	phpShieldMarkerGlob        = "/home/*/.csm-shield-disable"
	phpShieldExemptListPath    = phpshield.ExemptListPath
	resolvePHPShieldExemptHome = checks.ResolveAccountHomeDir
)

// preparePHPShieldExemptions runs before a Shield that ignores account
// marker files is written. Accounts that opted out with a marker move into
// php_shield.exempt_accounts, and the exempt list the new Shield reads is
// written. It returns the markers to remove once the new Shield is in place.
func (inst *Installer) preparePHPShieldExemptions() ([]string, error) {
	confDir, err := resolveConfDirFromArgs(os.Args)
	if err != nil {
		return nil, fmt.Errorf("resolving conf.d: %w", err)
	}
	matches, err := filepath.Glob(phpShieldMarkerGlob)
	if err != nil {
		return nil, err
	}
	var markers, names []string
	for _, marker := range matches {
		name := filepath.Base(filepath.Dir(marker))
		if !config.ValidPHPShieldExemptAccount(name) {
			continue
		}
		// The old Shield honoured the file only for scripts under that home.
		if home, resolveErr := resolvePHPShieldExemptHome(name); resolveErr != nil || home != filepath.Dir(marker) {
			continue
		}
		markers = append(markers, marker)
		names = append(names, name)
	}
	if len(names) > 0 {
		added, addErr := inst.addPHPShieldExemptAccounts(confDir, names)
		if addErr != nil {
			return nil, fmt.Errorf("moving PHP Shield opt-out files into exempt_accounts: %w", addErr)
		}
		if len(added) > 0 {
			fmt.Printf("  PHP Shield: %s had opted out with a file in their home; now listed in php_shield.exempt_accounts (review the list)\n", strings.Join(added, ", "))
		}
	}

	cfg, err := config.LoadWithDir(inst.ConfigPath, confDir)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	homes, unresolved := phpshield.ExemptHomes(cfg.PHPShield.ExemptAccounts, resolvePHPShieldExemptHome)
	for _, name := range unresolved {
		fmt.Fprintf(os.Stderr, "  Warning: php_shield.exempt_accounts entry %q has no account home; the Shield keeps blocking it\n", name)
	}
	if err := phpshield.WriteExemptList(phpShieldExemptListPath, homes); err != nil {
		return nil, fmt.Errorf("writing PHP Shield exempt list: %w", err)
	}
	return markers, nil
}

// addPHPShieldExemptAccounts appends the names not yet exempt to the main
// config's php_shield.exempt_accounts and re-signs it.
func (inst *Installer) addPHPShieldExemptAccounts(confDir string, names []string) ([]string, error) {
	effective, err := config.LoadWithDir(inst.ConfigPath, confDir)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	var added []string
	for _, name := range names {
		if !slices.Contains(effective.PHPShield.ExemptAccounts, name) && !slices.Contains(added, name) {
			added = append(added, name)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	// #nosec G304 -- installer operates on the operator-selected CSM config.
	data, err := os.ReadFile(inst.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	main, err := config.LoadBytes(data)
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	accounts := slices.Concat(main.PHPShield.ExemptAccounts, added)
	change := config.YAMLChange{Path: []string{"php_shield", "exempt_accounts"}, Value: accounts}
	hasPHPShield, err := yamlHasTopLevelKey(data, "php_shield")
	if err != nil {
		return nil, err
	}
	if !hasPHPShield {
		change = config.YAMLChange{Path: []string{"php_shield"}, Value: map[string][]string{"exempt_accounts": accounts}}
	}
	edited, err := config.YAMLEdit(data, []config.YAMLChange{change})
	if err != nil {
		return nil, fmt.Errorf("editing config: %w", err)
	}
	clone, err := config.LoadBytes(edited)
	if err != nil {
		return nil, fmt.Errorf("loading edited config: %w", err)
	}
	clone.ConfigFile = inst.ConfigPath
	clone.ConfigDir = confDir
	if err := integrity.SignAndSavePreserving(inst.ConfigPath, confDir, edited, clone, clone.Integrity.BinaryHash); err != nil {
		return nil, fmt.Errorf("saving config: %w", err)
	}
	return added, nil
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
