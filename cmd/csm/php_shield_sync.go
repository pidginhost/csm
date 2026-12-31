package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/safepath"
)

// SyncPHPShield adds the Shield to PHP versions installed since it was enabled
// and leaves every other version alone. It reads the config under the lock: a
// running daemon does not know yet that the Shield was disabled.
func (inst *Installer) SyncPHPShield() error {
	lock, err := modsec.LockPHPShield()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	cfg, err := inst.loadPHPShieldConfig()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if !cfg.PHPShield.Enabled {
		return nil
	}
	dirs := phpshield.UnconfiguredIniDirs(phpShieldIniDirGlobs)
	if len(dirs) == 0 {
		return nil
	}
	shield, err := phpshield.ReadScript(phpShieldPath)
	if err != nil {
		return fmt.Errorf("reading the Shield script: %w. Run csm install --php-shield-only", err)
	}
	if !shieldLoadsPreludes(shield) {
		return errors.New("the installed Shield is older than this CSM. Run csm install --php-shield-only")
	}
	var pins []string
	if checks.ShieldPinAllowed(cfg) {
		// An unreadable setting only hides its own pins. Doctor reports a
		// version that accounts can still override.
		pins, _ = installedShieldPinDirs()
	}
	content := phpshield.IniContent(phpShieldPath, pins)
	var changed []string
	for _, dir := range dirs {
		added, writeErr := addPHPShieldIni(dir, content)
		if writeErr != nil {
			err = errors.Join(err, fmt.Errorf("adding PHP Shield in %s: %w", dir, writeErr))
		}
		if added {
			changed = append(changed, dir)
		}
	}
	return errors.Join(err, inst.restartShieldPHP(changed))
}

// Unlike explicit enable, sync must never replace a file. Publish the entire
// setting at once so a PHP master cannot start with a partial directive.
func addPHPShieldIni(path, content string) (added bool, err error) {
	dir, err := safepath.OpenDir(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = dir.Close() }()
	tmp, err := dir.CreateTemp()
	if err != nil {
		return false, err
	}
	defer func() {
		if !added {
			err = errors.Join(err, dir.Remove(tmp.Name()))
		}
	}()
	if _, err = tmp.WriteString(content); err == nil {
		// #nosec G302 -- every PHP worker needs to read this setting.
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return false, err
	}
	if !phpshield.CanAddIni(path, phpShieldIniDirGlobs) {
		return false, nil
	}
	if err := dir.RenameTo(tmp.Name(), dir, phpshield.IniName); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, err
	}
	return true, dir.Sync()
}

// runPHPShieldSync is `csm php-shield-sync`, the daemon's helper for changing
// PHP settings outside its own sandbox.
func runPHPShieldSync(errOut io.Writer) int {
	path, explicit, err := resolveConfigPathFromArgs(os.Args)
	if err == nil {
		err = (&Installer{BinaryPath: binaryPath, ConfigPath: path, StatePath: defaultStatePath, LogPath: defaultLogPath, ConfigExplicit: explicit}).SyncPHPShield()
	}
	if err != nil {
		_, _ = fmt.Fprintln(errOut, phpshield.SyncCommand+":", err)
		return 1
	}
	return 0
}
