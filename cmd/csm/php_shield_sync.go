package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/phpshield"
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
	shield, err := readBoundedFile(phpShieldPath, 1<<20)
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
	_, changed, err := writePHPShieldIniDirs(dirs, pins)
	return errors.Join(err, inst.restartShieldPHP(changed))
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
