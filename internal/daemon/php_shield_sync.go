package daemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/systemdrun"
)

const (
	phpShieldSyncInterval = 10 * time.Minute
	phpShieldSyncTimeout  = 5 * time.Minute
)

var phpShieldSyncDirs = func() []string { return phpshield.UnconfiguredIniDirs(phpshield.IniDirGlobs) }

// phpShieldSyncer adds the Shield to PHP versions installed while it is
// enabled. No package manager tells CSM about them.
func (d *Daemon) phpShieldSyncer() {
	defer d.wg.Done()
	ticker := time.NewTicker(phpShieldSyncInterval)
	defer ticker.Stop()
	for {
		binary, err := os.Executable()
		if err == nil {
			err = syncNewPHPShield(d.scanContext(), d.currentCfg(), binary, exec.LookPath, checks.RunWorkerCommand)
		}
		if err != nil {
			csmlog.Warn("PHP Shield not added to a new PHP version", "err", err)
		}
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
		}
	}
}

// syncNewPHPShield hands the change to a transient unit: the daemon's sandbox
// has no write access to PHP configuration.
func syncNewPHPShield(ctx context.Context, cfg *config.Config, binary string, lookPath systemdrun.LookPathFunc, run systemdrun.InputRunnerFunc) error {
	if !cfg.PHPShield.Enabled || cfg.ObserveMode() || !phpShieldInstalled() {
		return nil
	}
	dirs := phpShieldSyncDirs()
	if len(dirs) == 0 {
		return nil
	}
	args := []string{phpshield.SyncCommand}
	if cfg.ConfigFile != "" {
		// The transient unit starts in /, even if the daemon did not.
		path, err := filepath.Abs(cfg.ConfigFile)
		if err != nil {
			return fmt.Errorf("resolving PHP Shield config: %w", err)
		}
		args = append(args, "--config", path)
	}
	if cfg.ConfigDir != "" {
		args = append(args, "--config-dir", cfg.ConfigDir)
	}
	ctx, cancel := context.WithTimeout(ctx, phpShieldSyncTimeout)
	defer cancel()
	if _, err := systemdrun.RunInput(ctx, lookPath, run, systemdrun.Options{Required: true, RuntimeMax: phpShieldSyncTimeout}, nil, binary, args...); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(dirs, ", "), err)
	}
	// A directory can also leave the pending list because PHP was removed
	// or opted out while the helper ran.
	added := slices.DeleteFunc(dirs, func(dir string) bool {
		return !phpshield.IniDirLoadsShield(dir, phpShieldScriptPath)
	})
	if len(added) > 0 {
		csmlog.Info("PHP Shield added to new PHP versions", "dirs", strings.Join(added, ", "))
	}
	return nil
}
