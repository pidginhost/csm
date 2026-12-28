package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/phpshield"
)

const phpShieldScriptPath = phpshield.ScriptPath
const phpShieldMissingScriptWarning = "php_shield is enabled but not installed; protection is inactive until reinstalled; " +
	"run `csm enable --php-shield`, restart PHP or the web server (e.g. systemctl restart lsws || apachectl graceful), " +
	"then restart csm; or set php_shield.enabled: false"

var phpShieldStat = os.Stat

// phpShieldInstalled reports whether the PHP shield script is deployed on disk.
func phpShieldInstalled() bool {
	_, err := phpShieldStat(phpShieldScriptPath)
	return err == nil
}

// phpShieldWatchDecision decides, from the config flag and whether the shield
// script is installed, whether the daemon should receive Shield event
// datagrams and whether it should warn that the Shield is enabled but absent.
//
// When php_shield.enabled is true but the shield was never installed (or an
// upgrade wiped /opt/csm), opening the event socket would retry forever. Instead
// we warn once with a remediation hint, so the
// misprovision is surfaced rather than masked or spammed.
func phpShieldWatchDecision(enabled, scriptExists bool) (watch, warnNotInstalled bool) {
	if !enabled {
		return false, false
	}
	if scriptExists {
		return true, false
	}
	return false, true
}

var (
	phpShieldListOwner      = 0 // installed policy belongs to root
	phpShieldExemptListPath = phpshield.ExemptListPath
	resolveShieldExemptHome = checks.ResolveAccountHomeDir
)

// syncPHPShieldExemptList writes the homes of php_shield.exempt_accounts to
// the list the Shield reads.
func syncPHPShieldExemptList(names []string) {
	homes, unresolved := phpshield.ExemptHomes(names, resolveShieldExemptHome)
	for _, name := range unresolved {
		csmlog.Warn("php_shield.exempt_accounts entry has no account home; the Shield keeps blocking it", "account", name)
	}
	if err := phpshield.WriteExemptList(phpShieldExemptListPath, homes); err != nil {
		csmlog.Warn("PHP Shield exempt list not written; the Shield keeps its previous list", "path", phpShieldExemptListPath, "err", err)
	}
}

var syncPreludeList = checks.SyncPreludeList

// syncPHPShieldPreludes rebuilds the chain list from the settings CSM
// switched off, so the Shield never loads a file that no longer qualifies
// and never loses one that does.
func syncPHPShieldPreludes(cfg *config.Config) {
	if cfg == nil || !cfg.PHPShield.Enabled {
		return
	}
	if err := syncPreludeList(cfg.StatePath); err != nil {
		csmlog.Warn("PHP Shield prelude list not rebuilt", "err", err)
	}
}

// A concurrent enable can already have published plugins while the Apache
// include is still absent. Serialize the startup restore with that command.
var restoreAllShieldOverrides = func(ctx context.Context, statePath string) (int, error) {
	lock, err := modsec.LockPHPShield()
	if err != nil {
		return 0, err
	}
	defer func() { _ = lock.Close() }()
	return checks.RestoreAllShieldOverrides(ctx, statePath)
}

// restorePHPShieldOverridesWhenOff puts back, at startup, the per-directory
// settings the Shield response switched off before php_shield was disabled.
// A running daemon keeps its Shield setting until restart, so this is where
// disabling the Shield takes effect for customer files.
func restorePHPShieldOverridesWhenOff(cfg *config.Config) {
	if cfg == nil || cfg.PHPShield.Enabled || !checks.ShieldOverridesRecorded(cfg.StatePath) {
		return
	}
	restored, err := restoreAllShieldOverrides(context.Background(), cfg.StatePath)
	if err != nil {
		csmlog.Warn("PHP Shield is off; per-directory prepend settings not all restored", "restored", restored, "err", err)
		return
	}
	csmlog.Info("PHP Shield is off; per-directory prepend settings restored", "lines", restored)
}

// phpShieldExemptScript checks an event against the root-owned list on disk,
// never the Shield's own claim. The list can change while the daemon runs
// when an upgrade moves old opt-outs into it.
func phpShieldExemptScript(script string) bool {
	return phpShieldPathProven(func() bool {
		homes := phpshield.ReadExemptList(phpShieldExemptListPath, phpShieldListOwner)
		home := phpshield.ExemptHome(homes, script)
		if home == "" {
			return false
		}
		resolved, err := filepath.EvalSymlinks(script)
		if err != nil || !strings.HasPrefix(resolved, home+"/") {
			return false
		}
		info, err := os.Stat(resolved)
		return err == nil && info.Mode().IsRegular()
	})
}
