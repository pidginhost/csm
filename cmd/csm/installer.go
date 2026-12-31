package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/build/packaging"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/auditd"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
	"gopkg.in/yaml.v3"
)

type Installer struct {
	BinaryPath  string
	CommandPath string
	ConfigPath  string
	ConfigDir   string
	StatePath   string
	LogPath     string
	// PeerLogDir is the web peer log directory the daemon's sandbox grants
	// only if it exists when the daemon starts; "" skips it.
	PeerLogDir     string
	ConfigExplicit bool
	PackageMode    bool
	operations     *installerOperations
}

type installerOperations struct {
	getuid            func() int
	runCommand        func(string, ...string) error
	remove            func(string) error
	removeAll         func(string) error
	glob              func(string) ([]string, error)
	setImmutable      func(string, bool) error
	removeCommandLink func(string, string) error
	deployAuditd      func() error
	removeAuditd      func() error
	removeModSecRules func() error
	deploySystemd     func() error
	deployLogrotate   func() error
	daemonLive        func() bool
	acquireStateLock  func(string) (func(), error)
	// removeWebserverIntegration removes the webserver integration snippet
	// through its configtest-then-reload flow.
	removeWebserverIntegration func() error
	// reloadApache reloads Apache if it is running and reports whether it did.
	// It can also fail after a reload, when old mod_lsapi sockets stay.
	reloadApache func() (bool, error)
	apacheShield func([]string) (webserver.ApacheShieldStatus, error)
	// restoreShieldOverrides puts back the per-directory prepend settings
	// CSM switched off, returning how many lines it restored.
	restoreShieldOverrides func(statePath string) (int, error)
	// revertMailIntegrations takes out the forward guard and antispam.
	revertMailIntegrations func() error
	// Check for held mail and retained backups before and after the reverts.
	preflightMailPurge func() error
	mailPurgeBlocker   func() error
	purgeMailState     func() error
}

// challengeMapDir holds the webserver-readable challenge maps.
var challengeMapDir = filepath.Dir(challenge.DefaultMapPath)

// removeWebserverIntegrationSnippet removes the integration snippet for the
// detected webserver. Hosts without a supported webserver have nothing to
// remove.
func removeWebserverIntegrationSnippet() error {
	if m, err := webserver.NewModSec(platform.Detect(), nil); err == nil {
		// Its files need none of the challenge maps, so a failure here must not
		// keep those.
		if _, err := m.Remove(); err != nil {
			fmt.Printf("  Warning: CSM ModSecurity rules left in place: %v\n", err)
		}
	}
	inst, err := newWebserverIntegration(nil)
	if err != nil {
		if errors.Is(err, webserver.ErrUnknownWebserver) {
			return nil
		}
		return err
	}
	_, err = inst.Run("remove")
	_, peerErr := inst.RunPeerLog("remove")
	return errors.Join(err, peerErr)
}

func (inst *Installer) ops() installerOperations {
	ops := installerOperations{
		getuid: os.Getuid,
		// #nosec G204 -- fixed commands with literal arguments or a validated PHP-FPM unit.
		runCommand:                 func(name string, args ...string) error { return exec.Command(name, args...).Run() },
		remove:                     os.Remove,
		removeAll:                  os.RemoveAll,
		glob:                       globShieldIni,
		setImmutable:               setBinaryImmutable,
		removeCommandLink:          removeCommandSymlink,
		deployAuditd:               auditd.Deploy,
		removeAuditd:               auditd.Remove,
		removeModSecRules:          removeInstalledModSecRules,
		deploySystemd:              deploySystemdTimer,
		deployLogrotate:            deployLogrotate,
		daemonLive:                 isDaemonLive,
		removeWebserverIntegration: removeWebserverIntegrationSnippet,
		reloadApache:               func() (bool, error) { return webserver.ReloadApache(platform.Detect()) },
		apacheShield: func(dirs []string) (webserver.ApacheShieldStatus, error) {
			return webserver.ConfigureApacheShield(platform.Detect(), dirs)
		},
		restoreShieldOverrides: func(statePath string) (int, error) {
			return checks.RestoreAllShieldOverrides(context.Background(), statePath)
		},
		revertMailIntegrations: revertMailIntegrations,
		preflightMailPurge:     installedMail.preflight,
		mailPurgeBlocker:       installedMail.blocker,
		purgeMailState:         installedMail.purge,
		acquireStateLock: func(statePath string) (func(), error) {
			lock, err := acquireStoppedDaemonStateLock(statePath)
			if err != nil {
				return nil, err
			}
			if lock == nil {
				return func() {}, nil
			}
			return lock.Release, nil
		},
	}
	if inst.operations == nil {
		return ops
	}
	custom := inst.operations
	if custom.getuid != nil {
		ops.getuid = custom.getuid
	}
	if custom.runCommand != nil {
		ops.runCommand = custom.runCommand
	}
	if custom.remove != nil {
		ops.remove = custom.remove
	}
	if custom.removeWebserverIntegration != nil {
		ops.removeWebserverIntegration = custom.removeWebserverIntegration
	}
	if custom.removeAll != nil {
		ops.removeAll = custom.removeAll
	}
	if custom.glob != nil {
		ops.glob = custom.glob
	}
	if custom.setImmutable != nil {
		ops.setImmutable = custom.setImmutable
	}
	if custom.removeCommandLink != nil {
		ops.removeCommandLink = custom.removeCommandLink
	}
	if custom.deployAuditd != nil {
		ops.deployAuditd = custom.deployAuditd
	}
	if custom.removeAuditd != nil {
		ops.removeAuditd = custom.removeAuditd
	}
	if custom.restoreShieldOverrides != nil {
		ops.restoreShieldOverrides = custom.restoreShieldOverrides
	} else {
		// As below: a test operations table never rewrites account files.
		ops.restoreShieldOverrides = func(string) (int, error) { return 0, nil }
	}
	// As above: a test operations table never reloads the host's Apache.
	ops.reloadApache = custom.reloadApache
	if ops.reloadApache == nil {
		ops.reloadApache = func() (bool, error) { return false, nil }
	}
	ops.apacheShield = custom.apacheShield
	if ops.apacheShield == nil {
		ops.apacheShield = func([]string) (webserver.ApacheShieldStatus, error) { return webserver.ApacheShieldStatus{}, nil }
	}
	// As above: a test operations table never changes host mail configuration.
	ops.revertMailIntegrations = custom.revertMailIntegrations
	if ops.revertMailIntegrations == nil {
		ops.revertMailIntegrations = func() error { return nil }
	}
	ops.preflightMailPurge = custom.preflightMailPurge
	if ops.preflightMailPurge == nil {
		ops.preflightMailPurge = func() error { return nil }
	}
	ops.purgeMailState = custom.purgeMailState
	if ops.purgeMailState == nil {
		ops.purgeMailState = func() error { return nil }
	}
	ops.mailPurgeBlocker = custom.mailPurgeBlocker
	if ops.mailPurgeBlocker == nil {
		ops.mailPurgeBlocker = func() error { return nil }
	}
	if custom.removeModSecRules != nil {
		ops.removeModSecRules = custom.removeModSecRules
	} else {
		// A custom operations table is a test boundary; never let a unit test
		// fall through to host ModSecurity paths.
		ops.removeModSecRules = func() error { return nil }
	}
	if custom.deploySystemd != nil {
		ops.deploySystemd = custom.deploySystemd
	}
	if custom.deployLogrotate != nil {
		ops.deployLogrotate = custom.deployLogrotate
	}
	if custom.daemonLive != nil {
		ops.daemonLive = custom.daemonLive
	}
	if custom.acquireStateLock != nil {
		ops.acquireStateLock = custom.acquireStateLock
	}
	return ops
}

// commandSymlinkPath is empty in package mode: the rpm/deb manifest owns
// /usr/sbin/csm there, and two owners would fight over conflict handling.
func (inst *Installer) commandSymlinkPath() string {
	if inst.PackageMode {
		return ""
	}
	return inst.CommandPath
}

func (inst *Installer) Install() error {
	fmt.Println("=== Continuous Security Monitor - Install ===")
	ops := inst.ops()

	if ops.getuid() != 0 {
		return fmt.Errorf("install must be run as root")
	}

	// Create directories
	for _, d := range installerRuntimeDirs(filepath.Dir(inst.BinaryPath), inst.StatePath, inst.LogPath, inst.PeerLogDir) {
		if err := makeRuntimeDir(d); err != nil {
			return fmt.Errorf("creating directory %s: %w", d, err)
		}
		fmt.Printf("  Created %s\n", d)
	}

	// Copy self to install path
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("getting executable path: %w", err)
	}
	if self != inst.BinaryPath {
		// #nosec G304 -- self is path from os.Executable(); reading our own binary.
		data, err := os.ReadFile(self)
		if err != nil {
			return fmt.Errorf("reading self: %w", err)
		}
		// #nosec G306 G703 -- Installed binary. 0711: only root can read or
		// replace it; others can execute it, because parse worker units run
		// it as a dynamic user. inst.BinaryPath is the installer's configured
		// destination (/opt/csm/csm by default).
		if err := os.WriteFile(inst.BinaryPath, data, 0711); err != nil {
			return fmt.Errorf("writing binary: %w", err)
		}
		fmt.Printf("  Binary installed to %s\n", inst.BinaryPath)
	}
	// WriteFile preserves an existing mode and applies umask to a new file.
	// This also covers installing from the destination binary itself.
	if err := prepareWorkerExecutable(inst.BinaryPath); err != nil {
		return err
	}
	if err := ensureCommandSymlink(inst.commandSymlinkPath(), inst.BinaryPath); err != nil {
		return fmt.Errorf("installing command at %s: %w", inst.CommandPath, err)
	} else if inst.commandSymlinkPath() != "" {
		fmt.Printf("  Command installed at %s\n", inst.CommandPath)
	}

	if !inst.ConfigExplicit && inst.ConfigPath == preferredConfigPath {
		if err := migrateDefaultConfigPaths(preferredConfigPath, legacyConfigPath); err != nil {
			return fmt.Errorf("migrating config path: %w", err)
		}
	}

	// Deploy config if not exists
	if _, err := os.Stat(inst.ConfigPath); os.IsNotExist(err) {
		if err := deployDefaultConfig(inst.ConfigPath); err != nil {
			return fmt.Errorf("deploying config: %w", err)
		}
		fmt.Printf("  Config deployed to %s\n", inst.ConfigPath)
		fmt.Println("  *** EDIT THE CONFIG before running: set alert email, hostname, infra IPs ***")
	} else {
		fmt.Printf("  Config already exists at %s (skipped)\n", inst.ConfigPath)
	}
	if !inst.ConfigExplicit && inst.ConfigPath == preferredConfigPath {
		if err := ensureLegacyConfigSymlink(preferredConfigPath, legacyConfigPath); err != nil {
			return fmt.Errorf("linking legacy config path: %w", err)
		}
	}

	// Deploy auditd rules
	if err := ops.deployAuditd(); err != nil {
		fmt.Printf("  Warning: auditd rules not active: %v\n", err)
	} else {
		fmt.Println("  auditd rules deployed")
	}

	// Deploy systemd daemon service unit
	if err := ops.deploySystemd(); err != nil {
		return fmt.Errorf("deploying systemd unit: %w", err)
	}
	fmt.Println("  systemd daemon unit deployed")

	// Deploy logrotate config
	if err := ops.deployLogrotate(); err != nil {
		fmt.Printf("  Warning: logrotate config not installed: %v\n", err)
	} else {
		fmt.Println("  logrotate config deployed")
	}

	immutable := configuredImmutable(inst.ConfigPath)
	switch err := ops.setImmutable(inst.BinaryPath, immutable); {
	case errors.Is(err, errImmutableUnsupported):
		fmt.Printf("  Warning: binary immutable flag not applied: %v\n", err)
	case err != nil:
		return fmt.Errorf("updating binary immutable flag: %w", err)
	case immutable:
		fmt.Println("  Binary set as immutable (chattr +i)")
	default:
		fmt.Println("  Binary left writable (integrity.immutable=false)")
	}

	// Deploy WHM plugin if cPanel is present
	if err := inst.InstallWHMPlugin(); err != nil {
		fmt.Printf("  Warning: WHM plugin not installed: %v\n", err)
	}

	// Deploy ModSecurity virtual patches
	inst.DeployModSecRules()

	fmt.Println()
	fmt.Println("Install complete. Next steps:")
	fmt.Printf("  1. Edit %s with your settings\n", inst.ConfigPath)
	fmt.Println("  2. Run: systemctl enable --now csm.service")
	fmt.Printf("  3. Run: %s baseline\n", inst.BinaryPath)
	fmt.Printf("  4. Run: %s check   (to test)\n", inst.BinaryPath)

	return nil
}

// Until the service unit is removed, an interrupted uninstall can still
// leave a daemon the operator can start again.
func (inst *Installer) removeService(ops installerOperations, purge bool) error {
	if purge {
		if err := ops.preflightMailPurge(); err != nil {
			return fmt.Errorf("purge stopped: %w", err)
		}
	}
	if err := ops.removeApacheShield(); err != nil {
		return err
	}
	if restored, err := ops.restoreShieldOverrides(inst.StatePath); err != nil {
		return fmt.Errorf("restoring website prepend settings: %w", err)
	} else if restored > 0 {
		fmt.Printf("  %d per-directory PHP prepend setting line(s) restored\n", restored)
	}
	// The mail workers need the installed binary and their lookups.
	if err := ops.revertMailIntegrations(); err != nil {
		return fmt.Errorf("reverting mail integrations: %w", err)
	}
	fmt.Println("  mail integrations reverted")
	if purge {
		if err := ops.mailPurgeBlocker(); err != nil {
			return fmt.Errorf("purge stopped: %w", err)
		}
	}
	if _, statErr := os.Stat(inst.BinaryPath); statErr == nil {
		if immutableErr := ops.setImmutable(inst.BinaryPath, false); immutableErr != nil {
			if !errors.Is(immutableErr, errImmutableUnsupported) {
				return fmt.Errorf("clearing binary immutable flag: %w", immutableErr)
			}
			fmt.Printf("  Warning: binary immutable flag not cleared: %v\n", immutableErr)
		}
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("inspecting binary: %w", statErr)
	}
	if purge {
		if err := ops.purgeMailState(); err != nil {
			return fmt.Errorf("purging mail state: %w", err)
		}
	}
	if err := ops.removeCommandLink(inst.CommandPath, inst.BinaryPath); err != nil {
		return fmt.Errorf("removing command symlink: %w", err)
	}

	// Stop and remove systemd units (including legacy timers from older
	// installs; the daemon now schedules tier scans internally).
	for _, name := range []string{"csm.timer", "csm-critical.timer", "csm-deep.timer"} {
		_ = ops.runCommand("systemctl", "stop", name)
		_ = ops.runCommand("systemctl", "disable", name)
	}
	return removeInstallerPath(ops.remove, systemdUnitPath)
}

// stopForRemoval stops the daemon and keeps it from starting until release.
// stopErr is systemctl's own failure, which matters only to the restart hint.
func (inst *Installer) stopForRemoval(ops installerOperations) (release func(), stopErr, err error) {
	if ops.getuid() != 0 {
		return nil, nil, fmt.Errorf("uninstall must be run as root")
	}

	stopErr = ops.runCommand("systemctl", "stop", "csm.service")
	if ops.daemonLive() {
		return nil, stopErr, fmt.Errorf("csm.service is still running; refusing to remove files")
	}
	releaseStateLock, lockErr := ops.acquireStateLock(inst.StatePath)
	if lockErr != nil {
		return nil, stopErr, fmt.Errorf("csm.service state lock is held; refusing to remove files: %w", lockErr)
	}
	if ops.daemonLive() {
		releaseStateLock()
		return nil, stopErr, fmt.Errorf("csm.service started while uninstall was acquiring its state lock; refusing to remove files")
	}
	return releaseStateLock, stopErr, nil
}

// withRestartHint tells the operator how to get the stopped daemon back.
func (inst *Installer) withRestartHint(err, stopErr error) error {
	// A retry after partial removal can find no unit or executable
	// even when the daemon is no longer running.
	if stopErr != nil {
		return fmt.Errorf("%w. Could not stop csm.service (%v). Check its status before restarting", err, stopErr)
	}
	info, statErr := os.Stat(inst.BinaryPath)
	if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%w. CSM is stopped. Check the executable at %s before restarting", err, inst.BinaryPath)
	}
	return fmt.Errorf("%w. CSM is stopped. To start it again, run systemctl start csm", err)
}

// RevertForPackage is the part of Uninstall a package removal needs while
// the binary still exists. The package manager removes the files itself, and
// its script restarts the daemon after a failure and reports its state.
func (inst *Installer) RevertForPackage() error {
	lock, err := modsec.LockPHPShield()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	ops := inst.ops()
	release, _, err := inst.stopForRemoval(ops)
	if err != nil {
		return err
	}
	defer release()
	if err := ops.revertMailIntegrations(); err != nil {
		return fmt.Errorf("reverting mail integrations: %w", err)
	}
	fmt.Println("  mail integrations reverted")
	return ops.removeApacheShield()
}

func (ops installerOperations) removeApacheShield() error {
	if _, err := ops.apacheShield(nil); err != nil {
		return fmt.Errorf("removing Apache PHP Shield settings: %w", err)
	}
	return nil
}

func (inst *Installer) Uninstall(purge bool) error {
	fmt.Println("=== Continuous Security Monitor - Uninstall ===")
	lock, err := modsec.LockPHPShield()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	ops := inst.ops()

	releaseStateLock, stopErr, err := inst.stopForRemoval(ops)
	if err != nil {
		return err
	}
	defer releaseStateLock()
	if err := inst.removeService(ops, purge); err != nil {
		return inst.withRestartHint(err, stopErr)
	}
	for _, name := range []string{"csm.timer", "csm-critical.service", "csm-critical.timer", "csm-deep.service", "csm-deep.timer"} {
		if err := removeInstallerPath(ops.remove, "/etc/systemd/system/"+name); err != nil {
			return err
		}
	}
	if err := ops.runCommand("systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("reloading systemd: %w", err)
	}
	fmt.Println("  systemd units removed")

	// Remove cron and logrotate
	for _, target := range []string{"/etc/cron.d/csm", "/etc/logrotate.d/csm"} {
		if err := removeInstallerPath(ops.remove, target); err != nil {
			return err
		}
	}
	fmt.Println("  cron job and logrotate removed")

	// Remove auditd rules
	if err := ops.removeAuditd(); err != nil {
		return fmt.Errorf("removing auditd rules: %w", err)
	}
	fmt.Println("  auditd rules removed")

	// Remove WHM plugin
	_ = ops.runCommand("/usr/local/cpanel/bin/unregister_appconfig", "csm")
	for _, target := range []string{
		"/usr/local/cpanel/whostmgr/docroot/cgi/addon_csm.cgi",
		"/var/cpanel/apps/csm.conf",
		"/var/cpanel/pluginscache.cache",
	} {
		if err := removeInstallerPath(ops.remove, target); err != nil {
			return err
		}
	}
	fmt.Println("  WHM plugin removed")

	// Remove only CSM-owned ModSecurity sections. The user config also holds
	// operator-maintained rules and must never be deleted wholesale.
	if err := ops.removeModSecRules(); err != nil {
		return err
	}

	// The challenge snippets reference the map files. A snippet left pointing
	// at a deleted map fails the webserver's configtest host-wide, so remove
	// every snippet first and keep the maps whenever one could not be removed.
	snippetsGone := true
	if err := ops.removeWebserverIntegration(); err != nil {
		snippetsGone = false
		fmt.Printf("  Warning: webserver integration snippet left in place: %v\n", err)
	}
	if err := removeInstallerPath(ops.remove, challengeConfDest); err != nil {
		return err
	}
	if snippetsGone {
		// Plain Apache sites still require the disabled include in this
		// directory. Remove only the maps, never their containing directory.
		for _, path := range []string{challenge.DefaultMapPath, challenge.DefaultNginxMapPath} {
			if err := removeInstallerPath(ops.remove, filepath.Join(challengeMapDir, filepath.Base(path))); err != nil {
				return fmt.Errorf("removing challenge maps: %w", err)
			}
		}
		fmt.Println("  challenge redirects disabled and maps removed")
	} else {
		fmt.Printf("  challenge maps kept at %s until the remaining snippet is removed\n", challengeMapDir)
	}

	// Discover all paths before unlinking anything. PHP installations can
	// share a scan directory, but each master names its own path.
	var shieldInis []string
	for _, dirGlob := range phpShieldIniDirGlobs {
		inis, err := ops.glob(filepath.Join(dirGlob, phpshield.IniName))
		if err != nil {
			return fmt.Errorf("finding PHP Shield configuration: %w", err)
		}
		shieldInis = append(shieldInis, inis...)
	}
	var shieldDirs []string
	var removeErr error
	for _, p := range shieldInis {
		if err := removeInstallerPath(ops.remove, p); err != nil {
			removeErr = errors.Join(removeErr, err)
			continue
		}
		shieldDirs = append(shieldDirs, filepath.Dir(p))
	}
	// A retry cannot discover settings already removed. Restart those
	// workers now, even when another setting forced us to keep the script.
	restartErr := inst.restartShieldPHP(shieldDirs)
	if removeErr != nil {
		return errors.Join(removeErr, restartErr)
	}
	if restartErr != nil {
		fmt.Printf("  Warning: PHP still loading the Shield fails every request until restarted: %v\n", restartErr)
	}
	for _, target := range []string{phpShieldPath, phpShieldConfPath, phpShieldExemptListPath, phpShieldPreludeListPath} {
		if err := removeInstallerPath(ops.remove, target); err != nil {
			return err
		}
	}
	if err := ops.removeAll("/var/run/csm"); err != nil {
		return fmt.Errorf("removing runtime directory: %w", err)
	}
	fmt.Println("  PHP Shield removed")

	if err := removeInstallerPath(ops.remove, inst.BinaryPath); err != nil {
		return err
	}
	fmt.Println("  Binary removed")
	if purge {
		// The per-fragment record sits beside the config's target, which the
		// purge below may delete, so find it first. A link already dangling
		// has no target and no record beside it to find.
		configFiles := []string{inst.ConfigPath}
		if record, recordErr := integrity.FragmentRecordPath(inst.ConfigPath); recordErr == nil {
			configFiles = append(configFiles, record)
		}
		if err := purgeStateDirContents(inst.StatePath, ops.removeAll); err != nil {
			return err
		}
		// A remaining peer log snippet tolerates its missing directory, and a
		// kept one would grow with no daemon left to empty it. Hardening undo
		// records are of no use without CSM to act on them.
		for _, target := range []string{filepath.Dir(inst.LogPath), filepath.Dir(webserver.PeerLogFile), inst.ConfigDir, checks.HardeningUndoDir} {
			if target == "" {
				continue
			}
			if err := ops.removeAll(target); err != nil {
				return fmt.Errorf("purging %s: %w", target, err)
			}
		}
		if err := purgeInstallTree(filepath.Dir(inst.BinaryPath), inst.StatePath, ops.removeAll); err != nil {
			return err
		}
		for _, target := range configFiles {
			if err := removeInstallerPath(ops.remove, target); err != nil {
				return err
			}
		}
		fmt.Println("  Config, state, and logs purged")
	} else {
		fmt.Printf("  Config preserved at %s\n", inst.ConfigPath)
		fmt.Printf("  State preserved at %s\n", inst.StatePath)
		fmt.Printf("  Logs preserved at %s\n", filepath.Dir(inst.LogPath))
	}

	fmt.Println("Uninstall complete")
	return nil
}

func purgeStateDirContents(statePath string, removeAll func(string) error) error {
	if statePath == "" {
		return nil
	}
	entries, err := os.ReadDir(statePath) // #nosec G304 -- operator-configured state directory.
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading state directory for purge: %w", err)
	}
	for _, entry := range entries {
		if entry.Name() == daemonStateLockFileName {
			continue
		}
		target := filepath.Join(statePath, entry.Name())
		if err := removeAll(target); err != nil {
			return fmt.Errorf("purging %s: %w", target, err)
		}
	}
	return nil
}

// purgeInstallTree removes the install root without unlinking a state lock
// nested below it. The lock must remain reachable by pathname until the
// caller releases it, or a concurrently starting daemon could lock a new
// inode while uninstall still holds the old unlinked one.
func purgeInstallTree(installRoot, statePath string, removeAll func(string) error) error {
	if installRoot == "" {
		return nil
	}
	rootAbs, err := filepath.Abs(installRoot)
	if err != nil {
		return fmt.Errorf("resolving install directory %s: %w", installRoot, err)
	}
	if statePath == "" {
		if removeErr := removeAll(rootAbs); removeErr != nil {
			return fmt.Errorf("purging %s: %w", rootAbs, removeErr)
		}
		return nil
	}
	stateAbs, err := filepath.Abs(statePath)
	if err != nil {
		return fmt.Errorf("resolving state directory %s: %w", statePath, err)
	}
	rel, err := filepath.Rel(rootAbs, stateAbs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		if removeErr := removeAll(rootAbs); removeErr != nil {
			return fmt.Errorf("purging %s: %w", rootAbs, removeErr)
		}
		return nil
	}
	return purgeInstallTreeExcept(rootAbs, filepath.Clean(rel), removeAll)
}

func purgeInstallTreeExcept(current, protectedRel string, removeAll func(string) error) error {
	if protectedRel == "." {
		return nil
	}
	parts := strings.Split(protectedRel, string(filepath.Separator))
	protectedName := parts[0]
	entries, err := os.ReadDir(current) // #nosec G304 -- current is below the fixed install root.
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading install directory %s for purge: %w", current, err)
	}
	for _, entry := range entries {
		if entry.Name() == protectedName {
			continue
		}
		target := filepath.Join(current, entry.Name())
		if removeErr := removeAll(target); removeErr != nil {
			return fmt.Errorf("purging %s: %w", target, removeErr)
		}
	}
	if len(parts) == 1 {
		return nil
	}
	next := filepath.Join(current, protectedName)
	info, err := os.Lstat(next)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspecting protected state path %s: %w", next, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if !info.IsDir() {
		return fmt.Errorf("protected state path component %s is not a directory", next)
	}
	return purgeInstallTreeExcept(next, filepath.Join(parts[1:]...), removeAll)
}

func removeInstallerPath(remove func(string) error, target string) error {
	if err := remove(target); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", target, err)
	}
	return nil
}

func removeInstalledModSecRules() error {
	var removeErr error
	for _, dest := range modsecUserConfDests {
		// #nosec G304 -- dest iterates the fixed ModSecurity destination list.
		content, err := os.ReadFile(dest)
		if err != nil && !os.IsNotExist(err) {
			removeErr = errors.Join(removeErr, fmt.Errorf("reading ModSecurity config %s: %w", dest, err))
			continue
		}
		cleaned, changed := checks.RemoveModSecUserConfSections(content)
		if changed {
			// Apache requires the Include target even if CSM supplied all its rules.
			if len(bytes.TrimSpace(cleaned)) == 0 {
				cleaned = nil
			}
			if err := writeFileAtomic(dest, cleaned, 0o644); err != nil {
				removeErr = errors.Join(removeErr, fmt.Errorf("updating ModSecurity config %s: %w", dest, err))
				continue
			}
		} else if len(content) != 0 {
			continue
		}
		// A previous run may have emptied the config before unlinking overrides.
		overrides := filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf")
		if err := removeInstallerPath(os.Remove, overrides); err != nil {
			removeErr = errors.Join(removeErr, err)
		}
	}
	return removeErr
}

// #nosec G301 G703 -- path is the installer's own package-constant command
// path; its parent is a system bin dir (/usr/sbin) that must stay
// world-readable and world-executable, and the mode only applies if it is absent.
func ensureCommandSymlink(path, target string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return os.Symlink(target, path)
		}
		return err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("refusing to replace existing non-symlink %s", path)
	}
	got, err := os.Readlink(path)
	if err != nil {
		return err
	}
	if sameLinkTarget(got, target, filepath.Dir(path)) {
		return nil
	}
	return fmt.Errorf("refusing to replace symlink %s -> %s", path, got)
}

// #nosec G703 -- path is the installer's own package-constant command path,
// and the symlink is removed only after it is confirmed to point at target.
func removeCommandSymlink(path, target string) error {
	if path == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return nil
	}
	got, err := os.Readlink(path)
	if err != nil {
		return err
	}
	if !sameLinkTarget(got, target, filepath.Dir(path)) {
		return nil
	}
	return os.Remove(path)
}

// configuredImmutable fails safe: an unreadable or invalid config must not
// read as "disable tamper protection".
func configuredImmutable(path string) bool {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Printf("  Warning: could not read %s (%v); defaulting to immutable binary\n", path, err)
		return true
	}
	return cfg.Integrity.Immutable
}

// Install can continue with a warning when the filesystem, tooling or
// container cannot support integrity.immutable.
var errImmutableUnsupported = errors.New("the immutable flag is not available here")

// prepareWorkerExecutable sets the binary to 0711 and makes its directory
// searchable by others: parse worker units run it as a dynamic user. It
// skips a no-op chmod, which would fail on an immutable binary. State, rules
// and quarantine subdirectories keep their private modes.
func prepareWorkerExecutable(binaryPath string) error {
	binInfo, err := os.Stat(binaryPath)
	if err != nil {
		return fmt.Errorf("checking installed binary: %w", err)
	}
	if binInfo.Mode().Perm() != 0711 {
		// #nosec G302 -- DynamicUser workers need execute access; only the owner may read or write.
		if chmodErr := os.Chmod(binaryPath, 0711); chmodErr != nil {
			return fmt.Errorf("setting binary permissions: %w", chmodErr)
		}
	}
	installDir := filepath.Dir(binaryPath)
	dirInfo, err := os.Stat(installDir)
	if err != nil {
		return fmt.Errorf("checking binary directory: %w", err)
	}
	if dirInfo.Mode().Perm()&0011 != 0011 {
		if chmodErr := os.Chmod(installDir, dirInfo.Mode()|0011); chmodErr != nil {
			return fmt.Errorf("setting binary directory permissions: %w", chmodErr)
		}
	}
	return nil
}

func setBinaryImmutable(path string, enabled bool) error {
	flag := "-i"
	if enabled {
		flag = "+i"
	}
	// #nosec G204 -- path is the fixed installed binary or a test-controlled installer path.
	cmd := exec.Command("chattr", flag, path)
	// chattr reports the failing operation and errno only in its diagnostic.
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(out))
	if detail == "" {
		detail = err.Error()
	}
	if errors.Is(err, exec.ErrNotFound) || immutableUnsupported(out) {
		return fmt.Errorf("%w: %s", errImmutableUnsupported, detail)
	}
	// The capability explains only a denied +i write. A failed -i can
	// leave the binary locked, and even a confined root should read flags.
	if enabled && bytes.Contains(out, []byte("Operation not permitted while setting flags")) && !immutableAllowed() {
		return fmt.Errorf("%w: this container or service cannot enforce integrity.immutable. %s is not protected against changes", errImmutableUnsupported, path)
	}
	return fmt.Errorf("chattr %s %s: %w (%s)", flag, path, err, detail)
}

// immutableAllowed separates a container that can never set the flag from a
// server where something blocks it. Tests replace it.
var immutableAllowed = func() bool {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		status = nil
	}
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		uidMap = nil
	}
	return capabilitySetsImmutable(string(status), string(uidMap))
}

// capLinuxImmutable is CAP_LINUX_IMMUTABLE, which x/sys defines on Linux only.
const capLinuxImmutable = 9

// capabilitySetsImmutable reports whether a command run by root here can hold
// CAP_LINUX_IMMUTABLE in the host's user namespace, where the kernel checks
// it. Root in an unprivileged container can hold it for its own namespace
// only. Unreadable facts count as able, so the failure stays an error.
func capabilitySetsImmutable(status, uidMap string) bool {
	if remappedUIDs(uidMap) {
		return false
	}
	for line := range strings.Lines(status) {
		if value, ok := strings.CutPrefix(line, "CapBnd:"); ok {
			bounding, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
			return err != nil || bounding&(1<<capLinuxImmutable) != 0
		}
	}
	return true
}

// The initial namespace has a single identity mapping covering all usable
// UIDs. A partial read or malformed map cannot establish confinement.
func remappedUIDs(uidMap string) bool {
	ids := strings.Fields(uidMap)
	if len(ids) == 0 || len(ids)%3 != 0 {
		return false
	}
	for _, field := range ids {
		if _, err := strconv.ParseUint(field, 10, 32); err != nil {
			return false
		}
	}
	return !slices.Equal(ids, []string{"0", "0", "4294967295"})
}

func immutableUnsupported(chattrOutput []byte) bool {
	lower := strings.ToLower(string(chattrOutput))
	return strings.Contains(lower, "operation not supported") ||
		strings.Contains(lower, "inappropriate ioctl")
}

func installerRuntimeDirs(installRoot, statePath, logPath, peerLogDir string) []string {
	dirs := []string{
		installRoot,
		statePath,
		filepath.Dir(logPath),
		filepath.Join(installRoot, "quarantine"),
		filepath.Join(installRoot, "rules"),
		filepath.Join(installRoot, "policies"),
		filepath.Join(installRoot, "policies", "php_relay"),
	}
	if peerLogDir != "" {
		dirs = append(dirs, peerLogDir)
	}
	return dirs
}

// defaultPeerLogDir is where the web server writes the peer log.
var defaultPeerLogDir = filepath.Dir(webserver.PeerLogFile)

// makeRuntimeDir keeps FHS state ancestors searchable even when MkdirAll
// would otherwise create them with the private database directory's mode.
func makeRuntimeDir(dir string) error {
	root := filepath.Join(systemdSandboxRoot, "var/lib/csm")
	dir = filepath.Clean(dir)
	if dir == root || strings.HasPrefix(dir, root+string(filepath.Separator)) {
		// #nosec G301 -- Exim needs search access to guard paths; state stays 0700.
		if err := os.MkdirAll(root, 0711); err != nil {
			return err
		}
		info, err := os.Lstat(root)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s must be a directory, not a symlink or file", root)
		}
		if info.Mode()&0011 != 0011 {
			if err := os.Chmod(root, info.Mode()|0011); err != nil {
				return err
			}
		}
	}
	return os.MkdirAll(dir, 0700)
}

func deployDefaultConfig(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return fmt.Errorf("generating WebUI auth token: %w", err)
	}
	authToken := hex.EncodeToString(tokenBytes)
	issuedAt := time.Now().UTC().Format(time.RFC3339)
	// The packaged file is the one template for both install methods; only
	// the credentials change. Match YAML paths so examples in comments cannot
	// receive them.
	content, err := config.YAMLEdit(packaging.DefaultConfig, []config.YAMLChange{
		{Path: []string{"webui", "auth_token"}, Value: authToken},
		{Path: []string{"webui", "auth_token_issued_at"}, Value: issuedAt},
	})
	if err != nil {
		return fmt.Errorf("filling default config: %w", err)
	}
	cfg, err := config.LoadBytes(content)
	if err != nil {
		return fmt.Errorf("validating default config: %w", err)
	}
	if cfg.WebUI.AuthToken != authToken || cfg.WebUI.AuthTokenIssuedAt != issuedAt {
		return fmt.Errorf("default config does not contain the generated WebUI credentials")
	}
	return writeFileAtomic(path, content, 0600)
}

func deploySystemdTimer() error {
	// Clean up obsolete units from 2.8.x installs: the daemon now schedules
	// critical/deep tier scans internally, so these timers would double-run
	// the scanners if left enabled across an upgrade.
	// Best effort: these units exist only on hosts upgraded from the timer
	// era, and systemctl reports a missing unit as a failure.
	for _, name := range []string{"csm-critical.timer", "csm-critical.service", "csm-deep.timer", "csm-deep.service"} {
		// #nosec G204 -- systemctl hardcoded; `name` iterates a literal slice.
		_ = exec.Command("systemctl", "stop", name).Run()
		// #nosec G204 -- same.
		_ = exec.Command("systemctl", "disable", name).Run()
		_ = os.Remove("/etc/systemd/system/" + name)
	}

	// Remove even older single timer if it exists
	_ = exec.Command("systemctl", "stop", "csm.timer").Run()
	_ = exec.Command("systemctl", "disable", "csm.timer").Run()
	_ = os.Remove("/etc/systemd/system/csm.timer")

	// Deploy daemon service unit (the only unit CSM ships now). Directives
	// this host's systemd rejects are left out rather than logged as
	// "Unknown lvalue" and ignored at every start.
	systemdVersion := detectSystemdVersion()
	if dropped := unsupportedSystemdDirectives(systemdVersion); len(dropped) > 0 {
		fmt.Fprintf(os.Stderr, "systemd %d does not support %s; those sandbox directives are omitted from the unit\n",
			systemdVersion, strings.Join(dropped, ", "))
	}
	if err := writeSystemdServiceUnit(systemdServiceUnitFor("/opt/csm/csm", systemdVersion)); err != nil {
		return err
	}

	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return err
	}

	return nil
}

// shippedLogrotateConfigs holds the SHA-256 of every logrotate config a CSM
// release installed, the current one last. Any other content is the operator's.
var shippedLogrotateConfigs = []string{
	"9b6d13d3fa542b858014cb7a3819c40fab3f4b900b24d5dc2159a9fa7d4ace35",
	"89110b464d3f4820d148e4b579f79a476fa910114eec198b4d2dfd242379e459",
	"cdebef07261b890d9d02a36525ac8f29c302533997dd78e3840d0b5e501a4b13",
	"55901d201cba672a210b4e92fe4431116381f57df4095654ac239a2da8ff2c98",
	"1f2a5f1aaebf82eba03b6b18564f076aa3b77e9b8432f23c509096fae0dc69b5",
	"3ca8687ed9b863d021cb4882bf7466ad96381528b9c21ce79c15eef3d38de915",
	"0f9975b31f7a9975f4ce1eee1431c90535ef815d71171229faf7f83997e4cc51",
	"ca2bc9f06416025b6adeb74384b3840f6a54f1830f16df506df105823ff5afb3",
	"1a1f470932619c525a3d90085de1190e1204b2c1737e07b9993ef08930c27506",
	"ac7a6ee5335bb0458f5a26a76d66fd0f0cbdda1c742916e99250111cde59e8a7",
	"36bdc6795047924b2fc068cf0ac2bb8cd66002f1a8ef47950897f81a965880b5",
}

func deployLogrotate() error {
	return writeLogrotate("/etc/logrotate.d/csm")
}

// writeLogrotate installs the logrotate config unless the operator changed it.
// It also resets the mode of an existing file: logrotate skips a config that
// group or others can write.
func writeLogrotate(path string) error {
	// #nosec G304 -- /etc/logrotate.d/csm.
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil && !slices.Contains(shippedLogrotateConfigs, fmt.Sprintf("%x", sha256.Sum256(existing))) {
		fmt.Fprintf(os.Stderr, "Warning: %s was changed on this host and is kept; to take CSM's version, delete it and run csm rehash\n", path)
	} else if err := atomicio.WriteConfig(path, []byte(packaging.LogrotateConfig), 0644); err != nil {
		return err
	}
	// #nosec G302 -- /etc/logrotate.d/csm; logrotate requires 0644.
	return os.Chmod(path, 0644)
}

// InstallWHMPlugin deploys the CGI proxy and AppConfig registration
// so CSM appears in the WHM sidebar under Security.
func (inst *Installer) InstallWHMPlugin() error {
	// Check if cPanel is installed
	if _, err := os.Stat("/usr/local/cpanel"); os.IsNotExist(err) {
		return fmt.Errorf("cPanel not found")
	}

	cgiDest := "/usr/local/cpanel/whostmgr/docroot/cgi/addon_csm.cgi"
	confDest := "/var/cpanel/apps/csm.conf"

	// Deploy CGI redirect script (embedded - no external file dependency)
	cgiContent := `#!/usr/bin/perl
# CSM Security Monitor - WHM Plugin Redirect
use strict;
use warnings;
my $hostname = '';
my $port = '9443';
for my $cfg ('/etc/csm/csm.yaml', '/opt/csm/csm.yaml') {
    next unless open my $fh, '<', $cfg;
    while (<$fh>) {
        if (/^\s*hostname:\s*["']?([^"'\s]+)/) { $hostname = $1; }
        if (/^\s*listen:\s*["']?(?:[^:]+):(\d+)/)  { $port = $1; }
    }
    close $fh;
    last if $hostname;
}
if (!$hostname) {
    print "Content-Type: text/html\r\nStatus: 500\r\n\r\n";
    print "<h1>CSM Configuration Error</h1><p>No hostname in /etc/csm/csm.yaml or /opt/csm/csm.yaml</p>";
    exit;
}
my $url = "https://${hostname}:${port}/dashboard";
print "Status: 302 Found\r\nLocation: $url\r\nContent-Type: text/html\r\n\r\n";
print qq{<html><body><p>Redirecting to <a href="$url">CSM Security Monitor</a>...</p></body></html>};
`
	// #nosec G306 -- WHM CGI endpoint executed by the cPanel webserver; 0755
	// required for execution.
	if err := os.WriteFile(cgiDest, []byte(cgiContent), 0755); err != nil {
		return fmt.Errorf("deploying CGI: %w", err)
	}

	// Deploy AppConfig (embedded)
	confContent := `name=csm
service=whostmgr
url=/cgi/addon_csm.cgi
displayname=CSM Security Monitor
entryurl=addon_csm.cgi
target=_self
acls=all
`
	// #nosec G301 -- cPanel standard /var/cpanel/apps directory.
	if err := os.MkdirAll("/var/cpanel/apps", 0755); err != nil {
		return fmt.Errorf("creating apps dir: %w", err)
	}
	// #nosec G306 -- cPanel WHM AppConfig file; read by cPanel tooling.
	if err := os.WriteFile(confDest, []byte(confContent), 0644); err != nil {
		return fmt.Errorf("deploying AppConfig: %w", err)
	}

	// Register with cPanel's AppConfig system and clear plugin cache
	_ = exec.Command("/usr/local/cpanel/bin/register_appconfig", confDest).Run()
	_ = os.Remove("/var/cpanel/pluginscache.cache")

	fmt.Println("  WHM plugin registered (CSM Security Monitor)")
	return nil
}

// ModSec rule deploy paths. Package-level so tests can point them at a
// temp tree, same as the phpShield path variables above.
var (
	modsecRulesSrcPath  = "/opt/csm/configs/csm_modsec_custom.conf"
	modsecUserConfDests = []string{
		"/etc/apache2/conf.d/modsec/modsec2.user.conf",
		"/usr/local/apache/conf/modsec2.user.conf",
	}
)

// DeployModSecRules installs CSM's ModSecurity rules on cPanel. Elsewhere the
// daemon installs them once it runs.
func (inst *Installer) DeployModSecRules() {
	srcData, err := os.ReadFile(modsecRulesSrcPath)
	if err != nil {
		return
	}
	checks.DeployModSecUserConf(modsecUserConfDests, srcData)
}

var (
	phpShieldPath             = phpshield.ScriptPath
	phpShieldConfPath         = phpshield.ConfPath
	phpShieldEventDirMode     = os.FileMode(0711)
	phpShieldEventLogMode     = os.FileMode(0600)
	phpShieldEventDir         = phpshield.EventDir
	phpShieldEventSocketPath  = phpshield.EventSocketPath
	phpShieldEventLogPath     = phpshield.EventLogPath
	phpShieldIniDirGlobs      = phpshield.IniDirGlobs
	phpShieldProcRoot         = "/proc"
	phpShieldLSPHPRestartFile = platform.LiteSpeedPHPRestartMarker
)

// shieldContent is the PHP Shield deployed to servers. Kept in sync with configs/php_shield.php.
var shieldContent = `<?php
// CSM PHP Shield v2.4.0 - Runtime Protection (auto_prepend_file)
// Errors before a block decision fail open. See configs/php_shield.php for docs.
// Only the distribution builds that share their web settings with the
// command line exempt CLI jobs. String functions can be disabled in php.ini.
$csm_shared_cli = false;
if (PHP_SAPI === 'cli') {
    $csm_scan = @PHP_CONFIG_FILE_SCAN_DIR;
    $csm_remi = '/etc/opt/remi/';
    for ($csm_i = 0; isset($csm_remi[$csm_i]); ++$csm_i) {
        if (!isset($csm_scan[$csm_i]) || $csm_scan[$csm_i] !== $csm_remi[$csm_i]) break;
    }
    $csm_shared_cli = $csm_scan === '/etc/php.d' || !isset($csm_remi[$csm_i]);
    unset($csm_scan, $csm_remi, $csm_i);
}

// PHP registers unconditional declarations even after a return. Keep them
// conditional and run the checks only after all the helpers exist.
if (!$csm_shared_cli):
// A disabled define() must not turn a path into the name of an undefined
// constant on old PHP. Only publishing these settings to the site needs it.
class CSMShieldPaths {
    const SOCKET = '/var/log/csm-php-shield/events.sock';
    const CONF = '/opt/csm/shield.conf.php';
    const EXEMPT = '/opt/csm/shield/exempt';
    const PRELUDES = '/opt/csm/shield/preludes.json';
}

function csm_checks($csm_script) {
    // Load config
    $csm_conf = array('blocked_paths' => array('/wp-content/uploads/','/wp-content/upgrade/','/tmp/','/dev/shm/','/var/tmp/'), 'allowed_ips' => array());
    if (@file_exists(CSMShieldPaths::CONF)) { $c = @include CSMShieldPaths::CONF; if (is_array($c)) { if (isset($c['blocked_paths']) && is_array($c['blocked_paths'])) $csm_conf['blocked_paths'] = $c['blocked_paths']; if (isset($c['allowed_ips']) && is_array($c['allowed_ips'])) $csm_conf['allowed_ips'] = $c['allowed_ips']; } }
    // IP allowlist (supports CIDR)
    $csm_ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
    if ($csm_ip !== '') { $csm_ipl = ip2long($csm_ip); if ($csm_ipl !== false) { foreach ($csm_conf['allowed_ips'] as $e) { if (strpos($e, '/') !== false) { list($sn,$b) = explode('/',$e,2); $sl = ip2long($sn); $mk = -1 << (32-(int)$b); if (($csm_ipl & $mk) === ($sl & $mk)) return; } elseif ($csm_ip === $e) return; } } }
    $csm_lower = strtolower($csm_script);
    $csm_facts = null;
    // 1. Block dangerous paths (uploads/tmp must never execute PHP)
    foreach ($csm_conf['blocked_paths'] as $b) {
        if (strpos($csm_lower, $b) !== false) {
            csm_block('BLOCK_PATH', $csm_script, 'PHP execution from blocked path');
            break;
        }
    }
    // 2. Content-based webshell block for directly-executed wp-content scripts.
    // Normal requests run the document-root index.php, outside wp-content.
    // Any entry script under wp-content is a direct hit and needs inspection.
    if (strpos($csm_lower, '/wp-content/') !== false) {
        $csm_facts = csm_inspect($csm_script);
        if ($csm_facts !== null && csm_is_webshell($csm_facts)) {
            csm_block('BLOCK_WEBSHELL', $csm_script, 'Webshell signature in directly-executed script');
        }
    }
    // 3. Command parameter backed by an exec sink in the inspected script.
    // Single letters collide with legitimate parameters (WordPress core's own
    // load-styles.php takes c=0), so those are logged only when the value
    // looks like a command. Blocking still keys on the exec sink.
    $cmds = array('cmd','command','exec','execute','shell');
    $weak = array('c','e');
    foreach (array_merge($cmds, $weak) as $p) {
        if (isset($_REQUEST[$p])) {
            if (in_array($p, $cmds, true) || csm_is_command_value($_REQUEST[$p])) {
                csm_log_event('WEBSHELL_PARAM', $csm_script, $p);
            }
            if ($csm_facts !== null && $csm_facts['exec']) {
                csm_block('BLOCK_WEBSHELL', $csm_script, 'Command parameter with exec sink: ' . $p);
            }
            break;
        }
    }
    // 4. Eval chain detection (shutdown)
    register_shutdown_function('csm_log_eval_fatal');
}
function csm_log_eval_fatal() {
    $error = error_get_last();
    if ($error !== null && $error['type'] === E_ERROR && strpos($error['message'], 'eval()') !== false) {
        csm_log_event('EVAL_FATAL', $error['file'], 'Fatal in eval(): ' . substr($error['message'], 0, 200));
    }
}
/**
 * Read what the webshell rules need to know about a script, or null when it
 * cannot be read:
 *   exec    calls a command-execution function or the backtick operator
 *   request reads request input
 *   eval    evaluates a string as code
 *   decode  calls a decode or inflate function
 *   call    lets request input name the function it calls
 *   named, sunk, called  variables that hold a function name from the request,
 *           variables that hold the name of a command function, variables called
 *
 * Tokens separate code from comments and strings, so help text and inert
 * literals cannot turn a legitimate endpoint into a hit. They take far more
 * memory than the source, so the script is read in pieces, each cut at the
 * end of a statement or list item.
 */
function csm_inspect($path) {
    $facts = array('exec' => false, 'request' => false, 'eval' => false, 'decode' => false,
        'call' => false, 'named' => array(), 'sunk' => array(), 'called' => array(), 'paths' => array(array()),
        'lists' => 0, 'limits' => array(), 'decoded' => array(),
        'copies' => array(), 'roles' => array(), 'own' => array(), 'sent' => array(),
        'captures' => array(), 'classes' => array(), 'class_open' => false,
        'scope' => 0, 'scopes' => array(), 'functions' => 0, 'opening' => 0, 'globals' => array(), 'alias' => array(),
        'namespace' => 0, 'namespaces' => array(), 'fallback' => array());
    if (!function_exists('token_get_all')) {
        $src = @file_get_contents($path);
        return $src === false ? null : csm_inspect_text($src, $facts);
    }
    $piece = 65536;
    $step = $piece;
    $offset = 0;
    $buffer = '';
    $open = '';
    do {
        $chunk = @file_get_contents($path, false, null, $offset, $step);
        if ($chunk === false) return $offset === 0 ? null : $facts;
        $offset += strlen($chunk);
        $end = strlen($chunk) < $step;
        $buffer .= $chunk;
        unset($tokens);
        $tokens = @token_get_all($open . $buffer);
        $cut = $end ? count($tokens) : csm_cut($tokens);
        if (!$end) {
            $read = '';
            for ($i = 0; $i < $cut; $i++) $read .= is_array($tokens[$i]) ? $tokens[$i][1] : $tokens[$i];
            // Old PHP versions drop characters they do not know. A cut would
            // then land in the wrong place, so read on and take it whole.
            if ($cut === 0 || strncmp($open . $buffer, $read, strlen($read)) !== 0) {
                $step = strlen($buffer);
                continue;
            }
            $new = strlen($read) - strlen($open);
            $buffer = (string) substr($buffer, $new);
            $step = $piece;
            // Inside a long list, keep the expression around the items to come.
            $short = $new > 0 && $tokens[$cut - 1] === ',' ? csm_compact($tokens, $cut) : null;
            $open = $short === null ? '<?php ' : $short;
            if ($short !== null) continue;
        }
        if (!csm_inspect_tokens($tokens, $cut, $facts)) break;
    } while (!$end);
    return $facts;
}

/**
 * Return how many tokens end at the last statement or list item, 0 for none.
 * One inside an interpolated string is no place to resume reading.
 */
function csm_cut($tokens) {
    $cut = 0;
    $item = 0;
    $open = array();
    $nested = 0;
    $body = false;
    $attribute = defined('T_ATTRIBUTE') ? constant('T_ATTRIBUTE') : -1;
    foreach ($tokens as $i => $token) {
        if (is_array($token)) {
            if ($token[0] === T_CURLY_OPEN || $token[0] === T_DOLLAR_OPEN_CURLY_BRACES) {
                $open[] = '$';
                $nested++;
            } elseif ($token[0] === $attribute) {
                $open[] = '[';
            } elseif (!$open && ($token[0] === T_FUNCTION || $token[0] === T_CLASS)) {
                $body = csm_anonymous($tokens, $i);
            }
        } elseif ($token === '{' && !$open) {
            // Named declarations and control blocks can span pieces. An anonymous
            // body belongs to the expression that started before its opening brace.
            if ($body) $open[] = '{';
            $body = false;
        } elseif ($token === '{' || $token === '(' || $token === '[') {
            $open[] = $token;
        } elseif ($token === '}' || $token === ')' || $token === ']') {
            if (array_pop($open) === '$') $nested--;
        } elseif ($nested === 0) {
            if ($token === ';' && !$open) {
                $cut = $i + 1;
                $body = false;
            }
            if ($token === ',') $item = $i + 1;
        }
    }
    // shortcut: a statement of this many tokens is read in parts, so the memory stays bounded.
    return $cut === 0 && count($tokens) > 65536 ? $item : $cut;
}

/** Tell an opening bracket (1) from a closing one (-1) and other code (0). */
function csm_bracket($token) {
    if (is_array($token)) {
        return $token[0] === T_CURLY_OPEN || $token[0] === T_DOLLAR_OPEN_CURLY_BRACES ||
            (defined('T_ATTRIBUTE') && $token[0] === constant('T_ATTRIBUTE')) ? 1 : 0;
    }
    if ($token === '(' || $token === '[' || $token === '{') return 1;
    return $token === ')' || $token === ']' || $token === '}' ? -1 : 0;
}

/**
 * Return the code of the first $count tokens with the plain items of each
 * unfinished array left out. %5, which is no valid code, stands for five items
 * made of numbers, fixed text and constants. Returns null if too much remains.
 */
function csm_compact($tokens, $count) {
    static $plain = null, $names = null;
    if ($plain === null) {
        $plain = array_flip(array(T_LNUMBER, T_DNUMBER, T_STRING, T_ARRAY, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT));
        $names = csm_sinks() + array('php://input' => 1);
    }
    $open = array();
    for ($i = 0; $i < $count; $i++) {
        $side = csm_bracket($tokens[$i]);
        if ($side > 0) $open[] = $i;
        elseif ($side < 0) array_pop($open);
    }
    $open = array_flip($open);
    $out = $lists = array();
    // $size parts are kept so far. The last one that has a meaning ends at $used.
    $size = $used = $previous = 0;
    for ($i = 0; $i < $count; $i++) {
        $token = $tokens[$i];
        $id = is_array($token) ? $token[0] : 0;
        $text = is_array($token) ? $token[1] : $token;
        $n = count($lists) - 1;
        if ($token === ',' && isset($lists[$n])) {
            list($start, $mark, $items, $keyed) = $lists[$n];
            if ($keyed || $used > $start) {
                $out[$size++] = ',';
                $used = $size;
            } else {
                if ($mark !== $start - 1) {
                    $mark = $start++;
                    $items = 0;
                }
                $items++;
                $out[$mark] = '%' . $items . ',';
                $size = $start;
            }
            $lists[$n] = array($size, $mark, $items, false);
            $previous = 0;
            continue;
        }
        $side = csm_bracket($token);
        $counts = false;
        if ($side > 0) {
            $array = $text === '[' || ($text === '(' && $previous === T_ARRAY);
            $counts = !$array;
            $lists[] = $array && isset($open[$i]) ? array($size + 1, -1, 0, false) : null;
        } elseif ($side < 0) {
            array_pop($lists);
        } elseif ($id === T_DOUBLE_ARROW) {
            // A later write to the same key replaces an earlier one.
            if (isset($lists[$n])) $lists[$n][3] = true;
        } elseif ($id === T_CONSTANT_ENCAPSED_STRING) {
            $counts = strpos($text, '\\') !== false || isset($names[strtolower(trim($text, "bB'\""))]);
        } else {
            $counts = !isset($plain[$id]) && $text !== ',' && $text !== '-' && $text !== '+' && $text !== '.';
        }
        $comment = $id === T_COMMENT || $id === T_DOC_COMMENT;
        $out[$size++] = $comment || $id === T_INLINE_HTML ? ' ' : $text;
        if ($counts) $used = $size;
        // shortcut: with this much to keep the list is cut at an item, so the memory stays bounded.
        if ($used > 16384) return null;
        if (!$comment && $id !== T_WHITESPACE) $previous = $id;
    }
    $short = implode('', array_slice($out, 0, $size));
    return strlen($short) > 65536 ? null : $short;
}

/** A class without a name may go straight to its base class or body. */
function csm_anonymous($tokens, $i) {
    $class = $tokens[$i][0] === T_CLASS;
    while (isset($tokens[++$i])) {
        $token = $tokens[$i];
        if (is_array($token)) {
            if ($token[1] === '&' || in_array($token[0], array(T_WHITESPACE, T_COMMENT, T_DOC_COMMENT), true)) continue;
            return $class && ($token[0] === T_EXTENDS || $token[0] === T_IMPLEMENTS);
        }
        if ($token !== '&') return $token === '(' || ($class && $token === '{');
    }
    return false;
}

/**
 * Add what the first $count tokens show to $facts. Returns false once the
 * code ends at __halt_compiler, which only data follows.
 */
function csm_inspect_tokens(&$tokens, $count, &$facts) {
    $sinks = csm_sinks();
    $decoders = array('gzinflate' => 1, 'gzuncompress' => 1, 'gzdecode' => 1, 'str_rot13' => 1,
        'base64_decode' => 1, 'openssl_decrypt' => 1);
    // Ordinary libraries use these near an eval, so they count only inside its argument.
    $unpackers = array('hex2bin' => 1, 'pack' => 1, 'urldecode' => 1, 'rawurldecode' => 1,
        'convert_uudecode' => 1, 'bzdecompress' => 1, 'strrev' => 1, 'html_entity_decode' => 1);
    $callers = csm_callers();
    $qualified = defined('T_NAME_FULLY_QUALIFIED') ? constant('T_NAME_FULLY_QUALIFIED') : -1;
    $relative = defined('T_NAME_RELATIVE') ? constant('T_NAME_RELATIVE') : -1;
    // PHP 5.2 has no namespace tokens.
    $namespace = defined('T_NAMESPACE') ? constant('T_NAMESPACE') : -1;
    $separator = defined('T_NS_SEPARATOR') ? constant('T_NS_SEPARATOR') : -1;
    $nameToken = defined('T_NAME_QUALIFIED') ? constant('T_NAME_QUALIFIED') : -1;
    $pass = csm_pass();

    // The server sets these, not the visitor.
    $fixed = array('DOCUMENT_ROOT' => 1, 'SCRIPT_FILENAME' => 1, 'REQUEST_TIME' => 1, 'REQUEST_TIME_FLOAT' => 1);
    $evalEnd = 0;
    $named = $facts['namespace'];
    $more = true;
    $code = array();
    $key = -1;
    for ($i = 0; $i < $count; $i++) {
        // Release each tokenizer record as we replace it. PHP 5 arrays are large.
        $token = $tokens[$i];
        unset($tokens[$i]);
        if (!is_array($token)) {
            if (($token === ']' || $token === '}') && $key >= 2) {
                // A fixed key may be written in parts. Only the complete name
                // can identify server metadata or a particular global array.
                $base = $key - 2;
                $value = $code[$key][2];
                $n = count($code);
                for ($j = $key + 1; $j + 1 < $n && $code[$j][1] === '.' &&
                    $code[$j + 1][0] === T_CONSTANT_ENCAPSED_STRING; $j += 2) $value .= $code[$j + 1][2];
                $key = -1;
                if ($code[$base][1] === '$_SERVER') {
                    if ($j === $n && isset($fixed[$value])) $code[$base][1] = '$_SERVER_FIXED';
                } elseif (csm_is_request('$' . $value)) {
                    if ($j === $n) {
                        $code[$base] = array(T_VARIABLE, '$' . $value);
                        while (--$n > $base) array_pop($code);
                        continue;
                    }
                    // A variable tail can be empty.
                    if ($code[$j][1] === '.') $facts['request'] = true;
                }
            }
            // namespace { ... } returns to the global namespace.
            if ($token === '{' && $code && $code[count($code) - 1][0] === $namespace) $named = false;
            $code[] = array(0, $token);
            continue;
        }
        $id = $token[0];
        if ($id === T_WHITESPACE || $id === T_COMMENT || $id === T_DOC_COMMENT) continue;
        if ($id === T_HALT_COMPILER) {
            $more = false;
            break;
        }
        $text = $token[1];
        if ($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE || $id === T_INLINE_HTML) {
            // A binary prefix is outside the quotes. A B inside is part of the name.
            $value = '';
            $literal = '';
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $quote = ($text[0] === 'b' || $text[0] === 'B') ? 1 : 0;
                $value = $token[1] = csm_unescape((string) substr($text, $quote + 1, -1), $text[$quote]);
                if (strcasecmp($value, 'php://input') === 0) $facts['request'] = true;
                // Keep empty strings distinct from other literals in joined names.
                if ($value === '') $literal = '""';
            }
            // Only function names ignore case and a leading namespace separator.
            $name = strtolower(ltrim($value, '\\'));
            $text = isset($sinks[$name]) ? "'" . $name : $literal;
            $n = count($code);
            if ($id === T_CONSTANT_ENCAPSED_STRING && $n >= 2 && in_array($code[$n - 1][1], array('[', '{'), true) &&
                ($n === 2 || !in_array($code[$n - 3][1], array('::', '->', '?->'), true))) {
                $var = $code[$n - 2][1];
                if ($var === '$_SERVER' || $var === '$GLOBALS' || ($var === '$' && $code[$n - 1][1] === '{')) $key = $n;
            }
        }
        if ($id === T_STRING_VARNAME && csm_is_request('$' . $text)) $facts['request'] = true;
        // Before PHP 8 a leading backslash is a separate token. Keep the
        // wrapper together so nested calls have the same boundaries.
        $n = count($code);
        if ($n && $code[$n - 1][0] === $namespace && $id !== $separator) $named = true;
        if ($id === T_STRING && $n && $code[$n - 1][0] === $separator && isset($pass[strtolower($text)]) &&
            ($n === 1 || ($code[$n - 2][0] !== T_STRING && ($code[$n - 2][0] !== $namespace || !$named)))) {
            array_pop($code);
            if ($n > 1 && $code[$n - 2][0] === $namespace) array_pop($code);
            $text = '\\' . $text;
        } elseif ($id === $relative && !$named && isset($pass[strtolower(substr($text, 10))])) {
            // Outside a namespace, namespace\name is the global function.
            $id = $qualified;
            $text = substr($text, 9);
        }
        $code[] = $id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE ?
            array($id, $text, $token[1]) : array($id, $text);
    }
    $tokens = array();
    // Pad lookahead even for an incomplete final statement.
    $last = count($code);
    for ($i = 0; $i < 6; $i++) $code[] = array(0, "", "");

    $scopes = $calls = $groups = array();
    $importing = false;
    $arrow = defined('T_FN') ? constant('T_FN') : -1;
    $trait = defined('T_TRAIT') ? constant('T_TRAIT') : -1;
    $enum = defined('T_ENUM') ? constant('T_ENUM') : -1;
    for ($i = 0; $i < $last; $i++) {
        $id = $code[$i][0];
        $text = $code[$i][1];
        $next = $code[$i + 1][1];
        if ($text === '(' || $text === '[' || $text === '#[') $groups[] = $i;
        if (($text === ')' || $text === ']') && $groups) $code[array_pop($groups)][2] = $i;
        // A method and an unrelated function can have the same name.
        if (($id === T_CLASS && (!$i || $code[$i - 1][1] !== '::')) || $id === $trait || $id === $enum) {
            $facts['class_open'] = true;
        }
        // Closures have their own locals. Only explicit captures and globals
        // can refer to an outer variable with the same name.
        if ($id === T_FUNCTION && (!$i || $code[$i - 1][0] !== T_USE)) {
            if (isset($facts['classes'][count($facts['scopes'])])) $code[$i][2] = true;
            $facts['opening'] = ++$facts['functions'];
        } elseif ($id === T_USE && $next === '(' && $facts['opening']) {
            for ($j = $i + 2; $j < $last && $code[$j][1] !== ')'; $j++) {
                if ($code[$j][1] === ',' || $code[$j][1] === '&') continue;
                if ($code[$j][0] !== T_VARIABLE) break;
                // The enclosing expression may itself be an arrow. Resolve
                // its binding when we reach this capture in the expression.
                $scopes[$j] = $facts['scope'];
                $code[$j][2] = $facts['opening'];
            }
        } elseif ($text === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
            $facts['scopes'][] = $facts['scope'];
            if ($facts['class_open']) {
                $facts['classes'][count($facts['scopes'])] = true;
                $facts['class_open'] = false;
            }
            if ($facts['opening']) $facts['scope'] = $facts['opening'];
            $facts['opening'] = 0;
        } elseif ($text === '}') {
            unset($facts['classes'][count($facts['scopes'])]);
            $facts['scope'] = (int) array_pop($facts['scopes']);
        } elseif ($text === ';') {
            $facts['opening'] = 0;
            $importing = false;
        }
        if ($id === $arrow) $scopes[$i] = $facts['scope'];
        if (($id === T_VARIABLE || $id === T_STRING_VARNAME) && !isset($scopes[$i])) {
            // A default value is assigned to the parameter, not to an outer variable.
            $scopes[$i] = $facts['opening'] ? $facts['opening'] : $facts['scope'];
        }
        if ($id === T_GLOBAL) {
            for ($j = $i + 1; $code[$j][0] === T_VARIABLE; $j += 2) {
                $facts['globals'][$facts['scope'] . $code[$j][1]] = true;
                if ($code[$j + 1][1] !== ',') break;
            }
        }
        if ($id === $namespace && $next !== '\\') {
            $ns = 0;
            for ($j = $i + 1; $j < $last; $j++) {
                if ($code[$j][0] === $separator) continue;
                if ($code[$j][0] !== T_STRING && $code[$j][0] !== $nameToken) break;
                $ns = csm_namespace($facts, $ns, $code[$j][1]);
            }
            $facts['namespace'] = $ns;
            $facts['alias'] = array();
        }
        if ($facts['namespace'] && ($id === T_FUNCTION || $next === '(')) $code[$i][3] = $facts['namespace'];
        if ($id === T_VARIABLE) {
            if (csm_is_request($text) && (!$i || $code[$i - 1][1] !== '::')) $facts['request'] = true;
        } elseif ($text === "\x60") {
            $facts['exec'] = true;
        } elseif ($id === T_EVAL) {
            if ($next === '(' && csm_global_call($code, $i, $facts['namespace'])) {
                $facts['eval'] = true;
                if ($i >= $evalEnd) $evalEnd = csm_argument_end($code, $i + 2);
            }
        } elseif ($next === '(' && ($id === T_STRING || $id === $qualified || $id === $relative)) {
            $name = strtolower(ltrim($text, '\\'));
            if (isset($pass[$name]) && csm_global_call($code, $i, true)) $calls[$i] = 'text';
            if ($id === $relative) {
                if ($facts['namespace']) continue;
                $name = substr($name, 10);
            }
            if (isset($facts['alias'][$name])) $name = 'system';
            if (!csm_global_call($code, $i, $facts['namespace'])) continue;
            $decoder = isset($decoders[$name]) || ($i < $evalEnd && isset($unpackers[$name]));
            // A reference can be copied without ever being invoked. Keep the
            // callable's role until the expression parser sees an actual call.
            if (($decoder || isset($sinks[$name])) && $code[$i + 2][1] === '...' && $code[$i + 3][1] === ')') {
                $ref = array('v' => array($decoder ? '#D' : '#S' => 1));
                if ($decoder && isset($pass[$name])) $ref['c'] = array('text' => 1);
                $calls[$i] = $ref;
                continue;
            }
            if ($decoder) $facts['decode'] = true;
            if (!isset($sinks[$name]) && !isset($callers[$name])) continue;
            if (isset($sinks[$name])) {
                $facts['exec'] = true;
                continue;
            }
            $calls[$i] = $name === 'assert' ? 'assert' : $callers[$name];
        } elseif ($id === T_USE && $code[$i + 1][0] === T_FUNCTION) {
            $importing = true;
        } elseif ($importing && $id === T_AS && isset($sinks[strtolower(ltrim($code[$i - 1][1], '\\'))])) {
            $facts['alias'][strtolower($next)] = true;
        }
    }
    csm_follow($code, $last, $scopes, $calls, $facts);
    return $more;
}

function csm_is_request($name) {
    return $name === '$_REQUEST' || $name === '$_GET' || $name === '$_POST' || $name === '$_COOKIE' || $name === '$_SERVER';
}

/**
 * Tell a call of the global function from a method, static method,
 * constructor, function declaration or namespaced function of that name.
 */
function csm_global_call($code, $i, $namespace) {
    if ($i === 0) return true;
    $previous = $code[$i - 1][0];
    if ($i >= 2 && $code[$i - 1][1] === '&' && $code[$i - 2][0] === T_FUNCTION) return false;
    if (defined('T_NS_SEPARATOR') && $previous === T_NS_SEPARATOR) {
        return $i === 1 || ($code[$i - 2][0] !== T_STRING && ($code[$i - 2][0] !== T_NAMESPACE || !$namespace));
    }
    return $previous !== T_OBJECT_OPERATOR && $previous !== T_DOUBLE_COLON && $previous !== T_FUNCTION && $previous !== T_NEW &&
        (!defined('T_NULLSAFE_OBJECT_OPERATOR') || $previous !== constant('T_NULLSAFE_OBJECT_OPERATOR'));
}

/** Functions that run a command. */
function csm_sinks() {
    return array('system' => 1, 'passthru' => 1, 'shell_exec' => 1, 'proc_open' => 1, 'popen' => 1, 'exec' => 1);
}

/** The argument at this position names, or on old PHP versions is, the code to run. */
function csm_callers() {
    return array('call_user_func' => 0, 'call_user_func_array' => 0, 'array_map' => 0, 'assert' => 0,
        'register_shutdown_function' => 0, 'forward_static_call' => 0, 'forward_static_call_array' => 0, 'ob_start' => 0,
        'array_filter' => 1, 'array_walk' => 1, 'array_walk_recursive' => 1, 'array_reduce' => 1,
        'usort' => 1, 'uasort' => 1, 'uksort' => 1, 'preg_replace_callback' => 1, 'iterator_apply' => 1);
}

/** Return what a known function does with its first argument: return it as text, or call it. */
function csm_roles($key) {
    static $known = null;
    if ($known === null) {
        $known = array_merge(csm_callers(), array('assert' => 'assert'));
        foreach (csm_pass() as $name => $_) $known[$name] = 'text';
    }
    $name = strtolower(ltrim((string) substr($key, 1), '\\'));
    return isset($known[$name]) ? array($known[$name] => 1) : array();
}

/** Share a long namespace prefix across all the calls in it. */
function csm_namespace(&$facts, $ns, $name) {
    foreach (explode('\\', strtolower($name)) as $part) {
        if ($part === '') continue;
        $key = $ns . '\\' . $part;
        if (!isset($facts['namespaces'][$key])) $facts['namespaces'][$key] = count($facts['namespaces']) + 1;
        $ns = $facts['namespaces'][$key];
    }
    return $ns;
}

/** Keep qualified functions distinct. Methods share a name across classes. */
function csm_own($s, $name, $ns = 0) {
    $name = strtolower($name);
    $method = strrpos($name, '::');
    if ($method !== false) return '(' . substr($name, $method);
    if (isset($name[0]) && $name[0] === '\\') $ns = 0;
    elseif (strncmp($name, 'namespace\\', 10) === 0) $name = substr($name, 10);
    $last = strrpos($name, '\\');
    if ($last !== false) {
        $ns = csm_namespace($s->facts, $ns, substr($name, 0, $last));
        $name = substr($name, $last + 1);
    }
    return '(' . ($ns ? $ns . '\\' : '') . $name;
}

/** Functions that return the text they are given. */
function csm_pass() {
    return array_flip(array('trim', 'ltrim', 'rtrim', 'stripslashes', 'strtolower', 'strtoupper', 'strval', 'urldecode', 'rawurldecode',
        'base64_decode', 'str_rot13', 'strrev', 'hex2bin', 'htmlspecialchars', 'html_entity_decode'));
}

/** Return the end of the argument at $j. */
function csm_argument_end($code, $j) {
    for ($depth = 0; isset($code[$j + 3]); $j++) {
        $text = $code[$j][1];
        if ($text === '(' || $text === '[' || $text === '{') $depth++;
        if (($text === ')' || $text === ']' || $text === '}') && --$depth < 0) break;
        if ($text === ',' && !$depth) break;
    }
    return $j;
}

/**
 * Follow the values in one piece of code: which variables receive a name from
 * the request or the name of a command function, and what is called.
 *
 * The code is read forward, one expression at a time. A node is what an
 * expression can return:
 *   v  its possible values: #A a request array, #R a request value, #S the name
 *      of a command function, #D a decoder reference, #L other text,
 *      #E empty text, #I a string built
 *      from variables, #P a request value after fixed text, #N made from bits,
 *      #U anything else, or a variable (its key as in t, with ! after fixed text
 *      and ? when joined to other text). A key 0@ and a number is a value passed
 *      to a callable, which counts if that callable returns or calls it
 *   t  the variable or element an assignment to it changes: the scope and the
 *      name, then each key after a NUL byte: [name, ->name, + for a new item,
 *      or * for a key only known at run time
 *   i  the items of an array, or the targets of a list, by key
 *   x  limits on each unknown key in a literal: position, numeric range, later writes
 *   y  what the keys of an array can be
 *   o  keys in insertion order, false for a key missing from some choices
 *   f  the prefix whose order is known before a dynamic key or spread
 *   g  smallest nonzero change in the length of an optional tail
 *   r  the unpacked order when choices have different numeric keys
 *   k  a literal, as an array key
 *   c  roles of callables, with ( before the name of the script's own function,
 *      and literal parts of the names of pipe targets
 *   j  every variable in v is already marked as joined
 */
function csm_follow($code, $last, $scopes, $calls, &$facts) {
    $s = new stdClass();
    $s->code = $code;
    $s->last = $last;
    $s->scopes = $scopes;
    $s->calls = $calls;
    $s->pipe = false;
    $s->spreads = 0;
    $s->facts = &$facts;
    $s->i = 0;
    $s->arrow = null;
    $s->bindings = array();
    csm_statements($s, false);
}

/** Read statements up to the end, or up to the brace that closes a function body. */
function csm_statements($s, $body) {
    $heads = array(T_IF, T_ELSEIF, T_WHILE, T_SWITCH, T_FOR, T_DECLARE, T_CATCH);
    for ($depth = 0; $s->i < $s->last;) {
        $at = $s->i;
        list($id, $text) = $s->code[$at];
        if ($text === '{') $depth++;
        if ($text === '}' && --$depth < 0 && $body) return;
        if ($text === '#[') {
            csm_items($s, ']');
            continue;
        }
        if ($id === T_FUNCTION) {
            if (csm_header($s) !== null) $depth++;
        } elseif ($id === T_FOREACH && $s->code[$at + 1][1] === '(') {
            $s->i += 2;
            $from = csm_expression($s, 0);
            if ($s->code[$s->i][0] !== T_AS) continue;
            $s->i++;
            $to = csm_expression($s, 0);
            if ($s->code[$s->i][1] === '=>') {
                $s->i++;
                csm_assign($s, $to, array('v' => csm_keys($from)));
                $to = csm_expression($s, 0);
            }
            csm_assign($s, $to, csm_pick($from, '*'));
            if ($s->code[$s->i][1] === ')') $s->i++;
        } elseif (in_array($id, $heads, true) && $s->code[$at + 1][1] === '(') {
            // What follows the condition is a statement of its own, not a call.
            $s->i++;
            csm_arguments($s);
        } else {
            csm_expression($s, 0);
        }
        if ($s->i === $at) $s->i++;
    }
}

/** Read an expression whose operators bind at least as tightly as $min. */
function csm_expression($s, $min) {
    static $levels = array('or' => 8, 'xor' => 9, 'and' => 10, '?' => 20, '??' => 25, '||' => 30, '&&' => 35,
        '|' => 40, '^' => 40, '&' => 40, '==' => 45, '!=' => 45, '===' => 45, '!==' => 45, '<>' => 45, '<=>' => 45,
        '<' => 50, '<=' => 50, '>' => 50, '>=' => 50, '|>' => 55, '<<' => 65, '>>' => 65, '+' => 70, '-' => 70,
        '*' => 80, '/' => 80, '%' => 80, 'instanceof' => 90, '**' => 95);
    // Before PHP 8, concatenation tied with addition and bound more tightly than shifts.
    if (!isset($levels['.'])) $levels['.'] = version_compare(PHP_VERSION, '8.0', '<') ? $levels['+'] : 60;
    $at = $s->i;
    $node = csm_operand($s);
    if ($s->i === $at) return $node;
    while ($s->i < $s->last) {
        $operator = strtolower($s->code[$s->i][1]);
        if (!isset($levels[$operator]) || $levels[$operator] < $min) break;
        $s->i++;
        if ($operator === '?') {
            // Only a shorthand conditional can return its condition.
            if ($s->code[$s->i][1] !== ':') $node = csm_expression($s, 0);
            if ($s->code[$s->i][1] === ':') $s->i++;
            csm_either($node, csm_expression($s, 21));
        } elseif ($operator === '??') {
            // All defaults contribute possible values, so a chain can fold from the left.
            csm_either($node, csm_expression($s, 26));
        } elseif ($operator === '.') {
            csm_join($node, csm_expression($s, $levels['.'] + 1));
        } elseif ($operator === '|>') {
            // Only the complete right operand names the callable. A lookup can
            // return a fixed callback even when its input comes from the request.
            $outer = $s->pipe;
            $s->pipe = true;
            $right = csm_expression($s, $levels[$operator] + 1);
            $s->pipe = $outer;
            csm_call($s, $right);
            $node = csm_send($s, $right, $node);
        } elseif ($levels[$operator] === 40 || $operator === '+') {
            // Texts combine bit by bit, and arrays add up.
            csm_bits($node, $operator, csm_expression($s, $levels[$operator] + 1));
        } else {
            // A test or a number is neither of its sides.
            csm_expression($s, $levels[$operator] + 1);
            $node = array('v' => array('#U' => 1));
        }
    }
    return $node;
}

/** Read one operand with its prefixes, keys, members, calls and assignment. */
function csm_operand($s) {
    static $rest = array('print' => 1, 'throw' => 1, 'include' => 1, 'include_once' => 1, 'require' => 1, 'require_once' => 1);
    static $unknown = array('v' => array('#U' => 1));
    $none = $unknown;
    $lost = $string = $bits = false;
    $start = $s->i;
    for (;; $s->i++) {
        list($id, $text) = $s->code[$s->i];
        $next = $s->code[$s->i + 1][0];
        if ($text === '#[') {
            csm_items($s, ']');
            $s->i--;
            continue;
        }
        if ($text === '@' || $text === '&' || $id === T_ARRAY_CAST || $id === T_OBJECT_CAST) continue;
        if ($id === T_STATIC && ($next === T_FUNCTION || (defined('T_FN') && $next === constant('T_FN')))) continue;
        if ($id === T_STRING_CAST) $string = true;
        elseif ($text === '~') $bits = true;
        elseif (in_array($text, array('!', '-', '+'), true) || in_array($id, array(T_INC, T_DEC, T_INT_CAST,
            T_DOUBLE_CAST, T_BOOL_CAST, T_UNSET_CAST, T_CLONE), true)) $lost = true;
        else break;
    }
    $node = $none;
    if ($id === T_VARIABLE) {
        $s->i++;
        $node = csm_variable($s, $text);
    } elseif ($id === T_CONSTANT_ENCAPSED_STRING) {
        $s->i++;
        $value = $text === '""' ? '#E' : ($text === '' ? '#L' : '#S');
        $node = array('v' => array($value => 1), 'k' => csm_literal($s->code[$s->i - 1]));
    } elseif ($id === T_LNUMBER || $id === T_DNUMBER || $id === T_NUM_STRING) {
        $s->i++;
        $node['k'] = csm_literal($s->code[$s->i - 1]);
    } elseif ($text === '(' || (isset($s->calls[$s->i]) && $s->calls[$s->i] === 'text')) {
        $node = csm_group($s);
    } elseif ($text === '[') {
        $node = csm_items($s, ']');
    } elseif (($id === T_ARRAY || $id === T_LIST) && $s->code[$s->i + 1][1] === '(') {
        $s->i++;
        $node = csm_items($s, ')');
    } elseif ($text === '"' || $text === 'b"' || $text === 'B"' || $text === "\x60" || $id === T_START_HEREDOC) {
        $node = csm_string($s);
    } elseif ($text === '$') {
        while ($s->code[$s->i][1] === '$') $s->i++;
        $s->i++;
        if ($s->code[$s->i - 1][1] === '{') {
            csm_expression($s, 0);
            csm_close($s, '}');
        }
    } elseif ($id === T_FUNCTION) {
        if (csm_function($s)) $node['c'] = array('text' => 1);
    } elseif (defined('T_FN') && $id === constant('T_FN')) {
        $outer = $s->arrow;
        $arrow = new stdClass();
        $arrow->base = $s->scopes[$s->i];
        $arrow->scope = ++$s->facts['functions'];
        $arrow->locals = array();
        $arrow->parameters = true;
        $s->arrow = $arrow;
        $s->i++;
        if ($s->code[$s->i][1] === '&') $s->i++;
        $param = '';
        if ($s->code[$s->i][1] === '(') {
            $param = csm_parameter($s);
            csm_arguments($s);
        }
        $arrow->parameters = false;
        while ($s->i < $s->last && $s->code[$s->i][1] !== '=>') $s->i++;
        csm_end($s);
        if (csm_returns(csm_expression($s, 15), $param)) $node['c'] = array('text' => 1);
        foreach ($arrow->locals as $key => $previous) {
            if ($previous === null) unset($s->bindings[$key]);
            else $s->bindings[$key] = $previous;
        }
        $s->arrow = $outer;
    } elseif (defined('T_MATCH') && $id === constant('T_MATCH')) {
        $node = csm_match($s);
    } elseif ($id === T_NEW) {
        csm_new($s);
    } elseif (isset($rest[strtolower($text)]) || ($id !== T_STRING && strncasecmp($text, 'yield', 5) === 0)) {
        // These take everything on their right.
        $s->i++;
        csm_expression($s, 15);
    } elseif (in_array($id, array(T_ISSET, T_EMPTY, T_EXIT, T_EVAL), true)) {
        $s->i++;
        if ($s->code[$s->i][1] === '(') csm_arguments($s);
    } elseif ($id === T_STRING || $id === T_STATIC || (defined('T_NAMESPACE') && ($id === T_NS_SEPARATOR || $id === T_NAMESPACE)) ||
        ($id !== 0 && $text !== '' && ($text[0] === '\\' || strpos($text, '\\') || strncmp($text, '__', 2) === 0))) {
        $node = csm_name($s);
    } else {
        return $none;
    }
    $node = csm_postfix($s, $node, true);
    if ($s->pipe && isset($node['k']) && $node['k'] !== '*') {
        $name = (string) substr($node['k'], 1);
        $node['c'] = csm_pipe_text($name) + csm_roles($node['k']) + array(csm_own($s, $name) => 1);
    }
    $operator = $s->code[$s->i][1];
    // Only a variable can stand before an assignment, so it binds here
    // whatever operator came first.
    if ($operator === '=' || $operator === '??=') {
        $s->i++;
        $value = csm_expression($s, 15);
        csm_assign($s, $node, $value);
        if ($operator === '=') $node = $value;
        else csm_either($node, $value);
    } elseif (strlen($operator) > 1 && substr($operator, -1) === '=' &&
        !in_array($operator, array('==', '===', '!=', '!==', '<=', '>='), true)) {
        $s->i++;
        $value = csm_expression($s, 15);
        $target = $node;
        if ($operator === '.=') csm_join($node, $value);
        elseif (in_array($operator, array('+=', '|=', '&=', '^='), true)) csm_bits($node, $operator[0], $value);
        else $node = $none;
        csm_assign($s, $target, $node);
    }
    if ($lost) {
        if ($s->i === $start + 2 && ($id === T_LNUMBER || $id === T_NUM_STRING || $id === T_DNUMBER) &&
            isset($node['k']) && $node['k'] !== '*' &&
            in_array($s->code[$start][1], array('-', '+'), true)) {
            // The unsigned magnitude of the minimum key already wraps to the minimum.
            $number = (int) substr($node['k'], 1);
            if ($s->code[$start][1] === '-' && $number !== -PHP_INT_MAX - 1) $number = -$number;
            $none['k'] = '[' . $number;
        }
        return $none;
    }
    if ($bits) csm_bits($node, '~');
    if ($string && !($id === T_CONSTANT_ENCAPSED_STRING && $s->i === $start + 2)) return array('v' => $node['v']);
    return $node;
}

/** Peel redundant groups and text wrappers together. PHP 5 needs a large frame per call. */
function csm_group($s) {
    $wrap = false;
    $open = $s->i + (int) ($s->code[$s->i][1] !== '(');
    $end = isset($s->code[$open][2]) ? $s->code[$open][2] : $s->last;
    $close = $end;
    while (true) {
        $next = $open + 1;
        $inner = $next + (int) (isset($s->calls[$next]) && $s->calls[$next] === 'text');
        if ($s->code[$inner][1] !== '(') break;
        // A mask, operator or call after the inner group belongs to the outer expression.
        if (isset($s->code[$inner][2])) {
            if ($close === $s->last || $s->code[$inner][2] !== $close - 1) break;
            $close--;
        } elseif ($close !== $s->last) break;
        if ($s->i !== $open) $wrap = true;
        $s->i = $next;
        $open = $inner;
    }
    if ($s->i === $open) {
        $s->i++;
        $node = csm_expression($s, 0);
        csm_close($s, ')');
    } else {
        $node = csm_name($s);
    }
    $s->i += $end - $close;
    return $wrap ? array('v' => $node['v']) : $node;
}

/** Return the node of the variable $name, just before the current position. */
function csm_variable($s, $name) {
    if (csm_is_request($name)) return array('v' => array('#A' => 1));
    $at = $s->i - 1;
    $scope = $s->scopes[$at];
    $base = $scope . $name;
    $key = isset($s->bindings[$base]) ? $s->bindings[$base] : $base;
    if (isset($s->facts['captures'][$key])) $key = $s->facts['captures'][$key];
    // All methods share $this, and a global is the script's own variable.
    if ($name === '$this' || isset($s->facts['globals'][$key])) $key = '0' . $name;
    // Arrow functions capture by value. Give even a captured variable its
    // own destination so an assignment cannot change the enclosing function.
    $arrow = $s->arrow;
    if ($arrow !== null && $scope === $arrow->base && $name !== '$this' && !array_key_exists($base, $arrow->locals)) {
        $arrow->locals[$base] = isset($s->bindings[$base]) ? $s->bindings[$base] : null;
        $local = $arrow->scope . $name;
        $s->bindings[$base] = $local;
        if (!$arrow->parameters && $s->code[$s->i][1] !== '=') {
            csm_assign($s, array('t' => $local), array('v' => array($key => 1)));
        }
        $key = $local;
    }
    if (isset($s->code[$at][2])) {
        $inner = $s->code[$at][2] . $name;
        if ($s->code[$at - 1][1] === '&') $s->facts['captures'][$inner] = $key;
        else csm_assign($s, array('t' => $inner), array('v' => array($key => 1)));
    }
    return array('v' => array($key => 1), 't' => $key);
}

function csm_static_property($key) {
    $path = "0::\0" . $key;
    return array('v' => array($path => 1), 't' => $path);
}

/** Read the keys, members and calls after an operand. Without $calling, stop at the arguments. */
function csm_postfix($s, $node, $calling) {
    $member = false;
    $path = '';
    while ($s->i < $s->last) {
        list($id, $text) = $s->code[$s->i];
        $key = null;
        if ($text === '[') {
            $key = csm_key($s, ']');
        } elseif ($text === '{' && $id === 0 && (isset($node['t']) || isset($node['v']['#R']) || isset($node['v']['#A']) || $member ||
            $s->code[$s->i - 1][0] === T_CONSTANT_ENCAPSED_STRING || in_array($s->code[$s->i - 1][1], array(')', ']', '}', '"'), true))) {
            // Braces are the old spelling of an array key. In a string they open the next variable.
            $at = $s->i;
            $key = csm_key($s, '}');
            if ($key === null) {
                $s->i = $at;
                break;
            }
        } elseif (($text === '->' || $text === '?->') && $s->code[$s->i + 1][0] === T_STRING && $s->code[$s->i + 2][1] !== '(') {
            $member = true;
            $key = '->' . $s->code[$s->i + 1][1];
            $s->i += 2;
        }
        if ($key !== null) {
            // Only literals need a selection at every level. Hash a variable path once.
            if (isset($node['i']) || isset($node['k'])) $node = csm_pick($node, $key);
            else $path .= "\0" . $key;
            continue;
        }
        if ($path !== '') {
            $node = csm_pick($node, substr($path, 1));
            $path = '';
        }
        if ($text === '->' || $text === '?->' || $text === '::') {
            $member = true;
            $s->i++;
            list($id, $name) = $s->code[$s->i++];
            $request = false;
            if ($id === T_VARIABLE) {
                $node = $text === '::' ? csm_static_property('[' . substr($name, 1)) : csm_pick($node, '*');
                if (version_compare(PHP_VERSION, '7.0', '<') && ($text === '->' || csm_is_request($name))) {
                    // PHP 5 reads $o->$name[0] as $o->{$name[0]}. After :: this
                    // applies to method calls, but a property keeps its offsets.
                    $offsets = '';
                    while ($s->code[$s->i][1] === '[' || ($s->code[$s->i][0] === 0 && $s->code[$s->i][1] === '{')) {
                        $at = $s->i;
                        $offset = csm_key($s, $s->code[$at][1] === '[' ? ']' : '}');
                        if ($offset === null) {
                            $s->i = $at;
                            break;
                        }
                        $offsets .= "\0" . $offset;
                    }
                    $request = $offsets !== '' && csm_is_request($name);
                    if ($text === '::' && $offsets !== '') $node = csm_pick($node, substr($offsets, 1));
                }
            } elseif ($name === '{' || $name === '$') {
                $key = '*';
                if ($name === '{') $s->i--;
                if ($s->code[$s->i][1] === '{') {
                    $key = (string) csm_key($s, '}');
                    if ($key === '') {
                        csm_close($s, '}');
                        $key = '*';
                    } elseif ($text !== '::' && $key[0] === '[') $key = '->' . substr($key, 1);
                } else {
                    $s->i++;
                }
                $node = $text === '::' && $name === '$' ? csm_static_property($key) : csm_pick($node, $key);
            } else {
                $node = $text === '::' ? array('v' => array('#U' => 1)) : csm_pick($node, '->' . $name);
            }
            // A method is not the property of that name.
            if ($calling && $s->code[$s->i][1] === '(') {
                if ($request) $s->facts['call'] = true;
                $node = csm_own_call($s, $id === T_STRING ? '::' . $name : '');
            }
        } elseif ($text === '(' && $calling) {
            // A first-class callable keeps the value for a later invocation.
            if ($s->code[$s->i + 1][1] === '...' && $s->code[$s->i + 2][1] === ')') {
                $s->i += 3;
                unset($node['t']);
                continue;
            }
            $value = csm_first(csm_arguments($s));
            csm_call($s, $node);
            $node = csm_send($s, $node, $value);
        } elseif ($id === T_INC || $id === T_DEC) {
            $s->i++;
            $node = array('v' => array('#U' => 1));
        } else {
            break;
        }
    }
    return $path === '' ? $node : csm_pick($node, substr($path, 1));
}

/** Read a constant, class or function name, and the call when arguments follow. */
function csm_name($s) {
    $start = $s->i;
    while (defined('T_NAMESPACE') && ($s->code[$s->i][0] === T_NS_SEPARATOR || $s->code[$s->i][0] === T_NAMESPACE)) $s->i++;
    $at = $s->i++;
    while (defined('T_NS_SEPARATOR') && $s->code[$s->i][0] === T_NS_SEPARATOR) {
        $at = $s->i + 1;
        $s->i += 2;
    }
    $node = array('v' => array('#U' => 1));
    if ($s->code[$s->i][1] !== '(') {
        if ($s->code[$at][0] === T_STRING) $node['k'] = csm_literal($s->code[$at]);
        return $node;
    }
    if (!isset($s->calls[$at])) {
        $name = '';
        for ($i = $start; $i <= $at; $i++) $name .= $s->code[$i][1];
        return csm_own_call($s, $name, isset($s->code[$at][3]) ? $s->code[$at][3] : 0);
    }
    if ($s->code[$s->i + 1][1] === '...' && $s->code[$s->i + 2][1] === ')') {
        $s->i += 3;
        if (is_array($s->calls[$at])) return $s->calls[$at];
        $node['c'] = array($s->calls[$at] => 1);
        return $node;
    }
    $arguments = csm_arguments($s);
    $call = $s->calls[$at];
    $wanted = $call === 'text' ? array('string', 'value') : array($call === 'assert' ? 'assertion' : 'callback');
    $values = array();
    foreach ($arguments as $argument) {
        list($label, $item, $n) = $argument;
        // A label decides before the position.
        if ($label === '...') {
            if ($n > (int) $call) continue;
        } elseif ($label !== '' ? !in_array($label, $wanted, true) : $n !== (int) $call) {
            continue;
        }
        if ($call === 'text') $values += $item['v'];
        elseif ($call !== 'assert') csm_call($s, $item);
        elseif (csm_assert_text($item['v'])) $s->facts['eval'] = true;
    }
    return $values ? array('v' => $values) : $node;
}

/** Read the arguments of a function or method the rules do not know, or a reference to it. */
function csm_own_call($s, $name, $ns = 0) {
    $node = array('v' => array('#U' => 1));
    $reference = $s->code[$s->i + 1][1] === '...' && $s->code[$s->i + 2][1] === ')';
    if (!$reference) {
        $value = csm_first(csm_arguments($s));
        // Most calls pass a variable. Store names only for direct request values.
        if (!isset($value['v']['#R']) && !isset($value['v']['#A'])) return $node;
    }
    $own = array();
    if ($name !== '') {
        $role = csm_own($s, $name, $ns);
        // Only a bare function call can fall back to the global function.
        if ($ns && strpos($name, '\\') === false) {
            $s->facts['fallback']['(?' . $role] = array($role, '(' . strtolower($name));
            $role = '(?' . $role;
        }
        $own[$role] = 1;
    }
    if ($reference) {
        $s->i += 3;
        if ($own) $node['c'] = $own;
        return $node;
    }
    return csm_send($s, $node + array('c' => $own), $value);
}

/** Return the first argument, unless a label or an unpacked array decides which one it is. */
function csm_first($arguments) {
    if ($arguments && $arguments[0][0] === '' && $arguments[0][2] === 0) return $arguments[0][1];
    return array('v' => array('#U' => 1));
}

/** Pass $value to a callable. Return what comes back if the callable returns its argument. */
function csm_send($s, $target, $value) {
    static $fixed = array('#L' => 1, '#E' => 1, '#U' => 1, '#S' => 1, '#D' => 1, '#I' => 1, '#N' => 1);
    $none = array('v' => array('#U' => 1));
    $roles = isset($target['c']) ? $target['c'] : array();
    if (isset($target['k'])) $roles += csm_roles($target['k']) + array(csm_own($s, (string) substr($target['k'], 1)) => 1);
    if (isset($roles[0])) csm_call($s, $value);
    if (isset($roles['text'])) return array('v' => $value['v']);
    if (empty($value['i']) && !array_diff_key($value['v'], $fixed)) return $none;
    // The second item of a callable array names the method.
    if (isset($target['i']['[1']['c'])) {
        foreach ($target['i']['[1']['c'] as $role => $_) {
            if (is_string($role) && $role[0] === '(') $roles['(::' . substr($role, 1)] = 1;
        }
    }
    $targets = array();
    foreach ($roles as $role => $_) {
        if (is_string($role) && $role[0] === '(') $targets[$role] = true;
    }
    foreach ($target['v'] as $path => $_) {
        if ($path[0] !== '#' && $path[0] !== '!') $targets[ltrim($path, '?')] = true;
    }
    if (!$targets) return $none;
    // A later line can define the function or fill the variable, so decide at the end.
    $key = '0@' . count($s->facts['sent']);
    $s->facts['sent'][$key] = $targets;
    csm_assign($s, array('t' => $key), $value);
    return array('v' => array($key => 1));
}

/** A flag test on its own supplies no code to assert. */
function csm_assert_text($values) {
    if (isset($values['#N'])) return false;
    foreach ($values as $value => $_) {
        // The result of a call is unknown.
        if (strpos($value, "\0->") === false && $value !== '#E' && $value !== '#U' &&
            strncmp(ltrim($value, '!?'), '0@', 2) !== 0) return true;
    }
    return false;
}

/** Read arguments, parameters or a condition. Keep each label, value and earliest position. */
function csm_arguments($s) {
    $found = array();
    $label = '';
    $position = '';
    $n = 0;
    for ($s->i++; $s->i < $s->last && $s->code[$s->i][1] !== ')';) {
        $at = $s->i;
        if ($s->code[$at + 1][1] === ':') {
            $label = $s->code[$at][1];
            $s->i += 2;
        }
        $spread = $s->code[$s->i][1] === '...';
        if ($spread) {
            $s->i++;
            $s->spreads++;
        }
        $node = csm_expression($s, 0);
        if ($spread) $s->spreads--;
        $text = $s->code[$s->i][1];
        // A type before a parameter is no argument.
        if ($s->i > $at && ($text === ',' || $text === ')')) {
            $items = $spread ? csm_ordered($node) : null;
            if ($spread && ($items !== null || isset($node['f']))) {
                // Numeric keys fill positions in insertion order. Strings are argument labels.
                if ($items === null) $items = $node;
                $order = isset($items['f']) ? $items['f'] : $items['o'];
                $start = $n;
                $min = $n;
                foreach ($order as $key => $present) {
                    $numeric = csm_index($key);
                    if (isset($items['i'][$key])) $found[] = array($numeric ? $position : substr($key, 1), $items['i'][$key], $n);
                    if ($numeric) {
                        $n++;
                        if ($present) $min++;
                    }
                }
                if (isset($items['f'])) {
                    // A spread can append numbers, but only an explicit key can
                    // replace a numeric argument in the prefix.
                    foreach ($items['i'] as $key => $item) {
                        if (isset($order[$key])) continue;
                        if ($key[0] === '[' && !csm_index($key)) {
                            $found[] = array(substr($key, 1), $item, $min);
                        } else {
                            $replace = $key[0] === '*' && $items['x'][$key][1] === null;
                            $found[] = array('...', $item, $replace ? $start : $min);
                        }
                    }
                    $position = '...';
                } elseif ($n !== $min && (!isset($items['g']) || $items['g'] === 1)) {
                    // The only callback slots are zero and one. A group that
                    // adds at least two cannot shift a later value by just one.
                    $position = '...';
                }
                $n = $min;
            } elseif ($spread) {
                // This array may be empty, or shift later positional arguments to the right.
                $position = '...';
                $found[] = array($position, csm_pick($node, '*'), $n);
            } else {
                $found[] = array($label, $node, $n++);
            }
            $label = '';
        }
        if ($s->i === $at || $text === ',') $s->i++;
    }
    csm_end($s);
    return $found;
}

function csm_keys($node) {
    $keys = isset($node['y']) ? $node['y'] : array();
    if (isset($node['v']['#A']) || isset($node['v']['#R'])) $keys['#R'] = 1;
    return $keys;
}

/** Only canonical decimal strings become integer keys. */
function csm_index($key) {
    $number = substr($key, 1);
    return $key[0] === '[' && (string) (int) $number === $number;
}

function csm_next_index($n, $key) {
    $next = (int) substr($key, 1) + 1;
    // PHP 8.0 started counting from a negative first index in a literal.
    if ($n === null && $next < 0 && version_compare(PHP_VERSION, '8.0', '>=')) return $next;
    return max($n === null ? 0 : $n, $next);
}

/** A union can add items after an optional key, so their positions can vary. */
function csm_ordered($node) {
    if (isset($node['r'])) return $node['r'];
    if (!isset($node['o']) || (isset($node['v']['#N']) && in_array(false, $node['o'], true))) return null;
    return $node;
}

/** An optional group can add two or more elements together, never just one. */
function csm_range($node, $at, $min, $max) {
    $limit = array($at, (int) $min, $max);
    if (isset($node['g']) && $node['g'] > 1) $limit['gap'] = $node['g'];
    return $limit;
}

/** A following offset, call or operator belongs to the expression reader. */
function csm_nested_list($s, $close) {
    $open = $s->i;
    list($id, $text) = $s->code[$open];
    if ($id === T_ARRAY || $id === T_LIST) {
        if ($s->code[++$open][1] !== '(') return null;
    } elseif ($text !== '[') return null;
    if (!isset($s->code[$open][2])) return null;
    $after = $s->code[$s->code[$open][2] + 1][1];
    if ($after !== ',' && $after !== $close) return null;
    $s->i = $open + 1;
    return $text === '[' ? ']' : ')';
}

/** Read the items of an array or a list. */
function csm_items($s, $close) {
    // Fixed text is nothing to follow, and data files hold a lot of it.
    static $fixed = array('#L' => 1, '#E' => 1, '#U' => 1);
    // Share empty arrays until the first item returns, even for deeply nested lists.
    static $initial = array('v' => array('#U' => 1), 'i' => array(), 'y' => array());
    $parents = array();
    $node = $initial;
    $order = array();
    $n = $high = null;
    $known = $empty = true;
    // A following offset can select fixed text for a key or a suffix.
    $indexed = isset($s->code[$s->i][2]) && in_array($s->code[$s->code[$s->i][2] + 1][1], array('[', '{'), true);
    $s->i++;
    while (true) {
        if ($s->i >= $s->last || $s->code[$s->i][1] === $close) {
            if ($known) $node['o'] = $order;
            elseif (isset($node['x'])) {
                // Share the last write to each key across all the uncertain items.
                $list = ++$s->facts['lists'];
                foreach ($node['x'] as $key => $_) {
                    $node['x'][$key][] = $order;
                    $node['x'][$key][] = $list;
                }
            }
            csm_end($s);
            if (!$parents) return $node;
            $item = $node;
            list($node, $order, $n, $high, $known, $close, $at, $spread, $key) = array_pop($parents);
        } else {
            $at = $s->i;
            if ($s->code[$at][1] === ',') {
                // A list can leave out a target.
                if ($empty) $n++;
                $empty = true;
                $s->i++;
                continue;
            }
            if ($s->code[$at][1] === '%') {
                // csm_compact left out this many plain items. The next position stays exact.
                $left = (int) $s->code[$at + 1][1];
                if ($known) {
                    if ($s->spreads) $node['f'] = $order;
                    $known = false;
                    $order = array();
                    $high = (int) $n;
                }
                $n = (int) $n + $left;
                if ($high !== null) $high += $left;
                $empty = false;
                $s->i += 2;
                continue;
            }
            $spread = $s->code[$at][1] === '...';
            if ($spread) {
                $s->i++;
                $s->spreads++;
            }
            $key = null;
            for (;;) {
                // Each recursive expression takes a large native stack frame in PHP 5.2.
                $inner = csm_nested_list($s, $close);
                if ($inner !== null) {
                    $parents[] = array($node, $order, $n, $high, $known, $close, $at, $spread, $key);
                    $close = $inner;
                    $node = $initial;
                    $order = array();
                    $n = $high = null;
                    $known = $empty = true;
                    continue 2;
                }
                $item = csm_expression($s, 0);
                if ($spread || $key !== null || $s->code[$s->i][1] !== '=>') break;
                $node['y'] += array_diff_key($item['v'], $fixed);
                $key = isset($item['k']) ? $item['k'] : '*';
                if (csm_index($key)) {
                    $previous = $n;
                    $n = csm_next_index($n, $key);
                    if ($high !== null) {
                        // An explicit number can advance the shorter arm alone.
                        $high = csm_next_index($high, $key);
                        if ($n === $high) unset($node['g']);
                        elseif (isset($node['g'])) $node['g'] = max(1, $node['g'] - ($n - (int) $previous));
                    }
                }
                $s->i++;
            }
        }
        $empty = false;
        if ($spread) {
            $s->spreads--;
            $node['y'] += csm_keys($item);
            $items = csm_ordered($item);
            if ($items !== null) {
                $min = $n;
                foreach ($items['o'] as $key => $present) {
                    $numeric = csm_index($key);
                    if ($numeric && $present) $min++;
                    if ($numeric && !$known) {
                        if (isset($items['i'][$key])) {
                            $dest = '+' . $at . $key;
                            $node['x'][$dest] = csm_range($node, $at, $n, $high);
                            $node['i'][$dest] = $items['i'][$key];
                        }
                        $n++;
                        if ($high !== null) $high++;
                        continue;
                    }
                    $dest = $numeric ? '[' . (int) $n++ : $key;
                    if ($known) $order[$dest] = $present || !empty($order[$dest]);
                    elseif ($present) $order[$dest] = $at;
                    if (!$present && isset($node['i'][$dest])) {
                        if (isset($items['i'][$key])) csm_add($node['i'][$dest], $items['i'][$key]);
                        continue;
                    }
                    if (isset($items['i'][$key])) $node['i'][$dest] = $items['i'][$key];
                    else unset($node['i'][$dest]);
                }
                // An optional tail can shift the next item, but only by its length.
                if ($min !== $n && isset($items['g']) && ($known || $high !== null)) {
                    $node['g'] = isset($node['g']) ? min($node['g'], $items['g']) : $items['g'];
                }
                if ($known && $min !== $n && $s->code[$s->i][1] === ',' && $s->code[$s->i + 1][1] !== $close) {
                    if ($s->spreads) $node['f'] = $order;
                    $known = false;
                    $order = array();
                    $high = $n;
                }
                $n = $min;
                continue;
            }
            $item = csm_pick($item, '*');
            $key = '*';
        } elseif ($key === null) {
            $key = $known ? '[' . (int) $n++ : '+' . $at;
        }
        if ($key === '*') {
            if ($known && $s->spreads) $node['f'] = $order;
            if ($known) $order = array();
            $known = false;
            $high = null;
            unset($node['g']);
            // Unpacking renumbers numeric keys. An explicit unknown key can
            // itself be negative and set the first number on PHP 8.
            if (!$spread && $n === null && version_compare(PHP_VERSION, '8.0', '>=')) $n = -PHP_INT_MAX;
            $key .= $at;
        } elseif ($known) $order[$key] = true;
        elseif ($key[0] === '[') $order[$key] = $at;
        // Only unpacking needs the length of a row containing nothing to follow.
        if (isset($item['t']) || isset($item['c']) || ($indexed && isset($item['k'])) ||
            ($s->spreads && (isset($item['o']) || isset($item['r']))) ||
            !empty($item['i']) || !empty($item['y']) || array_diff_key($item['v'], $fixed)) {
            $node['i'][$key] = $item;
            if ($key[0] === '+') $node['x'][$key] = csm_range($node, $at, $n, $high);
            if ($key[0] === '*') $node['x'][$key] = array($at, $spread ? (int) $n : null, null);
        } else unset($node['i'][$key]);
        if ($key[0] === '+') {
            $n++;
            if ($high !== null) $high++;
        }
        if ($s->i === $at) $s->i++;
    }
}

/** Step over a closing token. Unfinished code has none. */
function csm_end($s) {
    if ($s->i < $s->last) $s->i++;
}

/** Read a string with variables in it. One that holds a single value and no other text returns that value. */
function csm_string($s) {
    $close = $s->code[$s->i][0] === T_START_HEREDOC ? '' : substr($s->code[$s->i][1], -1);
    $start = $s->i;
    $indent = '';
    $node = null;
    $text = false;
    for ($s->i++; $s->i < $s->last; ) {
        list($id, $token) = $s->code[$s->i];
        if ($close === '' ? $id === T_END_HEREDOC : $token === $close) break;
        $at = $s->i++;
        if ($id === T_ENCAPSED_AND_WHITESPACE) {
            // Only the closing marker's indent and the final line break disappear.
            $raw = $s->code[$at][2];
            if ($close === '' && $at === $start + 1 && trim($raw, " \t") === '') $indent = $raw;
            elseif ($close !== '' || $s->code[$s->i][0] !== T_END_HEREDOC ||
                !in_array($raw, array("\n", "\r", "\r\n"), true)) $text = true;
            continue;
        }
        if ($id === T_VARIABLE || $s->code[$s->i][0] === T_STRING_VARNAME) {
            if ($id !== T_VARIABLE) $token = '$' . $s->code[$s->i++][1];
            $part = csm_variable($s, $token);
            // In "$a[name]" the bare word is a string, not a constant.
            if ($id === T_VARIABLE && $s->code[$s->i][1] === '[' && $s->code[$s->i + 1][0] === T_STRING &&
                $s->code[$s->i + 2][1] === ']') {
                $part = csm_pick($part, '[' . $s->code[$s->i + 1][1]);
                $s->i += 3;
            } else {
                $part = csm_postfix($s, $part, false);
            }
        } else {
            $part = csm_expression($s, 0);
        }
        if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) csm_close($s, '}');
        if ($node === null) $node = $part;
        else csm_join($node, $part);
    }
    if ($close === '' && $s->code[$s->i][0] === T_END_HEREDOC) {
        $marker = $s->code[$s->i][1];
        $width = strspn($marker, " \t");
        if ($node === null && ($s->i === $start + 1 || ($s->i === $start + 2 && isset($raw)))) {
            $literal = isset($raw) ? (string) substr($raw, 0, substr($raw, -2) === "\r\n" ? -2 : -1) : '';
            // Indentation is stripped from physical lines before escape sequences expand.
            if ($width) $literal = preg_replace('/(^|[\r\n])[ \t]{1,' . $width . '}/', '$1', $literal);
            if (strpos($s->code[$start][1], "'") === false) $literal = csm_unescape($literal, '');
            $s->i++;
            return array('v' => array($literal === '' ? '#E' : '#L' => 1), 'k' => csm_string_key($literal));
        }
        if ($indent !== substr($marker, 0, $width)) $text = true;
    }
    csm_end($s);
    if ($close === "\x60") return array('v' => array('#U' => 1));
    if ($text) return array('v' => array('#L' => 1));
    return array('v' => $node === null ? array('#E' => 1) : $node['v'] + array('#I' => 1));
}

/** Read a function or anonymous class. True if it only returns its first argument. */
function csm_function($s) {
    $same = csm_header($s);
    if ($same === null) return false;
    csm_statements($s, true);
    csm_end($s);
    return $same;
}

/**
 * Read up to the first statement of a body and tell if that returns the first
 * argument. Returns null for a declaration without a body.
 */
function csm_header($s) {
    $method = !empty($s->code[$s->i][2]);
    $ns = isset($s->code[$s->i][3]) ? $s->code[$s->i][3] : 0;
    $param = null;
    $name = '';
    while ($s->i < $s->last && $s->code[$s->i][1] !== '{' && $s->code[$s->i][1] !== ';') {
        if ($s->code[$s->i][1] !== '(') {
            $s->i++;
            continue;
        }
        if ($param === null) {
            $param = csm_parameter($s);
            if ($s->code[$s->i - 1][0] === T_STRING) $name = $s->code[$s->i - 1][1];
        }
        csm_arguments($s);
    }
    if ($s->code[$s->i][1] !== '{') return null;
    $s->i++;
    $same = false;
    if ($s->code[$s->i][0] === T_RETURN) {
        $s->i++;
        $same = csm_returns(csm_expression($s, 0), (string) $param);
    }
    if ($name !== '') {
        // Methods of different classes can share a name. All of them have to return the argument.
        $own = csm_own($s, $method ? '::' . $name : $name, $ns);
        $s->facts['own'][$own] = $same && (!isset($s->facts['own'][$own]) || $s->facts['own'][$own]);
    }
    return $same;
}

/** Return the name of the first parameter, or nothing if it collects the arguments in an array. */
function csm_parameter($s) {
    for ($i = $s->i + 1; $i < $s->last; $i++) {
        list($id, $text) = $s->code[$i];
        if ($id === T_VARIABLE) return $s->code[$i - 1][1] === '...' ? '' : $text;
        if ($text === '(' || $text === ')' || $text === ',') break;
    }
    return '';
}

/** True if a returned value is the parameter and nothing else. A choice or lookup can pick a fixed name. */
function csm_returns($node, $param) {
    $values = $node['v'];
    unset($values['#I']);
    if ($param === '' || count($values) !== 1) return false;
    reset($values);
    return ltrim(key($values), '0123456789') === $param;
}

function csm_match($s) {
    $node = array('v' => array());
    $s->i++;
    if ($s->code[$s->i][1] === '(') csm_arguments($s);
    if ($s->code[$s->i][1] !== '{') return array('v' => array('#U' => 1));
    for ($s->i++; $s->i < $s->last && $s->code[$s->i][1] !== '}';) {
        $at = $s->i;
        if ($s->code[$at][1] === '=>') {
            $s->i++;
            csm_either($node, csm_expression($s, 0));
        } else {
            csm_expression($s, 0);
        }
        if ($s->i === $at) $s->i++;
    }
    csm_end($s);
    return $node;
}

function csm_new($s) {
    $s->i++;
    while ($s->code[$s->i][1] === '#[') csm_items($s, ']');
    if (defined('T_READONLY') && $s->code[$s->i][0] === constant('T_READONLY')) $s->i++;
    list($id, $text) = $s->code[$s->i];
    if ($id === T_CLASS) {
        csm_function($s);
        return;
    }
    $node = array('v' => array('#U' => 1));
    if ($id === T_VARIABLE || $text === '(') {
        $s->i++;
        if ($text === '(') {
            $node = csm_expression($s, 0);
            csm_close($s, ')');
        } else {
            $node = csm_variable($s, $text);
        }
        $node = csm_postfix($s, $node, false);
    } else {
        while (in_array($s->code[$s->i][0], array(T_STRING, T_STATIC), true) ||
            (defined('T_NAMESPACE') && $s->code[$s->i][0] === T_NAMESPACE) ||
            strpos($s->code[$s->i][1], '\\') !== false) $s->i++;
    }
    if ($s->code[$s->i][1] !== '(') return;
    // The request can name a class as well.
    if (isset($node['v']['#R'])) $s->facts['call'] = true;
    csm_arguments($s);
}

/** Read a key. Returns null when no expression and closing bracket follow. */
function csm_key($s, $close) {
    $s->i++;
    if ($s->code[$s->i][1] === $close && $close === ']') {
        $s->i++;
        return '+';
    }
    if ($s->code[$s->i + 1][1] === $close) {
        $key = csm_literal($s->code[$s->i]);
        if ($key !== '*') {
            $s->i += 2;
            return $key;
        }
    }
    $node = csm_expression($s, 0);
    if ($s->code[$s->i][1] !== $close && $close === '}') return null;
    // A literal is the key only when nothing unread follows it.
    $whole = $s->code[$s->i][1] === $close;
    csm_close($s, $close);
    return $whole && isset($node['k']) ? $node['k'] : '*';
}

/** A heredoc has double-quote escapes except that a quote needs no escaping. */
function csm_unescape($value, $quote) {
    if (strpos($value, '\\') === false) return $value;
    if ($quote === "'") return strtr($value, array("\\\\" => "\\", "\\'" => "'"));
    return preg_replace_callback('/\\\\(?:([0-7]{1,3})|[xX]([0-9a-fA-F]{1,2})|u\{([0-9a-fA-F]+)\}|([\\\\$ntrvfe' . $quote . ']))/',
        'csm_escape', $value);
}

/** Return the bytes PHP stores for one escape, without requiring a Unicode extension. */
function csm_escape($match) {
    static $letters = array('\\' => '\\', '"' => '"', '$' => '$', 'n' => "\n", 't' => "\t", 'r' => "\r");
    if ($match[1] !== '') return chr(octdec($match[1]) & 255);
    if (isset($match[2]) && $match[2] !== '') return chr(hexdec($match[2]));
    if (isset($match[3]) && $match[3] !== '') {
        if (version_compare(PHP_VERSION, '7.0', '<')) return $match[0];
        $n = hexdec($match[3]);
        if ($n > 0x10ffff) return $match[0];
        if ($n < 0x80) return chr($n);
        $tail = chr(0x80 | ($n & 63));
        if ($n < 0x800) return chr(0xc0 | ($n >> 6)) . $tail;
        $tail = chr(0x80 | (($n >> 6) & 63)) . $tail;
        if ($n < 0x10000) return chr(0xe0 | ($n >> 12)) . $tail;
        return chr(0xf0 | ($n >> 18)) . chr(0x80 | (($n >> 12) & 63)) . $tail;
    }
    if (isset($letters[$match[4]])) return $letters[$match[4]];
    // Ask this PHP: \v, \f and \e came with later 5.x releases.
    if ($match[4] === 'v') return "\v";
    if ($match[4] === 'f') return "\f";
    return $match[4] === 'e' ? "\e" : $match[0];
}

/** Return the key a literal stands for, or * when only running the code tells. */
function csm_literal($token) {
    if ($token[0] === T_NUM_STRING) return '[' . $token[1];
    if ($token[0] === T_DNUMBER) {
        $number = str_replace('_', '', $token[1]);
        if (!is_numeric($number)) return '*';
        $number = (float) $number;
        // PHP 8.5 warns on out-of-range casts. Keep the low bits used for the key.
        $limit = PHP_INT_MAX + 1.0;
        if ($number >= $limit && version_compare(PHP_VERSION, '8.5', '>=')) {
            $number = is_finite($number) ? fmod($number, 2 * $limit) : 0;
            if ($number >= $limit) $number -= 2 * $limit;
        }
        return '[' . (int) $number;
    }
    if ($token[0] === T_LNUMBER) {
        $number = str_replace('_', '', $token[1]);
        if (strncasecmp($number, '0b', 2) === 0) return '[' . bindec(substr($number, 2));
        if (strncasecmp($number, '0o', 2) === 0) return '[' . octdec(substr($number, 2));
        return '[' . intval($number, 0);
    }
    if ($token[0] === T_STRING) {
        $name = strtolower($token[1]);
        if ($name === 'false') return '[0';
        if ($name === 'true') return '[1';
        if ($name === 'null') return '[';
    }
    return $token[0] === T_CONSTANT_ENCAPSED_STRING ? csm_string_key($token[2]) : '*';
}

/** Keep the separator between path components out of literal keys. */
function csm_string_key($value) {
    return '[' . str_replace(array('%', "\0"), array('%25', '%00'), $value);
}

function csm_close($s, $close) {
    while ($s->i < $s->last && $s->code[$s->i][1] !== $close) {
        $at = $s->i;
        csm_expression($s, 0);
        if ($s->i === $at) $s->i++;
    }
    csm_end($s);
}

/** A later explicit write replaces an earlier unknown key in this literal only. */
function csm_possible($limit, $key) {
    list($at, $min, $max, $writes) = $limit;
    if (isset($writes[$key]) && $writes[$key] > $at) return false;
    if ($min === null || !csm_index($key)) return true;
    $number = (int) substr($key, 1);
    if (isset($limit['gap']) && $number !== $min && $number - $min < $limit['gap']) return false;
    return $number >= $min && ($max === null || $number <= $max);
}

/** Return what the element or property $key of a node holds. */
function csm_pick($node, $key) {
    // String offsets count bytes, before the path separator and percent are escaped.
    if (isset($node['k']) && (isset($node['v']['#L']) || isset($node['v']['#S']) || isset($node['v']['#E'])) &&
        $key[0] === '[' && preg_match('/^\s*[+-]?[0-9]+\s*$/D', substr($key, 1))) {
        $bytes = strtr(substr($node['k'], 1), array('%25' => '%', '%00' => "\0"));
        $offset = (int) substr($key, 1);
        if ($offset < 0 && version_compare(PHP_VERSION, '7.1', '>=')) $offset += strlen($bytes);
        if ($offset >= 0 && $offset < strlen($bytes)) {
            return array('v' => array('#L' => 1), 'k' => csm_string_key($bytes[$offset]));
        }
        return array('v' => array('#E' => 1), 'k' => '[');
    }
    $found = array('v' => array());
    if (isset($node['v']['#A']) || isset($node['v']['#R'])) $found['v']['#R'] = 1;
    foreach ($node['v'] as $value => $_) {
        if ($value[0] !== '#') $found['v'][$value . "\0" . $key] = 1;
    }
    if (isset($node['t'])) $found['t'] = $node['t'] . "\0" . $key;
    if (!empty($node['i'])) {
        if ($key === '*') {
            foreach ($node['i'] as $item) csm_add($found, $item);
        } else {
            // An array cast to an object turns its keys into properties.
            if ($key[0] === '-') $key = '[' . substr($key, 2);
            if (isset($node['x'])) {
                foreach ($node['x'] as $name => $limit) {
                    if ($name[0] === '+' && !csm_index($key)) continue;
                    if (csm_possible($limit, $key)) csm_add($found, $node['i'][$name]);
                }
            }
            if (isset($node['i'][$key])) {
                $item = $node['i'][$key];
                if (!$found['v'] && isset($item['k'])) $found['k'] = $item['k'];
                csm_add($found, $item);
            }
        }
    }
    if (!$found['v']) $found['v']['#U'] = 1;
    return $found;
}

/** A shorter choice can omit trailing arguments. Named arguments can occur in either order. */
function csm_order($a, $b) {
    $left = array_values(array_filter(array_keys($a), 'csm_index'));
    $right = array_values(array_filter(array_keys($b), 'csm_index'));
    $n = min(count($left), count($right));
    if (array_slice($left, 0, $n) !== array_slice($right, 0, $n)) return null;
    $order = $a + $b;
    foreach ($order as $key => $_) $order[$key] = !empty($a[$key]) && !empty($b[$key]);
    return $order;
}

/** Unpacking ignores numeric keys but keeps their insertion order. */
function csm_positions($node) {
    if (isset($node['r'])) return $node['r'];
    $result = array('v' => array('#U' => 1), 'o' => array(), 'i' => array());
    if (isset($node['g'])) $result['g'] = $node['g'];
    $n = 0;
    foreach ($node['o'] as $key => $present) {
        $dest = csm_index($key) ? '[' . $n++ : $key;
        $result['o'][$dest] = $present;
        if (isset($node['i'][$key])) $result['i'][$dest] = $node['i'][$key];
    }
    return $result;
}

/** Preserve raw keys for lookups even when only the unpacked positions agree. */
function csm_merge_order(&$a, $b, $union) {
    if (!$a['v']) {
        if (isset($b['o'])) $a['o'] = $b['o'];
        if (isset($b['r'])) $a['r'] = $b['r'];
        if (isset($b['f'])) $a['f'] = $b['f'];
        if (isset($b['g'])) $a['g'] = $b['g'];
        return;
    }
    unset($a['f']);
    if (isset($a['o'], $b['o'])) {
        if ($a['o'] === $b['o']) {
            if (isset($a['g'], $b['g'])) $a['g'] = min($a['g'], $b['g']);
            return;
        }
        if ($union) {
            $a['o'] += $b['o'];
            return;
        }
        $order = csm_order($a['o'], $b['o']);
        if ($order !== null) {
            $left = $right = 0;
            foreach ($order as $key => $_) {
                if (!csm_index($key)) continue;
                if (!empty($a['o'][$key])) $left++;
                if (!empty($b['o'][$key])) $right++;
            }
            // The next length is the longer arm or a longer choice in the shorter arm.
            $gap = $left === $right ? PHP_INT_MAX : abs($left - $right);
            if ($left <= $right && isset($a['g'])) $gap = min($gap, $a['g']);
            if ($right <= $left && isset($b['g'])) $gap = min($gap, $b['g']);
            if ($gap !== PHP_INT_MAX) $a['g'] = $gap;
            $a['o'] = $order;
            return;
        }
    }
    if (!$union && csm_ordered($a) !== null && csm_ordered($b) !== null) {
        $a['r'] = csm_positions($a);
        csm_add($a['r'], csm_positions($b));
    } else unset($a['r']);
    unset($a['o'], $a['g']);
}

/** Add the values and items $b can hold to $a. */
function csm_add(&$a, $b, $union = false) {
    unset($a['j']);
    if (isset($a['k']) && (!isset($b['k']) || $a['k'] !== $b['k'])) unset($a['k']);
    if (!$a['v'] || isset($a['o']) || isset($a['r']) || isset($a['f'])) csm_merge_order($a, $b, $union);
    // A numeric alternative cannot rule out text from another arm.
    if ((isset($a['v']['#N']) && csm_assert_text($b['v'])) ||
        (isset($b['v']['#N']) && csm_assert_text($a['v']))) unset($a['v']['#N'], $b['v']['#N']);
    $a['v'] += $b['v'];
    if (isset($b['c'])) {
        if (isset($a['c'])) $a['c'] += $b['c'];
        else $a['c'] = $b['c'];
    }
    if (!empty($b['y'])) {
        if (!isset($a['y'])) $a['y'] = array();
        $a['y'] += $b['y'];
    }
    if (isset($b['x'])) {
        if (isset($a['x'])) $a['x'] += $b['x'];
        else $a['x'] = $b['x'];
    }
    if (empty($b['i'])) return;
    if (empty($a['i'])) {
        $a['i'] = $b['i'];
        return;
    }
    foreach ($b['i'] as $key => $item) {
        if (isset($a['i'][$key])) csm_add($a['i'][$key], $item);
        else $a['i'][$key] = $item;
    }
}

/** Limit choices of joined names to substrings of the known text functions. */
function csm_pipe_text($text) {
    static $pass = null;
    if ($pass === null) $pass = csm_pass();
    $text = strtolower($text);
    if ($text === '') return array('[' => 1);
    if (isset($pass[ltrim($text, '\\')])) return array('text' => 1, '[' . $text => 1);
    foreach ($pass as $name => $_) {
        if (strpos('\\' . $name, $text) !== false) return array('[' . $text => 1);
    }
    return array();
}

/** A choice retains the values but no longer denotes a single target or literal. */
function csm_either(&$a, $b, $union = false) {
    unset($a['t'], $a['k']);
    csm_add($a, $b, $union);
}

/** Mark a value made from bits. It is new text, or most often just a number. */
function csm_bits(&$node, $operator, $right = null) {
    $text = isset($node['v']['#R']);
    if ($right !== null) {
        $strings = array('#L' => 1, '#E' => 1, '#I' => 1, '#S' => 1, '#R' => 1);
        $text = $operator !== '+' && (($text && array_intersect_key($strings, $right['v'])) ||
            (isset($right['v']['#R']) && array_intersect_key($strings, $node['v'])));
        csm_either($node, $right, $operator === '+');
    }
    unset($node['k'], $node['c'], $node['v']['#L'], $node['v']['#E']);
    if (!$text) $node['v']['#N'] = 1;
}

/** Mark variables joined to other text, which most often do not hold a whole name. */
function csm_parts($values) {
    $parts = array();
    foreach ($values as $value => $_) $parts[strpos('#!?', $value[0]) === false ? '?' . $value : $value] = 1;
    return $parts;
}

/** Extend the value set in place so a long chain does not copy every prefix. */
function csm_join(&$a, $b) {
    $fixed = array('#L' => 1, '#S' => 1);
    $before = count($a['v']) <= count($fixed) && !array_diff_key($a['v'], $fixed);
    // A group starting with fixed text ends the name on its left just as
    // the same concatenation without the parentheses would.
    $after = true;
    foreach ($b['v'] as $value => $_) {
        if (!isset($fixed[$value]) && $value !== '#P' && $value[0] !== '!') {
            $after = false;
            break;
        }
    }
    $empty = isset($a['v']['#E'], $b['v']['#E']);
    // A choice can contribute part of a name. Only a complete join decides its role.
    $parts = array();
    if (isset($a['c'], $b['c'])) {
        foreach ($a['c'] as $left => $_) {
            if (!is_string($left) || $left[0] !== '[') continue;
            foreach ($b['c'] as $right => $_) {
                if (!is_string($right) || $right[0] !== '[') continue;
                $parts += csm_pipe_text(substr($left, 1) . substr($right, 1));
            }
        }
    }
    // Two literal strings can spell a single known function in a pipe.
    if (isset($a['k'], $b['k']) && $a['k'] !== '*' && $b['k'] !== '*' &&
        ($before || isset($a['v']['#E'])) && ($after || isset($b['v']['#E']))) {
        $key = $a['k'];
        unset($a['k']);
        $key .= substr($b['k'], 1);
    }
    // Next to text that can be empty, a variable can still be the whole name.
    $joined = isset($a['j']);
    if (!$after && !$joined && !isset($b['v']['#E'])) {
        $a['v'] = csm_parts($a['v']);
        $joined = true;
    }
    if (isset($a['v']['#E'])) $joined = false;
    else $b['v'] = csm_parts($b['v']);
    $a = array('v' => $after ? array() : $a['v']);
    if ($joined) $a['j'] = true;
    if (isset($key)) $a['k'] = $key;
    if ($parts) $a['c'] = $parts;
    if (!$before) {
        $a['v'] += $b['v'];
    } elseif (isset($b['v']['#A']) || isset($b['v']['#R']) || isset($b['v']['#P'])) {
        // Fixed text builds a different name, but a request value can still complete it.
        $a['v']['#P'] = 1;
    } elseif (!isset($b['v']['#N'])) {
        // A stored field can also supply the rest of a directly called name.
        foreach ($b['v'] as $value => $_) {
            if ($value[0] !== '#') $a['v']['!' . ltrim($value, '!?')] = 1;
        }
    }
    if ($before || $after || isset($b['v']['#L'])) $a['v']['#L'] = 1;
    if (!$empty) unset($a['v']['#E']);
    // Joined flags are text, so assert can run them.
    unset($a['v']['#N']);
}

/** Give the variable, or the targets of the list, in $to what $from holds. */
function csm_assign($s, $to, $from) {
    // A nested literal can have a value at every depth. Keep one edge per
    // key rather than copying all its parents into every pending write.
    $pending = array(array(0, $to, $from));
    while ($pending) {
        list($parent, $to, $from) = array_pop($pending);
        if (!isset($to['t'])) {
            if (!empty($to['i'])) {
                foreach ($to['i'] as $key => $item) {
                    $pending[] = array(0, $item, csm_pick($from, $key[0] === '*' ? '*' : $key));
                }
            }
            continue;
        }
        $named = isset($from['v']['#A']) || isset($from['v']['#R']) || isset($from['v']['#P']);
        $sunk = isset($from['v']['#S']);
        $decoded = isset($from['v']['#D']);
        $copies = array();
        foreach ($from['v'] as $value => $_) {
            if (strpos('#!?', $value[0]) === false && $value !== $to['t']) $copies[] = $value;
        }
        $roles = isset($from['c']) ? $from['c'] : (isset($from['k']) ? csm_roles($from['k']) : array());
        if (!$named && !$sunk && !$decoded && !$copies && !$roles && empty($from['i'])) continue;
        foreach (csm_path($to['t']) as $key) {
            if (!isset($s->facts['paths'][$parent][$key])) {
                // PHP 5 copies the entire array on count() through a local reference.
                $s->facts['paths'][$parent][$key] = count($s->facts['paths']);
                $s->facts['paths'][] = array();
            }
            $parent = $s->facts['paths'][$parent][$key];
        }
        if ($named) $s->facts['named'][$parent] = true;
        if ($sunk) $s->facts['sunk'][$parent] = true;
        if ($decoded) $s->facts['decoded'][$parent] = true;
        foreach ($copies as $value) $s->facts['copies'][$parent][$value] = true;
        foreach ($roles as $role => $_) $s->facts['roles'][$parent][$role] = true;
        if (empty($from['i'])) continue;
        foreach ($from['i'] as $key => $item) {
            // Token positions repeat in each piece. Give each constrained
            // write a unique key before storing it for the rest of the file.
            if (isset($from['x'][$key])) {
                $limit = $from['x'][$key];
                $key = $key[0];
                if ($limit[1] !== null || $limit[3]) {
                    $key .= count($s->facts['limits']);
                    $s->facts['limits'][$key] = $limit;
                }
            }
            $pending[] = array($parent, array('t' => $key), $item);
        }
    }
}

/** Note that the value of $node is called as a function. */
function csm_call($s, $node) {
    foreach ($node['v'] as $value => $_) {
        if ($value === '#R' || $value === '#P') $s->facts['call'] = true;
        elseif ($value === '#S') $s->facts['exec'] = true;
        elseif ($value === '#D') $s->facts['decode'] = true;
        elseif ($value[0] === '!') {
            // A prefixed field can complete a name but cannot be the whole name.
            $s->facts['called'] += array(substr($value, 1) => false);
        } elseif ($value[0] !== '#') $s->facts['called'][ltrim($value, '?')] = true;
    }
}

/** An object cast from an array has the same names. */
function csm_path($name) {
    return explode("\0", str_replace("\0->", "\0[", $name));
}

/** Index the reads at one depth once, even when many writes can match them. */
function csm_column(&$column, $reads, $i, $limit) {
    if ($column === null) {
        $keys = $names = $numbers = array();
        foreach ($reads as $read) $keys[$read[$i]] = true;
        foreach ($keys as $key => $_) {
            if (csm_index($key)) $numbers[] = (int) substr($key, 1);
            else $names[$key] = true;
        }
        sort($numbers);
        $column = array('all' => $keys, 'names' => $names, 'numbers' => $numbers);
    }
    list($at, $min, $max, $writes, $list) = $limit;
    // A dynamic key can take any name until a later write replaces it.
    $set = $min === null ? 'all' : 'names';
    if (count($column[$set]) > count($writes)) return true;
    if (!isset($column[$list][$set])) {
        $first = PHP_INT_MAX;
        foreach ($column[$set] as $key => $_) {
            if (!isset($writes[$key])) {
                $first = -1;
                break;
            }
            $first = min($first, $writes[$key]);
        }
        $column[$list][$set] = $first;
    }
    if ($column[$list][$set] < $at) return true;
    if ($min === null) return false;
    if (isset($limit['gap'])) {
        $first = '[' . $min;
        if (isset($column['all'][$first]) && !isset($writes[$first])) return true;
        $min += $limit['gap'];
    }

    // Find the last read at or below the largest possible number.
    $numbers = $column['numbers'];
    $end = count($numbers);
    if ($max !== null) {
        for ($low = 0; $low < $end;) {
            $mid = ($low + $end) >> 1;
            if ($numbers[$mid] > $max) $end = $mid;
            else $low = $mid + 1;
        }
    }
    // An earlier numeric write is always below the minimum. Cache the
    // preceding unmasked read for each run of later writes in this list.
    $pos = $end - 1;
    while ($pos >= 0 && isset($writes['[' . $numbers[$pos]])) {
        $pos = isset($column[$list]['prev'][$pos]) ? $column[$list]['prev'][$pos] : $pos - 1;
    }
    while (--$end > $pos && !isset($column[$list]['prev'][$end])) $column[$list]['prev'][$end] = $pos;
    return $pos >= 0 && $numbers[$pos] >= $min;
}

/** Check overwrites only on matching paths. Filtering earlier copies all reads for each write. */
function csm_visible($head, $links, $reads, &$columns) {
    if (count($reads) > 1) {
        for ($p = $head; $p; $p = $links[$p][2]) {
            list($depth, $limit) = $links[$p];
            if (!csm_column($columns[$depth], $reads, $depth, $limit)) return false;
        }
        if (!$links[$head][2]) return true;
    }
    // With nested overwrites the same read has to survive at every level.
    foreach ($reads as $read) {
        for ($p = $head; $p; $p = $links[$p][2]) {
            list($depth, $limit) = $links[$p];
            // Continuing the outer foreach from this for corrupts the iterator on PHP 5.2.
            if (!csm_possible($limit, $read[$depth])) break;
        }
        if (!$p) return true;
    }
    return false;
}

function csm_meets($facts) {
    if (!$facts['called']) return false;
    if ($facts['sent']) $facts = csm_settle($facts);
    if (csm_matches($facts, $facts['named'], $facts['called'])) return true;
    $called = array_filter($facts['called']);
    $marks = $facts['named'];
    if ($facts['request'] && $facts['sunk']) {
        if (csm_matches($facts, $facts['sunk'], $called)) return true;
        $marks += $facts['sunk'];
    }
    if ($facts['eval'] && $facts['decoded']) {
        if (csm_matches($facts, $facts['decoded'], $called)) return true;
        $marks += $facts['decoded'];
    }
    return $facts['copies'] && csm_reach($facts, $marks, $called);
}

/** Keep the values passed to a callable that returns them, and call those passed to one that calls them. */
function csm_settle($facts) {
    $own = array_filter($facts['own']);
    foreach ($facts['fallback'] as $name => $choices) {
        list($local, $global) = $choices;
        if (isset($own[$local]) || (!isset($facts['own'][$local]) && isset($own[$global]))) $own[$name] = true;
    }
    $same = $callers = $paths = array();
    foreach ($facts['roles'] as $node => $roles) {
        if (isset($roles[0])) $callers[$node] = true;
        if (isset($roles['text']) || array_intersect_key($roles, $own)) $same[$node] = true;
    }
    foreach ($facts['sent'] as $targets) {
        foreach ($targets as $target => $_) {
            if ($target[0] !== '(') $paths[$target] = true;
        }
    }
    $places = $facts['paths'][0];
    $facts['paths'][0] = array_diff_key($places, $facts['sent']);
    $same = csm_reach($facts, $same, $paths) + $own;
    $callers = csm_reach($facts, $callers, $paths);
    foreach ($facts['sent'] as $key => $targets) {
        if (array_intersect_key($targets, $callers)) $facts['called'][$key] = true;
        elseif (!array_intersect_key($targets, $same)) continue;
        if (isset($places[$key])) $facts['paths'][0][$key] = $places[$key];
    }
    return $facts;
}

/**
 * Return the paths in $starts that can hold one of $marks, or lie inside one,
 * directly or through copies from variable to variable.
 */
function csm_reach($facts, $marks, $starts) {
    $found = array();
    if (!$marks || !$starts) return $found;
    // Each source is read once, however many copies wait for it. This also ends
    // for a variable copied from its own element.
    $ids = $keys = $work = $seen = $hits = $waits = $ends = $loose = $sources = array();
    $left = 20000;
    if (count($starts) > $left) return csm_reach_names($facts, $marks, $starts);
    foreach ($starts as $path => $_) {
        $ids[$path] = count($keys);
        $work[] = '0:' . count($keys) . ':0';
        $keys[] = csm_path($path);
    }
    while ($work) {
        // Charge each expansion before building it. One step can otherwise
        // queue every combination of two large groups of copies.
        if (--$left < 0) return csm_reach_names($facts, $marks, $starts);
        $item = array_pop($work);
        if (isset($seen[$item])) continue;
        $seen[$item] = true;
        // The place reached in the write tree, the path being read and the keys read so far.
        list($node, $id, $at) = explode(':', $item);
        if (isset($hits[$id])) continue;
        $hit = isset($marks[$node]);
        if (!$hit && isset($facts['copies'][$node])) {
            // A variable with no writes cannot supply a value. Filter once,
            // even if many different reads reach the same variable.
            if (!isset($sources[$node])) {
                $sources[$node] = array();
                foreach ($facts['copies'][$node] as $path => $_) {
                    $root = substr($path, 0, strcspn($path, "\0"));
                    if (isset($facts['paths'][0][$root])) $sources[$node][] = $path;
                }
            }
            $left -= count($sources[$node]);
            if ($left < 0) return csm_reach_names($facts, $marks, $starts);
            foreach ($sources[$node] as $path) {
                if (!isset($ids[$path])) {
                    $ids[$path] = count($keys);
                    $work[] = '0:' . count($keys) . ':0';
                    $keys[] = csm_path($path);
                }
                $from = $ids[$path];
                if (isset($hits[$from])) {
                    $hit = true;
                    break;
                }
                $waits[$from][$id . ':' . $at] = true;
                if (!isset($ends[$from])) continue;
                $left -= count($ends[$from]);
                if ($left < 0) return csm_reach_names($facts, $marks, $starts);
                foreach ($ends[$from] as $end => $_) $work[] = $end . ':' . $id . ':' . $at;
            }
        }
        if ($hit) {
            for ($reached = array($id); $reached;) {
                $id = (int) array_pop($reached);
                if (isset($hits[$id])) continue;
                $hits[$id] = true;
                if (!isset($waits[$id])) continue;
                $left -= count($waits[$id]);
                if ($left < 0) return csm_reach_names($facts, $marks, $starts);
                foreach ($waits[$id] as $wait => $_) $reached[] = $wait;
            }
            continue;
        }
        if (!isset($keys[$id][$at])) {
            $ends[$id][$node] = true;
            if (isset($waits[$id])) {
                $left -= count($waits[$id]);
                if ($left < 0) return csm_reach_names($facts, $marks, $starts);
                foreach ($waits[$id] as $wait => $_) $work[] = $node . ':' . $wait;
            }
            continue;
        }
        $key = $keys[$id][$at];
        $rest = ':' . $id . ':' . ($at + 1);
        $children = $facts['paths'][$node];
        if ($key === '*') {
            $left -= count($children);
            if ($left < 0) return csm_reach_names($facts, $marks, $starts);
            foreach ($children as $child) $work[] = $child . $rest;
            continue;
        }
        $index = csm_index($key);
        foreach (array($key, '*', $index ? '+' : '*') as $name) {
            if (isset($children[$name])) $work[] = $children[$name] . $rest;
        }
        if (!$facts['limits']) continue;
        if (!isset($loose[$node])) $loose[$node] = array_intersect_key($children, $facts['limits']);
        $left -= count($loose[$node]);
        if ($left < 0) return csm_reach_names($facts, $marks, $starts);
        foreach ($loose[$node] as $name => $child) {
            if (($index || $name[0] === '*') && csm_possible($facts['limits'][$name], $key)) $work[] = $child . $rest;
        }
    }
    foreach ($ids as $path => $id) {
        if (isset($hits[$id]) && isset($starts[$path])) $found[$path] = true;
    }
    return $found;
}

/**
 * The same by variable alone, without its keys. Only a script built to exhaust
 * the exact search gets this coarse answer, so it must not miss a copy.
 */
function csm_reach_names($facts, $marks, $starts) {
    $found = $held = $flows = array();
    foreach ($facts['paths'][0] as $name => $root) {
        for ($work = array($root); $work;) {
            $node = array_pop($work);
            if (isset($marks[$node])) $held[$name] = true;
            if (isset($facts['copies'][$node])) {
                foreach ($facts['copies'][$node] as $path => $_) $flows[substr($path, 0, strcspn($path, "\0"))][$name] = true;
            }
            foreach ($facts['paths'][$node] as $child) $work[] = $child;
        }
    }
    for ($work = array_keys($held); $work;) {
        $name = array_pop($work);
        if (!isset($flows[$name])) continue;
        foreach ($flows[$name] as $to => $_) {
            if (isset($held[$to])) continue;
            $held[$to] = true;
            $work[] = $to;
        }
    }
    foreach ($starts as $path => $_) {
        if (isset($held[substr($path, 0, strcspn($path, "\0"))])) $found[$path] = true;
    }
    return $found;
}

/** True if a called variable or element can be one of $named, or lies inside one. */
function csm_matches($facts, $named, $called) {
    if (!$named || !$called) return false;
    $reads = array();
    foreach ($called as $name => $_) $reads[] = csm_path($name);
    // Each candidate is a node in the write tree with the overwrites on its path.
    $links = array(null);
    $pairs = array(array(array(0 => 0), $reads, 0));
    while ($pairs) {
        list($writes, $reads, $depth) = array_pop($pairs);
        $byKey = $exact = $dynamic = $fixed = $numbered = $columns = array();
        foreach ($writes as $parent => $head) {
            if (isset($named[$parent]) && (!$head || csm_visible($head, $links, $reads, $columns))) return true;
            foreach ($facts['paths'][$parent] as $key => $child) {
                $next = $head;
                if (isset($facts['limits'][$key])) {
                    // Share the parent constraints without nesting PHP arrays.
                    $next = count($links);
                    $links[] = array($depth, $facts['limits'][$key], $head);
                    $key = $key[0];
                }
                $byKey[$key][$child] = $next;
            }
        }
        if (!$byKey) continue;
        // Keep all the candidates for a dynamic key together. Splitting them
        // here compares every row with every column for $a[0][$i] vs $a[$j][1].
        foreach ($reads as $path) {
            if (!isset($path[$depth])) continue;
            $key = $path[$depth];
            if ($key === '*') {
                $dynamic[] = $path;
            } else {
                if (isset($byKey[$key])) $exact[$key][] = $path;
                if (isset($byKey['*'])) $fixed[] = $path;
                if (isset($byKey['+']) && csm_index($key)) $numbered[] = $path;
            }
        }
        $depth++;
        if ($dynamic) {
            $all = array();
            foreach ($byKey as $children) $all += $children;
            $pairs[] = array($all, $dynamic, $depth);
        }
        if ($fixed) $pairs[] = array($byKey['*'], $fixed, $depth);
        if ($numbered) $pairs[] = array($byKey['+'], $numbered, $depth);
        foreach ($exact as $key => $paths) $pairs[] = array($byKey[$key], $paths, $depth);
    }
    return false;
}

/**
 * The same facts for a PHP build without the tokenizer, from the plain text.
 */
function csm_inspect_text($src, $facts) {
    $request = '\$_(?:REQUEST|GET|POST|COOKIE|SERVER)\b';
    $sinks = '(?:system|passthru|shell_exec|proc_open|popen|exec)\s*\(/i';
    $facts['exec'] = (bool) preg_match('/(?<![\w>:\\\\])\\\\?' . $sinks, preg_replace('/(?:->|::)\s*' . $sinks, '', $src));
    $facts['request'] = (bool) preg_match('/' . $request . '|php:\/\/input/i', $src);
    $facts['decode'] = (bool) preg_match('/(?:gzinflate|gzuncompress|gzdecode|str_rot13|base64_decode|openssl_decrypt)\s*\(|' .
        'eval\s*\([^;]*(?:hex2bin|pack|urldecode|convert_uudecode|bzdecompress|strrev|html_entity_decode)\s*\(/i', $src);
    // A page's own JavaScript may call eval too, so the request has to be in it.
    $facts['eval'] = (bool) preg_match('/(?<![\w>:$])eval\s*\(' . ($facts['decode'] ? '' : '[^;]*(?:' . $request . '|php:\/\/input)') . '/i', $src);
    $facts['call'] = (bool) preg_match('/' . $request . '\s*(?:\[[^\]]*\]\s*)+\(/', $src);
    return $facts;
}

/**
 * True if the script looks like a webshell: it reads request input and runs
 * commands or evaluates code, evaluates code it unpacks, or lets the request
 * name the function to call.
 */
function csm_is_webshell($facts) {
    return ($facts['request'] && ($facts['exec'] || $facts['eval'])) ||
        ($facts['eval'] && $facts['decode']) ||
        $facts['call'] || csm_meets($facts);
}

function csm_is_command_value($value, $depth = 0) {
    if (is_array($value)) {
        foreach ($value as $item) {
            if (csm_is_command_value($item, $depth)) return true;
        }
        return false;
    }
    if (!is_string($value)) return false;
    $v = trim($value);
    if ($v === '') return false;
    if (strlen($v) > 512) return true;
    if (preg_match('/[;|&\x60$(){}<>\\\\\s\'"]/', $v)) return true;
    if (strpos($v, '/') !== false || strpos($v, '..') !== false) return true;
    if (preg_match('/^(?:ls|id|pwd|whoami|uname|cat|head|tail|wget|curl|nc|ncat|socat|telnet|ftp|tftp|sh|bash|zsh|dash|python[0-9.]*|perl|ruby|node|php|awk|sed|env|base64|xxd|openssl|busybox|chmod|chown|rm|mv|cp|kill|ps|netstat|ifconfig|ipconfig|dir|type|systeminfo|net|tasklist)$/i', $v)) return true;
    if ($depth === 0 && preg_match('/^[A-Za-z0-9+\/_=-]{4,}$/', $v)) {
        // base64url swaps +/ for -_; a packed shell translates it back
        // before decoding, so normalise before the strict decode.
        $decoded = base64_decode(strtr($v, '-_', '+/'), true);
        if (is_string($decoded) && $decoded !== '' && $decoded === preg_replace('/[^\x20-\x7e]/', '', $decoded)) {
            return csm_is_command_value($decoded, 1);
        }
    }
    return false;
}
function csm_exempt($script) {
    // All exemption checks fail closed, including on pools with disabled file functions.
    foreach (array('lstat', 'file', 'realpath', 'preg_match') as $fn) {
        if (!function_exists($fn)) return false;
    }
    if ($script === '' || $script[0] !== '/' || preg_match('#/(?:\.{1,2}(?:/|$)|/|$)|[\x00\r\n]#', $script) !== 0) return false;
    if (!csm_trusted_list(CSMShieldPaths::EXEMPT)) return false;
    $homes = @file(CSMShieldPaths::EXEMPT);
    if (!is_array($homes)) return false;
    foreach ($homes as $line) {
        $home = rtrim($line, "\n");
        if (substr_count($home, '/') < 2 || strpos($script, $home . '/') !== 0) continue;
        $resolved = @realpath($script);
        return $resolved !== false && strpos($resolved, $home . '/') === 0;
    }
    return false;
}
function csm_trusted_list($path) {
    $dir = @lstat(dirname($path));
    $list = @lstat($path);
    $owner = 0;
    return $dir && $list && $dir['uid'] === $owner && $list['uid'] === $owner &&
        ($dir['mode'] & 0170022) === 0040000 && ($list['mode'] & 0170022) === 0100000;
}
// .user.ini entries reach only scripts inside the document root; .htaccess
// entries their subtree. The command line reads no per-directory settings.
function csm_prelude_for($script) {
    if (PHP_SAPI === 'cli') return null;
    if (PHP_SAPI === 'phpdbg' || PHP_SAPI === 'cli-server' || !csm_trusted_list(CSMShieldPaths::PRELUDES)) return null;
    if (!function_exists('json_decode')) return null;
    $list = json_decode(@file_get_contents(CSMShieldPaths::PRELUDES), true);
    if (!is_array($list)) return null;
    $dir = dirname($script);
    $resolved = @realpath($script);
    if ($resolved === false) return null;
    $root = !empty($_SERVER['DOCUMENT_ROOT']) ? @realpath($_SERVER['DOCUMENT_ROOT']) : false;
    $best = null;
    foreach ($list as $entry) {
        if (!isset($entry['dir'], $entry['prelude'], $entry['kind'], $entry['file_id'])) continue;
        $d = $entry['dir'];
        if (!is_string($d) || $d === '' || ($dir !== $d && strpos($dir, $d . '/') !== 0) ||
            strpos($resolved, $d . '/') !== 0) continue;
        if ($entry['kind'] === 'user_ini') {
            if (PHP_SAPI === 'apache2handler') continue;
            if ($root === false || ($d !== $root && strpos($d, rtrim($root, '/') . '/') !== 0)) continue;
        } elseif ($entry['kind'] !== 'htaccess') {
            continue;
        }
        if ($best === null || strlen($d) > strlen($best['dir'])) $best = $entry;
    }
    return $best;
}

// PHP includes by name. Give it the open file checked against the daemon's
// record, while keeping __FILE__, __DIR__ and include_once at the plugin path.
class CSMShieldPreludeStream {
    public $context;
    private static $file;
    private static $path;

    public static function prepare($entry) {
        foreach (array('fopen', 'fstat', 'fclose', 'realpath', 'is_file', 'stream_wrapper_register', 'stream_wrapper_unregister') as $fn) {
            if (!function_exists($fn)) return false;
        }
        $path = $entry['prelude'];
        if ($path === __FILE__ || @realpath($path) !== $path || !@is_file($path)) return false;
        $file = @fopen($path, 'rbne');
        if (!$file) return false;
        $st = fstat($file);
        if (!$st || ($st['mode'] & 0170000) !== 0100000 ||
            $st['dev'] . ':' . $st['ino'] . ':' . $st['uid'] !== $entry['file_id'] ||
            !@stream_wrapper_register('csmshield', __CLASS__)) {
            fclose($file);
            return false;
        }
        self::$file = $file;
        self::$path = $path;
        return true;
    }

    public static function release() {
        stream_wrapper_unregister('csmshield');
        fclose(self::$file);
        self::$file = null;
    }

    public function stream_open($path, $mode, $options, &$opened_path) {
        $opened_path = self::$path;
        return $path === 'csmshield://prelude' && $mode === 'rb';
    }

    public function stream_read($count) { return fread(self::$file, $count); }
    public function stream_eof() { return feof(self::$file); }
    public function stream_stat() { return fstat(self::$file); }
    public function stream_set_option($option, $arg1, $arg2) { return false; }
}
function csm_block($type, $script, $details) {
    // Only a verified exemption can reverse the decision.
    $exempt = false;
    try {
        $exempt = @csm_exempt($script);
    } catch (Throwable $e) {
    } catch (Exception $e) {
    }
    if ($exempt) {
        csm_log_event('EXEMPT_' . $type, $script, $details);
        return;
    }
    csm_log_event($type, $script, $details);
    csm_deny();
}
function csm_deny() {
    // Even function_exists can be disabled. PHP before 5.4 lacks
    // http_response_code, and early PHP 5.2 lacks PHP_VERSION_ID.
    $status = false;
    try {
        if (@PHP_VERSION_ID >= 50400) $status = @http_response_code(403);
    } catch (Throwable $e) {
    } catch (Exception $e) {
    }
    if (!$status) {
        try {
            @header('HTTP/1.1 403 Forbidden', true, 403);
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }
    }
    echo "<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><p>PHP execution is not allowed from this location.</p><hr><small>Security Policy</small></body></html>";
    exit;
}
function csm_log_field($value) {
    return str_replace(array("\r", "\n"), ' ', $value);
}
function csm_log_event($type, $script, $details) {
    // PHP 8 throws for disabled functions. Older versions can print a
    // warning that sends the headers before the Shield can set a 403.
    try {
        @csm_send_event($type, $script, $details);
    } catch (Throwable $e) {
    } catch (Exception $e) {
    }
}

function csm_send_event($type, $script, $details) {
    // Disabled formatters return null on older PHP. Do not send a partial event.
    foreach (array('date', 'sprintf', 'str_replace', 'substr') as $fn) {
        if (!function_exists($fn)) return;
    }
    // Bind quieting evidence to this event, not a later read by the daemon.
    $digest = '-';
    if ($type === 'WEBSHELL_PARAM' && function_exists('hash') && function_exists('file_get_contents')) {
        $source = @file_get_contents($script, false, null, 0, 65537);
        if ($source !== false && strlen($source) <= 65536) $digest = hash('sha256', $source);
    }
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '-';
    $uri = isset($_SERVER['REQUEST_URI']) ? substr($_SERVER['REQUEST_URI'], 0, 200) : '-';
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr($_SERVER['HTTP_USER_AGENT'], 0, 100) : '-';
    $line = sprintf("[%s] %s sha256=%s ip=%s script=%s uri=%s ua=%s details=%s\n",
        date('Y-m-d H:i:s'), csm_log_field($type), $digest, csm_log_field($ip), csm_log_field($script),
        csm_log_field($uri), csm_log_field($ua), csm_log_field($details));
    $socket = false;
    if (function_exists('stream_socket_client')) $socket = @stream_socket_client('udg://' . CSMShieldPaths::SOCKET, $errno, $errstr, 0.05);
    if ($socket === false) { if (!defined('CSM_SHIELD_LOG_WARNED')) { define('CSM_SHIELD_LOG_WARNED', true); error_log('CSM PHP Shield: event socket unavailable'); } return; }
    $sent = @stream_set_blocking($socket, false) ? @fwrite($socket, $line) : false;
    @fclose($socket);
    if ($sent !== strlen($line) && !defined('CSM_SHIELD_LOG_WARNED')) { define('CSM_SHIELD_LOG_WARNED', true); error_log('CSM PHP Shield: event socket write failed'); }
}

try {
    @define('CSM_SHIELD_VERSION', '2.4.0');
    @define('CSM_SHIELD_SOCKET', CSMShieldPaths::SOCKET);
    @define('CSM_SHIELD_CONF', CSMShieldPaths::CONF);
    @define('CSM_SHIELD_EXEMPT', CSMShieldPaths::EXEMPT);
    @define('CSM_SHIELD_PRELUDES', CSMShieldPaths::PRELUDES);
} catch (Throwable $e) {
} catch (Exception $e) {
}
// A displayed warning can send a 200 before a block sets 403. Keep the
// fatal errors that PHP 8 leaves visible under @, subject to the site's mask.
$csm_level = null;
$csm_display = null;
$csm_quiet = false;
try {
    // Probe separately: @ changes the level and function_exists can be disabled.
    if (@error_reporting() !== null) {
        $csm_mask = error_reporting() & (E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_USER_ERROR | E_RECOVERABLE_ERROR);
        $csm_level = error_reporting($csm_mask);
        if (error_reporting() !== $csm_mask) $csm_level = null;
    }
    // Older PHP can disable or lock the level. Hide output without losing the log.
    if ($csm_level === null) {
        $csm_display = @ini_set('display_errors', '0');
        if ($csm_display === false) $csm_display = null;
    }
    $csm_quiet = $csm_level !== null || $csm_display !== null;
    if (!$csm_quiet) {
        $csm_current = @ini_get('display_errors');
        $csm_quiet = $csm_current === '0' || $csm_current === '';
    }
} catch (Throwable $e) {
} catch (Exception $e) {
}
try {
    $csm_script = isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
    if ($csm_script !== '' && $csm_script !== __FILE__) {
        if ($csm_quiet) csm_checks($csm_script);
        else @csm_checks($csm_script);
    }
} catch (Throwable $e) {
} catch (Exception $e) {}
if ($csm_level !== null) error_reporting($csm_level);
if ($csm_display !== null) ini_set('display_errors', $csm_display);
unset($csm_level, $csm_mask, $csm_display, $csm_quiet, $csm_current);
// Plugin prelude after the checks, at file scope as auto_prepend_file would run it.
if (isset($csm_script) && $csm_script !== '' && $csm_script !== __FILE__) {
    $csm_prelude = null;
    try {
        $csm_prelude = csm_prelude_for($csm_script);
        if ($csm_prelude !== null && !CSMShieldPreludeStream::prepare($csm_prelude)) $csm_prelude = null;
    } catch (Throwable $e) {
        $csm_prelude = null;
    } catch (Exception $e) {
        $csm_prelude = null;
    }
    // No finally: the Shield also loads into PHP 5 versions without it.
    if ($csm_prelude !== null) {
        try {
            include_once 'csmshield://prelude';
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }
        try {
            CSMShieldPreludeStream::release();
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }
    }
    unset($csm_prelude);
}
endif;
unset($csm_shared_cli);
`

func ensurePHPShieldEventLog() error {
	// The shared CageFS directory is traversable but never tenant-writable. PHP
	// pools can send datagrams to the daemon-owned socket, while the daemon is
	// the only process that can create, truncate, or append events.log.
	if err := ensurePHPShieldDirectory(phpShieldEventDir, phpShieldEventDirMode); err != nil {
		return fmt.Errorf("preparing PHP Shield event dir: %w", err)
	}
	if err := securePHPShieldEventSocketPath(); err != nil {
		return err
	}
	// #nosec G304 G302 -- fixed archive path; O_NOFOLLOW rejects a planted
	// symlink left from the older world-writable event-directory layout.
	f, err := os.OpenFile(phpShieldEventLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, phpShieldEventLogMode)
	if err != nil {
		return fmt.Errorf("creating PHP Shield event log: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("checking PHP Shield event log: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("PHP Shield event log is not a regular file")
	}
	var stat syscall.Stat_t
	// #nosec G115 -- Fd() of a successfully opened file is a small non-negative descriptor.
	if err := syscall.Fstat(int(f.Fd()), &stat); err != nil {
		_ = f.Close()
		return fmt.Errorf("checking PHP Shield event log links: %w", err)
	}
	if stat.Nlink != 1 {
		_ = f.Close()
		return fmt.Errorf("PHP Shield event log has multiple hard links")
	}
	if os.Geteuid() == 0 {
		if err := f.Chown(0, 0); err != nil {
			_ = f.Close()
			return fmt.Errorf("setting root ownership on PHP Shield event log: %w", err)
		}
	}
	if err := f.Chmod(phpShieldEventLogMode); err != nil {
		_ = f.Close()
		return fmt.Errorf("setting PHP Shield event log mode: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing PHP Shield event log: %w", err)
	}
	return nil
}

func securePHPShieldEventSocketPath() error {
	info, err := os.Lstat(phpShieldEventSocketPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking PHP Shield event socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("PHP Shield event socket path is not a socket")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if os.Geteuid() != 0 || !ok || stat.Uid == 0 {
		return nil
	}
	// The previous runtime directory was tenant-writable. Remove a socket left
	// by a tenant before the new Shield can deliver security events to it.
	if err := os.Remove(phpShieldEventSocketPath); err != nil {
		return fmt.Errorf("removing foreign PHP Shield event socket: %w", err)
	}
	return nil
}

func ensurePHPShieldDirectory(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	switch {
	case os.IsNotExist(err):
		// #nosec G301 -- the fixed mode grants traversal but no directory writes.
		if mkErr := os.Mkdir(path, mode); mkErr != nil {
			return mkErr
		}
	case err != nil:
		return err
	case !info.IsDir() || info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s is not a real directory", path)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 0, 0); err != nil {
			return fmt.Errorf("setting root ownership on %s: %w", path, err)
		}
	}
	// #nosec G302 -- fixed root-owned runtime directory mode.
	return os.Chmod(path, mode)
}

// filepath.Glob hides I/O errors. Uninstall must keep the script if it
// cannot tell whether a PHP version still has a setting that loads it.
func globShieldIni(pattern string) ([]string, error) {
	// Only the PHP version component varies in phpshield.IniDirGlobs.
	candidates := []string{pattern}
	if i := strings.IndexAny(pattern, "*?["); i >= 0 {
		root, _ := filepath.Split(pattern[:i])
		version, rest, _ := strings.Cut(pattern[len(root):], "/")
		entries, err := os.ReadDir(root)
		if os.IsNotExist(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		candidates = nil
		for _, entry := range entries {
			match, err := filepath.Match(version, entry.Name())
			if err != nil {
				return nil, err
			}
			if match {
				candidates = append(candidates, filepath.Join(root, entry.Name(), rest))
			}
		}
	}
	// Disable can remove the settings it found even when uninstall must
	// stop and keep the script.
	var paths []string
	var scanErr error
	for _, path := range candidates {
		_, err := os.Lstat(path)
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
			continue
		}
		if err != nil {
			scanErr = errors.Join(scanErr, err)
			continue
		}
		paths = append(paths, path)
	}
	return paths, scanErr
}

func discoverPHPShieldIniDirs() []string {
	seen := make(map[string]struct{})
	for _, pattern := range phpShieldIniDirGlobs {
		matches, _ := filepath.Glob(pattern)
		for _, match := range matches {
			info, err := os.Stat(match)
			if err != nil || !info.IsDir() {
				continue
			}
			seen[match] = struct{}{}
		}
	}

	dirs := make([]string, 0, len(seen))
	for dir := range seen {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

// writePHPShieldIniFiles returns how many PHP versions are set to load the
// Shield and the ini directories whose setting it wrote. An unchanged file
// is left alone, so its PHP-FPM needs no restart.
func writePHPShieldIniFiles(pinDirs []string) (deployed int, changed []string, err error) {
	iniContent := phpshield.IniContent(phpShieldPath, pinDirs)
	for _, iniDir := range discoverPHPShieldIniDirs() {
		if refused, refusal := refusedShieldIni(iniDir); refused {
			err = errors.Join(err, refusal)
			continue
		}
		iniPath := filepath.Join(iniDir, phpshield.IniName)
		if info, statErr := os.Lstat(iniPath); statErr == nil && info.Mode().IsRegular() && info.Size() == int64(len(iniContent)) {
			if current, readErr := os.ReadFile(iniPath); readErr == nil && string(current) == iniContent { // #nosec G304 -- fixed regular file in a root-owned PHP scan directory.
				deployed++
				continue
			}
		}
		// A master starting during installation must never see a truncated ini.
		if writeErr := atomicio.AtomicWrite(iniPath, 0644, []byte(iniContent)); writeErr != nil {
			err = errors.Join(err, fmt.Errorf("writing %s: %w", iniPath, writeErr))
			continue
		}
		fmt.Printf("  Configured: %s\n", iniPath)
		deployed++
		changed = append(changed, iniDir)
	}
	return deployed, changed, err
}

func shieldWebServer(cfg *config.Config) platform.WebServer {
	// The CLI runs without the daemon's platform overrides. A config that
	// does not load must not fail the change, so detection fills in.
	if cfg != nil && platform.WebServer(cfg.WebServer.Type) != platform.WSNone {
		return platform.WebServer(cfg.WebServer.Type)
	}
	return platform.Detect().WebServer
}

func (inst *Installer) restartWebPHP() error {
	cfg, loadErr := inst.loadPHPShieldConfig()
	if loadErr != nil {
		cfg = nil
	}
	server := shieldWebServer(cfg)
	if server == platform.WSLiteSpeed {
		if err := safepath.TouchRegular(phpShieldLSPHPRestartFile, 0o644); err != nil {
			return fmt.Errorf("restart LiteSpeed PHP manually: %w", err)
		}
		fmt.Println("  LiteSpeed PHP restart requested")
		return nil
	}
	// Not only for Apache: nginx may pass its PHP requests to one.
	reloaded, err := inst.ops().reloadApache()
	if reloaded {
		fmt.Println("  Apache reload requested")
	} else if err == nil && server == platform.WSApache {
		fmt.Println("  Apache is not running as a service. If you started it another way, reload it yourself")
	}
	return err
}

func (inst *Installer) restartShieldPHP(dirs []string) error {
	if len(dirs) == 0 {
		return nil
	}
	return errors.Join(inst.restartWebPHP(), inst.restartShieldFPM(dirs))
}

// A reload re-executes the master with its old start time, so only a
// restart lets coverage checks establish that it read the new setting.
func (inst *Installer) restartShieldFPM(dirs []string) error {
	ops := inst.ops()
	var done []string
	var err error
	masters, scanErr := phpshield.FPMMasters(phpShieldProcRoot)
	if scanErr != nil {
		err = errors.Join(err, fmt.Errorf("incomplete PHP-FPM scan, verify affected services manually: %w", scanErr))
	}
	// A single write or unlink affects every master sharing the directory.
	// Expand only known installation paths, never paths from process titles.
	var affected []string
	for _, dir := range dirs {
		affected = append(affected, phpshield.SharedIniDirs(dir, phpShieldIniDirGlobs)...)
	}
	for _, m := range masters {
		if m.IniDir == "" || !slices.Contains(affected, m.IniDir) || slices.Contains(done, m.Unit) {
			continue
		}
		if m.Unit == "" {
			err = errors.Join(err, fmt.Errorf("restart PHP-FPM for %s manually", m.IniDir))
			continue
		}
		done = append(done, m.Unit)
		if runErr := ops.runCommand("systemctl", "restart", m.Unit); runErr != nil {
			err = errors.Join(err, fmt.Errorf("restart %s manually: %w", m.Unit, runErr))
			continue
		}
		fmt.Printf("  Restarted %s\n", m.Unit)
	}
	return err
}

// InstallPHPShield deploys the PHP runtime protection shield.
// Adds auto_prepend_file to the global PHP configuration.
//
// All files written here are consumed by the PHP interpreter running as
// the hosting user (cpaneluser, www-data, apache, etc.). Shield files
// and .ini entries must be world-readable so every PHP pool can load
// them; the gosec warnings on this function are suppressed per line
// with reference to this constraint.
func (inst *Installer) InstallPHPShield() error {
	fmt.Println("\n=== PHP Shield - Runtime Protection ===")
	return inst.installPHPShield(false)
}

// RedeployPHPShield updates the installed script without changing PHP settings.
func (inst *Installer) RedeployPHPShield() error {
	return inst.installPHPShield(true)
}

func (inst *Installer) installPHPShield(redeploy bool) error {
	lock, err := modsec.LockPHPShield()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if !redeploy {
		// #nosec G301 -- script parent must be accessible to PHP workers.
		if err := os.MkdirAll(filepath.Dir(phpShieldPath), 0755); err != nil {
			return fmt.Errorf("creating shield directory: %w", err)
		}
	}
	cfg, loadErr := inst.loadPHPShieldConfig()
	if err := inst.deployPHPShield(cfg, redeploy); err != nil {
		if errors.Is(err, errShieldMigrationDeferred) {
			retry := "csm install --php-shield"
			if redeploy {
				retry = "csm install --php-shield-only"
			}
			fmt.Fprintf(os.Stderr, "  Warning: %v. Kept the old Shield. Fix the config and rerun %s.\n", err, retry)
			return nil
		}
		return err
	}
	if err := ensurePHPShieldRuntimePaths(); err != nil {
		return err
	}
	if redeploy {
		if loadErr != nil {
			fmt.Fprintln(os.Stderr, "  Warning: cannot load config. Exemptions unchanged. Fix the config and rerun csm install --php-shield-only.")
		}
		fmt.Printf("PHP Shield updated: %s\n", phpShieldPath)
		return nil
	}

	fmt.Printf("  Deployed: %s\n", phpShieldPath)
	if loadErr == nil {
		inst.deployShieldConfig()
	} else {
		fmt.Fprintln(os.Stderr, "  Warning: cannot load config. PHP Shield policy and monitoring unchanged. Fix the config and rerun csm install --php-shield.")
	}

	deployed, configureErr := inst.configureShieldPHP(cfg)

	if deployed == 0 && configureErr == nil {
		fmt.Println("  Warning: no PHP versions found to configure. Deploy manually:")
		fmt.Printf("  echo 'auto_prepend_file = %s' > /path/to/php.d/zzz_csm_shield.ini\n", phpShieldPath)
	} else if deployed > 0 {
		fmt.Printf("  PHP Shield configured for %d PHP installations\n", deployed)
	}

	var patchErr error
	if loadErr == nil {
		patchErr = inst.patchConfigPHPShield(true)
	}
	return errors.Join(configureErr, patchErr)
}

// EnablePHPShield re-creates .ini files and enables config monitoring.
func (inst *Installer) EnablePHPShield() error {
	if inst.ops().getuid() != 0 {
		return fmt.Errorf("must be run as root")
	}
	lock, lockErr := modsec.LockPHPShield()
	if lockErr != nil {
		return lockErr
	}
	defer func() { _ = lock.Close() }()
	// Reinstall the current Shield even when an older copy exists. This keeps
	// its event transport in sync with the daemon before runtime paths are
	// hardened for the socket-only protocol.
	// #nosec G301 -- /opt/csm root, consistent with other install paths.
	if err := os.MkdirAll(filepath.Dir(phpShieldPath), 0755); err != nil {
		return fmt.Errorf("creating shield directory: %w", err)
	}
	cfg, err := inst.loadPHPShieldConfig()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if err := inst.deployPHPShield(cfg, false); err != nil {
		return err
	}
	if err := ensurePHPShieldRuntimePaths(); err != nil {
		return err
	}

	inst.deployShieldConfig()
	deployed, configureErr := inst.configureShieldPHP(cfg)

	if err := errors.Join(configureErr, inst.patchConfigPHPShield(true)); err != nil {
		return err
	}

	fmt.Printf("PHP Shield enabled for %d PHP installations\n", deployed)
	fmt.Println("Restart CSM: systemctl restart csm.service")
	return nil
}

// DisablePHPShield keeps the script for easy re-enable.
func (inst *Installer) DisablePHPShield() error {
	ops := inst.ops()
	if ops.getuid() != 0 {
		return fmt.Errorf("must be run as root")
	}
	lock, err := modsec.LockPHPShield()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := ops.removeApacheShield(); err != nil {
		return err
	}

	var paths, removed []string
	var removeErr error
	for _, pattern := range phpShieldIniDirGlobs {
		found, err := ops.glob(filepath.Join(pattern, phpshield.IniName))
		if err != nil {
			removeErr = errors.Join(removeErr, fmt.Errorf("finding PHP Shield configuration: %w", err))
		}
		paths = append(paths, found...)
	}
	for _, path := range paths {
		if err := ops.remove(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				removeErr = errors.Join(removeErr, fmt.Errorf("removing %s: %w", path, err))
			}
			continue
		}
		removed = append(removed, filepath.Dir(path))
	}
	restartErr := inst.restartShieldPHP(removed)
	patchErr := inst.patchConfigPHPShield(false)
	if patchErr == nil {
		cfg, loadErr := inst.loadPHPShieldConfig()
		if loadErr != nil {
			patchErr = fmt.Errorf("verifying PHP Shield is disabled: %w", loadErr)
		} else if cfg.PHPShield.Enabled {
			patchErr = fmt.Errorf("a file in %s still sets php_shield.enabled, so CSM adds the Shield again. Set it to false there and restart CSM", cfg.ConfigDir)
		}
	}
	if err := errors.Join(removeErr, restartErr, patchErr); err != nil {
		return err
	}

	fmt.Println("PHP Shield disabled (ini files removed, shield PHP file preserved)")
	fmt.Println("Restart CSM: systemctl restart csm.service (puts back the per-directory prepend settings CSM switched off)")
	return nil
}

// RestorePHPShieldOverrides puts back the per-directory prepend settings the
// Shield response switched off. Package removal runs it after stopping the
// daemon; a running daemon would switch them straight off again.
func (inst *Installer) RestorePHPShieldOverrides() error {
	ops := inst.ops()
	if ops.getuid() != 0 {
		return fmt.Errorf("must be run as root")
	}
	if ops.daemonLive() {
		return fmt.Errorf("csm.service is running; stop it first, or disable PHP Shield and restart csm instead")
	}
	lock, err := modsec.LockPHPShield()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	release, err := ops.acquireStateLock(inst.StatePath)
	if err != nil {
		return fmt.Errorf("acquiring stopped daemon state lock: %w", err)
	}
	defer release()
	restored, err := ops.restoreShieldOverrides(inst.StatePath)
	if err != nil {
		return err
	}
	fmt.Printf("%d per-directory PHP prepend setting line(s) restored\n", restored)
	return nil
}

// patchConfigPHPShield sets php_shield.enabled in csm.yaml while preserving the
// operator's formatting and re-signing the config integrity hash.
func (inst *Installer) patchConfigPHPShield(enabled bool) error {
	confDir, err := resolveConfDirFromArgs(os.Args)
	if err != nil {
		return fmt.Errorf("resolving conf.d: %w", err)
	}

	// #nosec G304 -- installer operates on the operator-selected CSM config.
	data, err := os.ReadFile(inst.ConfigPath)
	if err != nil {
		return fmt.Errorf("reading config: %w", err)
	}
	edited, err := editPHPShieldEnabledYAML(data, enabled)
	if err != nil {
		return fmt.Errorf("editing config: %w", err)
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

func editPHPShieldEnabledYAML(data []byte, enabled bool) ([]byte, error) {
	if hasPHPShield, err := yamlHasTopLevelKey(data, "php_shield"); err != nil {
		return nil, err
	} else if !hasPHPShield {
		return config.YAMLEdit(data, []config.YAMLChange{
			{Path: []string{"php_shield"}, Value: map[string]bool{"enabled": enabled}},
		})
	}
	return config.YAMLEdit(data, []config.YAMLChange{
		{Path: []string{"php_shield", "enabled"}, Value: enabled},
	})
}

func yamlHasTopLevelKey(data []byte, key string) (bool, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return false, err
	}
	if len(root.Content) == 0 {
		return false, fmt.Errorf("empty YAML document")
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return false, fmt.Errorf("YAML document root must be a mapping")
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value == key {
			return true, nil
		}
	}
	return false, nil
}

// deployShieldConfig generates /opt/csm/shield.conf.php with allowed IPs from
// main config. An existing file belongs to the operator and is left alone.
func (inst *Installer) deployShieldConfig() {
	if _, err := os.Lstat(phpShieldConfPath); err == nil {
		fmt.Printf("  Shield config: %s kept (edit its allowed IPs by hand after changing infra_ips)\n", phpShieldConfPath)
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "  Warning: could not inspect shield config: %v\n", err)
		return
	}
	cfg, err := config.LoadWithDir(inst.ConfigPath, resolveConfDir())
	if err != nil {
		return
	}

	var ips string
	for _, ip := range cfg.InfraIPs {
		ips += fmt.Sprintf("    '%s',\n", ip)
	}

	confContent := fmt.Sprintf(`<?php
// CSM Shield config - generated by csm install --php-shield
// Edit this file to customize blocked paths or allowed IPs. CSM never
// rewrites it once it exists, so allowed IPs do not follow infra_ips.
// Changes take effect immediately (PHP re-reads on each request).
return array(
    'blocked_paths' => array(
        '/wp-content/uploads/',
        '/wp-content/upgrade/',
        '/tmp/',
        '/dev/shm/',
        '/var/tmp/',
    ),
    'allowed_ips' => array(
%s    ),
);
`, ips)

	// Exclusive creation also protects files and symlinks created while
	// loading the main config; an earlier existence check is not enough.
	// #nosec G302 G304 G703 -- operator-owned Shield config, read by every PHP pool.
	f, err := os.OpenFile(phpShieldConfPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if errors.Is(err, os.ErrExist) {
		fmt.Printf("  Shield config: %s kept (edit its allowed IPs by hand after changing infra_ips)\n", phpShieldConfPath)
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "  Warning: could not create shield config: %v\n", err)
		return
	}
	_, writeErr := f.WriteString(confContent)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		fmt.Fprintf(os.Stderr, "  Warning: could not write shield config: %v\n", err)
		return
	}
	fmt.Printf("  Shield config: %s (%d infra IPs allowlisted)\n", phpShieldConfPath, len(cfg.InfraIPs))
}

// systemdUnitPath is where the daemon's service unit is installed.
var systemdUnitPath = "/etc/systemd/system/csm.service"

// systemdSandboxRoot is the filesystem root the unit's writable grants
// resolve against.
var systemdSandboxRoot = "/"

// writeSystemdServiceUnit replaces the service unit atomically: systemd
// (daemon-reload, a concurrent systemctl) must never read a truncated or
// half-written unit, which a plain in-place write exposed on every rehash.
//
// The grants the unit requires are created first: rehash refreshes the unit on
// hosts that were installed before a grant existed, and systemd will not start
// a unit whose unprefixed writable path is missing.
func writeSystemdServiceUnit(content string) error {
	for _, dir := range systemdUnitRequiredWritableDirs(content) {
		path := filepath.Join(systemdSandboxRoot, dir)
		if err := makeRuntimeDir(path); err != nil {
			return fmt.Errorf("creating sandbox grant %s: %w", dir, err)
		}
	}
	// systemd ignores an absent optional grant for the life of the service.
	// An upgrade of an installed Shield needs this directory before restart.
	if _, err := os.Stat(filepath.Join(systemdSandboxRoot, phpshield.ScriptPath)); err == nil {
		if dirErr := phpshield.EnsureExemptDir(filepath.Join(systemdSandboxRoot, phpshield.ExemptDir)); dirErr != nil {
			return dirErr
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return writeFileAtomic(systemdUnitPath, []byte(content), 0o644)
}
