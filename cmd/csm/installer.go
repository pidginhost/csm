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
// Fails open: errors don't break sites. See configs/php_shield.php for docs.
try {
    define('CSM_SHIELD_VERSION', '2.4.0');
    define('CSM_SHIELD_SOCKET', '/var/log/csm-php-shield/events.sock');
    define('CSM_SHIELD_CONF', '/opt/csm/shield.conf.php');
    define('CSM_SHIELD_EXEMPT', '/opt/csm/shield/exempt');
    define('CSM_SHIELD_PRELUDES', '/opt/csm/shield/preludes.json');
    $csm_script = isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
    if ($csm_script !== '' && $csm_script !== __FILE__) csm_checks($csm_script);
} catch (Throwable $e) {
} catch (Exception $e) {}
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
function csm_checks($csm_script) {
    // Load config
    $csm_conf = array('blocked_paths' => array('/wp-content/uploads/','/wp-content/upgrade/','/tmp/','/dev/shm/','/var/tmp/'), 'allowed_ips' => array());
    if (@file_exists(CSM_SHIELD_CONF)) { $c = @include CSM_SHIELD_CONF; if (is_array($c)) { if (isset($c['blocked_paths']) && is_array($c['blocked_paths'])) $csm_conf['blocked_paths'] = $c['blocked_paths']; if (isset($c['allowed_ips']) && is_array($c['allowed_ips'])) $csm_conf['allowed_ips'] = $c['allowed_ips']; } }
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
    register_shutdown_function(function() {
        $e = error_get_last();
        if ($e !== null && $e['type'] === E_ERROR && strpos($e['message'], 'eval()') !== false) {
            csm_log_event('EVAL_FATAL', $e['file'], 'Fatal in eval(): ' . substr($e['message'], 0, 200));
        }
    });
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
        'call' => false, 'named' => array(), 'sunk' => array(), 'called' => array(),
        'scope' => 0, 'scopes' => array(), 'functions' => 0, 'opening' => 0, 'globals' => array(), 'alias' => array(), 'namespace' => false);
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
            $buffer = (string) substr($buffer, strlen($read) - strlen($open));
            $open = '<?php ';
            $step = $piece;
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
    foreach ($tokens as $i => $token) {
        if (is_array($token)) {
            if ($token[0] === T_CURLY_OPEN || $token[0] === T_DOLLAR_OPEN_CURLY_BRACES) {
                $open[] = '$';
                $nested++;
            }
        } elseif ($token === '{' || $token === '(' || $token === '[') {
            $open[] = $token;
        } elseif ($token === '}' || $token === ')' || $token === ']') {
            if (array_pop($open) === '$') $nested--;
        } elseif ($nested === 0) {
            if ($token === ';' && (!$open || end($open) === '{')) $cut = $i + 1;
            if ($token === ',') $item = $i + 1;
        }
    }
    // shortcut: a statement of this many tokens is read in parts, so the memory stays bounded.
    return $cut === 0 && count($tokens) > 65536 ? $item : $cut;
}

/**
 * Add what the first $count tokens show to $facts. Returns false once the
 * code ends at __halt_compiler, which only data follows.
 */
function csm_inspect_tokens($tokens, $count, &$facts) {
    $sinks = array('system' => 1, 'passthru' => 1, 'shell_exec' => 1, 'proc_open' => 1, 'popen' => 1, 'exec' => 1);
    $decoders = array('gzinflate' => 1, 'gzuncompress' => 1, 'gzdecode' => 1, 'str_rot13' => 1,
        'base64_decode' => 1, 'openssl_decrypt' => 1);
    // Ordinary libraries use these near an eval, so they count only inside its argument.
    $unpackers = array('hex2bin' => 1, 'pack' => 1, 'urldecode' => 1, 'rawurldecode' => 1,
        'convert_uudecode' => 1, 'bzdecompress' => 1, 'strrev' => 1, 'html_entity_decode' => 1);
    // The argument at this position names, or on old PHP versions is, the code to run.
    $callers = array('call_user_func' => 0, 'call_user_func_array' => 0, 'array_map' => 0, 'assert' => 0,
        'register_shutdown_function' => 0, 'forward_static_call' => 0, 'forward_static_call_array' => 0, 'ob_start' => 0,
        'array_filter' => 1, 'array_walk' => 1, 'array_walk_recursive' => 1, 'array_reduce' => 1,
        'usort' => 1, 'uasort' => 1, 'uksort' => 1, 'preg_replace_callback' => 1, 'iterator_apply' => 1);
    $qualified = defined('T_NAME_FULLY_QUALIFIED') ? constant('T_NAME_FULLY_QUALIFIED') : -1;
    $relative = defined('T_NAME_RELATIVE') ? constant('T_NAME_RELATIVE') : -1;
    $pass = csm_pass();

    // The server sets these, not the visitor.
    $fixed = array('document_root' => 1, 'script_filename' => 1, 'request_time' => 1, 'request_time_float' => 1);
    $evalEnd = 0;
    $named = $facts['namespace'];
    $more = true;
    $code = array();
    $key = -1;
    for ($i = 0; $i < $count; $i++) {
        if (!is_array($tokens[$i])) {
            // Only a complete key counts, not the start of an expression.
            if ($tokens[$i] === ']' && $key === count($code) - 1) $code[$key - 2][1] = '$_SERVER_FIXED';
            // namespace { ... } returns to the global namespace.
            if ($tokens[$i] === '{' && $code && $code[count($code) - 1][0] === T_NAMESPACE) $named = false;
            $code[] = array(0, $tokens[$i]);
            continue;
        }
        $id = $tokens[$i][0];
        if ($id === T_WHITESPACE || $id === T_COMMENT || $id === T_DOC_COMMENT) continue;
        if ($id === T_HALT_COMPILER) {
            $more = false;
            break;
        }
        $text = $tokens[$i][1];
        if ($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE || $id === T_INLINE_HTML) {
            // A binary prefix is outside the quotes. A B inside is part of the name.
            $name = '';
            $literal = '';
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $start = ($text[0] === 'b' || $text[0] === 'B') ? 2 : 1;
                $name = strtolower(substr($text, $start, -1));
                if ($name === 'php://input') $facts['request'] = true;
                // Keep empty strings distinct from other literals in joined names.
                if ($name === '') $literal = '""';
                $name = ltrim($name, '\\');
            }
            $text = isset($sinks[$name]) ? "'" . $name : $literal;
            if ($name !== '' && $name[0] === '_' && csm_is_request('$' . strtoupper($name))) {
                $prev = $code ? $code[count($code) - 1][1] : '';
                $var = count($code) > 1 ? $code[count($code) - 2][1] : '';
                if (($prev === '[' && $var === '$GLOBALS') || ($prev === '{' && $var === '$')) $facts['request'] = true;
            } elseif (isset($fixed[$name]) && count($code) > 1 && $code[count($code) - 1][1] === '[' &&
                $code[count($code) - 2][1] === '$_SERVER') {
                $key = count($code);
            }
        }
        if ($id === T_STRING_VARNAME && csm_is_request('$' . $text)) $facts['request'] = true;
        // Before PHP 8 a leading backslash is a separate token. Keep the
        // wrapper together so nested calls have the same boundaries.
        $n = count($code);
        if ($n && $code[$n - 1][0] === T_NAMESPACE && $id !== T_NS_SEPARATOR) $named = true;
        if ($id === T_STRING && $n && $code[$n - 1][0] === T_NS_SEPARATOR && isset($pass[strtolower($text)]) &&
            ($n === 1 || ($code[$n - 2][0] !== T_STRING && ($code[$n - 2][0] !== T_NAMESPACE || !$named)))) {
            array_pop($code);
            if ($n > 1 && $code[$n - 2][0] === T_NAMESPACE) array_pop($code);
            $text = '\\' . $text;
        } elseif ($id === $relative && !$named && isset($pass[strtolower(substr($text, 10))])) {
            // Outside a namespace, namespace\name is the global function.
            $id = $qualified;
            $text = substr($text, 9);
        }
        $code[] = array($id, $text);
    }
    // The rules look at most two tokens past the one they judge.
    $last = count($code);
    for ($i = 0; $i < 3; $i++) $code[] = array(0, '');

    for ($i = 0; $i < $last; $i++) {
        $id = $code[$i][0];
        $text = $code[$i][1];
        $next = $code[$i + 1][1];
        // Two functions may use one variable name for different things.
        if ($id === T_FUNCTION && $code[$i + ($next === '&' ? 2 : 1)][1] !== '(' &&
            ($i === 0 || $code[$i - 1][0] !== T_USE)) {
            $facts['opening'] = ++$facts['functions'];
        } elseif ($text === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
            $facts['scopes'][] = $facts['scope'];
            if ($facts['opening']) $facts['scope'] = $facts['opening'];
            $facts['opening'] = 0;
        } elseif ($text === '}') {
            $facts['scope'] = (int) array_pop($facts['scopes']);
        } elseif ($text === ';') {
            $facts['opening'] = 0;
        }
        $scope = $facts['scope'];
        if ($id === T_GLOBAL) {
            for ($j = $i + 1; $code[$j][0] === T_VARIABLE; $j += 2) $facts['globals'][$scope . $code[$j][1]] = '0' . $code[$j][1];
        }
        if ($id === T_NAMESPACE && $next !== '\\') $facts['namespace'] = $next !== '{';
        if ($text !== '' && $text[0] === "'") {
            // 'name'(...), ('name')(...) and $f = 'name'.
            if (csm_is_called($code, $i, $i + 1)) $facts['exec'] = true;
            foreach (csm_targets($code, $i, $i + 1) as $target) $facts['sunk'][$scope . $target] = true;
        } elseif ($id === T_VARIABLE) {
            if (csm_is_request($text)) {
                $facts['request'] = true;
                $end = csm_element_end($code, $i);
                if ($end > $i + 1 && csm_is_called($code, $i, $end)) $facts['call'] = true;
                foreach (csm_targets($code, $i, $end) as $target) $facts['named'][$scope . $target] = true;
            } elseif (csm_global_call($code, $i, $facts['namespace'])) {
                if (csm_is_called($code, $i, csm_element_end($code, $i))) $facts['called'][$scope . $text] = true;
            }
        } elseif ($text === "\x60") {
            $facts['exec'] = true;
        } elseif ($id === T_EVAL) {
            if ($next === '(' && csm_global_call($code, $i, $facts['namespace'])) {
                $facts['eval'] = true;
                if ($i >= $evalEnd) $evalEnd = csm_argument($code, $i + 2, 1);
            }
        } elseif ($next === '(' && ($id === T_STRING || $id === $qualified || $id === $relative)) {
            $name = strtolower(ltrim($text, '\\'));
            if ($id === $relative) {
                if ($facts['namespace']) continue;
                $name = substr($name, 10);
            }
            if (isset($facts['alias'][$name])) $name = 'system';
            if (!csm_global_call($code, $i, $facts['namespace'])) continue;
            if (isset($decoders[$name]) || ($i < $evalEnd && isset($unpackers[$name]))) $facts['decode'] = true;
            if (!isset($sinks[$name]) && !isset($callers[$name])) continue;
            if (isset($sinks[$name])) {
                $facts['exec'] = true;
                continue;
            }
            $j = csm_argument($code, $i + 2, $callers[$name]);
            csm_callback($code, $j, $pass, $name === 'assert', $facts);
        } elseif ($id === T_USE && $code[$i + 1][0] === T_FUNCTION) {
            for ($j = $i + 2; $j < $last && $code[$j][1] !== ';'; $j++) {
                if ($code[$j][0] === T_AS && isset($sinks[strtolower(ltrim($code[$j - 1][1], '\\'))])) {
                    $facts['alias'][strtolower($code[$j + 1][1])] = true;
                }
            }
        }
    }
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
    if ($previous === T_NS_SEPARATOR) {
        return $i === 1 || ($code[$i - 2][0] !== T_STRING && ($code[$i - 2][0] !== T_NAMESPACE || !$namespace));
    }
    return $previous !== T_OBJECT_OPERATOR && $previous !== T_DOUBLE_COLON && $previous !== T_FUNCTION && $previous !== T_NEW &&
        (!defined('T_NULLSAFE_OBJECT_OPERATOR') || $previous !== constant('T_NULLSAFE_OBJECT_OPERATOR'));
}

/**
 * Return the index after the variable at $i and its [key] parts.
 */
function csm_element_end($code, $i) {
    $i++;
    // Braces are the old spelling of an array key.
    while (isset($code[$i]) && ($code[$i][1] === '[' || $code[$i][1] === '{')) {
        $depth = 0;
        do {
            if ($code[$i][1] === '[' || $code[$i][1] === '{') $depth++;
            if ($code[$i][1] === ']' || $code[$i][1] === '}') $depth--;
            $i++;
        } while ($depth > 0 && isset($code[$i]));
    }
    // A key the piece does not close ends at the padding.
    return min($i, count($code) - 1);
}

/**
 * True if the value from $i up to $end is called as a function, directly or
 * from inside parentheses.
 */
function csm_is_called($code, $i, $end) {
    $end = csm_value_end($code, $i, $end, csm_pass(), true);
    return isset($code[$end]) && $code[$end][1] === '(';
}

/** Functions that return the text they are given. */
function csm_pass() {
    return array_flip(array('trim', 'ltrim', 'rtrim', 'stripslashes', 'strtolower', 'strval', 'urldecode', 'rawurldecode',
        'base64_decode', 'str_rot13', 'strrev', 'hex2bin', 'htmlspecialchars', 'html_entity_decode'));
}

/** Report if a text function's argument at $j is not its text. A label decides before the position. */
function csm_other_argument($code, $j, $later) {
    if ($code[$j][0] !== T_STRING || $code[$j + 1][1] !== ':') return $later;
    return !in_array($code[$j][1], array('string', 'value'), true);
}

// Earlier named arguments can contain calls and assignments of their own.
function csm_argument_open($code, $j) {
    for ($depth = 0; $j > 0; $j--) {
        if ($code[$j][1] === ')') $depth++;
        if ($code[$j][1] === '(' && --$depth < 0) break;
    }
    return $j;
}

// An assignment, print, include, yield, throw or arrow function takes the whole
// expression on its right, so a condition after it does not test the value before it.
function csm_takes_rest($token) {
    return in_array($token[0], array(T_PRINT, T_YIELD, T_THROW, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE), true) ||
        preg_match('/^yield\W/i', $token[1]) || (preg_match('/=>?$/', $token[1]) &&
        !in_array($token[1], array('==', '===', '!=', '!==', '<=', '>=', '<=>'), true));
}

/** Find argument $n (zero based), or the closing parenthesis if $n is omitted. */
function csm_argument($code, $j, $n = null, $default = false) {
    $rest = false;
    for ($depth = 0; $n !== 0 && isset($code[$j + 3]); $j++) {
        $text = $code[$j][1];
        if ($text === '(' || $text === '[' || $text === '{') $depth++;
        if (($text === ')' || $text === ']' || $text === '}') && --$depth < 0) return $j;
        // A full ternary uses the default as a condition, not as the name.
        if ($default && !$depth) {
            if ($text === ',' || ($text === '?' && !$rest && $code[$j + 1][1] !== ':')) return $j;
            $rest = $rest || csm_takes_rest($code[$j]);
        }
        if ($text === ',' && $depth === 0 && $n !== null) $n--;
    }
    return $j;
}

// A test on a grouped or trimmed value still uses it as a condition.
// Skip the other arguments of a wrapper, such as a trim mask.
function csm_value_end($code, $i, $end, $pass, $calling = false, &$start = null) {
    $start = $i;
    for ($j = $i - 1; $j >= 0 && isset($code[$end + 3]); $j--) {
        // Empty suffixes can be inside the parentheses of a condition.
        while ($code[$end][1] === '.' && $code[$end + 1][1] === '""') $end += 2;
        if ($code[$j][1] === '@') continue;
        $label = $code[$j][1] === ':' && $j >= 3 && $code[$j - 1][0] === T_STRING &&
            ($code[$j - 2][1] === '(' || $code[$j - 2][1] === ',');
        if ($label) {
            if (csm_other_argument($code, $j - 1, false)) break;
            $j = csm_argument_open($code, $j - 2);
        }
        if ($code[$j][1] !== '(') break;
        $wrapper = $j > 0 && isset($pass[strtolower(ltrim($code[$j - 1][1], '\\'))]) && csm_global_call($code, $j - 1, true);
        if ($label && !$wrapper) break;
        if (!$wrapper && $calling && $j > 0) {
            // A condition or lookup can select an unrelated callable.
            $before = $code[$j - 1];
            if (strpos($before[1], '\\') !== false || in_array($before[0], array(T_IF, T_ELSEIF, T_WHILE, T_SWITCH, T_FOREACH,
                T_STRING, T_ISSET, T_EMPTY, T_VARIABLE, T_ARRAY, T_FUNCTION, T_USE, T_LIST), true)) break;
        }
        if ($code[$end][1] === '??' || ($code[$end][1] === '?' && $code[$end + 1][1] === ':')) {
            $end = csm_argument($code, $end + ($code[$end][1] === '?' ? 2 : 1), null, true);
        }
        if ($wrapper) {
            $j--;
            if ($code[$end][1] === ',') $end = csm_argument($code, $end + 1);
        }
        if ($code[$end][1] !== ')') break;
        $start = $j;
        $end++;
    }
    return $end;
}

/**
 * A condition can select a fixed callback without naming it. Inspect the
 * values on either side of a default or in each arm of a conditional.
 */
function csm_callback($code, $start, $pass, $assertion, &$facts) {
    $tests = array('===', '!==', '==', '!=', '<>', '<', '>', '<=', '>=', '<=>', '&&', '||', 'and', 'or', 'xor', 'instanceof');
    $values = array();
    $depth = 0;
    $groups = $skips = array();
    // A comparison applies to one operand of a default. A ternary
    // condition includes the whole default expression.
    $arm = $operand = 0;
    for ($i = $start; isset($code[$i + 3]); $i++) {
        $text = $code[$i][1];
        // Look through grouping and text wrappers, but not inside a
        // lookup key, another call's arguments or a closure body.
        if ($i === $start) {
            if ($text === '@' || (isset($pass[strtolower(ltrim($text, '\\'))]) && $code[$i + 1][1] === '(')) {
                $start++;
                continue;
            }
            if ($text === '(') {
                $groups[] = array($arm, $operand, $i);
                $arm = $operand = count($values);
                $start++;
                continue;
            }
            if (!$assertion && $text === '""' && $code[$i + 1][1] === '.') {
                $start += 2;
                $i++;
                continue;
            }
            $values[] = $i;
        }
        if ($text === '(' || $text === '[' || $text === '{') $depth++;
        if ($text === ')' && !$depth && $groups) {
            list($arm, $operand) = array_pop($groups);
            continue;
        }
        if (($text === ')' || $text === ']' || $text === '}') && --$depth < 0) break;
        if ($depth !== 0) continue;
        if ($text === ',') {
            if (!$groups) break;
            // Later arguments do not change the text, unless this one is the mask.
            $group = end($groups);
            $close = csm_argument($code, $i + 1);
            if (!csm_other_argument($code, $group[2] + 1, false)) $skips[$i] = $close;
            $i = $close - 1;
            continue;
        }
        if (csm_takes_rest($code[$i])) $arm = $operand = count($values);
        // A test consumes the whole expression on its left, including
        // joined strings. In a shorthand conditional the test is also a result.
        if ($text === '?' || $text === ':') {
            if ($text === '?' && $code[$i + 1][1] !== ':') {
                while (count($values) > $arm) array_pop($values);
            }
            $arm = $operand = count($values);
            $start = $i + 1;
        } elseif ($text === '??' || $text === '??=' || $text === '=') {
            // An assignment returns its right side. A default can return either side.
            $operand = count($values);
            $start = $i + 1;
        } elseif (in_array(strtolower($text), $tests, true)) {
            while (count($values) > $operand) array_pop($values);
        }
    }
    foreach ($values as $j) {
        if ($j >= $i) continue;
        $arg = $code[$j];
        $end = csm_element_end($code, $j);
        if ($assertion && $arg[1] === '"') {
            while ($end < $i && $code[$end][1] !== '"') $end++;
            $end++;
        }
        $after = csm_value_end($code, $j, $end, $pass);
        // A group around the whole conditional opens before its first arm.
        while ($after < $i) {
            if ($code[$after][1] === ')') $after++;
            elseif (!empty($skips[$after])) $after = $skips[$after];
            elseif ($code[$after][1] === '.' && $code[$after + 1][1] === '""') $after += 2;
            else break;
        }
        if ($after < $i) {
            $operator = $code[$after][1];
            if ($operator === '.') {
                // A fixed suffix builds a different name.
                if (!$assertion && ($arg[0] !== T_VARIABLE || $code[$after + 1][0] === T_CONSTANT_ENCAPSED_STRING)) continue;
            } elseif (!in_array($operator, array(':', '??', '??='), true) &&
                !($operator === '?' && $code[$after + 1][1] === ':')) continue;
        }
        if ($assertion) {
            if ($arg[0] === T_VARIABLE || $arg[0] === T_CONSTANT_ENCAPSED_STRING || $arg[1] === '"') $facts['eval'] = true;
        } elseif ($arg[1] !== '' && $arg[1][0] === "'") {
            $facts['exec'] = true;
        } elseif ($arg[0] === T_VARIABLE) {
            if (!csm_is_request($arg[1])) $facts['called'][$facts['scope'] . $arg[1]] = true;
            elseif ($end > $j + 1) $facts['call'] = true;
        }
    }
}

function csm_assignment_end($code, $end, $ends) {
    $after = $code[$end][1];
    return in_array($after, array(';', ':', '??', ')', ',', ']'), true) ||
        in_array($code[$end][0], $ends, true) || ($after === '?' && $code[$end + 1][1] === ':');
}

function csm_is_label($code, $j) {
    return $j > 1 && $code[$j - 1][0] === T_STRING && ($code[$j - 2][1] === '(' || $code[$j - 2][1] === ',');
}

/** Return the first token of the target assigned at $j, such as $a, $a['k'] or $o->k. */
function csm_target_start($code, $j) {
    $members = array('->', '?->', '::');
    for ($depth = 0, $j--; $j > 0; $j--) {
        $text = $code[$j][1];
        if ($text === ']' || $text === '}') $depth++;
        $previous = $code[$j - 1];
        if ($text === '[' || $text === '{') {
            // A bracket that follows no value opens a list of targets.
            if (--$depth < 0 || (!$depth && $text === '[' && $previous[0] !== T_VARIABLE && $previous[0] !== T_STRING &&
                !in_array($previous[1], array(']', '}', ')'), true))) break;
        } elseif (!$depth && !in_array($text, $members, true) && $previous[1] !== '$' && !in_array($previous[1], $members, true)) break;
    }
    return $j;
}

/** Return the question mark that belongs to the colon at $j, or 0. */
function csm_choice_start($code, $j) {
    for ($depth = 0, $open = 1, $j--; $j > 0; $j--) {
        $text = $code[$j][1];
        if ($text === ')' || $text === ']' || $text === '}') $depth++;
        if (($text === '(' || $text === '[' || $text === '{') && --$depth < 0) return 0;
        if ($depth) continue;
        if ($text === ';') return 0;
        if ($text === ':') $open++;
        if ($text === '?' && !--$open) return $j;
    }
    return 0;
}

/**
 * Return the variables that receive the value from $i up to $end: by an
 * assignment, alone or as one side of a default, or by foreach.
 */
function csm_targets($code, $i, $end) {
    $found = array();
    if (!isset($code[$end + 1])) return $found;
    if ($code[$end][0] === T_AS) {
        for ($j = $end + 1; isset($code[$j]) && $code[$j][1] !== ')'; $j++) {
            if ($code[$j][0] === T_VARIABLE) $found[] = $code[$j][1];
        }
        return $found;
    }
    $pass = csm_pass();
    $end = csm_value_end($code, $i, $end, $pass, false, $start);
    // A close tag ends the statement. The word operators bind more loosely than assignment.
    $ends = array(T_LOGICAL_OR, T_LOGICAL_AND, T_LOGICAL_XOR, T_CLOSE_TAG);
    if (!csm_assignment_end($code, $end, $ends)) return $found;
    // The value goes on unchanged from after one of these.
    $before = array('=', '(', '@', '?', ':', '??', '??=');
    $list = $assigned = false;
    $other = null;
    // Walk back over the condition of a default to the assignment.
    for ($j = $i - 1, $depth = 0; $j > 0; $j--) {
        $text = $code[$j][1];
        if ($text === ')' || $text === ']') $depth++;
        if (($text === '(' || $text === '[') && --$depth < 0) {
            $depth = 0;
            $opener = $code[$j - 1];
            if ($text === '[' ? $opener[1] === '=' : $opener[0] === T_ARRAY) {
                $list = true;
            } elseif ($text === '(' && isset($pass[strtolower(ltrim($opener[1], '\\'))])) {
                // Only the text argument supplies the name, never a trim mask.
                if ($other === null) $other = csm_other_argument($code, $j + 1, false);
                if ($other || !csm_global_call($code, $j - 1, true)) return $found;
            } elseif ($text === '[' || !(in_array($opener[1], $before, true) || ($opener[1] === '.' && $code[$j - 2][1] === '""'))) {
                return $found;
            }
            // An earlier arm may separate the value from its opening parenthesis.
            // Check whether the whole group is just a condition.
            if (!$list && $j < $start) {
                if (in_array($code[$end][0], $ends, true)) return $found;
                if ($code[$end][1] === ':') $end = csm_argument($code, $end + 1, null, true);
                $end = csm_value_end($code, $j + 1, $end, $pass, false, $start);
                if (!csm_assignment_end($code, $end, $ends)) return $found;
            }
            $other = null;
        }
        if ($text === ';' || $text === '{' || $text === '}' || (!$depth && in_array($code[$j][0], $ends, true))) return $found;
        if ($assigned && !$depth) {
            // An arrow function keeps the assignment for later. The other arm has assignments of its own.
            if ($text === '=>') return $found;
            if ($text === ':' && !csm_is_label($code, $j)) {
                $j = csm_choice_start($code, $j);
                if (!$j) return $found;
                continue;
            }
        }
        if ($text === ',' && $depth === 0) {
            if ($other === null) $other = csm_other_argument($code, $j + 1, true);
            if (!$other) {
                $j = csm_argument_open($code, $j) + 1;
                continue;
            }
            if ($assigned || !in_array($code[$end][1], array(',', ')', ']'), true)) return $found;
        }
        if (($text === '=' || $text === '??=') && $depth === 0) {
            if (!$list) {
                // The value of an assignment can go on to another one, but not through a test or a sum.
                $assigned = true;
                if ($code[$j - 1][0] === T_VARIABLE) $found[] = $code[$j - 1][1];
                $j = csm_target_start($code, $j);
                if ($j > 0 && in_array($code[$j - 1][1], $before, true)) continue;
                return $found;
            }
            if ($code[$j - 1][1] !== ')' && $code[$j - 1][1] !== ']') return $found;
            $kept = $found;
            for ($j -= 2; $j >= 0 && $code[$j][1] !== '(' && $code[$j][1] !== '['; $j--) {
                if ($code[$j][0] === T_VARIABLE) $found[] = $code[$j][1];
            }
            return $j <= 0 || $code[$j][1] === '[' && $code[$j - 1][0] === T_VARIABLE ? $kept : $found;
        }
    }
    return $found;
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
    // A variable a function declares global is the script's own.
    foreach ($facts['globals'] as $local => $global) {
        foreach (array('named', 'sunk', 'called') as $kind) {
            if (isset($facts[$kind][$local])) $facts[$kind][$global] = true;
        }
    }
    return ($facts['request'] && ($facts['exec'] || $facts['eval'])) ||
        ($facts['eval'] && $facts['decode']) ||
        $facts['call'] ||
        (bool) array_intersect_key($facts['named'], $facts['called']) ||
        ($facts['request'] && (bool) array_intersect_key($facts['sunk'], $facts['called']));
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
    foreach (array('lstat', 'file', 'realpath') as $fn) {
        if (!function_exists($fn)) return false;
    }
    if ($script === '' || $script[0] !== '/' || preg_match('#/(?:\.{1,2}(?:/|$)|/|$)|[\x00\r\n]#', $script)) return false;
    if (!csm_trusted_list(CSM_SHIELD_EXEMPT)) return false;
    $homes = @file(CSM_SHIELD_EXEMPT);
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
    if (PHP_SAPI === 'phpdbg' || PHP_SAPI === 'cli-server' || !csm_trusted_list(CSM_SHIELD_PRELUDES)) return null;
    if (!function_exists('json_decode')) return null;
    $list = json_decode(@file_get_contents(CSM_SHIELD_PRELUDES), true);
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
    if (csm_exempt($script)) { csm_log_event('EXEMPT_' . $type, $script, $details); return; }
    csm_log_event($type, $script, $details);
    csm_deny();
}
function csm_deny() {
    http_response_code(403);
    echo "<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><p>PHP execution is not allowed from this location.</p><hr><small>Security Policy</small></body></html>";
    exit;
}
function csm_log_event($type, $script, $details) {
    // Bind quieting evidence to this event, not a later read by the daemon.
    $digest = '-';
    if ($type === 'WEBSHELL_PARAM' && function_exists('hash') && function_exists('file_get_contents')) {
        $source = @file_get_contents($script, false, null, 0, 65537);
        if ($source !== false && strlen($source) <= 65536) $digest = hash('sha256', $source);
    }
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '-';
    $uri = isset($_SERVER['REQUEST_URI']) ? substr($_SERVER['REQUEST_URI'], 0, 200) : '-';
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr($_SERVER['HTTP_USER_AGENT'], 0, 100) : '-';
    $clean = function($value) { return str_replace(array("\r", "\n"), ' ', $value); };
    $line = sprintf("[%s] %s sha256=%s ip=%s script=%s uri=%s ua=%s details=%s\n", date('Y-m-d H:i:s'), $clean($type), $digest, $clean($ip), $clean($script), $clean($uri), $clean($ua), $clean($details));
    $socket = @stream_socket_client('udg://' . CSM_SHIELD_SOCKET, $errno, $errstr, 0.05);
    if ($socket === false) { if (!defined('CSM_SHIELD_LOG_WARNED')) { define('CSM_SHIELD_LOG_WARNED', true); error_log('CSM PHP Shield: event socket unavailable'); } return; }
    @stream_set_blocking($socket, false);
    $sent = @fwrite($socket, $line);
    @fclose($socket);
    if ($sent !== strlen($line) && !defined('CSM_SHIELD_LOG_WARNED')) { define('CSM_SHIELD_LOG_WARNED', true); error_log('CSM PHP Shield: event socket write failed'); }
}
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
	var paths []string
	for _, path := range candidates {
		_, err := os.Lstat(path)
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, nil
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
	for _, m := range masters {
		if !slices.Contains(dirs, m.IniDir) || slices.Contains(done, m.Unit) {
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

	var removed []string
	var removeErr error
	for _, dir := range discoverPHPShieldIniDirs() {
		path := filepath.Join(dir, phpshield.IniName)
		if err := ops.remove(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				removeErr = errors.Join(removeErr, fmt.Errorf("removing %s: %w", path, err))
			}
			continue
		}
		removed = append(removed, dir)
	}
	restartErr := inst.restartShieldPHP(removed)
	if err := errors.Join(removeErr, restartErr, inst.patchConfigPHPShield(false)); err != nil {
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
