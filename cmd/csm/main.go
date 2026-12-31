package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/auditd"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/daemon"
	"github.com/pidginhost/csm/internal/eximlog"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/rollback"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/parseworker"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/phptaintworker"
	"github.com/pidginhost/csm/internal/sdnotify"
	"github.com/pidginhost/csm/internal/signatures"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/threatintel"
	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/yaraworker"
)

var (
	Version   = "dev"
	BuildHash = "unknown"
	BuildTime = "unknown"
)

const (
	preferredConfigPath = "/etc/csm/csm.yaml"
	legacyConfigPath    = "/opt/csm/csm.yaml"
	defaultStatePath    = "/var/lib/csm/state"
	defaultLogPath      = "/var/log/csm/monitor.log"
	defaultConfDir      = "/etc/csm/conf.d"
	binaryPath          = "/opt/csm/csm"
	commandPath         = "/usr/sbin/csm"
)

// ensureHomeEnv sets HOME from os/user.Current().HomeDir when systemd has
// not provided one. The mysql client looks up ~/.my.cnf via $HOME, so a
// system service started without HOME falls back to unauthenticated
// connections and silently fails on hosts that gate root via password
// (e.g. cPanel /root/.my.cnf). Setting HOME also lets redis-cli, wp-cli,
// and other subprocess clients honour their per-user config files.
func ensureHomeEnv() {
	if os.Getenv("HOME") != "" {
		return
	}
	u, err := user.Current()
	if err != nil || u.HomeDir == "" {
		return
	}
	_ = os.Setenv("HOME", u.HomeDir)
}

func main() {
	ensureHomeEnv()
	// The firewall checks compare the policy with what haproxy serves and dials.
	config.SetProxyPortsProbe(checks.HAProxyPorts)
	// Daemon and one-off checks both read addresses from the Exim log.
	eximlog.SetJunkHeloProbe(checks.EximAcceptsJunkHelo)

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]

	// Operator commands change host state too, so they record to the same
	// stream. The daemon installs its own sink with the daemon actor.
	if cmd != "daemon" {
		firewall.SetStateSource(readFirewallRows)
		installCLIActionLog()
	}

	switch cmd {
	case "version":
		fmt.Printf("csm %s (build: %s, date: %s)\n", Version, BuildHash, BuildTime)
	case "capabilities":
		if err := writeCapabilities(os.Stdout, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "daemon":
		runDaemon()
	case "forward-guard-worker":
		runForwardGuardWorker()
	case checks.HardeningApplyWorkerCommand:
		runHardeningApplyWorker()
	case checks.HardeningUndoWorkerCommand:
		runHardeningUndoWorker()
	case checks.PrivilegeBitsWorkerCommand:
		runPrivilegeBitsWorker()
	case checks.PreloadWorkerCommand:
		runPreloadWorker()
	case "antispam-worker":
		runAntispamWorker()
	case "yara-worker":
		runYaraWorker(os.Args[2:])
	case "phptaint-worker":
		runPHPTaintWorker(os.Args[2:])
	case "parse-worker":
		runParseWorker(os.Args[2:])
	case integrity.ConfigWriteCommand:
		os.Exit(runConfigWrite(os.Stdin, os.Stderr))
	case auditd.DeployCommand:
		os.Exit(runAuditRulesDeploy(auditd.Deploy, os.Stderr))
	case phpshield.SyncCommand:
		os.Exit(runPHPShieldSync(os.Stderr))
	case "install":
		runInstall()
	case "uninstall":
		runUninstall()
	case "run":
		runTierViaSocket("all")
	case "run-critical":
		runTierViaSocket("critical")
	case "run-deep":
		runTierViaSocket("deep")
	case "check":
		runTieredChecks(checks.TierAll, false)
	case "check-critical":
		runTieredChecks(checks.TierCritical, false)
	case "check-deep":
		runTieredChecks(checks.TierDeep, false)
	case "status":
		runStatusViaSocket()
	case "baseline":
		runBaseline()
	case "rehash":
		runRehash()
	case "validate":
		runValidate()
	case "verify":
		runVerify()
	case "update-rules":
		runUpdateRules()
	case "update-geoip":
		runUpdateGeoIP()
	case "update-bot-ranges":
		runUpdateBotRanges()
	case "clean":
		runClean()
	case "db-clean":
		runDBClean()
	case "scan":
		runScanAccount()
	case "antispam":
		runAntispam()
	case "firewall":
		runFirewall()
	case "harden":
		runHarden()
	case "incidents":
		runIncidents()
	case "enable":
		runPHPShieldSwitch("enable", (*Installer).EnablePHPShield)
	case "disable":
		if slices.Contains(os.Args, "--php-shield-overrides") {
			runPHPShieldSwitch("disable", (*Installer).RestorePHPShieldOverrides)
			break
		}
		runPHPShieldSwitch("disable", (*Installer).DisablePHPShield)
	case "config":
		runConfig()
	case "store":
		runStoreCLI()
	case "export":
		runExportCLI()
	case "phprelay":
		runPHPRelay()
	case "doctor":
		runDoctor()
	case "systemd-roots":
		runSystemdRoots()
	case "privileges":
		runPrivileges()
	case "actions":
		runActions()
	case "action":
		runAction()
	case "selftest":
		runSelfTest()
	case "verify-release":
		runVerifyRelease()
	case "backup":
		runBackup()
	case "forensic-snapshot":
		runForensicSnapshot()
	case "support-bundle":
		runSupportBundle()
	case "restore":
		runRestore()
	case "webserver-integration":
		runWebserverIntegration()
	case "pam":
		runPAM()
	case "report":
		runReport()
	case "virtual-patch":
		runVirtualPatch()
	case "stalwart":
		runStalwart()
	case "webui":
		runWebUI()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	writeUsage(os.Stderr)
}

func writeUsage(w io.Writer) {
	fmt.Fprintf(w, `csm - Continuous Security Monitor

Usage: csm <command>

Commands:
  daemon        Run as persistent daemon (real-time monitoring with fanotify + inotify)
  install       Deploy to /opt/csm/, set up auditd/systemd service, establish baseline
  uninstall     Clean removal
  run           Run all checks via the running daemon (all tiers, alerts on)
  run-critical  Run critical checks via the running daemon
  run-deep      Run deep filesystem scans via the running daemon
  check         Run all checks, print to stdout (no alerts, for testing)
  check-critical  Test critical checks only
  check-deep      Test deep checks only
  status        Show current state, last run, active findings
  baseline      Reset state - mark current state as "known good" (use --confirm if history exists)
  rehash        Re-hash binary, csm.yaml and conf.d after an intentional change (no scan;
                --fragment <file> re-hashes only when that conf.d file is all that changed)
  validate      Validate config (--deep for connectivity probes)
  config        Config display (config show [--no-redact] [--json])
  verify        Verify binary + config integrity
  update-rules  Download latest malware signature rules
  update-geoip  Download latest MaxMind GeoLite2 databases
  update-bot-ranges  Refresh built-in AI-crawler IP ranges from vendor feeds
  clean <path>  Clean an infected PHP file or .htaccess, backup created first (--preview prints the diff only)
  db-clean ...  WordPress database cleanup (see: csm db-clean --help)
  store compact Reclaim unused space in the bbolt state database (daemon must be stopped; add --preview for a dry run)
  store export <path>   Back up bbolt + state + signatures to a tar+zstd archive
  store import <path>   Restore from a backup archive (daemon must be stopped)
  store reset-bot-verify  Drop cached bot PTR verification results (daemon must be stopped)
  store prepare-downgrade Check the firewall rows an older version will read (daemon must be stopped)
  store reset-clock     Set a saved clock that ran ahead back to the system time (daemon must be stopped)
  export --since <when> Dump audit-log events for SIEM backfill (RFC 3339 ts or duration)
  scan <user>   Scan a single account (add --alert to send alerts)
  antispam learn --spam|--forget <file>...  Learn files as spam, or forget what they taught
  firewall ...  Firewall management (deny, allow, status, ports, etc.)
  harden        Apply targeted hardening policies (run csm harden for list)
  incidents     List, show, and update correlated security incidents
  enable        Enable optional features (--php-shield)
  disable       Disable optional features (--php-shield, --php-shield-overrides)
  systemd-roots Print a validated systemd drop-in for account write access (--found-sites: for web server sites)
  privileges    Print what CSM does that needs privilege, and the key that stops each one (--json, --markdown)
  actions       Print what CSM did to this host (--since, --op, --limit, --json)
  action show <id>  Print one automatic response or firewall change as JSON
  action undo <id>  Undo one recorded firewall change, if nothing changed since
  selftest      Scan a bundle of known samples and report what the installed rules catch (--json)
  doctor        Run health diagnostics (add "challenge" for challenge setup; --json for machine output)
  backup <out>  Bundle csm.yaml + /etc/csm/conf.d + state into a tar.gz archive
  forensic-snapshot <account> --out <archive.tar.gz>  Evidence archive for incident handoff (triggers/admins/sessions/mtimes)
  support-bundle <path>  Store export, journal tail, redacted config and versions in one tar+zstd archive (--journal-lines N)
  restore <archive>  Extract backup archive into csm.yaml + conf.d + state
  webserver-integration  Install/upgrade/remove challenge reverse-proxy snippets
  pam ...       Install or remove the pam_csm.so PAM hook (csm pam --help)
  phprelay ...  PHP mail relay guard controls (status, ignore-script, unignore, dry-run, thaw)
  report enroll Generate an abuse-reporting node key pair
  virtual-patch Deny HTTP access to confirmed web-exposed files (--apply; needs manual/auto mode)
  webui mfa ...  Web UI login two-factor codes (enroll <name> [--replace], list, remove <name>)
  stalwart setup  Prepare Stalwart for CSM (--dry-run; admin login from STALWART_USER and STALWART_PASSWORD, --password-file or --password-stdin, else asked on a terminal)
  version       Version info + build hash
  capabilities  Print this build's feature tokens, one per line (--json for an array; no daemon or config needed)

Options:
  --config <path>      Config file path (default: %s; fallback: %s)
  --config-dir <path>  conf.d override directory (default: %s; env: CSM_CONFIG_DIR)
	`, preferredConfigPath, legacyConfigPath, defaultConfDir)
}

func ensureGlobalStore(cfg *config.Config) error {
	// Initialize bbolt store (idempotent - uses sync.Once).
	if err := store.EnsureOpen(cfg.StatePath); err != nil {
		return err
	}

	// Only the mark before the first tick distinguishes a committed reset
	// from an interrupted preparation, even with the firewall disabled.
	if err := store.FinishFirewallClockReset(cfg.StatePath, func() (time.Time, error) {
		clock, err := store.ReadAdmissionClock(store.Global())
		return clock.Now(), err
	}); err != nil {
		return fmt.Errorf("finishing the pending clock reset: %w", err)
	}

	// Wire alert filter to read blocked IPs from the authoritative firewall
	// engine state. The bbolt fw:blocked bucket is migration-only, so reading
	// it would suppress alerts based on a stale snapshot.
	statePath := cfg.StatePath
	alert.BlockedIPsFunc = func() map[string]bool { return firewallBlockedIPs(statePath) }
	return nil
}

// firewallBlockedIPs returns the addresses the firewall state enforces. An
// unverified row's effect is unproven, so it never suppresses an alert.
func firewallBlockedIPs(statePath string) map[string]bool {
	ips := make(map[string]bool)
	if fwState, err := firewall.LoadState(statePath); err == nil && fwState != nil {
		for _, entry := range fwState.Blocked {
			if !entry.Unverified {
				ips[entry.IP] = true
			}
		}
	}
	return ips
}

// loadConfigLite loads config without opening bbolt. Used by CLI commands
// that don't need the shared database (scan, check, clean, status, etc.)
// so they can run while the daemon holds the bbolt lock.
func loadConfigLite() *config.Config {
	return loadConfigLiteWith(config.LoadOptions{})
}

// secretFreeLoadOptions is for commands that never use the runtime secrets:
// rehash and verify hash or compare the config files, and config show prints
// it redacted. dpkg and integrations run them without the service environment,
// so a secret that lives only there must not fail them.
var secretFreeLoadOptions = config.LoadOptions{AllowUnsetSecretEnv: true}

func loadConfigLiteWith(opts config.LoadOptions) *config.Config {
	cfg, err := tryLoadConfigLiteWith(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}
	return cfg
}

func tryLoadConfigLite() (*config.Config, error) {
	return tryLoadConfigLiteWith(config.LoadOptions{})
}

func tryLoadConfigLiteWith(opts config.LoadOptions) (*config.Config, error) {
	cfgPath, _, pathErr := resolveConfigPathFromArgs(os.Args)
	if pathErr != nil {
		return nil, pathErr
	}
	confDir, err := resolveConfDirFromArgs(os.Args)
	if err != nil {
		return nil, err
	}
	return config.LoadWithDirOptions(cfgPath, confDir, opts)
}

func prepareDaemonState(cfg *config.Config, legacyStateDir string) (bool, *state.LockFile, error) {
	if mkdirErr := os.MkdirAll(cfg.StatePath, 0700); mkdirErr != nil {
		return false, nil, fmt.Errorf("creating state dir: %w", mkdirErr)
	}
	lock, err := state.AcquireLock(cfg.StatePath)
	if err != nil {
		return false, nil, err
	}
	migrated, err := state.MigrateStateDir(legacyStateDir, cfg.StatePath)
	if err != nil {
		lock.Release()
		return false, nil, err
	}
	return migrated, lock, nil
}

// revertOverdueFirewallRollback restores the config a tentative firewall apply
// replaced once its deadline has passed. The daemon settles this itself, but
// not when it refuses its config; systemd starts it again on the result.
func revertOverdueFirewallRollback(cfg *config.Config) (bool, error) {
	if _, err := os.Stat(filepath.Join(cfg.StatePath, "csm.db")); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	lock, err := state.AcquireLock(cfg.StatePath)
	if err != nil {
		return false, err
	}
	defer lock.Release()
	db, err := store.Open(cfg.StatePath)
	if err != nil {
		return false, err
	}
	defer func() { _ = db.Close() }()
	actionlog.SetSink(actionlog.NewFileSink(func() string { return actionLogFileFor(cfg) }, func(err error) { fmt.Fprintf(os.Stderr, "action log write failed: %v\n", err) }), cfg.Hostname)
	daemon.RouteConfigWrites()
	defer integrity.SetConfigWriter(nil)
	return rollback.NewManager(db, cfg.ConfigFile, nil, nil).RecoverOnStartup(context.Background())
}

// initDaemonPlatform installs the operator's web_server: overrides and only
// then initialises Sentry. The order is the point: Sentry tags its scope with
// platform.Detect(), which caches the detection for the whole process, and a
// detection cached before the overrides silently pins the probe's (possibly
// wrong) webserver and log paths for every watcher. The error, if any, is
// Sentry's; the overrides report their own failure.
func initDaemonPlatform(cfg *config.Config, version, buildHash string) error {
	daemon.InstallPlatformOverrides(cfg)
	return obs.Init(cfg, version, buildHash)
}

func runDaemon() {
	// Take the systemd variables out of the environment before anything runs
	// a subprocess. Config validation and platform detection both shell out,
	// and a child holding NOTIFY_SOCKET writes notifications systemd refuses
	// (NotifyAccess=main) and logs.
	sdnotify.Capture()

	cfg := loadConfigLite()

	// Platform overrides first, then Sentry, before any goroutines spawn.
	// Sentry is a no-op if disabled; see initDaemonPlatform for the order.
	if err := initDaemonPlatform(cfg, Version, BuildHash); err != nil {
		fmt.Fprintf(os.Stderr, "sentry: %v (continuing without telemetry)\n", err)
	}

	// fatal flushes Sentry before exit. os.Exit bypasses defers, so any
	// panic report queued by obs needs an explicit flush.
	fatal := func(code int, format string, args ...any) {
		fmt.Fprintf(os.Stderr, format, args...)
		obs.Flush()
		os.Exit(code)
	}
	defer obs.Flush()

	// Validate config on startup
	results := config.ValidateDaemonStartup(cfg)
	hasErrors := false
	for _, r := range results {
		switch r.Level {
		case "error":
			fmt.Fprintf(os.Stderr, "[ERROR] %s: %s\n", r.Field, r.Message)
			hasErrors = true
		case "warn":
			fmt.Fprintf(os.Stderr, "[WARN]  %s: %s\n", r.Field, r.Message)
		}
	}
	if hasErrors {
		if reverted, err := revertOverdueFirewallRollback(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "[WARN]  firewall rollback recovery failed: %v\n", err)
		} else if reverted {
			fmt.Fprintf(os.Stderr, "Unconfirmed firewall change reverted; the next start uses the previous config\n")
		}
		fatal(1, "Daemon startup aborted due to config errors\n")
	}

	// Binary-swap upgrades never re-run the installer, so a stale challenge
	// snippet survives until it breaks webserver reloads host-wide.
	if _, err := prepareChallengeConf(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] challenge config reconciliation incomplete: %v\n", err)
	}

	// Initialize signature scanner. A corrupt rules file that disables
	// detection must be loud, not silently swallowed by best-effort load.
	scanner := signatures.Init(cfg.Signatures.RulesDir, cfg.Signatures.DisabledRules...)
	if err := scanner.LoadError(); err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] signature rules failed to load cleanly: %v\n", err)
	}
	if scanner.RuleCount() > 0 {
		fmt.Fprintf(os.Stderr, "Loaded %d signature rules (version %d)\n", scanner.RuleCount(), scanner.Version())
	} else if cfg.Signatures.RulesDir != "" {
		fmt.Fprintf(os.Stderr, "[WARN] no signature rules loaded from %s -- signature scanning is disabled\n", cfg.Signatures.RulesDir)
	}

	// One-shot migration of legacy /opt/csm/state to /var/lib/csm/state for upgrades.
	// Safe noop on fresh installs and after the first upgrade.
	const legacyStateDir = "/opt/csm/state"
	migrated, lock, err := prepareDaemonState(cfg, legacyStateDir)
	if err != nil {
		fatal(1, "state setup: %v\n", err)
	} else if migrated {
		fmt.Fprintf(os.Stderr, "state: migrated legacy %s to %s\n", legacyStateDir, cfg.StatePath)
	}

	// Reclaim bbolt slack before opening the db for the daemon. The daemon
	// process lock is already held, but no daemon bbolt handle is open yet.
	// Non-fatal: on any error the daemon continues with the un-compacted db.
	compacted, cerr := maybeCompactStateAtStartup(cfg)
	if cerr != nil {
		fmt.Fprintf(os.Stderr, "state: startup compaction skipped: %v\n", cerr)
	}
	for _, res := range compacted {
		fmt.Fprintf(os.Stderr, "state: compacted %s %d -> %d bytes (%d reclaimed)\n",
			filepath.Base(res.DstPath), res.SrcSize, res.DstSize, res.Reclaim)
	}

	if storeErr := ensureGlobalStore(cfg); storeErr != nil {
		lock.Release()
		fatal(1, "store: %v\n", storeErr)
	}

	store, err := state.Open(cfg.StatePath)
	if err != nil {
		lock.Release()
		fatal(1, "Error opening state: %v\n", err)
	}

	d := daemon.New(cfg, store, lock, binaryPath)
	d.SetVersion(Version)
	if err := d.Run(); err != nil {
		fatal(1, "Daemon error: %v\n", err)
	}
}

// runYaraWorker is the isolated child entry point for YARA-X: the same
// process compiles rules in the compile unit and scans in the scan unit. Fd 0
// and fd 1 are the launcher's socket; diagnostics go to stderr so they cannot
// corrupt the protocol. It reads no config file: the unit can reach none.
func runYaraWorker(args []string) {
	fs := flag.NewFlagSet("yara-worker", flag.ContinueOnError)
	memoryLimit := fs.Int64("memory-limit", 0, "the unit's memory cap in bytes")
	err := fs.Parse(args)
	if err == nil && *memoryLimit > 0 {
		// Make the collector work harder before the kernel kills the unit.
		debug.SetMemoryLimit(*memoryLimit * 8 / 10)
	}
	var conn *net.UnixConn
	if err == nil {
		conn, err = workerproc.ChildConn()
	}
	if err == nil {
		err = yaraworker.Serve(context.Background(), conn, yaraworker.DefaultEngine())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "yara-worker:", err)
		os.Exit(1)
	}
}

// runPHPTaintWorker is the isolated child entry point for PHP taint analysis.
// Fd 0 and fd 1 are the supervisor's socket; diagnostics go to stderr so a
// parser failure cannot corrupt the supervisor protocol.
func runPHPTaintWorker(args []string) {
	fs := flag.NewFlagSet("phptaint-worker", flag.ContinueOnError)
	memoryLimit := fs.Int64("memory-limit", 0, "the unit's memory cap in bytes")
	err := fs.Parse(args)
	if err == nil && *memoryLimit > 0 {
		// Make the collector work harder before the kernel kills the unit.
		debug.SetMemoryLimit(*memoryLimit * 8 / 10)
	}
	var conn *net.UnixConn
	if err == nil {
		conn, err = workerproc.ChildConn()
	}
	if err == nil {
		err = phptaintworker.Serve(context.Background(), conn)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "phptaint-worker:", err)
		os.Exit(1)
	}
}

// runParseWorker is the isolated child entry point for archive parsing. Fd 0
// and fd 1 are the daemon's socket; diagnostics go to stderr.
func runParseWorker(args []string) {
	// The unit's LimitFSIZE caps listing memfds. Past it, a write must fail
	// with EFBIG rather than the signal killing the worker.
	signal.Ignore(syscall.SIGXFSZ)
	fs := flag.NewFlagSet("parse-worker", flag.ContinueOnError)
	memoryLimit := fs.Int64("memory-limit", 0, "the unit's memory cap in bytes")
	err := fs.Parse(args)
	if err == nil && *memoryLimit > 0 {
		// Make the collector work harder before the kernel kills the unit.
		debug.SetMemoryLimit(*memoryLimit * 8 / 10)
	}
	var conn *net.UnixConn
	if err == nil {
		conn, err = workerproc.ChildConn()
	}
	if err == nil {
		err = parseworker.Serve(context.Background(), conn)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "parse-worker:", err)
		os.Exit(1)
	}
}

func parseInstallFlags(args []string) (phpShield, phpShieldOnly, packageMode bool) {
	for _, arg := range args {
		switch arg {
		case "--php-shield":
			phpShield = true
		case "--php-shield-only":
			phpShieldOnly = true
		case "--package-mode":
			packageMode = true
		}
	}
	return phpShield, phpShieldOnly, packageMode
}

func parseUninstallFlags(args []string) (purge, packageMode bool, err error) {
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--purge":
			purge = true
		case "--package-mode":
			packageMode = true
		case "--config", "--config-dir":
			i++
			if i >= len(args) {
				return false, false, fmt.Errorf("%s requires a path", args[i-1])
			}
		default:
			return false, false, fmt.Errorf("unknown uninstall flag %q", args[i])
		}
	}
	if purge && packageMode {
		return false, false, errors.New("--purge cannot be combined with --package-mode")
	}
	return purge, packageMode, nil
}

func runInstall() {
	cfgPath, configExplicit := configPathFromArgs(os.Args)
	if !configExplicit {
		cfgPath = preferredConfigPath
	}
	phpShield, phpShieldOnly, packageMode := parseInstallFlags(os.Args)

	installer := &Installer{
		BinaryPath:     binaryPath,
		CommandPath:    commandPath,
		ConfigPath:     cfgPath,
		StatePath:      defaultStatePath,
		LogPath:        defaultLogPath,
		PeerLogDir:     defaultPeerLogDir,
		ConfigExplicit: configExplicit,
		PackageMode:    packageMode,
	}

	// --php-shield-only: just redeploy the PHP file (used by deploy.sh upgrade)
	if phpShieldOnly {
		path, _, err := resolveConfigPathFromArgs(os.Args)
		if err != nil {
			fmt.Fprintf(os.Stderr, "config path: %v\n", err)
			os.Exit(1)
		}
		installer.ConfigPath = path
		if err := installer.RedeployPHPShield(); err != nil {
			fmt.Fprintf(os.Stderr, "PHP Shield redeploy failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := installer.Install(); err != nil {
		fmt.Fprintf(os.Stderr, "Install failed: %v\n", err)
		os.Exit(1)
	}

	if phpShield {
		if err := installer.InstallPHPShield(); err != nil {
			fmt.Fprintf(os.Stderr, "PHP Shield install failed: %v\n", err)
			os.Exit(1)
		}
	}
}

// runPHPShieldSwitch turns PHP Shield on or off through the installer.
func runPHPShieldSwitch(verb string, apply func(*Installer) error) {
	cfgPath, configExplicit, pathErr := resolveConfigPathFromArgs(os.Args)
	if pathErr != nil {
		fmt.Fprintf(os.Stderr, "config path: %v\n", pathErr)
		os.Exit(1)
	}
	restore := slices.Contains(os.Args[2:], "--php-shield-overrides")
	shield := slices.Contains(os.Args[2:], "--php-shield")
	if (restore && verb != "disable") || restore == shield {
		fmt.Fprintf(os.Stderr, "Usage: csm %s --php-shield [--config <path>]\n", verb)
		os.Exit(1)
	}

	installer := &Installer{
		BinaryPath:     binaryPath,
		ConfigPath:     cfgPath,
		StatePath:      defaultStatePath,
		LogPath:        defaultLogPath,
		ConfigExplicit: configExplicit,
	}
	if restore {
		_, _, statePath, err := resolveUninstallStorage(configExplicit, cfgPath, func() (*config.Config, error) {
			return tryLoadConfigLiteWith(secretFreeLoadOptions)
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot resolve configured state directory: %v\n", err)
			os.Exit(1)
		}
		installer.StatePath = statePath
	}
	if err := apply(installer); err != nil {
		fmt.Fprintf(os.Stderr, "%s failed: %v\n", strings.ToUpper(verb[:1])+verb[1:], err)
		os.Exit(1)
	}
}

func runUninstall() {
	purge, packageMode, err := parseUninstallFlags(os.Args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Uninstall failed: %v\n", err)
		os.Exit(2)
	}
	if packageMode {
		installer := &Installer{
			BinaryPath: binaryPath,
			StatePath: packageStatePath(func() (*config.Config, error) {
				return tryLoadConfigLiteWith(secretFreeLoadOptions)
			}, os.Stderr),
		}
		if err := installer.RevertForPackage(); err != nil {
			fmt.Fprintf(os.Stderr, "Uninstall failed: %v\n", err)
			os.Exit(1)
		}
		return
	}
	cfgPath, configExplicit := configPathFromArgs(os.Args)
	if !configExplicit {
		cfgPath = preferredConfigPath
		if _, err := os.Stat(preferredConfigPath); os.IsNotExist(err) {
			if _, legacyErr := os.Stat(legacyConfigPath); legacyErr == nil {
				cfgPath = legacyConfigPath
			}
		}
	}
	cfgPath, configDir, statePath, resolveErr := resolveUninstallStorage(purge, cfgPath, tryLoadConfigLite)
	if resolveErr != nil {
		fmt.Fprintf(os.Stderr, "Uninstall failed: cannot resolve configured storage safely: %v\n", resolveErr)
		os.Exit(1)
	}
	installer := &Installer{
		BinaryPath:     binaryPath,
		CommandPath:    commandPath,
		ConfigPath:     cfgPath,
		ConfigDir:      configDir,
		StatePath:      statePath,
		LogPath:        defaultLogPath,
		ConfigExplicit: configExplicit,
	}
	if err := installer.Uninstall(purge); err != nil {
		fmt.Fprintf(os.Stderr, "Uninstall failed: %v\n", err)
		os.Exit(1)
	}
}

// packageStatePath finds the state directory whose lock keeps the daemon out.
// No daemon starts on a config that does not load, so a broken config falls
// back to the default instead of keeping the package on the host.
func packageStatePath(load func() (*config.Config, error), warnings io.Writer) string {
	cfg, err := load()
	if err == nil {
		return cfg.StatePath
	}
	if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(warnings, "Warning: config not loaded, using state directory %s: %v\n", defaultStatePath, err)
	}
	return defaultStatePath
}

func resolveUninstallStorage(purge bool, configPath string, load func() (*config.Config, error)) (string, string, string, error) {
	configDir := defaultConfDir
	statePath := defaultStatePath
	cfg, err := load()
	switch {
	case err == nil:
		return cfg.ConfigFile, cfg.ConfigDir, cfg.StatePath, nil
	case !errors.Is(err, os.ErrNotExist):
		return "", "", "", err
	case purge:
		return "", "", "", fmt.Errorf("config is missing: %w", err)
	default:
		return configPath, configDir, statePath, nil
	}
}

// runTierViaSocket asks the running daemon to execute a tier and
// prints a one-line summary. The daemon is the sole bbolt owner, so
// there is no lock contention with the internal scanner; they share
// the same in-process state.
//
// A tier run is a synchronous RPC: the daemon drives the scanner to
// completion and replies with counts + elapsed time. On large cPanel
// servers the deep tier legitimately takes tens of minutes (hundreds
// of WordPress installs run through wp-cli for plugin-cache refresh),
// so we pass the tier-run ceiling instead of the default short-op
// timeout. Critical and all-tier variants share this ceiling because
// it is a backstop, not a tuned value -- a healthy critical scan
// returns in seconds either way.
func runTierViaSocket(tier string) {
	result := requireDaemonWithTimeout(control.CmdTierRun, control.TierRunArgs{
		Tier:   tier,
		Alerts: true,
	}, controlReadTimeoutTierRun)
	var r control.TierRunResult
	if err := json.Unmarshal(result, &r); err != nil {
		fmt.Fprintf(os.Stderr, "csm: decoding result: %v\n", err)
		os.Exit(1)
	}
	warnBlockListUnavailable(r)
	fmt.Printf("tier=%s findings=%d new=%d elapsed_ms=%d\n",
		tier, r.Findings, r.NewFindings, r.ElapsedMs)
}

// runStatusViaSocket mirrors the old on-disk `csm status` but reads
// from the live daemon instead of re-opening the store. Gracefully
// exits non-zero if the daemon is not running.
// With --json the output is machine-readable JSON (health.Snapshot when
// available, legacy StatusResult otherwise). If the daemon is not running
// and --json was requested, an offline stub snapshot is emitted to stdout
// and the process exits 0 so callers can distinguish "daemon stopped" from
// "network error".
func runStatusViaSocket() {
	jsonOut := false
	for _, arg := range os.Args[2:] {
		if arg == "--json" {
			jsonOut = true
		}
	}

	result, err := sendControl(control.CmdStatus, nil)
	if err != nil {
		if jsonOut {
			stub, code := statusJSONFailure(err)
			if stub {
				emitOfflineSnapshot()
				return
			}
			fmt.Fprintf(os.Stderr, "csm: %v\n", err)
			os.Exit(code)
		}
		if errors.Is(err, errDaemonNotRunning) {
			fmt.Fprintln(os.Stderr, "csm: daemon not running (start with: systemctl start csm)")
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "csm: %v\n", err)
		os.Exit(1)
	}

	var sr control.StatusResult
	if err := json.Unmarshal(result, &sr); err != nil {
		fmt.Fprintf(os.Stderr, "csm: decoding result: %v\n", err)
		os.Exit(1)
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if sr.Snapshot != nil {
			writeStatusJSON(os.Stdout, sr.Snapshot, "running")
			return
		}
		// Older daemon without Snapshot: fall back to printing the legacy struct.
		_ = enc.Encode(sr)
		return
	}

	printStatusHuman(sr)
}

func printStatusHuman(s control.StatusResult) {
	fmt.Printf("version:          %s\n", s.Version)
	fmt.Printf("uptime:           %s\n", formatUptime(s.UptimeSec))
	if s.LatestScanTime != "" {
		fmt.Printf("last scan:        %s\n", s.LatestScanTime)
	}
	fmt.Printf("latest findings:  %d\n", s.LatestFindings)
	fmt.Printf("history count:    %d\n", s.HistoryCount)
	fmt.Printf("dropped alerts:   %d\n", s.DroppedAlerts)
	if s.Snapshot != nil {
		if s.Snapshot.Mode != "" {
			fmt.Printf("mode:             %s\n", s.Snapshot.Mode)
		}
		printAutomationStatusHuman(s.Snapshot.Automation)
		printAdmissionStatusHuman(s.Snapshot)
		printWPVerificationHuman(s.Snapshot.WordPressVerification)
	}
}

func printAutomationStatusHuman(a health.AutomationStatus) {
	fmt.Printf("auto-response:    enabled=%t block_ips=%t dry_run=%t dry_run_blocks=%d\n",
		a.AutoResponseEnabled, a.AutoResponseBlockIPs, a.AutoResponseDryRun, a.DryRunBlocks)
	fmt.Printf("challenge:        enabled=%t pending=%d port_gate=%t active=%t\n",
		a.ChallengeEnabled, a.ChallengePending, a.ChallengePortGateEnabled, a.ChallengePortGateActive)
	if a.FirewallRollbackPending {
		fmt.Printf("firewall rollback: pending (%ds remaining)\n", a.FirewallRollbackSecondsRemain)
	} else {
		fmt.Println("firewall rollback: none")
	}
	switch w := a.FirewallConfirmation; {
	case w == nil:
		fmt.Println("firewall confirm: none")
	case w.Error != "":
		fmt.Printf("firewall confirm: pending (%s)\n", w.Error)
	default:
		fmt.Printf("firewall confirm: pending (rolls back at %s)\n", w.Deadline.UTC().Format(time.RFC3339))
	}
	if a.FirewallConfigDiffers {
		fmt.Println("firewall settings: the file differs from the running settings and may apply at the next daemon start")
	}
	if a.FirewallJournalError != "" {
		fmt.Printf("firewall journal: %s\n", a.FirewallJournalError)
	}
	if a.FirewallCopyError != "" {
		fmt.Printf("firewall copy:    behind for older versions: %s\n", a.FirewallCopyError)
	}
	if a.FirewallJournalSetAside != "" {
		fmt.Printf("firewall journal: damaged file kept at %s\n", a.FirewallJournalSetAside)
	}
	if a.LastAction != nil {
		fmt.Printf("last automation:  %s at %s - %s\n",
			a.LastAction.Check,
			a.LastAction.Timestamp.UTC().Format(time.RFC3339),
			a.LastAction.Message)
	}
}

// printAdmissionStatusHuman says whether admission runs automatic blocks,
// which paths it runs, and which it still previews while legacy blocking
// applies them. A daemon without a ledger owner prints nothing.
func printAdmissionStatusHuman(s *health.Snapshot) {
	a := s.Admission
	if a == nil || a.Owner == nil {
		return
	}
	o := a.Owner
	if o.Error != "" && !o.ClockHeld {
		fmt.Println("admission:        not running; csm doctor names the cause")
		return
	}
	fmt.Printf("admission:        %s\n", admissionModeHuman(a))
	if !o.Executing {
		return
	}
	if previewed := slices.Concat(o.PreviewFlips, o.PreviewEntries); len(previewed) > 0 {
		fmt.Printf("admission preview: %s (legacy blocking applies these)\n", strings.Join(previewed, ", "))
	}
	// An empty list is omitted on the wire, just as on older daemons.
	if len(o.PreviewEntries) == 0 && !slices.Contains(s.Capabilities, "status.admission.preview_entries.v1") {
		fmt.Println("admission ranges: range previews not reported by this daemon")
	}
}

func admissionModeHuman(a *health.AdmissionStatus) string {
	const doctor = ", csm doctor names the cause"
	o := a.Owner
	paths := strings.Join(o.BlockEntries, ", ")
	if paths == "" {
		paths = "none"
	}

	var issue string
	wait := (time.Duration(o.ClockWaitSeconds) * time.Second).String()
	switch {
	case o.ClockHeld:
		issue = "waiting up to " + wait + " for the clock"
	case o.ExecutionHeld != "":
		if o.Executing {
			return "runs " + paths + "; blocks held" + doctor
		}
		return "execution held" + doctor
	case o.TickError != "":
		issue = "clock failed"
	case o.ClockDegraded:
		issue = "clock degraded"
		if o.ClockWaitSeconds > 0 {
			issue += ", blocks wait " + wait
		}
	case o.TurnError != "":
		issue = "last turn failed"
	case a.Ingress != nil && !a.Ingress.Admitting:
		issue = "refusing new responses"
	}
	if issue != "" {
		if o.Executing {
			return "configured for " + paths + "; " + issue + doctor
		}
		return issue + doctor
	}
	if o.Executing {
		return "runs " + paths
	}
	if o.DryRun != nil && o.DryRun.Active {
		if o.DryRun.ForecastError != nil {
			return "dry run; forecast held" + doctor
		}
		return "dry run; forecasts only"
	}
	return "previews only; existing blocking is unaffected"
}

func emitOfflineSnapshot() {
	snap := health.Snapshot{
		Version:  Version,
		Hostname: hostnameLite(),
	}
	writeStatusJSON(os.Stdout, &snap, "offline")
}

// statusJSONFailure decides how `status --json` reports a control-socket
// failure: a daemon that is simply not running gets the offline stub and
// exit 0; anything else (permissions, a wedged socket) is an error and must
// not be mistaken for a clean stop.
func statusJSONFailure(err error) (stub bool, exitCode int) {
	if errors.Is(err, errDaemonNotRunning) {
		return true, 0
	}
	return false, 1
}

func writeStatusJSON(w io.Writer, snap *health.Snapshot, status string) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(health.StatusDocument{Status: status, Snapshot: snap})
}

func hostnameLite() string {
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return ""
}

func formatUptime(sec int64) string {
	d := time.Duration(sec) * time.Second
	days := int64(d / (24 * time.Hour))
	d -= time.Duration(days) * 24 * time.Hour
	hours := int64(d / time.Hour)
	d -= time.Duration(hours) * time.Hour
	mins := int64(d / time.Minute)
	return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
}

// tryReloadDaemon sends a reload command best-effort. A missing socket
// is fine; the next daemon start will pick up new files on its own.
// Any other error is surfaced to the operator but does not fail the
// outer command, which has already written new files to disk.
func tryReloadDaemon(cmd string) {
	_, err := sendControl(cmd, nil)
	if err == nil {
		fmt.Fprintf(os.Stderr, "Daemon reloaded.\n")
		return
	}
	if errors.Is(err, errDaemonNotRunning) {
		fmt.Fprintf(os.Stderr, "Daemon not running; new files will load on next start.\n")
		return
	}
	fmt.Fprintf(os.Stderr, "Warning: daemon reload failed: %v\n", err)
}

func runTieredChecks(tier checks.Tier, sendAlerts bool) {
	tierStr := string(tier) // TierCritical="critical", TierDeep="deep", TierAll="all"
	result := requireDaemonWithTimeout(control.CmdTierRun, control.TierRunArgs{
		Tier:   tierStr,
		Alerts: sendAlerts,
	}, controlReadTimeoutTierRun)
	var r control.TierRunResult
	if err := json.Unmarshal(result, &r); err != nil {
		fmt.Fprintf(os.Stderr, "csm: decoding result: %v\n", err)
		os.Exit(1)
	}
	warnBlockListUnavailable(r)
	if !sendAlerts {
		for _, f := range r.FindingList {
			fmt.Println(terminalFinding(f))
		}
	}
	fmt.Printf("tier=%s findings=%d new=%d elapsed_ms=%d\n",
		tierStr, r.Findings, r.NewFindings, r.ElapsedMs)
}

func runBaseline() {
	hasConfirm := false
	for _, arg := range os.Args[2:] {
		if arg == "--confirm" {
			hasConfirm = true
		}
	}
	result := requireDaemonWithTimeout(control.CmdBaseline, control.BaselineArgs{
		Confirm: hasConfirm,
	}, controlReadTimeoutTierRun)
	var r control.BaselineResult
	if err := json.Unmarshal(result, &r); err != nil {
		fmt.Fprintf(os.Stderr, "csm: decoding result: %v\n", err)
		os.Exit(1)
	}
	if r.NeedsConfirm {
		fmt.Fprintf(os.Stderr, "WARNING: Baseline reset will clear %d history entries.\n", r.HistoryCleared)
		fmt.Fprintf(os.Stderr, "This erases the 30-day trend chart, firewall state, and per-account findings.\n")
		fmt.Fprintf(os.Stderr, "This action is intended for fresh installs, not routine operation.\n\n")
		fmt.Fprintf(os.Stderr, "To proceed, run: csm baseline --confirm\n")
		return
	}
	fmt.Printf("Baseline established with %d findings recorded as known state\n", r.Findings)
	fmt.Printf("Binary hash: %s\n", r.BinaryHash)
	fmt.Printf("Config hash: %s\n", r.ConfigHash)
}

// Exit codes of `csm rehash --fragment`. The phpanel agent branches on them.
const (
	exitRehashUnnamedChanges = 4
	exitRehashNoBaseline     = 5
)

// runRehash updates only the binary and config hashes without running a full
// scan. Use this after upgrading the binary or editing csm.yaml - it's instant
// compared to baseline which re-scans the entire server.
func runRehash() {
	names, err := rehashFragmentArgs(os.Args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cfg := loadConfigLiteWith(secretFreeLoadOptions)
	if names != nil {
		os.Exit(rehashFragments(binaryPath, cfg.ConfigFile, cfg.ConfigDir, names, os.Stdout, os.Stderr))
	}

	binaryHash, err := integrity.HashFile(binaryPath)
	if err != nil {
		// Exit non-zero: operators chain `csm rehash && systemctl restart
		// csm`, and csm.yaml edits require a rehash or the daemon refuses to
		// start on a hash mismatch. A silent exit 0 here would let the
		// restart proceed onto a stale hash and take the daemon down.
		fmt.Fprintf(os.Stderr, "Error hashing binary: %v\n", err)
		os.Exit(1)
	}
	configHash, confdHash, err := integrity.SignConfigFilePreserving(cfg.ConfigFile, cfg.ConfigDir, binaryHash)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error saving config: %v\n", err)
		os.Exit(1)
	}
	cfg.Integrity.BinaryHash = binaryHash
	cfg.Integrity.ConfigHash = configHash
	cfg.Integrity.ConfdHash = confdHash
	// Only one copy was re-signed. Fold the legacy default path into the
	// compatibility link now, or the two copies drift with every rehash
	// until the daemon refuses the default path.
	_, explicit := configPathFromArgs(os.Args)
	if err := convergeDefaultConfigCopies(cfg.ConfigFile, explicit, preferredConfigPath, legacyConfigPath); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: default config copies not converged: %v\n", err)
	}
	// Before the immutable flag: an older deploy script that ran this upgrade
	// set the new binary to 0700, which no parse worker unit can execute.
	if err := prepareWorkerExecutable(binaryPath); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: parse worker cannot execute the binary: %v\n", err)
	}
	if err := setBinaryImmutable(binaryPath, cfg.Integrity.Immutable); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: updating binary immutable flag: %v\n", err)
	}
	// Standalone upgrades run rehash, never install, so this is where hosts
	// upgraded from pre-launcher releases gain /usr/sbin/csm.
	if err := ensureCommandSymlink(commandPath, binaryPath); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not install command at %s: %v\n", commandPath, err)
	}
	// Standalone upgrades also rely on rehash to refresh the service sandbox.
	// Without this, an older unit keeps /var/log/csm-php-shield read-only and
	// the upgraded daemon cannot bind its event socket or archive detections.
	if err := deploySystemdTimer(); err != nil {
		fmt.Fprintf(os.Stderr, "Error updating systemd service: %v\n", err)
		os.Exit(1)
	}
	// Package and standalone upgrades run rehash without rerunning install.
	if err := deployLogrotate(); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: logrotate config not installed: %v\n", err)
	}

	fmt.Printf("Hashes updated (no scan performed)\n")
	fmt.Printf("Binary hash: %s\n", binaryHash)
	fmt.Printf("Config hash: %s\n", cfg.Integrity.ConfigHash)
}

// rehashFragmentArgs returns the conf.d file names given with --fragment, or
// nil for a full rehash. Unknown arguments are refused: a mistyped flag that
// fell through to a full rehash would sign every change the scoped mode
// exists to refuse.
func rehashFragmentArgs(args []string) ([]string, error) {
	var names []string
	for i := 2; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--fragment":
			if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
				return nil, errors.New("--fragment requires a conf.d file name")
			}
			i++
			names = append(names, args[i])
		case strings.HasPrefix(arg, "--fragment="):
			name := strings.TrimPrefix(arg, "--fragment=")
			if name == "" {
				return nil, errors.New("--fragment requires a conf.d file name")
			}
			names = append(names, name)
		case arg == "--config" || arg == "--config-dir":
			if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
				return nil, fmt.Errorf("%s requires a path", arg)
			}
			i++
		default:
			return nil, fmt.Errorf("unknown rehash argument %q (usage: csm rehash [--fragment <file>])", arg)
		}
	}
	return names, nil
}

// rehashFragments re-signs conf.d when only the named fragments changed and
// maps the outcome to the exit code the phpanel agent expects.
func rehashFragments(binPath, cfgPath, confDir string, names []string, stdout, stderr io.Writer) int {
	err := integrity.RehashFragments(binPath, cfgPath, confDir, names)
	var unnamed *integrity.UnnamedChangesError
	switch {
	case err == nil:
		fmt.Fprintf(stdout, "Re-hashed conf.d fragments: %s\n", strings.Join(names, ", "))
		return 0
	case errors.As(err, &unnamed):
		fmt.Fprintf(stderr, "Refusing to re-hash: %v\nReview these changes, then run `csm rehash` to re-hash everything.\n", err)
		return exitRehashUnnamedChanges
	case errors.Is(err, integrity.ErrNoFragmentBaseline):
		fmt.Fprintf(stderr, "Cannot re-hash by fragment: %v\nRun `csm rehash` to record the current state.\n", err)
		return exitRehashNoBaseline
	default:
		fmt.Fprintf(stderr, "Error re-hashing conf.d fragments: %v\n", err)
		return 1
	}
}

func runValidate() {
	cfg := loadConfigLite()

	deep := false
	for _, arg := range os.Args[2:] {
		if arg == "--deep" {
			deep = true
		}
	}

	errors := 0
	warnings := 0

	printResults := func(results []config.ValidationResult) {
		for _, r := range results {
			switch r.Level {
			case "error":
				fmt.Printf("[ERROR] %s: %s\n", r.Field, r.Message)
				errors++
			case "warn":
				fmt.Printf("[WARN]  %s: %s\n", r.Field, r.Message)
				warnings++
			case "ok":
				fmt.Printf("[OK]    %s: %s\n", r.Field, r.Message)
			}
		}
	}

	printResults(config.Validate(cfg))
	printResults(validateDisabledRules(cfg.Signatures.RulesDir, cfg.Signatures.DisabledRules))

	if deep {
		fmt.Println("---")
		printResults(config.ValidateDeep(cfg))
	}

	fmt.Println("---")
	if errors == 0 && warnings == 0 {
		fmt.Println("Validation passed")
	} else {
		var parts []string
		if errors > 0 {
			parts = append(parts, fmt.Sprintf("%d error(s)", errors))
		}
		if warnings > 0 {
			parts = append(parts, fmt.Sprintf("%d warning(s)", warnings))
		}
		fmt.Printf("Validation: %s\n", strings.Join(parts, ", "))
	}

	if errors > 0 {
		os.Exit(1)
	}
}

func runVerify() {
	cfg := loadConfigLiteWith(secretFreeLoadOptions)
	if err := integrity.Verify(binaryPath, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "INTEGRITY CHECK FAILED: %v\n", err)
		os.Exit(2)
	}
	fmt.Println("Integrity check passed")
}

// writeCapabilities prints the capability tokens without a daemon or config,
// so an orchestrator can feature-detect before it renders newer keys.
// --config and --config-dir are accepted and ignored.
func writeCapabilities(w io.Writer, args []string) error {
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			asJSON = true
		case "--config", "--config-dir":
			if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
				return fmt.Errorf("%s requires a path", args[i])
			}
			i++
		default:
			return errors.New("usage: csm capabilities [--json]")
		}
	}
	caps := health.Capabilities()
	if asJSON {
		return json.NewEncoder(w).Encode(caps)
	}
	_, err := fmt.Fprintln(w, strings.Join(caps, "\n"))
	return err
}

func runUpdateRules() {
	cfg := loadConfigLite()

	fmt.Fprintf(os.Stderr, "Downloading rules from %s...\n", cfg.Signatures.UpdateURL)
	var count int
	var err error
	withRemoteReader(func() {
		count, err = signatures.Update(cfg.Signatures.RulesDir, cfg.Signatures.UpdateURL, cfg.Signatures.SigningKey, signatures.UpdateOptions{
			AllowRuleCountDecrease: cfg.Signatures.AllowRuleCountDecrease,
		})
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Update failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Updated: %d rules installed to %s\n", count, cfg.Signatures.RulesDir)
	tryReloadDaemon(control.CmdRulesReload)
}

func runUpdateGeoIP() {
	cfg := loadConfigLite()

	if cfg.GeoIP.AccountID == "" || cfg.GeoIP.LicenseKey == "" {
		fmt.Fprintf(os.Stderr, "No MaxMind credentials configured (set geoip.account_id and geoip.license_key in csm.yaml)\n")
		return
	}

	dbDir := filepath.Join(cfg.StatePath, "geoip")
	fmt.Fprintf(os.Stderr, "Checking MaxMind for updates...\n")

	results := geoip.Update(dbDir, cfg.GeoIP.AccountID, cfg.GeoIP.LicenseKey, cfg.GeoIP.Editions)

	anyUpdated := false
	anyError := false
	for _, r := range results {
		switch r.Status {
		case "updated":
			fmt.Fprintf(os.Stderr, "  %s: updated\n", r.Edition)
			anyUpdated = true
		case "up_to_date":
			fmt.Fprintf(os.Stderr, "  %s: up to date\n", r.Edition)
		case "error":
			fmt.Fprintf(os.Stderr, "  %s: error: %v\n", r.Edition, r.Err)
			anyError = true
		}
	}

	if anyUpdated {
		tryReloadDaemon(control.CmdGeoIPReload)
	}
	if anyError {
		os.Exit(1)
	}
}

func runUpdateBotRanges() {
	cfg := loadConfigLite()

	cachePath := filepath.Join(cfg.StatePath, "botranges.json")
	fmt.Fprintf(os.Stderr, "Refreshing AI-crawler IP ranges from vendor feeds...\n")

	client := &http.Client{Timeout: 30 * time.Second}
	var n int
	var err error
	withRemoteReader(func() {
		n, err = refreshBotRanges(context.Background(), client, threatintel.DefaultRangeSources(), cachePath)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Refresh failed: %v\n", err)
		os.Exit(1)
	}
	if n == 0 {
		fmt.Fprintf(os.Stderr, "No bot ranges refreshed (every vendor feed failed); keeping the previous snapshot.\n")
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Refreshed %d crawler identities into %s\n", n, cachePath)
	tryReloadDaemon(control.CmdBotRangesReload)
}

func refreshBotRanges(ctx context.Context, client *http.Client, sources []threatintel.RangeSource, cachePath string) (int, error) {
	return threatintel.RefreshFetchedRanges(ctx, client, sources, cachePath)
}

func runDBClean() {
	if len(os.Args) < 3 {
		printDBCleanUsage()
		os.Exit(1)
	}

	subcmd := os.Args[2]

	switch subcmd {
	case "--help", "help":
		printDBCleanUsage()

	case "--option":
		if code := runDBCleanOptionCommand(os.Args[3:], os.Stderr, checks.DBCleanOption); code != 0 {
			os.Exit(code)
		}

	case "--revoke-user":
		words, preview, demote := dbCleanArgs(2, "--revoke-user <account> <user_id> [--demote] [--preview]", "--demote")
		account := words[0]
		userID, err := strconv.Atoi(words[1])
		if err != nil || userID <= 0 {
			fmt.Fprintf(os.Stderr, "Invalid user ID: %s\n", words[1])
			os.Exit(1)
		}
		result := checks.DBRevokeUser(account, userID, demote, preview)
		fmt.Fprint(os.Stderr, checks.FormatDBCleanResult(result))
		if !result.Success {
			os.Exit(1)
		}

	case "--delete-spam":
		words, preview, _ := dbCleanArgs(1, "--delete-spam <account> [--preview]")
		result := checks.DBDeleteSpam(words[0], preview)
		fmt.Fprint(os.Stderr, checks.FormatDBCleanResult(result))
		if !result.Success {
			os.Exit(1)
		}

	case "--drop-object":
		words, preview, _ := dbCleanArgs(4, "--drop-object <account> <schema> <type> <name> [--preview]\n  <type> in {trigger, event, procedure, function}")
		// The CLI keeps bbolt access through store.EnsureOpen because
		// DBDropObject persists a backup record before issuing DROP.
		// The daemon must be stopped while the operator runs this --
		// bbolt's exclusive file lock is the same constraint as
		// `csm store compact`.
		cfg := loadConfigLite()
		if err := store.EnsureOpen(cfg.StatePath); err != nil {
			fmt.Fprintf(os.Stderr, "csm db-clean --drop-object: opening state DB: %v\n", err)
			fmt.Fprintln(os.Stderr, "Stop the daemon first: systemctl stop csm")
			os.Exit(1)
		}
		result := checks.DBDropObject(words[0], words[1], words[2], words[3], preview)
		fmt.Fprint(os.Stderr, checks.FormatDBCleanResult(result))
		if !result.Success {
			os.Exit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown db-clean subcommand: %s\n", subcmd)
		printDBCleanUsage()
		os.Exit(1)
	}
}

// dbCleanArgs reads the arguments of a db-clean subcommand that takes count
// words, and exits with its usage when they do not fit.
func dbCleanArgs(count int, usage string, flags ...string) (words []string, preview, demote bool) {
	words, set, err := strictArgs(os.Args[3:], append(flags, "--preview", "--dry-run")...)
	if err != nil || len(words) != count {
		if err != nil {
			fmt.Fprintf(os.Stderr, "csm db-clean: %v\n", err)
		}
		fmt.Fprintf(os.Stderr, "Usage: csm db-clean %s\n", usage)
		os.Exit(1)
	}
	return words, set["--preview"] || set["--dry-run"], set["--demote"]
}

func printDBCleanUsage() {
	fmt.Fprintf(os.Stderr, `csm db-clean - WordPress database cleanup

Usage:
  csm db-clean --option <account> <option_name> [--preview]
      Remove malicious script injection from a wp_option.
      Creates a backup option before modifying.

  csm db-clean --revoke-user <account> <user_id> [--demote] [--preview]
      Revoke all WordPress sessions for a user.
      With --demote: also change role to subscriber.

  csm db-clean --delete-spam <account> [--preview]
      Delete published posts matching spam patterns (casino, viagra, etc).
      Only deletes post_type='post', post_status='publish'.

  csm db-clean --drop-object <account> <schema> <type> <name> [--preview]
      Drop a single trigger / event / stored procedure / stored function
      after capturing its CREATE SQL into the db_object_backups bbolt
      bucket. <type> must be one of trigger, event, procedure, function.
      <schema> must be one of the databases discovered for <account>.
      Daemon must be stopped (bbolt file lock).

Options:
  --preview   Show what would be done without modifying the database.
  --demote    (revoke-user only) Also demote user to subscriber role.

Examples:
  csm db-clean --option myaccount td_live_css_local_storage --preview
  csm db-clean --revoke-user myaccount 39 --demote
  csm db-clean --delete-spam myaccount --preview
  csm db-clean --delete-spam myaccount
`)
}
