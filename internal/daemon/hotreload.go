package daemon

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integrity"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/store"
)

// Reload outcome labels for csm_config_reloads_total. Keep these in
// sync with docs/src/metrics.md.
const (
	reloadResultSuccess         = "success"
	reloadResultError           = "error"
	reloadResultRestartRequired = "restart_required"
	reloadResultNoop            = "noop"
)

var (
	reloadMetric     *metrics.CounterVec
	reloadMetricOnce sync.Once
)

// recordReloadResult bumps csm_config_reloads_total by one for the
// given outcome label, registering the metric on first use.
func recordReloadResult(result string) {
	reloadMetricOnce.Do(func() {
		reloadMetric = metrics.NewCounterVec(
			"csm_config_reloads_total",
			"SIGHUP config reload attempts, by outcome. result=success when safe fields were swapped in place; restart_required when the edit touched a field that needs a full restart (live settings unchanged); error on YAML parse, validation, re-hash, or apply failure (live settings unchanged); noop when the edit was semantically identical to the running config.",
			[]string{"result"},
		)
		metrics.MustRegister("csm_config_reloads_total", reloadMetric)
	})
	reloadMetric.With(result).Inc()
}

// reloadConfig re-reads the on-disk csm.yaml plus configured drop-ins,
// validates it, diffs against the current live config, and - if every
// change is marked safe for live reload - installs the new config via
// config.SetActive. Only the main config file is re-signed; drop-ins are
// never written back into csm.yaml.
//
// Failure modes leave the live settings untouched. If signing succeeds but
// applying settings fails, the live integrity metadata follows the signed file.
//
//   - YAML parse error: Critical `config_reload_error` finding.
//   - Validation error: Critical `config_reload_error` finding.
//   - Restart-required fields changed: Warning
//     `config_reload_restart_required` finding, listing the offending
//     field names.
//   - Re-signing failure: Critical `config_reload_error` finding.
func (d *Daemon) reloadConfig() {
	// Every reload attempt re-reads the web server, including one that
	// changes no setting or fails: an operator who changed the web server
	// reloads CSM to have it read again.
	d.refreshHTTPRewrite()

	// Settings saves use the same lock through signing and publication. A
	// reload must not sign their bytes or overwrite their newer live snapshot.
	configMu := integrity.ConfigWriteMutex()
	configMu.Lock()
	defer configMu.Unlock()

	oldCfg := d.activeOrStartupCfg()
	cfgPath := oldCfg.ConfigFile
	fmt.Fprintf(os.Stderr, "[%s] SIGHUP: reloading config from %s\n", ts(), cfgPath)

	newCfg, err := config.LoadWithDir(cfgPath, oldCfg.ConfigDir)
	if err != nil {
		recordReloadResult(reloadResultError)
		d.emitReloadFinding(alert.Critical, "config_reload_error",
			fmt.Sprintf("SIGHUP reload: parse failed (%v); keeping old config", err))
		return
	}

	for _, r := range config.Validate(newCfg) {
		if r.Level == "error" {
			recordReloadResult(reloadResultError)
			d.emitReloadFinding(alert.Critical, "config_reload_error",
				fmt.Sprintf("SIGHUP reload: validation error on %q: %s; keeping old config",
					r.Field, r.Message))
			return
		}
	}

	changes := config.Diff(oldCfg, newCfg)
	if len(changes) == 0 {
		// An edit that changes no setting (a comment, a retired key) still
		// moves the stored hash. Adopt it, or the periodic integrity check
		// reports a tamper.
		if err := d.signAndSaveReloadedConfig(oldCfg, newCfg); err != nil {
			recordReloadResult(reloadResultError)
			d.emitReloadFinding(alert.Critical, "config_reload_error",
				fmt.Sprintf("SIGHUP reload: re-hashing config failed: %v; live config unchanged", err))
			return
		}
		if newCfg.Integrity != oldCfg.Integrity {
			publishResyncedIntegrity(oldCfg, newCfg, cfgPath)
		}
		recordReloadResult(reloadResultNoop)
		fmt.Fprintf(os.Stderr, "[%s] SIGHUP: no config changes detected\n", ts())
		// An operator who fixed a host condition that blocked antispam, or
		// started Postfix after CSM, reloads to have it checked again; do
		// not wait for the interval.
		d.reconcileAntispam()
		return
	}

	if config.RestartRequired(changes) {
		var offenders []string
		for _, c := range changes {
			if c.Tag != config.TagSafe {
				offenders = append(offenders, c.Field)
			}
		}

		// The edit passed Validate, so the file on disk is
		// loadable. Re-sign integrity.config_hash to match the
		// edited content -- otherwise the next daemon restart
		// (systemd, manual, crash recovery) trips the startup
		// integrity check and crash-loops. Update the live cfg's
		// stored ConfigHash in lock-step so the periodic
		// integrity.Verify(currentCfg()) does not see a disk /
		// memory divergence and fire spurious tamper alerts.
		//
		// Any error re-signing degrades to "live config unchanged,
		// file unchanged, operator must rehash manually"; we still
		// emit the warning so they know to act.
		if err := d.signAndSaveReloadedConfig(oldCfg, newCfg); err == nil {
			publishResyncedIntegrity(oldCfg, newCfg, cfgPath)
		} else {
			fmt.Fprintf(os.Stderr, "[%s] config_reload_restart_required: re-hash failed (%v); file and live hash remain mismatched until operator runs `csm rehash`\n",
				ts(), err)
		}

		recordReloadResult(reloadResultRestartRequired)
		d.emitReloadFinding(alert.Warning, "config_reload_restart_required",
			fmt.Sprintf("SIGHUP reload: restart-required fields changed: %v; live config unchanged, main config re-hashed if needed for next restart",
				offenders))
		return
	}

	accountExtractor, extractorErr := NewAccountExtractor(newCfg.Thresholds.MailBruteAccountKey)
	if extractorErr != nil {
		recordReloadResult(reloadResultError)
		d.emitReloadFinding(alert.Critical, "config_reload_error",
			fmt.Sprintf("SIGHUP reload: account extractor update failed: %v; live config unchanged", extractorErr))
		return
	}
	if err := d.signAndSaveReloadedConfig(oldCfg, newCfg); err != nil {
		recordReloadResult(reloadResultError)
		d.emitReloadFinding(alert.Critical, "config_reload_error",
			fmt.Sprintf("SIGHUP reload: re-hashing config failed: %v; live config unchanged", err))
		return
	}

	newCfg.ConfigFile = cfgPath
	newCfg.ConfigDir = oldCfg.ConfigDir
	phpanelEnabled := newCfg.Alerts.Webhook.Enabled && newCfg.Alerts.Webhook.Type == "phpanel"
	if phpanelEnabled {
		if err := alert.ConfigurePhpanelQueue(newCfg); err != nil {
			publishResyncedIntegrity(oldCfg, newCfg, cfgPath)
			recordReloadResult(reloadResultError)
			d.emitReloadFinding(alert.Critical, "config_reload_error",
				fmt.Sprintf("SIGHUP reload: phpanel queue update failed: %v; live config unchanged", err))
			return
		}
	}
	SetAccountExtractor(accountExtractor)
	publishActiveConfig(newCfg, "SIGHUP")
	if !phpanelEnabled {
		_ = alert.ConfigurePhpanelQueue(newCfg)
	}
	recordReloadResult(reloadResultSuccess)

	var names []string
	for _, c := range changes {
		names = append(names, c.Field)
	}
	fmt.Fprintf(os.Stderr, "[%s] SIGHUP: config reloaded; safe fields updated: %v\n", ts(), names)

	d.reconcileHotReloadables()
}

// reconcileHotReloadables pushes the safe-field values of the live config into
// the subsystems that cache them. Both reload paths end here: a SIGHUP after
// the edited file is published, and a web UI save after the handler has
// published the edited config.
func (d *Daemon) reconcileHotReloadables() {
	// email_protection.antispam is a safe field: health follows the new
	// switch at once, and a reconcile pass applies the new settings. It goes
	// first, so a forward-guard transaction rebuilding Exim cannot delay it.
	d.reconcileAntispam()

	// A forward-guard config change is a safe (hot-reload) field; re-reconcile
	// so enabling/disabling or toggling enforce takes effect without a restart.
	// Its own loop runs the worker, so the reload does not wait for it.
	d.wakeForwardGuard()

	// reputation.verified_bots is a safe field too; push the new list into the
	// live verifier and re-stamp the PTR cache so changes take effect at once.
	d.reconcileVerifiedBots()

	// thresholds is a safe block; push the new SMTP/mail brute-force thresholds
	// into the live trackers so a reload takes effect without a restart.
	d.reconcileBruteThresholds()

	// reputation.whitelist is a safe field; replace the threat database's
	// configured whitelist so additions and removals apply at once.
	d.reconcileReputationWhitelist()

	// The kernel deny policy comes from bpf_enforcement, auto_response and
	// detection.direct_smtp_egress, all safe fields.
	d.reconcileBPFEnforcement()

	// auto_response.max_blocks_per_hour sets the admission ceiling.
	d.reloadAdmission()

	d.refreshTrustedProxyFinding()
}

// bpfEnforcer is a connection tracker that can deny connections in the kernel.
type bpfEnforcer interface {
	reconcileEnforcement()
	enforcementActive() bool
}

// adoptBPFEnforcer keeps the started tracker for reloads. A reload during
// startup found no tracker to update, so the live policy is applied here again.
func (d *Daemon) adoptBPFEnforcer(tracker bpf.Backend) {
	if e, ok := tracker.(bpfEnforcer); ok {
		d.bpfEnforcer.Store(&e)
		d.reconcileBPFEnforcement()
	}
}

func (d *Daemon) reconcileBPFEnforcement() {
	if e := d.bpfEnforcer.Load(); e != nil {
		(*e).reconcileEnforcement()
	}
}

// applySavedConfig applies a config the web UI has already saved and
// published. The file is signed and the live config swapped by then, so a
// failing step is logged rather than refused: the operator sees the saved
// values and the log explains what did not reach a subsystem.
func (d *Daemon) applySavedConfig() {
	cfg := d.activeOrStartupCfg()
	if err := installAccountExtractorFromConfig(cfg); err != nil {
		csmlog.Error("settings save: account extractor update failed", "err", err)
	}
	if err := alert.ConfigurePhpanelQueue(cfg); err != nil {
		csmlog.Error("settings save: phpanel queue update failed", "err", err)
	}
	d.reconcileHotReloadables()
}

// activeOrStartupCfg returns the current live config, falling back
// to d.cfg (the startup snapshot) if SetActive has not yet been
// called. Reload paths use this so the first reload diffs against
// the startup config, and every subsequent reload diffs against
// whatever the last successful reload installed.
//
// Also used by the tier-run hot paths (via currentCfg below) so a
// SIGHUP-driven threshold change reaches the next tick without a
// restart.
func (d *Daemon) activeOrStartupCfg() *config.Config {
	if c := config.Active(); c != nil {
		return c
	}
	return d.cfg
}

// currentCfg is the per-tick config accessor for hot paths, so a reload
// that tunes a threshold takes effect on the next tick.
func (d *Daemon) currentCfg() *config.Config {
	return d.activeOrStartupCfg()
}

func publishActiveConfig(cfg *config.Config, source string) {
	config.SetActive(cfg)
	purgeDryRunBlocksIfAutoResponseLive(cfg, source)
}

func purgeDryRunBlocksIfAutoResponseLive(cfg *config.Config, source string) {
	// Startup publishes the config before the owner starts. Reserve its
	// examples now so even that first purge uses bounded owner maintenance.
	if cfg == nil || cfg.AutoResponseDryRunEnabled() || ownerKeepsDryRunExamples.Load() || admissionUsesFirewall(cfg) {
		return
	}
	if sdb := store.Global(); sdb != nil {
		if removed := sdb.PurgeAllDryRunBlocks(); removed > 0 {
			fmt.Fprintf(os.Stderr, "[%s] %s: purged %d dry_run_blocks records (auto-response live)\n", ts(), source, removed)
		}
	}
}

// publishResyncedIntegrity publishes the live config unchanged except for
// the integrity hashes the reload signed, for a reload that applies no
// setting.
func publishResyncedIntegrity(oldCfg, newCfg *config.Config, cfgPath string) {
	resynced := *oldCfg
	resynced.Integrity = newCfg.Integrity
	// confd_hash was computed under the edited exemption list, so
	// the live copy must verify under that same list.
	resynced.ConfD = newCfg.ConfD
	resynced.ConfigFile = cfgPath
	resynced.ConfigDir = oldCfg.ConfigDir
	publishActiveConfig(&resynced, "SIGHUP")
}

// signAndSaveReloadedConfig re-computes integrity.config_hash for the main
// config file (and integrity.confd_hash for the conf.d fragments) when either
// changed across a SIGHUP. Drop-in fragment CONTENT is intentionally not
// written back into csm.yaml; only their digest is folded into confd_hash so
// a later Verify still passes. The binary hash is preserved from the prior
// live config; a SIGHUP reload cannot upgrade the binary, so it must not drift.
func (d *Daemon) signAndSaveReloadedConfig(oldCfg, newCfg *config.Config) error {
	currentHash, err := integrity.HashConfigStable(oldCfg.ConfigFile)
	if err != nil {
		return err
	}
	currentConfd, err := integrity.HashConfDir(oldCfg.ConfigDir, newCfg.ConfD.IntegrityExempt)
	if err != nil {
		return err
	}
	if currentHash == oldCfg.Integrity.ConfigHash && currentConfd == oldCfg.Integrity.ConfdHash {
		newCfg.Integrity = oldCfg.Integrity
		return nil
	}
	// An operator may already have run rehash. Adopt verified hashes without
	// requiring another write, while retaining the running binary's identity.
	if currentHash == newCfg.Integrity.ConfigHash && currentConfd == newCfg.Integrity.ConfdHash && newCfg.Integrity.BinaryHash == oldCfg.Integrity.BinaryHash {
		return nil
	}
	configHash, confdHash, err := integrity.SignConfigFilePreserving(oldCfg.ConfigFile, oldCfg.ConfigDir, oldCfg.Integrity.BinaryHash)
	if err != nil {
		return err
	}
	newCfg.Integrity.BinaryHash = oldCfg.Integrity.BinaryHash
	newCfg.Integrity.ConfigHash = configHash
	newCfg.Integrity.ConfdHash = confdHash
	return nil
}

// emitReloadFinding logs to stderr and pushes a Finding into the
// daemon's alert channel. Non-blocking on channel saturation; the
// daemon's existing drop counter tracks those.
func (d *Daemon) emitReloadFinding(sev alert.Severity, check, msg string) {
	fmt.Fprintf(os.Stderr, "[%s] %s: %s\n", ts(), check, msg)
	finding := alert.Finding{
		Severity:  sev,
		Check:     check,
		Message:   msg,
		Timestamp: time.Now(),
	}
	if !alert.TryEnqueue(d.alertCh, finding) {
		atomic.AddInt64(&d.droppedAlerts, 1)
	}
}
