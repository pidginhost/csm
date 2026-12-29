//go:build linux

package daemon

import (
	"context"
	"fmt"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/emailspool"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// phpRelayAuditPath is the production audit file. Linux-only because the
// writer is only attached from startPHPRelayLinux; tests pass t.TempDir
// paths directly to eximAuditWriterAt.
const phpRelayAuditPath = "/var/log/csm/php_relay_audit.jsonl"

type phpRelayPaths struct {
	cpanelConfig string
	spool        string
	historyLog   string
	auditLog     string
}

// startPHPRelayLinux completes the PHP-relay wiring after the platform
// gate (in startPHPRelay) has confirmed cPanel + located exim. It is
// split out from daemon.go so the heavy linux-only types stay in this
// file; the cross-platform stub in php_relay_wiring_other.go keeps the
// darwin build clean.
//
// The whole pipeline is built up exactly once at daemon start; SIGHUP
// only reloads policies (handled in daemon.go where d.policies is
// already wired). Callers must not invoke this twice.
func startPHPRelayLinux(d *Daemon) {
	startPHPRelayLinuxAt(d, phpRelayPaths{
		cpanelConfig: "/var/cpanel/cpanel.config",
		spool:        "/var/spool/exim/input",
		historyLog:   platform.EximMainLog,
		auditLog:     phpRelayAuditPath,
	})
}

// Explicit paths let startup tests exercise the real workers without touching
// the host's cPanel configuration, mail spool or audit log.
func startPHPRelayLinuxAt(d *Daemon, paths phpRelayPaths) {
	// 1. cPanel hourly limit + Path 2b derivation.
	limit, status := readCpanelHourlyLimit(paths.cpanelConfig)
	switch status {
	case cpanelLimitMissing, cpanelLimitUnparsable:
		emitPHPRelayFinding(d, alert.Warning, "email_php_relay_cpanel_limit_unreadable",
			"cpanel.config maxemailsperhour unreadable; assuming 100")
	}

	// 2. Policies (suspicious mailers, HTTP-proxy ranges). LoadPolicies
	// returns a usable Policies even on partial-failure so we always
	// have something to install on the daemon for SIGHUP reloads.
	pol, err := emailspool.LoadPolicies(d.cfg.EmailProtection.PHPRelay.PoliciesDir)
	if err != nil {
		emitPHPRelayFinding(d, alert.Warning, "email_php_relay_policies_reload",
			fmt.Sprintf("policies/email load encountered errors at startup: %v", err))
	}
	d.policies = pol

	// 3. Window state (per-script, per-IP, per-account).
	psw := newPerScriptWindow()
	pip := newPerIPWindow(64)
	pacct := newPerAccountWindow(5000)

	// 4. Evaluator. Wires the cPanel-derived effective account limit so
	// Path 2b activates as soon as the first message arrives.
	prMetrics := newPHPRelayMetrics()
	eng := newEvaluator(psw, pip, pacct, d.cfg, prMetrics)
	eng.alertCh = d.alertCh
	_, enabled, capped := deriveEffectiveAccountLimit(d.cfg, limit, status)
	if !enabled {
		emitPHPRelayFinding(d, alert.Warning, "email_php_relay_path2b_disabled",
			"Path 2b disabled: cPanel limit off and no operator override")
	}
	if capped {
		emitPHPRelayFinding(d, alert.Warning, "email_php_relay_account_volume_capped",
			"operator AccountVolumePerHour capped to 95% of cPanel hourly limit")
	}
	eng.SetAccountLimitSource(limit, status)

	// 5. msgIDIndex + persister. Bbolt access is via store.Global() --
	// the daemon does not hold a *store.DB directly; the global handle
	// is the same singleton the rest of the codebase uses (sigWatcher,
	// retention, etc.).
	bdb := store.Global()
	persister := newMsgIndexPersister(bdb, 4096, 100*time.Millisecond)
	persister.SetErrorCallback(func(f alert.Finding) {
		alert.TryEnqueue(d.alertCh, f)
	})
	persister.SetMetrics(prMetrics)
	d.registerQueueSource("phprelay.index", persister)
	persister.Start()
	d.phpRelayShutdown = append(d.phpRelayShutdown, persister.Stop)
	idx := newMsgIDIndex(persister, 200_000)
	// Let queue-completion log lines reap activeMsgs so delivered mail is not
	// re-frozen nor charged against the freeze rate-limit budget.
	eng.SetMsgIndex(idx)

	// 6. ignoreList with bbolt-backed restore.
	ignores := newIgnoreList()
	ignores.SetStore(bdb)
	_ = ignores.Restore()

	// 7. cpanel user domains resolver (Path 4 helper).
	domains := newUserDomainsResolver()

	// 8. Controller (constructed before the freezer so DryRunFn can
	// thread the runtime/bbolt/yaml precedence into freeze decisions).
	runner := defaultRunner{}
	auditor := newStructuredAuditor(eximAuditWriterAt(d.cfg, paths.auditLog))
	controller := &PHPRelayController{
		eng:          eng,
		msgIndex:     idx,
		ignores:      ignores,
		actionDryRun: &runtimeBool{},
		db:           bdb,
		runner:       runner,
		eximBin:      eximBinary,
		auditor:      auditor,
		enabled:      true,
		platform:     "cpanel",
	}
	if d.controlListener != nil {
		d.controlListener.phprelay.Store(controller)
	}

	// 9. Spool pipeline (Flow A) + autoFreezer (post-emit hook).
	pipeline := newSpoolPipeline(eng, domains, pol, idx, ignores, func(f alert.Finding) {
		sendPHPRelayFinding(d.alertCh, eng, f)
	})
	freezer := newAutoFreezer(psw, d.cfg, paths.spool, eximBinary,
		runner, auditor, prMetrics, controller.DryRunFn())
	freezer.ignores = ignores
	d.autoFreezer.Store(freezer)
	// The Exim watcher already runs. Publish only after the index and
	// policies it can read have been attached.
	SetPHPRelayEvaluator(eng)

	// 10. Startup walker BEFORE the watcher to rebuild script state for
	// messages already on the spool when the daemon starts.
	runStartupSpoolWalker(paths.spool, pipeline)

	var previousWatcher *spoolWatcher
	watcherFn := func(ctx context.Context) {
		w, err := newSpoolWatcher(paths.spool, pipeline.OnFile)
		if err != nil {
			d.MarkWatcher("phprelay", false)
			emitPHPRelayFinding(d, alert.Critical, "email_php_relay_watcher_failed", err.Error())
			return
		}
		if previousWatcher != nil {
			w.inheritQueueHealth(previousWatcher)
		}
		previousWatcher = w
		d.registerQueueSource("phprelay", w)
		d.MarkWatcher("phprelay", true)
		w.SetMetrics(prMetrics)
		w.SetOverflowHandler(func() {
			emitPHPRelayFinding(d, alert.Critical, "email_php_relay_inotify_overflow",
				"inotify queue overflow; running bounded recovery scan")
			const phpRelayOverflowScanMax = 1000
			n, truncated := runRecoveryScan(paths.spool, phpRelayOverflowScanMax, pipeline.OnFile)
			if truncated {
				emitPHPRelayFinding(d, alert.Critical, "email_php_relay_overflow_scan_truncated",
					fmt.Sprintf("overflow recovery capped at %d files; older messages skipped (Path 2b backstops)", phpRelayOverflowScanMax))
			}
			emitPHPRelayFinding(d, alert.Warning, "email_php_relay_inotify_overflow_recovered",
				fmt.Sprintf("recovery scan processed %d -H files", n))
		})
		w.Run(ctx)
	}
	sup := newSpoolSupervisor(watcherFn, 5)
	sup.OnFailed = func() {
		d.MarkWatcher("phprelay", false)
		emitPHPRelayFinding(d, alert.Critical, "email_php_relay_watcher_failed", "supervisor exhausted restarts")
	}
	ctx := stopChContext(d)
	d.wg.Add(1)
	obs.Go("php-relay-supervisor", func() {
		defer d.wg.Done()
		sup.Run(ctx)
	})

	// 11. Retrospective Path 2b scan over exim_mainlog so account-volume
	// alerts fire on the first hour boundary even after a daemon
	// restart that lost in-memory state. Threaded through ctx so a
	// large mainlog on a busy host cannot outlive shutdown.
	d.wg.Add(1)
	obs.Go("php-relay-history-scan", func() {
		defer d.wg.Done()
		ScanEximHistoryForPHPRelayAccountVolume(ctx, paths.historyLog, eng, time.Now(), func(f alert.Finding) {
			sendPHPRelayFinding(d.alertCh, eng, f)
		})
	})

	// 12. Freeze what a script over its limit keeps sending after its finding.
	d.wg.Add(1)
	obs.Go("php-relay-freeze", func() {
		defer d.wg.Done()
		freezer.run(ctx, eng, d.relayFreezeExemptions(ignores), d.reportRelayPause)
	})

	// 13. Flow E maintenance ticker.
	d.wg.Add(1)
	obs.Go("php-relay-flow-e", func() {
		defer d.wg.Done()
		runPHPRelayFlowE(d, ctx, eng, psw, pip, pacct, idx, persister, ignores, prMetrics)
	})
}

// The hold may outlive its only finding, so no dispatcher batch need
// arrive to report a later read failure.
func (d *Daemon) reportRelayPause(err error) {
	cfg := checks.ResponseConfig(d.currentCfg(), d.store)
	if cfg.PHPRelayFreezeEnabled() {
		if paused := checks.SuppressionsPause(cfg, err, nil); paused != nil {
			d.enqueueScanAlerts([]alert.Finding{*paused}, "PHP relay freeze")
		}
	}
}

// relayFreezeExemptions reads the rules for the current holds.
func (d *Daemon) relayFreezeExemptions(ignores *ignoreList) relayExemptions {
	return func() (func(alert.Finding) bool, error) {
		rules, err := d.store.SuppressionsForResponse()
		if err != nil {
			return nil, err
		}
		return func(f alert.Finding) bool {
			return ignores.Covers(f.ScriptKey) || d.store.IsSuppressed(f, rules)
		}, nil
	}
}

// runPHPRelayFlowE drives Phase E maintenance (TTL sweeps + metric
// gauges). Single source of truth for php_relay TTLs; runs until ctx is
// cancelled (which happens when d.stopCh closes).
func runPHPRelayFlowE(
	d *Daemon,
	ctx context.Context,
	eng *evaluator,
	psw *perScriptWindow,
	pip *perIPWindow,
	pacct *perAccountWindow,
	idx *msgIDIndex,
	persister *msgIndexPersister,
	ignores *ignoreList,
	m *phpRelayMetrics,
) {
	minTicker := time.NewTicker(1 * time.Minute)
	fiveMinTicker := time.NewTicker(5 * time.Minute)
	defer minTicker.Stop()
	defer fiveMinTicker.Stop()
	var formFullReported time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-minTicker.C:
			now := time.Now()
			_ = idx.SweepMemory(now.Add(-msgIndexMemoryTTL))
			if m != nil {
				m.MsgIDIndexSize.With("memory").Set(float64(idx.Len()))
			}
			if _, err := persister.SweepBolt(now.Add(-25 * time.Hour)); err != nil {
				emitPHPRelayFinding(d, alert.Warning, "email_php_relay_sweep_failed", err.Error())
			}
			if _, err := ignores.SweepBolt(now); err != nil {
				emitPHPRelayFinding(d, alert.Warning, "email_php_relay_sweep_failed", err.Error())
			}
			ignores.SweepExpired(now)
		case <-fiveMinTicker.C:
			now := time.Now()
			cutoff25h := now.Add(-25 * time.Hour)
			psw.PruneActiveMsgs(cutoff25h)
			psw.SweepIdle(cutoff25h)
			pip.SweepIdle(now.Add(-1 * time.Hour))
			pacct.SweepIdle(now.Add(-24 * time.Hour))
			formFullReported = sweepFormRelay(d, eng, now, formFullReported)
		}
	}
}

// sweepFormRelay expires Path 6 state and, when the client table hit its
// cap since the last sweep, reports it at most once a day. It returns when
// the table was last reported full.
func sweepFormRelay(d *Daemon, eng *evaluator, now, lastFull time.Time) time.Time {
	window := time.Duration(eng.config().EmailProtection.PHPRelay.IPRecipientWindowHours) * time.Hour
	if !eng.form.sweep(now, window) || !lastFull.IsZero() && now.Sub(lastFull) < 24*time.Hour {
		return lastFull
	}
	if !emitPHPRelayFinding(d, alert.Warning, "email_php_form_relay_table_full",
		fmt.Sprintf("Form relay client table reached its cap of %d; clients with the fewest outside recipients were dropped", eng.form.maxIPs)) {
		// A sweep consumes the eviction flag. Keep it until delivery even
		// if the next interval has no new evictions.
		eng.form.mu.Lock()
		eng.form.hitCap = true
		eng.form.mu.Unlock()
		return lastFull
	}
	return now
}

// Nonblocking delivery keeps a full findings channel from stopping mail
// supervision; the shared queue tracker retains any delivery loss. It reports
// whether the finding was queued.
func emitPHPRelayFinding(d *Daemon, sev alert.Severity, check, msg string) bool {
	return alert.TryEnqueue(d.alertCh, alert.Finding{
		Severity:  sev,
		Check:     check,
		Message:   msg,
		Timestamp: time.Now(),
	})
}

// sendPHPRelayFinding queues a detection finding without blocking and settles
// its cooldown by the result.
func sendPHPRelayFinding(ch chan<- alert.Finding, eng *evaluator, f alert.Finding) {
	eng.finishFinding(f, alert.TryEnqueue(ch, f))
}

// stopChContext bridges the daemon's stopCh (chan struct{}) to a
// context.Context for components that take a ctx (spool watcher, Flow E
// ticker). The returned context is cancelled when stopCh closes.
func stopChContext(d *Daemon) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-d.stopCh
		cancel()
	}()
	return ctx
}
