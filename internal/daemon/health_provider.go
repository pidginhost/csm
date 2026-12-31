package daemon

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/rollback"
	"github.com/pidginhost/csm/internal/health"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/processhandle"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/updatecheck"
)

// QueueStatuses reports protection work independently of alert delivery.
func (d *Daemon) QueueStatuses() map[string]queuehealth.Status {
	return d.queueStatuses(time.Now())
}

func (d *Daemon) queueStatuses(now time.Time) map[string]queuehealth.Status {
	out := d.registeredQueueStatuses(now)
	for name, status := range checks.AutoBlockQueueStatuses(now) {
		out["auto_block."+name] = status
	}
	if incidentCorrelator != nil {
		for name, status := range incidentCorrelator.QueueStatuses(now) {
			out["incident."+name] = status
		}
	}
	out["actionlog.writes"] = actionlog.QueueStatus(now)
	out["phpanel.spool"] = alert.PhpanelQueueStatus(now)
	out["checks.executions"] = checks.CheckExecutionQueueStatus(now)
	out["checks.plugin_inventory"] = checks.PluginInventoryQueueStatus(now)
	out["checks.wordpress_core"] = checks.WPCoreQueueStatus(now)
	out["checks.reputation_queries"] = checks.ReputationQueueStatus(now)
	out["php_shield.eval_sites"] = phpShieldEvalSiteQueueStatus(now)
	for name, status := range checks.FileIndexQueueStatuses(now) {
		out["checks.file_index."+name] = status
	}
	out["checks.dispatch"] = checks.CheckDispatchQueueStatus(now)
	for name, status := range rdnsCache().QueueStatuses(now) {
		out["smtp_rdns."+name] = status
	}
	for name, status := range checks.EmailPasswordQueueStatuses(now) {
		out["email_password."+name] = status
	}
	if enr := processCtxPublished.Load(); enr != nil {
		for name, state := range enr.QueueStatuses(now) {
			out["processctx."+name] = state
		}
	}
	if d.alertQueue != nil {
		out["findings.ingest"] = d.alertQueue.Snapshot(now)
	}
	if fm := d.getFileMonitor(); fm != nil {
		maps.Copy(out, fm.queueStatuses(now))
	}
	if sw := d.getSpoolWatcher(); sw != nil {
		maps.Copy(out, sw.queueStatuses(now))
	}
	return out
}

// Hostname implements health.Provider.
func (d *Daemon) Hostname() string {
	cfg := d.currentCfg()
	if cfg == nil {
		return ""
	}
	return cfg.Hostname
}

// StartedAt implements health.Provider.
func (d *Daemon) StartedAt() time.Time {
	return d.startTime
}

// LatestScan implements health.Provider.
func (d *Daemon) LatestScan() time.Time {
	if d.store == nil {
		return time.Time{}
	}
	return d.store.LatestScanTime()
}

// BaselineAt implements health.Provider. Returns the persisted first-start
// timestamp recorded by EnsureBaseline on the daemon's first successful
// boot against this state directory. Reinstalls and upgrades preserve
// the original value.
func (d *Daemon) BaselineAt() time.Time {
	if d.store == nil {
		return time.Time{}
	}
	return d.store.BaselineAt()
}

// StoreHealthy implements health.Provider.
func (d *Daemon) StoreHealthy() bool {
	s := store.Global()
	if s == nil {
		return false
	}
	return s.IsHealthy()
}

// StoreSizeMB implements health.Provider.
func (d *Daemon) StoreSizeMB() float64 {
	s := store.Global()
	if s == nil {
		return 0
	}
	return float64(s.SizeBytes()) / (1024 * 1024)
}

// SeverityCounts implements health.Provider.
// Buckets the latest findings by severity name.
// IncompleteChecks names the checks that several scans in a row could not
// complete.
func (d *Daemon) IncompleteChecks() map[string]int { return checks.ChecksStayingIncomplete() }

// UnreadSites lists the sites that the last scheduled scans could not read.
func (d *Daemon) UnreadSites() map[string][]string { return checks.SitesStayingUnread() }

// PHPShieldOff lists the files whose open php_shield_override finding still
// keeps the Shield from loading.
func (d *Daemon) PHPShieldOff() []string {
	if d.store == nil {
		return nil
	}
	var out []string
	for _, f := range d.store.LatestFindings() {
		if f.Check == "php_shield_override" && f.FilePath != "" {
			out = append(out, f.FilePath)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (d *Daemon) SeverityCounts() map[string]int {
	out := map[string]int{"critical": 0, "high": 0, "warning": 0}
	if d.store == nil {
		return out
	}
	for _, f := range d.store.LatestFindings() {
		switch f.Severity {
		case alert.Critical:
			out["critical"]++
		case alert.High:
			out["high"]++
		default:
			out["warning"]++
		}
	}
	return out
}

// BlocklistSize implements health.Provider.
//
// The firewall engine is the authoritative source: production code never
// writes the parallel bbolt `fw:blocked` bucket the previous implementation
// read, so /api/v1/status reported a stale count (a production host showed 25
// against 909 in the real engine state). Engine.BlockedCount() reads the
// same state file Status() and `csm firewall status` use, with expired
// entries pruned.
func (d *Daemon) BlocklistSize() int {
	if d.fwEngine == nil {
		return 0
	}
	return d.fwEngine.BlockedCount()
}

// IncidentsOpen implements health.Provider. Returns the count of
// open + contained incidents in the correlator. Falls back to 0 if
// the correlator has not been constructed yet (e.g. very early
// startup or shutdown).
func (d *Daemon) IncidentsOpen() int {
	if incidentCorrelator == nil {
		return 0
	}
	return incidentCorrelator.OpenCount()
}

// BPFEnforcementActive implements health.Provider. Reports the policy the
// kernel holds, so a reload that could not install one is visible.
func (d *Daemon) BPFEnforcementActive() bool {
	e := d.bpfEnforcer.Load()
	return e != nil && (*e).enforcementActive()
}

// HistoryCount implements health.Provider.
func (d *Daemon) HistoryCount() int {
	s := store.Global()
	if s == nil {
		return 0
	}
	return s.HistoryCount()
}

// ConfigHash implements health.Provider.
func (d *Daemon) ConfigHash() string {
	cfg := d.currentCfg()
	if cfg == nil {
		return ""
	}
	return cfg.Integrity.ConfigHash
}

// BinaryHash implements health.Provider. The binary is read again only
// when the file changes; returns empty on error.
func (d *Daemon) BinaryHash() string {
	if d.binaryPath == "" {
		return ""
	}
	return d.binaryHash.get(d.binaryPath)
}

// CorrelationAttribution implements health.Provider. Nil until the first
// active-set merge, so a fresh daemon does not claim a clean state it has
// not yet observed.
func (d *Daemon) CorrelationAttribution() *health.CorrelationAttribution {
	h := checks.AttributionHealth()
	if h.ActiveSetUpdates == 0 {
		return nil
	}
	return &health.CorrelationAttribution{
		Current:          h.Current,
		Cumulative:       h.Cumulative,
		ActiveSetUpdates: h.ActiveSetUpdates,
		Since:            h.Since,
	}
}

// DryRunBlocksCount implements health.Provider.
// Returns the number of firewall blocks that were intercepted by dry_run.
func (d *Daemon) DryRunBlocksCount() int {
	s := store.Global()
	if s == nil {
		return 0
	}
	return s.DryRunBlocksCount()
}

// AutomationStatus implements health.Provider.
func (d *Daemon) AutomationStatus() health.AutomationStatus {
	cfg := d.currentCfg()
	out := health.AutomationStatus{
		DryRunBlocks: d.DryRunBlocksCount(),
		LastAction:   d.lastAutomationAction(),
	}
	if cfg != nil {
		out.AutoResponseEnabled = cfg.AutoResponse.Enabled
		out.AutoResponseBlockIPs = cfg.AutoResponse.BlockIPs
		out.AutoResponseDryRun = cfg.AutoResponseDryRunEnabled()
		// Configured termination that the kernel cannot perform safely is
		// inoperative, not merely unused: report the capability either way.
		out.ProcessKillEnabled = cfg.AutoResponse.Enabled && cfg.AutoResponse.KillProcesses
		if err := processhandle.Available(); err != nil {
			out.ProcessSignalError = err.Error()
		} else {
			out.ProcessSignalSupported = true
		}
		out.ChallengeEnabled = cfg.Challenge.Enabled
		out.ChallengePortGateEnabled = cfg.Challenge.PortGate.Enabled
	}
	if d.ipList != nil {
		out.ChallengePending = d.ipList.Count()
		if err := d.ipList.MapError(); err != nil {
			out.ChallengeMapError = err.Error()
		}
	}
	out.ChallengeEscalated = checks.ChallengeEscalatedCount(firewall.BlockOutcomeLive)
	out.ChallengePassed = challenge.PassedCount()
	out.ChallengePortGateActive = d.challengeGate != nil
	if cfg != nil {
		out.FirewallConfirmation = firewallConfirmationStatus(cfg.StatePath)
		out.FirewallConfigDiffers = d.firewallConfigDiffers()
	}
	if cfg != nil && cfg.Firewall != nil {
		out.FirewallEnabled = cfg.Firewall.Enabled
		if out.FirewallEnabled {
			out.FirewallStartupError = d.fwStartupError
			out.FirewallStateSetAside = d.firewallStateSetAside()
			// A damaged file may already have been replaced even if every
			// attempt to install the rules failed.
			aside, openErr := d.fwJournal.status()
			out.FirewallJournalSetAside = aside
			if openErr != nil {
				out.FirewallJournalError = openErr.Error()
			}
		}
	}
	if err := d.fwJournal.copyError(); err != nil {
		out.FirewallCopyError = err.Error()
	}
	if cfg != nil {
		out.FirewallRulesLeft, out.FirewallRulesLeftError = d.firewallRulesLeft(out.FirewallEnabled)
	}
	// FirewallManaged is true only when a live engine is wired. Reporting it
	// (alongside FirewallEnabled) lets monitoring detect "enabled but not
	// managed" -- the engine-failed-to-apply condition that previously left the
	// firewall silently unmanaged.
	if engine := d.fwEngine; engine != nil {
		out.FirewallManaged = true
		if err := engine.BlockActionsUnproven(); err != nil {
			out.FirewallLedgerError = err.Error()
		}
		if err := engine.JournalError(); err != nil && out.FirewallJournalError == "" {
			out.FirewallJournalError = err.Error()
		}
		rc := engine.RuleCounts()
		out.FirewallBlockedIPs = rc.Blocked
		out.FirewallBlockedSubnets = rc.Subnets
		out.FirewallLocalPortLockUIDs = engine.LockedLocalPortUIDs()
		for port := range out.FirewallLocalPortLockUIDs {
			out.FirewallLocalPortLocks = append(out.FirewallLocalPortLocks, port)
		}
		slices.Sort(out.FirewallLocalPortLocks)
		out.FirewallSMTPBlock = (*health.FirewallSMTPBlock)(engine.SMTPRestriction())
	}
	if mgr := rollback.Global(); mgr != nil {
		st := mgr.Status()
		out.FirewallRollbackPending = st.Pending
		out.FirewallRollbackSecondsRemain = st.SecondsRemaining
	}
	return out
}

func (d *Daemon) lastAutomationAction() *health.AutomationAction {
	if d.store == nil {
		return nil
	}
	d.automationActionMu.Lock()
	defer d.automationActionMu.Unlock()
	if !d.automationActionCached.IsZero() && time.Since(d.automationActionCached) < lastAutomationActionTTL {
		return d.automationActionCache
	}
	d.automationActionCache = d.computeLastAutomationAction()
	d.automationActionCached = time.Now()
	return d.automationActionCache
}

func (d *Daemon) computeLastAutomationAction() *health.AutomationAction {
	var (
		best alert.Finding
		ok   bool
	)
	consider := func(findings []alert.Finding) {
		for _, f := range findings {
			if !isAutomationActionCheck(f.Check) {
				continue
			}
			if !ok || f.Timestamp.After(best.Timestamp) {
				best = f
				ok = true
			}
		}
	}
	consider(d.store.LatestFindings())
	// Seek to the last action even on a busy host. The index survives
	// retention, so only report an action if its row still exists.
	var last time.Time
	actions := make(map[string]bool)
	for check, at := range d.store.LatestByCheck() {
		if isAutomationActionCheck(check) {
			actions[check] = true
			if at.After(last) {
				last = at
			}
		}
	}
	if last.After(best.Timestamp) {
		from := last.Format(time.RFC3339Nano)
		to := last.Add(time.Nanosecond).Format(time.RFC3339Nano)
		history, _ := d.store.ReadHistoryFilteredWithChecks(1, 0, from, to, -1, "", actions)
		consider(history)
	}
	if !ok {
		return nil
	}
	return &health.AutomationAction{
		Check:     best.Check,
		Message:   best.Message,
		Timestamp: best.Timestamp,
	}
}

func isAutomationActionCheck(check string) bool {
	switch check {
	case "auto_block", "auto_response", "challenge_route":
		return true
	}
	return strings.HasPrefix(check, "email_php_relay_action_")
}

// Mode implements health.Provider. It reports the operator's posture so
// status, the API and doctor all show whether this host is allowed to change
// its own state.
func (d *Daemon) Mode() string {
	cfg := config.Active()
	if cfg == nil {
		cfg = d.cfg
	}
	if cfg == nil {
		return config.ModeEnforce
	}
	if cfg.ObserveMode() {
		return config.ModeObserve
	}
	return config.ModeEnforce
}

// UpdateInfo implements health.Provider. Returns the latest cached
// release-check result, or zero value if the checker was disabled
// or has not completed its first poll yet.
func (d *Daemon) UpdateInfo() health.UpdateInfo {
	if d.updateChecker == nil {
		return health.UpdateInfo{}
	}
	info := d.updateChecker.Latest()
	return health.UpdateInfo{
		LatestVersion: info.LatestVersion,
		Available:     info.Available,
		Source:        info.Source,
		CheckedAt:     info.CheckedAt,
		Err:           info.Err,
	}
}

// startUpdateChecker wires the updatecheck.Checker. No-op when
// updates.check_enabled is false (operator opt-out, e.g. air-gapped
// deployments) or when the running binary is "dev" (still useful but
// the banner will always show).
func (d *Daemon) startUpdateChecker() {
	cfg := d.cfg
	if cfg == nil || !cfg.UpdatesCheckEnabled() {
		return
	}

	interval := cfg.UpdatesInterval()

	pkgProbe := selectPackageProbe(cfg.UpdatesPackageName())

	d.updateChecker = updatecheck.New(updatecheck.Options{
		CurrentVersion: d.version,
		Interval:       interval,
		GitHubAPIURL:   cfg.Updates.GitHubAPIURL,
		PackageProbe:   pkgProbe,
		LogErr: func(source string, err error) {
			csmlog.Debug("update check probe failed", "source", source, "err", err)
		},
	})

	d.wg.Add(1)
	obs.Go("update-checker", func() {
		defer d.wg.Done()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { <-d.stopCh; cancel() }()
		d.updateChecker.Run(ctx)
	})
}

// selectPackageProbe returns an apt or dnf probe based on the
// detected OS family, or nil when the host runs neither (binary
// installs, source builds, etc.).
func selectPackageProbe(packageName string) updatecheck.PackageProbe {
	info := platform.Detect()
	switch info.PackageManager() {
	case platform.ManagerAPT:
		return updatecheck.AptProbe(packageName)
	case platform.ManagerDNF, platform.ManagerDNF5:
		return updatecheck.DnfProbe(packageName)
	default:
		return nil
	}
}

// compile-time check: Daemon satisfies health.Provider.
var _ health.Provider = (*Daemon)(nil)
