package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/rollback"
	"github.com/pidginhost/csm/internal/health"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/obs"
)

// maxFirewallConfirmWindow is the longest window an operator can ask for.
const maxFirewallConfirmWindow = time.Hour

var (
	firewallDeadmanMu  sync.Mutex
	firewallDeadmanSeq atomic.Uint64
)

// Subnet / batch / meta firewall handlers: operations that either span
// multiple IPs (deny-file/allow-file, subnet ops) or reshape the whole
// ruleset (flush/restart/apply-confirmed/confirm). `restart` and
// `apply-confirmed` require a live fwEngine — a dead engine means
// "systemctl restart csm" rather than rebuild-from-handler.

func (c *ControlListener) handleFirewallDenySubnet(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallSubnetArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if _, _, err := net.ParseCIDR(args.CIDR); err != nil {
		return nil, fmt.Errorf("invalid cidr: %q", args.CIDR)
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	reason := args.Reason
	if reason == "" {
		reason = "Blocked via CLI"
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(c.d.fwEngine.BlockSubnetRequest(firewall.ActionRequest{Target: args.CIDR, Reason: reason, Source: firewall.SourceCLI})); err != nil {
		return nil, fmt.Errorf("block subnet %s: %w", args.CIDR, err)
	}
	return control.FirewallAckResult{
		Message: fmt.Sprintf("Blocked subnet %s - %s", args.CIDR, reason) + auditSuffix(pending, blockop.AuditPendingWarning),
	}, nil
}

func (c *ControlListener) handleFirewallRemoveSubnet(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallSubnetArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if _, _, err := net.ParseCIDR(args.CIDR); err != nil {
		return nil, fmt.Errorf("invalid cidr: %q", args.CIDR)
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(c.d.fwEngine.UnblockSubnet(args.CIDR)); err != nil {
		return nil, fmt.Errorf("remove subnet %s: %w", args.CIDR, err)
	}
	return control.FirewallAckResult{
		Message: fmt.Sprintf("Removed subnet block %s", args.CIDR) + auditSuffix(pending, blockop.AuditPendingWarning),
	}, nil
}

func (c *ControlListener) handleFirewallDenyFile(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallFileArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if len(args.IPs) == 0 {
		return nil, fmt.Errorf("no ips in batch")
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	reason := args.Reason
	if reason == "" {
		reason = "Bulk block via CLI"
	}
	blocked, failed, skipped := 0, 0, 0
	var pending firewall.PendingAudit
	for _, ip := range args.IPs {
		if net.ParseIP(ip) == nil {
			skipped++
			continue
		}
		// Operator-initiated batch: bypass auto_response.dry_run gate.
		if err := pending.Settle(blockop.ForceBlock(c.d.fwEngine, ip, reason, firewall.SourceCLI, 0, false)); err != nil {
			failed++
			continue
		}
		blocked++
	}
	msg := fmt.Sprintf("Blocked %d, skipped %d invalid", blocked, skipped)
	if failed > 0 {
		msg = fmt.Sprintf("Blocked %d, failed %d, skipped %d invalid", blocked, failed, skipped)
	}
	return control.FirewallAckResult{Message: msg + auditSuffix(pending, blockop.BatchAuditPendingWarning)}, nil
}

func (c *ControlListener) handleFirewallAllowFile(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallFileArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if len(args.IPs) == 0 {
		return nil, fmt.Errorf("no ips in batch")
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	reason := args.Reason
	if reason == "" {
		reason = "Bulk allow via CLI"
	}
	allowed, failed, skipped := 0, 0, 0
	var pending firewall.PendingAudit
	for _, ip := range args.IPs {
		if net.ParseIP(ip) == nil {
			skipped++
			continue
		}
		if err := pending.Settle(c.d.fwEngine.AllowIP(ip, reason, firewall.SourceCLI)); err != nil {
			failed++
			continue
		}
		allowed++
	}
	msg := fmt.Sprintf("Allowed %d, skipped %d invalid", allowed, skipped)
	if failed > 0 {
		msg = fmt.Sprintf("Allowed %d, failed %d, skipped %d invalid", allowed, failed, skipped)
	}
	return control.FirewallAckResult{Message: msg + auditSuffix(pending, blockop.BatchAuditPendingWarning)}, nil
}

func (c *ControlListener) handleFirewallFlush(_ json.RawMessage) (any, error) {
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	cfg := c.d.currentCfg()
	// Clear the auto-block bookkeeping for the flushed IPs; a surviving
	// ThreatDB temp row re-blocks the IP on the next scan and silently
	// undoes the flush.
	result, err := checks.FlushAutoBlockState(cfg.StatePath, c.d.fwEngine.FlushBlocked)
	return firewallFlushReply(result, err)
}

func firewallFlushReply(result checks.AutoBlockFlushResult, err error) (any, error) {
	if result.SnapshotErr != nil {
		csmlog.Warn("firewall flush could not snapshot persisted blocks", "err", result.SnapshotErr)
	}
	warning := auditSuffix(result.AuditPending, blockop.AuditPendingWarning)
	if err != nil {
		if result.Flushed {
			return nil, fmt.Errorf("firewall flushed but auto-block cleanup failed: %w%s", err, warning)
		}
		return nil, err
	}
	message := "Flushed blocked IPs (subnet blocks kept; use remove-subnet)"
	if result.SnapshotErr == nil {
		message = fmt.Sprintf("Flushed %d blocked IPs (subnet blocks kept; use remove-subnet)", result.BlockedCount)
	}
	return control.FirewallAckResult{Message: message + warning}, nil
}

func (c *ControlListener) handleFirewallRestart(_ json.RawMessage) (any, error) {
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall engine not running; restart the csm daemon")
	}
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()

	cfg := c.d.currentCfg()
	confirmFile, _, _ := firewallRollbackFiles(cfg.StatePath)
	if err := rejectPendingFirewallConfirmation(confirmFile); err != nil {
		return nil, err
	}
	// Re-read the firewall block from disk: the engine holds the copy taken
	// at daemon start, and a restart that re-applied it reported success
	// while the operator's edit stayed unapplied.
	previous, err := c.d.refreshFirewallFromDisk()
	if err != nil {
		return nil, err
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(applyFirewallEngine(c.d)); err != nil {
		c.d.restoreFirewallConfig(previous)
		return nil, fmt.Errorf("applying ruleset: %w", err)
	}
	return control.FirewallAckResult{
		Message: "Firewall restarted. " + savedFirewallCounts(cfg.StatePath, "%d blocked, %d allowed IPs restored.") +
			auditSuffix(pending, blockop.AuditPendingWarning),
	}, nil
}

// savedFirewallCounts fills format with the block and allow counts, or says
// why they are missing. The caller has already applied the rules.
func savedFirewallCounts(statePath, format string) string {
	state, err := firewall.LoadState(statePath)
	if err != nil {
		return fmt.Sprintf("Block and allow counts are unavailable: %v.", err)
	}
	return fmt.Sprintf(format, len(state.Blocked), len(state.Allowed))
}

func (c *ControlListener) handleFirewallApplyConfirmed(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallApplyConfirmedArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	minutes := args.Minutes
	if minutes < 0 || minutes > int(maxFirewallConfirmWindow/time.Minute) {
		return nil, fmt.Errorf("invalid minutes %d: use 1 to 60", minutes)
	}
	if minutes == 0 {
		minutes = 3
	}

	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall engine not running; restart the csm daemon")
	}

	cfg := c.d.currentCfg()
	confirmFile, rollbackFile, legacyRollbackFile := firewallRollbackFiles(cfg.StatePath)

	// Read the edited firewall block only after the deadman has established
	// that no other confirmation window owns the rollback files. The
	// preparation and snapshot run under one lock so a rejected second
	// attempt cannot replace the active window's engine rollback hook.
	var pending firewall.PendingAudit
	if err := applyFirewallDeadmanPrepared(confirmFile, rollbackFile, legacyRollbackFile,
		time.Duration(minutes)*time.Minute, c.d.refreshFirewallFromDisk,
		c.d.restoreFirewallConfig,
		func() error { return pending.Settle(applyFirewallEngine(c.d)) }); err != nil {
		return nil, err
	}

	return control.FirewallAckResult{
		Message: fmt.Sprintf("Firewall applied with %d-minute rollback timer. %s Run `csm firewall confirm` to keep.", minutes,
			savedFirewallCounts(cfg.StatePath, "%d blocked, %d allowed.")) + auditSuffix(pending, blockop.AuditPendingWarning),
	}, nil
}

func (c *ControlListener) handleFirewallConfirm(_ json.RawMessage) (any, error) {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()

	cfg := c.d.currentCfg()
	confirmFile, rollbackFile, legacyRollbackFile := firewallRollbackFiles(cfg.StatePath)

	if _, err := os.Stat(confirmFile); err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("checking confirm marker: %w", err)
		}
		if cleanupErr := settleFirewallDeadmanLocked(confirmFile, rollbackFile, legacyRollbackFile); cleanupErr != nil {
			return nil, cleanupErr
		}
		return control.FirewallAckResult{
			Message: "No pending confirmation. Firewall is already confirmed.",
		}, nil
	}

	// Confirmation accepts the current engine configuration, even when
	// startup could not recover the old configuration.
	if err := settleFirewallDeadmanLocked(confirmFile, rollbackFile, legacyRollbackFile); err != nil {
		return nil, err
	}
	return control.FirewallAckResult{
		Message: "Firewall confirmed. Rollback timer cancelled.",
	}, nil
}

// applyFirewallDeadman runs the tentative-apply protocol: snapshot the live
// ruleset, persist the confirm deadline, then apply the candidate. The
// marker is synced BEFORE the kernel apply on purpose: a crash or power loss
// between the two leaves a valid deadline on disk for startup recovery to
// settle, whereas the reverse order would leave the candidate applied with
// no record that it was never confirmed (a permanent lockout).
func applyFirewallDeadman(confirmFile, rollbackFile, legacyRollbackFile string, window time.Duration, apply func() error) error {
	return applyFirewallDeadmanPrepared(confirmFile, rollbackFile, legacyRollbackFile, window, nil, nil, apply)
}

// applyFirewallDeadmanPrepared checks ownership before prepare installs the
// candidate engine configuration. restore reverses that installation on any
// pre-apply failure and becomes the live rollback hook once the window is
// armed. Both callbacks run while firewallDeadmanMu is held.
func applyFirewallDeadmanPrepared(confirmFile, rollbackFile, legacyRollbackFile string, window time.Duration,
	prepare func() (*firewall.FirewallConfig, error), restore func(*firewall.FirewallConfig), apply func() error,
) error {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(rollbackFile), 0700); err != nil {
		return fmt.Errorf("creating firewall rollback dir: %w", err)
	}
	if err := rejectPendingFirewallConfirmation(confirmFile); err != nil {
		return err
	}
	// Persist the firewall directory itself and any earlier marker removal
	// before replacing snapshots that a power loss could still expose.
	dir := filepath.Dir(rollbackFile)
	for _, path := range []string{filepath.Dir(dir), dir} {
		if err := syncFirewallStateDir(path); err != nil {
			return fmt.Errorf("syncing firewall rollback directory: %w", err)
		}
	}
	firewallDeadmanConfigErr = nil
	firewallDeadmanRestoreErr = nil
	// Preparation can swap engine configuration; it shares the window hold.
	holdFirewallBatchesLocked(true)
	var rollbackConfig *firewall.FirewallConfig
	if prepare != nil {
		var err error
		rollbackConfig, err = prepare()
		if err != nil {
			holdFirewallBatchesLocked(false)
			return err
		}
		firewallDeadmanOnRollback = func() { restore(rollbackConfig) }
	}
	// A batch in flight finished before preparation and lands in the
	// snapshot; none runs until the window ends.
	restorePrepared := func() {
		if prepare != nil {
			runFirewallDeadmanOnRollbackLocked()
		}
		if _, err := os.Stat(confirmFile); os.IsNotExist(err) {
			holdFirewallBatchesLocked(false)
		}
	}
	if err := removeFirewallRollbackFiles(rollbackFile, legacyRollbackFile); err != nil {
		restorePrepared()
		return err
	}
	if err := writeFirewallRollbackFile(rollbackFile); err != nil {
		restorePrepared()
		return err
	}
	if err := snapshotFirewallConfig(rollbackFile, rollbackConfig); err != nil {
		_ = removeFirewallRollbackFiles(rollbackFile)
		restorePrepared()
		return err
	}

	deadline := time.Now().Add(window)
	marker := newFirewallConfirmMarker(deadline)
	if err := atomicio.AtomicWrite(confirmFile, 0600, marker); err != nil {
		// The rename may have succeeded before the directory sync failed.
		runFirewallDeadmanOnRollbackLocked()
		cleanupErr := settleFirewallDeadmanLocked(confirmFile, rollbackFile, legacyRollbackFile)
		return fmt.Errorf("writing confirm marker: %w", errors.Join(err, cleanupErr))
	}

	if err := apply(); err != nil {
		// Apply may have partially mutated the kernel; re-applying the
		// snapshot is a no-op when it did not, and the undo when it did.
		if restoreErr := applyFirewallRollbackFile(rollbackFile); restoreErr != nil {
			// Keep marker + snapshot: the deadline stands, so the armed
			// deadman retries the restore at expiry (and startup recovery
			// does the same after a crash).
			armFirewallDeadman(confirmFile, rollbackFile, marker, time.Until(deadline))
			return fmt.Errorf("applying ruleset: %w; rollback restore failed: %v", err, restoreErr)
		}
		runFirewallDeadmanOnRollbackLocked()
		if cleanupErr := settleFirewallDeadmanLocked(confirmFile, rollbackFile, legacyRollbackFile); cleanupErr != nil {
			return fmt.Errorf("applying ruleset: %w; %w", err, cleanupErr)
		}
		return fmt.Errorf("applying ruleset: %w; previous ruleset restored", err)
	}

	armFirewallDeadman(confirmFile, rollbackFile, marker, time.Until(deadline))
	return nil
}

// rejectPendingFirewallConfirmation refuses a second change while a window
// is pending, naming only what settles it: waiting helps only while this
// process has a rollback scheduled that can settle the saved configuration.
// Caller holds firewallDeadmanMu.
func rejectPendingFirewallConfirmation(confirmFile string) error {
	marker, err := os.ReadFile(confirmFile) // #nosec G304 -- CSM-owned marker under the state dir.
	switch {
	case os.IsNotExist(err):
		return nil
	case err != nil:
		return fmt.Errorf("checking confirm marker: %w", err)
	}
	if deadline, parseErr := parseFirewallConfirmDeadline(marker); parseErr == nil && firewallDeadmanArmed != nil && bytes.Equal(firewallDeadmanArmed, marker) && firewallDeadmanConfigErr == nil && firewallDeadmanRestoreErr == nil {
		return fmt.Errorf("firewall confirmation already pending; run `csm firewall confirm` to keep the change, or wait for its rollback at %s, before applying another ruleset", deadline.UTC().Format(time.RFC3339))
	}
	return fmt.Errorf("firewall confirmation already pending; inspect the firewall, then run `csm firewall confirm` to accept the current state")
}

// firewallConfirmationStatus is the pending window under statePath for
// status and doctor, or nil.
func firewallConfirmationStatus(statePath string) *health.FirewallConfirmation {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	confirmFile, rollbackFile, _ := firewallRollbackFiles(statePath)
	marker, err := os.ReadFile(confirmFile) // #nosec G304 -- CSM-owned marker under the state dir.
	switch {
	case os.IsNotExist(err):
		return nil
	case err != nil:
		return &health.FirewallConfirmation{Error: "its confirmation marker cannot be read: " + err.Error()}
	}
	w := &health.FirewallConfirmation{}
	w.Deadline, _ = parseFirewallConfirmDeadline(marker)
	armed := firewallDeadmanArmed != nil && bytes.Equal(firewallDeadmanArmed, marker)
	switch {
	case armed && firewallDeadmanRestoreErr != nil:
		w.Error = "its rollback failed and CSM keeps retrying it: " + firewallDeadmanRestoreErr.Error()
	case armed && firewallDeadmanConfigErr != nil:
		w.Error = "its saved configuration cannot be read, so its rollback restores the ruleset only: " + firewallDeadmanConfigErr.Error()
	case firewallDeadmanConfigErr != nil && firewallRestoreRecorded(rollbackFile, marker):
		w.Error = "the previous ruleset was restored, but not its configuration: " + firewallDeadmanConfigErr.Error()
	case firewallDeadmanConfigErr != nil:
		w.Error = "rollback has not completed and no rollback is scheduled: " + firewallDeadmanConfigErr.Error()
	case !armed:
		w.Error = "no rollback is scheduled for it"
	}
	return w
}

// armFirewallDeadman restores the pre-apply ruleset once wait elapses unless
// the operator confirms first. The goroutine lives in the daemon (long-lived,
// so it survives CLI exit); a daemon restart kills it, which is why
// recoverFirewallApplyConfirmed re-arms from the persisted deadline.
// firewallDeadmanOnRollback runs after a rollback restores the kernel
// snapshot (deadline expiry or explicit revert), so the engine's ruleset
// input reverts with it; otherwise the next Apply would rebuild the rules
// the operator never confirmed. Cleared on confirm. Guarded by
// firewallDeadmanMu except in setFirewallDeadmanOnRollback, which takes it.
var firewallDeadmanOnRollback func()

func setFirewallDeadmanOnRollback(fn func()) {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	firewallDeadmanOnRollback = fn
	firewallDeadmanConfigErr = nil
	firewallDeadmanRestoreErr = nil
	if fn == nil {
		firewallDeadmanArmed = nil
	}
}

// firewallBatchHold holds or releases admission's block batches on the
// engine: a window holds them from before its snapshot until
// it is confirmed or rolled back, so a rollback cannot erase a row the
// owner wrote inside it. Guarded by firewallDeadmanMu.
var firewallBatchHold func(bool)

// firewallRowGate gates the engine's saved rows on the ledger again. A
// rollback restores the rows as they were when its window opened, without
// the marks and removals the ledger asked for since, so each restore runs
// it before admission is released. Guarded by firewallDeadmanMu.
var firewallRowGate func() error

// firewallRetime retimes the engine's blocked sets from its saved rows. A
// rollback restores the kernel ruleset from a dump, which gives each timed
// block the time it had left when the window opened. firewallRetimeDue
// records such a restore; the retiming runs when admission is released,
// after configuration is restored or explicitly accepted by confirmation.
// Both are guarded by firewallDeadmanMu.
var (
	firewallRetime    func()
	firewallRetimeDue bool
)

// setFirewallRestoreHooks installs what follows a rollback's restore: gate
// for the saved rows and retime for the blocked sets.
func setFirewallRestoreHooks(gate func() error, retime func()) {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	firewallRowGate, firewallRetime = gate, retime
	firewallRetimeDue = false
}

// The monitor belongs to the started engine. Recovery can still restore the
// kernel dump when startup failed and there is no engine.
type rollbackMonitor interface {
	AppliedRuleset() string
	CaptureRuleset(func() error) error
	RestoreRuleset(string, func() error) (restoreErr, monitorErr error)
}

var firewallRollbackMonitor rollbackMonitor // guarded by firewallDeadmanMu

func setFirewallRollbackMonitor(m rollbackMonitor) {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	firewallRollbackMonitor = m
}

// An unreadable configuration proof cannot release admission after
// only the kernel snapshot was restored. Guarded by firewallDeadmanMu.
var firewallDeadmanConfigErr error

// firewallDeadmanRestoreErr is why the last rollback attempt did not restore
// the ruleset and saved blocks, nil once it did or the window settled.
// Guarded by firewallDeadmanMu.
var firewallDeadmanRestoreErr error

// firewallDeadmanAlert reports a window whose rollback failed; startup
// recovery installs it. Guarded by firewallDeadmanMu.
var firewallDeadmanAlert func(error)

// firewallDeadmanArmed is the marker of the window whose rollback this
// process has scheduled; a later window's marker never equals it. Guarded
// by firewallDeadmanMu.
var firewallDeadmanArmed []byte

// settleFirewallDeadmanLocked disarms rollback before clearing the hold.
// Snapshot cleanup can fail after the marker is gone; debris must not keep
// admission held without a pending window. Caller holds firewallDeadmanMu.
func settleFirewallDeadmanLocked(confirmFile, rollbackFile, legacyRollbackFile string) error {
	if err := removeFileIfExists(confirmFile); err != nil {
		return err
	}
	firewallDeadmanOnRollback = nil
	firewallDeadmanConfigErr = nil
	firewallDeadmanRestoreErr = nil
	firewallDeadmanArmed = nil
	holdFirewallBatchesLocked(false)
	// Without the sync a power loss can bring the marker back, and the next
	// start would roll back a settled window. No directory means no window.
	if err := syncFirewallStateDir(filepath.Dir(confirmFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the rollback timer is off, but a power loss could bring it back; run `csm firewall confirm` to retry: %w", err)
	}
	return removeFirewallRollbackFiles(rollbackFile, legacyRollbackFile)
}

// syncFirewallStateDir makes a removal in the firewall state directory
// survive a power loss; tests replace it.
var syncFirewallStateDir = atomicio.SyncParentDir

func setFirewallBatchHold(fn func(bool)) {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	firewallBatchHold = fn
}

// holdFirewallBatchesLocked: caller holds firewallDeadmanMu.
func holdFirewallBatchesLocked(held bool) {
	if !held && firewallRetimeDue {
		firewallRetimeDue = false
		if firewallRetime != nil {
			firewallRetime()
		}
	}
	if firewallBatchHold != nil {
		firewallBatchHold(held)
	}
}

// holdFirewallBatchesForWindow installs engine's batch hold and holds it
// while a window a restart interrupted is pending, or its marker cannot be
// read; startup recovery then settles the window.
func holdFirewallBatchesForWindow(statePath string, engine *firewall.Engine) {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	firewallBatchHold = engine.HoldBlockBatches
	confirmFile, _, _ := firewallRollbackFiles(statePath)
	if _, err := os.Stat(confirmFile); !os.IsNotExist(err) {
		engine.HoldBlockBatches(true)
	}
}

// runFirewallDeadmanOnRollbackLocked invokes and clears the rollback hook.
// Caller holds firewallDeadmanMu.
func runFirewallDeadmanOnRollbackLocked() {
	if firewallDeadmanOnRollback != nil {
		firewallDeadmanOnRollback()
		firewallDeadmanOnRollback = nil
	}
}

// armFirewallDeadman schedules the window's rollback and retries it until the
// ruleset is restored. Caller holds firewallDeadmanMu.
func armFirewallDeadman(confirmFile, rollbackFile string, marker []byte, wait time.Duration) {
	firewallDeadmanArmed = marker
	obs.SafeGo("fw-apply-confirmed-rollback", func() {
		var retry time.Duration
		for {
			time.Sleep(wait)
			if !fireFirewallDeadman(confirmFile, rollbackFile, marker) {
				return
			}
			retry = rollback.RetryDelay(retry)
			wait = retry
		}
	})
}

// fireFirewallDeadman rolls back the armed window and reports whether to try
// again. The lock is free between attempts, so a confirmation can end them.
func fireFirewallDeadman(confirmFile, rollbackFile string, marker []byte) (again bool) {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	if firewallDeadmanArmed == nil || !bytes.Equal(firewallDeadmanArmed, marker) {
		return false
	}
	if err := attemptFirewallRollbackLocked(confirmFile, rollbackFile, marker); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Firewall rollback failed: %v\n", ts(), err)
	}
	if firewallDeadmanRestoreErr != nil {
		return true
	}
	firewallDeadmanArmed = nil
	return false
}

// attemptFirewallRollbackLocked rolls the window back and raises a finding for
// its first failure. Caller holds firewallDeadmanMu.
func attemptFirewallRollbackLocked(confirmFile, rollbackFile string, marker []byte) error {
	reported := firewallDeadmanRestoreErr != nil
	err := restoreFirewallRollback(confirmFile, rollbackFile, marker)
	if firewallDeadmanRestoreErr != nil && !reported && firewallDeadmanAlert != nil {
		firewallDeadmanAlert(firewallDeadmanRestoreErr)
	}
	return err
}

// rollBackInterruptedWindowLocked settles a window at startup that has no time
// left. A failed attempt is retried like one at the deadline. Caller holds
// firewallDeadmanMu.
func rollBackInterruptedWindowLocked(confirmFile, rollbackFile string, marker []byte) bool {
	err := attemptFirewallRollbackLocked(confirmFile, rollbackFile, marker)
	if err != nil {
		csmlog.Warn("firewall rollback failed", "err", err)
	}
	if firewallDeadmanRestoreErr != nil {
		armFirewallDeadman(confirmFile, rollbackFile, marker, rollback.RetryDelay(0))
	}
	return err == nil
}

// recoverFirewallApplyConfirmed settles an apply-confirmed window that a
// daemon restart interrupted. Without it the restart kills the deadman
// goroutine and startFirewall re-applies the unconfirmed candidate, making
// permanent exactly the lockout the command exists to prevent. Must run
// after startFirewall so an expired-window restore lands on top of the
// candidate ruleset the startup Apply just re-applied, and before the
// control listener starts so confirm/cancel cannot race the recovery.
func (d *Daemon) recoverFirewallApplyConfirmed() {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	firewallDeadmanArmed = nil
	firewallDeadmanOnRollback = nil
	firewallDeadmanRestoreErr = nil
	firewallDeadmanAlert = func(err error) {
		alert.TryEnqueue(d.alertCh, alert.Finding{
			Severity:  alert.Critical,
			Check:     "firewall",
			Message:   "Firewall rollback failed; the unconfirmed change may still be active",
			Details:   "CSM keeps retrying the rollback. Run `csm firewall confirm` only to keep the current ruleset.\nError: " + err.Error(),
			Timestamp: time.Now(),
		})
	}

	confirmFile, rollbackFile, legacyRollbackFile := firewallRollbackFiles(d.cfg.StatePath)

	marker, err := os.ReadFile(confirmFile) // #nosec G304 -- CSM-owned marker under the state dir.
	if err != nil {
		if !os.IsNotExist(err) {
			csmlog.Warn("firewall confirm marker unreadable; leaving apply-confirmed state untouched", "err", err)
			return
		}
		// No marker means no candidate reached the kernel with a pending
		// window (the marker is written before the apply), so a leftover
		// snapshot is debris from an aborted handler run.
		if cleanupErr := settleFirewallDeadmanLocked(confirmFile, rollbackFile, legacyRollbackFile); cleanupErr != nil {
			csmlog.Warn("firewall rollback snapshot cleanup failed", "err", cleanupErr)
		}
		return
	}
	firewallDeadmanConfigErr = installFirewallConfigRollbackHook(d, rollbackFile)
	if firewallDeadmanConfigErr != nil {
		csmlog.Warn("firewall configuration rollback snapshot unreadable", "err", firewallDeadmanConfigErr)
	}
	if firewallRestoreRecorded(rollbackFile, marker) {
		firewallDeadmanArmed = nil
		d.settleRestoredFirewallWindowLocked(confirmFile, rollbackFile, legacyRollbackFile)
		return
	}

	deadline, parseErr := parseFirewallConfirmDeadline(marker)
	if parseErr != nil {
		// Fail safe: an unconfirmed ruleset must never outlive its
		// deadline, and a corrupt marker gives no deadline to honour.
		csmlog.Warn("firewall confirm marker corrupt; restoring previous ruleset", "err", parseErr)
		rollBackInterruptedWindowLocked(confirmFile, rollbackFile, marker)
		return
	}

	if remaining := time.Until(deadline); remaining > 0 {
		// startFirewall already re-applied the candidate, matching the
		// kernel state from before the restart, so the operator keeps the
		// verification window they asked for; the re-armed deadman still
		// bounds it with the original deadline. More time left than any
		// window has means the boot clock is behind.
		armFirewallDeadman(confirmFile, rollbackFile, marker, min(remaining, maxFirewallConfirmWindow))
		csmlog.Info("firewall apply-confirmed window resumed after restart",
			"deadline", deadline.Format(time.RFC3339))
		return
	}

	if !rollBackInterruptedWindowLocked(confirmFile, rollbackFile, marker) {
		return
	}
	csmlog.Warn("firewall apply-confirmed window expired during restart; previous ruleset restored",
		"deadline", deadline.Format(time.RFC3339))
}

func newFirewallConfirmMarker(deadline time.Time) []byte {
	seq := firewallDeadmanSeq.Add(1)
	return []byte(fmt.Sprintf("%s\n%d", deadline.UTC().Format(time.RFC3339Nano), seq))
}

func parseFirewallConfirmDeadline(marker []byte) (time.Time, error) {
	text := strings.TrimSpace(string(marker))
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		text = strings.TrimSpace(text[:i])
	}
	return time.Parse(time.RFC3339Nano, text)
}

func firewallRollbackFiles(statePath string) (confirmFile, rollbackFile, legacyRollbackFile string) {
	firewallDir := filepath.Join(statePath, "firewall")
	return filepath.Join(firewallDir, "confirm_pending"),
		filepath.Join(firewallDir, "rollback.nft"),
		filepath.Join(firewallDir, "rollback.sh")
}

// Adding first makes deletion work even if the table vanished during the
// window. Keep both commands and the saved table in one nft transaction.
const firewallTableReset = "add table inet csm\ndelete table inet csm\n"

// captureFirewallTable returns nft text that puts CSM's table back as it is
// now, or removes it when there is none. An apply changes no other table, and
// the others belong to tools that track their own rules: container runtimes,
// iptables, the challenge port gate. A rollback must not rewrite them.
func captureFirewallTable() ([]byte, error) {
	tables, err := exec.Command("nft", "list", "tables").Output()
	if err != nil {
		return nil, fmt.Errorf("listing tables: %w", err)
	}
	present := false
	for line := range strings.Lines(string(tables)) {
		fields := strings.Fields(line)
		// A partial last name could be the start of "csm".
		if !strings.HasSuffix(line, "\n") || len(fields) < 3 || fields[0] != "table" {
			return nil, fmt.Errorf("unexpected nft table listing")
		}
		if fields[1] == "inet" && fields[2] == "csm" {
			present = true
		}
	}
	if !present {
		return []byte(firewallTableReset), nil
	}
	// Only the inventory can establish absence. If the table disappears
	// between commands, abort the apply even if nft exits successfully.
	dump, err := exec.Command("nft", "list", "table", "inet", "csm").Output()
	if err != nil {
		return nil, fmt.Errorf("listing the csm table: %w", err)
	}
	if err := checkFirewallTable(dump); err != nil {
		return nil, err
	}
	return firewallRollbackPayload(dump), nil
}

func firewallRollbackPayload(table []byte) []byte {
	payload := append([]byte(firewallTableReset), table...)
	if payload[len(payload)-1] != '\n' {
		payload = append(payload, '\n')
	}
	return payload
}

func checkFirewallTable(dump []byte) error {
	table, err := rollbackTable(dump)
	if err != nil {
		return err
	}
	if table == nil || !bytes.Equal(dump, table) {
		return fmt.Errorf("expected a single inet csm table from nft")
	}
	return nil
}

func writeFirewallRollbackFile(rollbackFile string) error {
	if firewallRollbackMonitor != nil {
		return firewallRollbackMonitor.CaptureRuleset(func() error { return saveFirewallRollback(rollbackFile) })
	}
	return saveFirewallRollback(rollbackFile)
}

func saveFirewallRollback(rollbackFile string) error {
	payload, err := captureFirewallTable()
	if err != nil {
		return fmt.Errorf("capturing rollback ruleset: %w", err)
	}

	if err := atomicio.AtomicWrite(rollbackFile, 0600, payload); err != nil {
		_ = removeFileIfExists(rollbackFile)
		return fmt.Errorf("writing rollback ruleset: %w", err)
	}
	if err := snapshotFirewallState(rollbackFile); err != nil {
		_ = removeFileIfExists(rollbackFile)
		return err
	}
	return nil
}

func restoreFirewallRollback(confirmFile, rollbackFile string, expectedMarker []byte) error {
	firewallDeadmanRestoreErr = nil
	raw, err := os.ReadFile(confirmFile) // #nosec G304 -- CSM-owned marker under the state dir.
	if err != nil {
		if os.IsNotExist(err) {
			firewallDeadmanOnRollback = nil
			firewallDeadmanConfigErr = nil
			firewallDeadmanArmed = nil
			holdFirewallBatchesLocked(false)
			return nil
		}
		firewallDeadmanRestoreErr = fmt.Errorf("checking confirm marker: %w", err)
		return firewallDeadmanRestoreErr
	}
	// A different marker means a newer apply-confirmed window owns the
	// files now; this caller's window was superseded and firing would
	// roll the newer window back before its own deadline.
	if !bytes.Equal(raw, expectedMarker) {
		return nil
	}
	if firewallRestoreRecorded(rollbackFile, raw) {
		return fmt.Errorf("rollback already restored this window; confirm the current state or restart after repairing its saved configuration")
	}
	if firewallDeadmanRestoreErr = applyFirewallRollbackFile(rollbackFile); firewallDeadmanRestoreErr != nil {
		return firewallDeadmanRestoreErr
	}
	if firewallDeadmanConfigErr != nil {
		// Restore once: a later restart keeps what
		// changed since instead of restoring the window's start again.
		if err := recordFirewallRestore(rollbackFile, raw); err != nil {
			return fmt.Errorf("restoring firewall configuration: %w; recording the restored ruleset: %v", firewallDeadmanConfigErr, err)
		}
		return fmt.Errorf("restoring firewall configuration: %w", firewallDeadmanConfigErr)
	}
	// The kernel is back on the snapshot; put the engine's ruleset input
	// back too, or the next Apply rebuilds the unconfirmed candidate.
	runFirewallDeadmanOnRollbackLocked()

	return settleFirewallDeadmanLocked(confirmFile, rollbackFile, legacyRollbackFileFor(rollbackFile))
}

func applyFirewallRollbackFile(rollbackFile string) (resultErr error) {
	rec := actionlog.Record{Op: "operate.manual_firewall", Action: "rollback", Target: rollbackFile, Command: []string{"nft", "-f", rollbackFile}, Result: actionlog.Failed}
	defer func() {
		if resultErr != nil {
			rec.Error = resultErr.Error()
		}
		actionlog.Write(rec)
	}()

	cmd, err := firewallRollbackCommand(rollbackFile)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("rollback ruleset missing")
		}
		return fmt.Errorf("checking rollback ruleset: %w", err)
	}

	rec.Command = cmd.Args
	// Keep the engine locked across both replacements. A row failure
	// leaves the window pending, but the kernel still needs its proofs
	// refreshed and the journal must record that the dump was installed.
	var restored bool
	var stateErr error
	if err = restoreFirewallKernel(rollbackFile, cmd, func() {
		restored, stateErr = restoreFirewallStateSnapshot(rollbackFile)
	}); err != nil {
		return err
	}
	rec.Result = actionlog.Applied
	if !restored {
		return stateErr
	}
	if firewallRowGate != nil {
		if err = firewallRowGate(); err != nil {
			return err
		}
	}
	firewallRetimeDue = true
	return nil
}

// Both snapshot formats start with fixed commands, even on an empty host.
// nft accepts an empty file as a successful no-op, which would disarm the
// timer with the candidate still live. Leave parsing the saved rules to nft.
func firewallRollbackCommand(path string) (*exec.Cmd, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- CSM-owned rollback snapshot.
	if err != nil {
		return nil, err
	}
	// #nosec G204 -- nft is hardcoded; path is the CSM-owned snapshot.
	saved := exec.Command("nft", "-f", path)
	if bytes.HasPrefix(raw, []byte(firewallTableReset)) {
		return saved, nil
	}

	// An upgrade can interrupt a window that saved every table. Stream
	// only CSM's table so even a full disk leaves the original for retry.
	// If we cannot isolate it, prefer restoring access to losing rollback.
	dump, old := bytes.CutPrefix(raw, []byte("flush ruleset\n"))
	if !old {
		return nil, fmt.Errorf("missing firewall rollback header")
	}
	table, err := rollbackTable(dump)
	if err != nil {
		csmlog.Warn("firewall rollback restores every table on the host", "err", err)
		return saved, nil
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = bytes.NewReader(firewallRollbackPayload(table))
	return cmd, nil
}

// nft prints table declarations and their closing braces at column zero.
// Counting braces would also count set literals and quoted comments.
func rollbackTable(dump []byte) ([]byte, error) {
	var own []byte
	for len(dump) > 0 {
		header, body, _ := bytes.Cut(dump, []byte("\n"))
		if len(header) == 0 || header[0] == '#' {
			dump = body
			continue
		}
		declaration, _, _ := bytes.Cut(header, []byte("#"))
		fields := strings.Fields(string(declaration))
		if len(fields) != 4 || fields[0] != "table" || fields[3] != "{" {
			return nil, fmt.Errorf("invalid nft table header")
		}
		start := dump
		dump = body
		quoted := false
		for {
			if len(dump) == 0 || (!quoted && bytes.HasPrefix(dump, []byte("table "))) {
				return nil, fmt.Errorf("incomplete nft table")
			}
			line, rest, _ := bytes.Cut(dump, []byte("\n"))
			dump = rest
			if !quoted && bytes.Equal(line, []byte("}")) {
				break
			}
			// nft prints embedded newlines literally in quoted comments.
			for _, ch := range line {
				if ch == '#' && !quoted {
					break
				}
				if ch == '"' {
					quoted = !quoted
				}
			}
		}
		if fields[1] == "inet" && fields[2] == "csm" {
			if own != nil {
				return nil, fmt.Errorf("duplicate inet csm table")
			}
			own = start[:len(start)-len(dump)]
		}
	}
	return own, nil
}

func restoreFirewallKernel(rollbackFile string, cmd *exec.Cmd, restoreRows func()) error {
	restore := func() error {
		out, err := cmd.CombinedOutput()
		if err != nil {
			if detail := bytes.TrimSpace(out); len(detail) > 0 {
				return fmt.Errorf("restoring rollback ruleset: %w: %s", err, detail)
			}
			return fmt.Errorf("restoring rollback ruleset: %w", err)
		}
		restoreRows()
		return nil
	}
	if firewallRollbackMonitor == nil {
		return restore()
	}
	// A window without readable metadata must still restore operator access.
	var baseline firewallRollbackBaseline
	if err := readFirewallConfigSnapshot(rollbackFile, &baseline); err != nil {
		baseline.AppliedRuleset = ""
		if !os.IsNotExist(err) {
			csmlog.Warn("firewall rollback baseline unreadable", "err", err)
		}
	}
	restoreErr, monitorErr := firewallRollbackMonitor.RestoreRuleset(baseline.AppliedRuleset, restore)
	if monitorErr != nil {
		csmlog.Warn("firewall verification after rollback", "err", monitorErr)
	}
	return restoreErr
}

func removeFirewallRollbackFiles(paths ...string) error {
	for _, path := range paths {
		if err := removeFileIfExists(path); err != nil {
			return err
		}
		// A confirmed or superseded window drops its state snapshot with
		// its ruleset snapshot.
		if filepath.Base(path) == "rollback.nft" {
			for _, snapshot := range []string{firewallStateSnapshotPath(path), firewallConfigSnapshotPath(path), firewallRestoredPath(path)} {
				if err := removeFileIfExists(snapshot); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func firewallConfigSnapshotPath(rollbackFile string) string {
	return rollbackFile + ".config.json"
}

// firewallRestoredPath records that the window named by its content had its
// kernel and state restored, but not its configuration.
func firewallRestoredPath(rollbackFile string) string {
	return rollbackFile + ".restored"
}

// firewallRestoreRecorded reports whether the window marker names already
// had its kernel and state restored.
func firewallRestoreRecorded(rollbackFile string, marker []byte) bool {
	raw, err := os.ReadFile(firewallRestoredPath(rollbackFile)) // #nosec G304 -- CSM-owned record under the state dir.
	return err == nil && bytes.Equal(raw, firewallRestoreProof(marker))
}

// firewallRestoreProof stays nonempty even when the corrupt confirmation
// marker is empty, so an empty sidecar can never claim completion.
func firewallRestoreProof(marker []byte) []byte {
	return append([]byte("restored\n"), marker...)
}

// settleRestoredFirewallWindowLocked handles a window whose kernel and state
// were restored once already: the blocks added since stay. With its
// configuration still unreadable it stays pending and held until
// confirmation; a repaired one is restored and the ruleset rebuilt on the
// current state. Caller holds firewallDeadmanMu.
func (d *Daemon) settleRestoredFirewallWindowLocked(confirmFile, rollbackFile, legacyRollbackFile string) {
	if firewallDeadmanConfigErr == nil && firewallDeadmanOnRollback == nil {
		firewallDeadmanConfigErr = fmt.Errorf("saved firewall configuration is missing")
	}
	if firewallDeadmanConfigErr != nil {
		csmlog.Warn("firewall apply-confirmed window was rolled back without its configuration; run csm firewall confirm", "err", firewallDeadmanConfigErr)
		return
	}
	runFirewallDeadmanOnRollbackLocked()
	if err := settleFirewallApply(applyFirewallEngine(d)); err != nil {
		firewallDeadmanConfigErr = fmt.Errorf("applying the restored configuration: %w", err)
		csmlog.Warn("firewall restored configuration could not be applied", "err", err)
		return
	}
	if err := settleFirewallDeadmanLocked(confirmFile, rollbackFile, legacyRollbackFile); err != nil {
		csmlog.Warn("firewall rollback snapshot cleanup failed", "err", err)
	}
}

// applyFirewallEngine rebuilds the ruleset from the engine's configuration
// and current state; tests replace it.
var applyFirewallEngine = func(d *Daemon) error {
	if d.fwEngine == nil {
		return fmt.Errorf("firewall engine is unavailable")
	}
	return d.fwEngine.Apply()
}

type firewallRollbackBaseline struct {
	AppliedRuleset string `json:"applied_ruleset,omitempty"`
}

func snapshotFirewallConfig(rollbackFile string, cfg *firewall.FirewallConfig) error {
	if cfg == nil {
		return nil
	}
	// Older daemons read the configuration directly from the top-level object.
	snapshot := struct {
		*firewall.FirewallConfig
		firewallRollbackBaseline
	}{FirewallConfig: cfg}
	if firewallRollbackMonitor != nil {
		snapshot.AppliedRuleset = firewallRollbackMonitor.AppliedRuleset()
	}
	if err := atomicio.AtomicWriteJSON(firewallConfigSnapshotPath(rollbackFile), 0o600, &snapshot); err != nil {
		return fmt.Errorf("snapshotting firewall configuration: %w", err)
	}
	return nil
}

var restoreFirewallEngineConfig = (*Daemon).restoreFirewallConfig

// installFirewallConfigRollbackHook restores the engine input after the
// kernel and state snapshots. The persisted copy matters only across daemon
// restart; the original process keeps an equivalent in-memory hook.
func installFirewallConfigRollbackHook(d *Daemon, rollbackFile string) error {
	var cfg firewall.FirewallConfig
	err := readFirewallConfigSnapshot(rollbackFile, &cfg)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	firewallDeadmanOnRollback = func() { restoreFirewallEngineConfig(d, &cfg) }
	return nil
}

func readFirewallConfigSnapshot(rollbackFile string, dst any) error {
	raw, err := os.ReadFile(firewallConfigSnapshotPath(rollbackFile)) // #nosec G304 -- CSM-owned snapshot under the state dir.
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("decoding snapshot: %w", err)
	}
	return nil
}

func legacyRollbackFileFor(rollbackFile string) string {
	return filepath.Join(filepath.Dir(rollbackFile), "rollback.sh")
}

func removeFileIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", filepath.Base(path), err)
	}
	return nil
}

// recordFirewallRestore publishes completion only after state.json and
// its directory are synced. The state restore can also remove that file.
func recordFirewallRestore(rollbackFile string, marker []byte) error {
	path := firewallStateFileFor(rollbackFile)
	// #nosec G304 -- CSM-owned state under the rollback directory.
	f, err := os.Open(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		syncErr := f.Sync()
		closeErr := f.Close()
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	// #nosec G304 -- parent of the same CSM-owned state file.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return atomicio.AtomicWrite(firewallRestoredPath(rollbackFile), 0o600, firewallRestoreProof(marker))
}
