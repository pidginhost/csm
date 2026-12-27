// Package rollback implements the firewall settings tentative-apply
// workflow: a save with a deadline that auto-reverts unless the operator
// confirms before the timer expires. The manager survives daemon restarts
// (state is persisted in bbolt) so that the apply itself can take down the
// daemon for a config reload without losing the rollback intent.
package rollback

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/store"
)

// MinTimeout and MaxTimeout bound the operator-supplied window. The lower
// bound exists so a misclick cannot leave the operator one second to react;
// the upper bound caps how long a botched apply can sit on disk before
// auto-recovery kicks in.
const (
	MinTimeout     = 1 * time.Minute
	MaxTimeout     = 30 * time.Minute
	DefaultTimeout = 5 * time.Minute
)

// RetryDelay is the wait before the next attempt at a failed rollback, given
// the previous wait. An operator may be locked out until one succeeds, so the
// first retries come fast and none is the last.
func RetryDelay(prev time.Duration) time.Duration {
	return min(max(2*prev, 2*time.Second), 5*time.Minute)
}

// Restarter performs a daemon restart. Production wires this to a
// systemctl exec; tests substitute a fake.
type Restarter func(ctx context.Context) error

// Status describes the current pending rollback for status APIs and the
// Web UI banner. AppliedAt and ExpiresAt are UTC; SecondsRemaining is a
// derived hint computed at call time.
type Status struct {
	Pending          bool      `json:"pending"`
	AppliedAt        time.Time `json:"applied_at,omitzero"`
	ExpiresAt        time.Time `json:"expires_at,omitzero"`
	SecondsRemaining int64     `json:"remaining_seconds,omitempty"`
	AppliedBy        string    `json:"applied_by,omitempty"`
	PrevHash         string    `json:"prev_hash,omitempty"`
	NewHash          string    `json:"new_hash,omitempty"`
	identity         string
}

type rollbackStore interface {
	GetFirewallRollback() (store.FirewallRollback, bool)
	SaveFirewallRollback(store.FirewallRollback) error
	ClearFirewallRollback() error
}

// Manager owns the active timer and serialises Apply/Confirm/Revert/Recover
// against each other. Storage and restart are injected so the manager can be
// driven in tests without a real bbolt or systemctl.
type Manager struct {
	mu         sync.Mutex
	db         rollbackStore
	configPath string
	restart    Restarter
	now        func() time.Time
	timer      *time.Timer
	fireAt     time.Time     // monotonic deadline, including an early manual retry
	generation uint64        // identifies the apply across an unlocked restart
	retryDelay time.Duration // last wait after a failed revert or restart
	restartDue bool          // config restored, its restart failed
}

// Process-wide singleton. The daemon installs one Manager at startup; the
// Web UI handlers and the control-socket commands look it up by calling
// Global so they do not need to thread the manager through every layer.
var (
	globalMu sync.Mutex
	global   *Manager
)

// SetGlobal installs the process-wide manager. Safe to call from
// daemon startup; subsequent SetGlobal calls overwrite.
func SetGlobal(m *Manager) {
	globalMu.Lock()
	global = m
	globalMu.Unlock()
}

// Global returns the installed manager or nil when none has been set
// (e.g. inside CLI commands that load config but never start the
// daemon). Callers must nil-check.
func Global() *Manager {
	globalMu.Lock()
	defer globalMu.Unlock()
	return global
}

// NewManager wires a manager. Use SystemctlRestart for the production
// restart path. now defaults to time.Now when nil.
func NewManager(db *store.DB, configPath string, restart Restarter, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	return &Manager{
		db:         db,
		configPath: configPath,
		restart:    restart,
		now:        now,
	}
}

// SystemctlRestart issues `systemctl restart csm.service`. The context
// timeout caps how long we wait for systemctl itself; the daemon restart
// it triggers is asynchronous from systemctl's perspective.
func SystemctlRestart(ctx context.Context) error {
	// #nosec G204 -- fixed argv, no operator input interpolated.
	out, err := exec.CommandContext(ctx, "systemctl", "restart", "csm.service").CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl restart csm: %w (%s)", err, string(out))
	}
	return nil
}

// HashYAML returns the sha256 hex digest of yaml bytes. Used so the
// Web UI and CLI can show operators the before/after hash without the
// full file contents.
func HashYAML(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// clampTimeout returns a timeout within [MinTimeout, MaxTimeout]; it
// substitutes DefaultTimeout for zero so callers can pass 0 to mean
// "use the default."
func clampTimeout(d time.Duration) time.Duration {
	if d == 0 {
		return DefaultTimeout
	}
	if d < MinTimeout {
		return MinTimeout
	}
	if d > MaxTimeout {
		return MaxTimeout
	}
	return d
}

// Apply records prevYAML as the snapshot to restore on expiry, computes
// the expiry deadline, persists the rollback entry, and arms the local
// timer. The caller is responsible for holding ConfigWriteMutex across Apply
// and the newYAML write, then triggering the restart.
//
// applyBy is logged with the rollback record (e.g. token name or "cli")
// so audits can trace the source.
func (m *Manager) Apply(prevYAML, newYAML []byte, timeout time.Duration, applyBy string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.db.GetFirewallRollback(); ok {
		return statusFromRecord(existing, m.now()), fmt.Errorf("rollback already pending; confirm or revert first")
	}

	timeout = clampTimeout(timeout)
	now := m.now().UTC()
	rb := store.FirewallRollback{
		PrevYAML:  prevYAML,
		PrevHash:  HashYAML(prevYAML),
		NewHash:   HashYAML(newYAML),
		AppliedAt: now,
		ExpiresAt: now.Add(timeout),
		AppliedBy: applyBy,
	}
	if err := m.db.SaveFirewallRollback(rb); err != nil {
		return Status{}, fmt.Errorf("persist rollback: %w", err)
	}
	m.generation++
	m.retryDelay = 0
	m.restartDue = false
	m.armTimerLocked(timeout)

	return statusFromRecord(rb, m.now()), nil
}

// Confirm drops the pending rollback. The new config stays on disk;
// no daemon restart is required. Idempotent: confirming with no
// pending entry is a no-op.
func (m *Manager) Confirm() error {
	expected := m.Status()
	if !expected.Pending {
		return nil
	}
	return m.ConfirmIfCurrent(expected)
}

// ConfirmIfCurrent confirms only the rollback represented by expected. A
// confirmation request can race another operator confirming the old record
// and applying a replacement; it must not silently clear the newer record.
// Taking the config writer lock also keeps confirmation from landing between
// tentative-apply's rollback staging and its csm.yaml write.
func (m *Manager) ConfirmIfCurrent(expected Status) error {
	configMu := integrity.ConfigWriteMutex()
	configMu.Lock()
	defer configMu.Unlock()
	return m.confirmIfCurrent(expected)
}

// AbortApplyIfCurrent drops a staged rollback when tentative-apply could not
// write the new config. The caller must already hold ConfigWriteMutex for the
// complete staging/write transaction.
func (m *Manager) AbortApplyIfCurrent(expected Status) error {
	return m.confirmIfCurrent(expected)
}

func (m *Manager) confirmIfCurrent(expected Status) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rb, ok := m.db.GetFirewallRollback()
	if !ok || !sameRollbackStatus(expected, rb) {
		return fmt.Errorf("rollback changed before confirm; refresh and retry")
	}

	if err := m.db.ClearFirewallRollback(); err != nil {
		return err
	}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	return nil
}

// Revert restores the snapshot to disk and triggers a daemon restart.
// Returns an error if there is no pending rollback so callers can
// surface a clean "nothing to revert" message instead of silently
// succeeding.
func (m *Manager) Revert(ctx context.Context) error {
	expected := m.Status()
	if !expected.Pending {
		return fmt.Errorf("no pending rollback")
	}
	return m.RevertIfCurrent(ctx, expected)
}

// RevertIfCurrent restores only the rollback represented by expected. The
// manager re-checks after acquiring the config writer lock because a blocked
// revert must not restore a replacement rollback created while it waited.
func (m *Manager) RevertIfCurrent(ctx context.Context, expected Status) error {
	configMu := integrity.ConfigWriteMutex()
	configMu.Lock()
	defer configMu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()

	rb, ok := m.db.GetFirewallRollback()
	if !ok {
		return fmt.Errorf("no pending rollback")
	}
	if !sameRollbackStatus(expected, rb) {
		return fmt.Errorf("rollback changed before revert; refresh and retry")
	}
	return m.applyRevertLocked(ctx, rb)
}

// RecoverOnStartup is called once during daemon startup. If a pending
// rollback exists, the manager either fires the revert immediately
// (timer already expired while the daemon was down) or rearms a
// time.AfterFunc for the remaining window.
//
// The bool return is true when an immediate revert was performed so
// the caller can decide whether to bail out of further startup work
// while the restart it triggers takes effect.
func (m *Manager) RecoverOnStartup(ctx context.Context) (reverted bool, err error) {
	m.mu.Lock()
	rb, ok := m.db.GetFirewallRollback()
	if !ok {
		m.mu.Unlock()
		return false, nil
	}
	now := m.now()
	if !now.Before(rb.ExpiresAt) {
		m.mu.Unlock()

		configMu := integrity.ConfigWriteMutex()
		configMu.Lock()
		defer configMu.Unlock()
		m.mu.Lock()
		defer m.mu.Unlock()
		rb, ok = m.db.GetFirewallRollback()
		if !ok {
			return false, nil
		}
		now = m.now()
		if now.Before(rb.ExpiresAt) {
			m.armTimerLocked(rb.ExpiresAt.Sub(now))
			return false, nil
		}
		err := m.applyRevertLocked(ctx, rb)
		if err != nil {
			return false, err
		}
		return true, nil
	}
	remaining := rb.ExpiresAt.Sub(now)
	m.armTimerLocked(remaining)
	m.mu.Unlock()
	return false, nil
}

// Status reports the pending rollback for /api/v1/.../rollback and
// the CLI status command. Pending=false means "nothing in flight".
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()

	rb, ok := m.db.GetFirewallRollback()
	if !ok {
		return Status{}
	}
	return statusFromRecord(rb, m.now())
}

func (m *Manager) armTimerLocked(d time.Duration) {
	if m.timer != nil {
		m.timer.Stop()
	}
	// A clock setback across a reboot cannot extend the window indefinitely.
	d = min(d, MaxTimeout)
	m.fireAt = time.Now().Add(d)
	m.timer = time.AfterFunc(d, func() {
		// The original ctx from RecoverOnStartup would have been
		// cancelled by the time this fires.
		if err := m.timerExpired(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "rollback: timer expiry failed: %v\n", err)
		}
	})
}

func (m *Manager) timerExpired(ctx context.Context) error {
	configMu := integrity.ConfigWriteMutex()
	configMu.Lock()
	defer configMu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	rb, ok := m.db.GetFirewallRollback()
	if !ok {
		return nil
	}
	// A stopped callback can still be waiting for the writer lock. Respect
	// the current timer, but never postpone an elapsed retry or deadline
	// because the wall clock still reads before the original expiry.
	if m.now().Before(rb.ExpiresAt) && (m.timer == nil || time.Now().Before(m.fireAt)) {
		return nil
	}
	// Bound the restart only once the config writer lock is held: waiting
	// for it must not use up the restart's time.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return m.applyRevertLocked(ctx, rb)
}

func (m *Manager) armRetryLocked() {
	m.retryDelay = RetryDelay(m.retryDelay)
	m.armTimerLocked(m.retryDelay)
}

func (m *Manager) armRestartRetryLocked() {
	m.restartDue = true
	m.retryDelay = RetryDelay(m.retryDelay)
	if m.timer != nil {
		m.timer.Stop()
	}
	m.timer = time.AfterFunc(m.retryDelay, m.retryRestart)
}

// retryRestart asks again for the restart that puts a restored config into
// effect. It holds no lock meanwhile: a hanging systemctl must not block
// settings saves or status reads on every attempt.
func (m *Manager) retryRestart() {
	m.mu.Lock()
	due, generation := m.restartDue, m.generation
	m.mu.Unlock()
	if !due {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := m.restart(ctx)

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.restartDue || generation != m.generation {
		return // a new Apply owns the timer
	}
	if err == nil {
		m.restartDue = false
		m.timer = nil
		return
	}
	fmt.Fprintf(os.Stderr, "rollback: restart retry failed: %v\n", err)
	m.armRestartRetryLocked()
}

// restartUnlocked restores the caller's lock order before returning.
func (m *Manager) restartUnlocked(ctx context.Context) error {
	writer := integrity.ConfigWriteMutex()
	m.mu.Unlock()
	defer m.mu.Lock()
	writer.Unlock()
	defer writer.Lock()
	return m.restart(ctx)
}

// applyRevertLocked restores the snapshot bytes to the config path, clears
// the pending record, and only then triggers the daemon restart. The order
// is load-bearing: systemctl restart kills this very process, so anything
// sequenced after a successful restart never runs. Clearing after the
// restart left the record in place, and every subsequent boot found it
// expired, reverted, and restarted again - a permanent restart loop. Once
// the snapshot is on disk any later daemon start converges on the reverted
// config, so a failed restart is retried from memory only, without the record.
// A failed clear aborts before the restart for the same reason:
// restarting with the record still present is what loops. A failed restore or
// clear leaves the record pending with a retry armed.
// Caller holds ConfigWriteMutex and m.mu, in that order.
func (m *Manager) applyRevertLocked(ctx context.Context, rb store.FirewallRollback) (resultErr error) {
	rec := actionlog.Record{Op: "operate.manual_firewall", Action: "rollback_config", Target: m.configPath, Before: actionlog.Stat(m.configPath), Result: actionlog.Failed}
	recorded := false
	defer func() {
		if !recorded {
			if resultErr != nil {
				rec.Error = resultErr.Error()
			}
			actionlog.Write(rec)
		}
	}()

	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	if len(rb.PrevYAML) == 0 {
		return fmt.Errorf("rollback record has empty prev_yaml; cannot restore")
	}
	if err := integrity.WriteConfigBytesAtomic(m.configPath, rb.PrevYAML); err != nil {
		m.armRetryLocked()
		return fmt.Errorf("restore previous config: %w", err)
	}
	rec.Result = actionlog.Applied
	rec.After = actionlog.Stat(m.configPath)
	if err := m.db.ClearFirewallRollback(); err != nil {
		m.armRetryLocked()
		return fmt.Errorf("clear rollback before restart: %w", err)
	}
	// Restart may terminate this process before it returns. The config change
	// has completed and must be recorded before requesting the restart.
	actionlog.Write(rec)
	recorded = true
	if m.restart == nil {
		return nil
	}

	// The restore transaction is complete. A restart can wait for shutdown,
	// which itself may need these locks. Only this apply owns its retries.
	generation := m.generation
	if err := m.restartUnlocked(ctx); err != nil {
		if generation == m.generation {
			m.armRestartRetryLocked()
		}
		return fmt.Errorf("trigger restart after revert (config already restored on disk): %w", err)
	}
	return nil
}

func statusFromRecord(rb store.FirewallRollback, now time.Time) Status {
	remaining := int64(rb.ExpiresAt.Sub(now).Seconds())
	if remaining < 0 {
		remaining = 0
	}
	return Status{
		Pending:          true,
		AppliedAt:        rb.AppliedAt,
		ExpiresAt:        rb.ExpiresAt,
		SecondsRemaining: remaining,
		AppliedBy:        rb.AppliedBy,
		PrevHash:         rb.PrevHash,
		NewHash:          rb.NewHash,
		identity:         rollbackIdentity(rb),
	}
}

func sameRollbackStatus(expected Status, current store.FirewallRollback) bool {
	return expected.Pending && expected.identity != "" && expected.identity == rollbackIdentity(current)
}

func rollbackIdentity(rb store.FirewallRollback) string {
	payload := fmt.Sprintf("%x\n%q\n%q\n%q\n%q\n%q",
		rb.PrevYAML, rb.PrevHash, rb.NewHash,
		rb.AppliedAt.UTC().Format(time.RFC3339Nano),
		rb.ExpiresAt.UTC().Format(time.RFC3339Nano), rb.AppliedBy)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}
