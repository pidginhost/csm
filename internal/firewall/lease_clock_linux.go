//go:build linux

package firewall

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
)

// leaseReading is the lease clock's last reading: the time it gave and the
// elapsed-clock sample it was taken from.
type leaseReading struct {
	now, at time.Time
}

// leaseNowLocked is the time absolute expiries are turned into kernel
// timeouts against (a clock step must not lengthen a
// lease). It never runs backward: it is the later of the wall clock and
// the last reading advanced by the elapsed time since. A forward step is
// kept, which only shortens leases.
func (e *Engine) leaseNowLocked() time.Time {
	return e.leaseAtLocked(e.expiryNow())
}

// leaseAtLocked reads the lease clock from sample, a reading of the
// engine's clock: the wall time without its monotonic component, and the
// sample itself, whose differences are monotonic in production. A caller
// that already read the clock passes that reading, so one instant serves
// both. leaseClock replaces the sample in tests.
func (e *Engine) leaseAtLocked(sample time.Time) time.Time {
	wall, elapsed := sample.Round(0), sample
	if e.leaseClock != nil {
		wall, elapsed = e.leaseClock()
	}
	now := wall
	if !e.lease.at.IsZero() {
		if since := e.lease.now.Add(elapsed.Sub(e.lease.at)); since.After(now) {
			now = since
		}
	}
	e.lease = leaseReading{now: now, at: elapsed}
	// After a step back the lease stays ahead of the wall clock, and so do
	// the expiry times of new rows; say so once.
	if lead := now.Sub(wall); lead > blockReadbackSlack && !e.leaseLeadReported {
		e.leaseLeadReported = true
		fmt.Fprintf(os.Stderr, "firewall: system clock is %s behind the lease clock; temporary blocks keep their lifetime, new ones show expiry times that much later\n", lead.Round(time.Second))
	}
	return now
}

// LeaseNow reads the lease clock for a caller outside the engine: the
// admission owner sets new expiries on it, so a wall clock step back cannot
// shorten them once the engine encodes their timeouts.
func (e *Engine) LeaseNow() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.leaseNowLocked()
}

// SetLeaseFloor moves the lease clock forward to floor when it is behind
// it. The daemon passes the admission clock's saved time before the first
// Apply: a lower bound for a new boot, where the lease checkpoint proves no
// downtime (lease_checkpoint_linux.go).
func (e *Engine) SetLeaseFloor(floor time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.raiseLeaseLocked(floor)
}

func (e *Engine) raiseLeaseLocked(floor time.Time) {
	if now := e.leaseNowLocked(); floor.After(now) {
		e.lease.now = floor.Round(0)
	}
}

// HoldClock makes the engine's clock run from from on elapsed time alone
// until ReleaseClock. The daemon holds it before the first Apply when a new
// boot's wall clock is far ahead of the saved time and not yet synchronised:
// a clock that is wrong would end every timed block, and the lease clock
// never comes back.
func (e *Engine) HoldClock(from time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.held = leaseReading{}
	e.held = leaseReading{now: from.Round(0), at: e.expiryNow()}
	e.lease = leaseReading{}
}

// ClockHeld reports whether HoldClock is in effect.
func (e *Engine) ClockHeld() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.held.now.IsZero()
}

// ReleaseClock ends HoldClock: the wall clock counts again, and the lease
// clock keeps what it reached. Rows written on the held clock move by the
// jump first, so none loses the time the host was down; if they cannot be
// saved the clock stays held. Then the blocked sets are retimed: a block that
// ended while the host was down was restored during the hold and must go. The
// caller repeats a failed release.
func (e *Engine) ReleaseClock() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.held.now.IsZero() {
		held, before := e.held, e.lease
		heldWall, heldLease := e.expiryNow(), e.leaseNowLocked()
		e.held = leaseReading{}
		at := e.expiryNow()
		e.lease = leaseReading{now: heldLease, at: at}
		wall, lease := at.Sub(heldWall), e.leaseAtLocked(at).Sub(heldLease)
		if err := e.settleHeldRowsLocked(func(time.Time) time.Duration { return wall }, func(time.Time) time.Duration { return lease }); err != nil {
			e.held, e.lease = held, before
			return err
		}
		// Without sets no Apply has given a block a timer.
		e.retimeDue, e.addressJump, e.rangeJump = e.setBlocked != nil, lease, wall
	}
	if !e.retimeDue {
		return nil
	}
	return e.retimeBlocksLocked()
}

// SettleHeldRows moves the rows an earlier hold left marked: the daemon
// stopped before the release, or a rollback restored them after it. How long
// ago they were written is not proven, so each gets its full length from now.
// It runs before anything drops expired rows, and does nothing during a hold.
func (e *Engine) SettleHeldRows() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.held.now.IsZero() {
		return nil
	}
	state, _, err := e.savedRowsLocked()
	if err != nil {
		return err // retry before Apply can expire an unmoved block
	}
	if !slices.ContainsFunc(state.Blocked, func(row BlockedEntry) bool { return !row.Held.At.IsZero() }) &&
		!slices.ContainsFunc(state.BlockedNet, func(row SubnetEntry) bool { return !row.Held.At.IsZero() }) {
		return nil
	}
	if err := e.resumeLeaseLocked(); err != nil {
		// A later write must not replace a floor we could not read.
		e.leaseResumed = false
		return fmt.Errorf("resuming the lease before moving held blocks: %w", err)
	}
	wall := e.expiryNow()
	lease := e.leaseAtLocked(wall)
	return e.settleHeldRowsLocked(wall.Sub, lease.Sub)
}

// settleHeldRowsLocked moves the times of the marked rows and saves them.
// Ranges are dated on the engine's clock and addresses on the lease clock,
// so each has its own jump.
func (e *Engine) settleHeldRowsLocked(rangeJump, addressJump func(at time.Time) time.Duration) error {
	prior, ok := e.loadStateFileRawLocked()
	if !ok {
		return errors.Join(errors.New("firewall state unreadable"), e.stateReadErr)
	}
	e.overlayUnverifiedBlockActionsLocked(&prior)
	next := copyFirewallState(prior)
	changed := false
	for i := range next.Blocked {
		row := &next.Blocked[i]
		changed = row.Held.settle(&row.BlockedAt, &row.ExpiresAt, addressJump) || changed
	}
	for i := range next.BlockedNet {
		row := &next.BlockedNet[i]
		changed = row.Held.settle(&row.BlockedAt, &row.ExpiresAt, rangeJump) || changed
	}
	if !changed {
		return nil
	}
	// As for a new block, save the clock before publishing deadlines
	// that a restart could measure from an earlier checkpoint.
	if err := e.saveLeaseLocked(); err != nil {
		return fmt.Errorf("saving released block lease: %w", err)
	}
	// Startup still has to check every action with the ledger. Saving
	// the normalized view could merge two actions at the same address.
	write := func(state *FirewallState) error { return e.writeStateLocked(*state) }
	if err := e.persistStateIntent(&prior, &next, write); err != nil {
		return fmt.Errorf("moving blocks placed on the held clock: %w", err)
	}
	return nil
}

// settle moves a marked row by jump and clears the mark. A deadline that
// already stood and is later wins, and a permanent block stays permanent.
func (h *HeldStamp) settle(blocked, expires *time.Time, jump func(at time.Time) time.Duration) bool {
	if h.At.IsZero() {
		return false
	}
	by := max(jump(h.At), 0)
	if !blocked.Before(h.At) {
		*blocked = blocked.Add(by)
	}
	if until := h.Until.Add(by); !h.Until.IsZero() && !expires.IsZero() && until.After(*expires) {
		*expires = until
	}
	*h = HeldStamp{}
	return true
}

// heldStampLocked marks a row written at at with the deadline until; empty
// when the clock is not held.
func (e *Engine) heldStampLocked(at, until time.Time) HeldStamp {
	if e.held.now.IsZero() {
		return HeldStamp{}
	}
	return HeldStamp{At: at, Until: until}
}
