//go:build linux

package firewall

import (
	"errors"
	"time"
)

// SetBootClock gives the engine the boot identity and the time since boot,
// read together. Without it the engine keeps no lease checkpoint.
func (e *Engine) SetBootClock(read func() (bootID string, sinceBoot time.Duration, err error)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bootClock = read
}

// resumeLeaseLocked moves the lease clock forward to what the saved
// checkpoint proves, once per engine, before its first Apply restores timed
// blocks. A missing checkpoint proves nothing; a damaged one is reported
// and changes nothing.
func (e *Engine) resumeLeaseLocked() error {
	if e.bootClock == nil || e.leaseResumed {
		return nil
	}
	e.leaseResumed = true
	ck, err := e.stateStore().ReadLeaseCheckpoint()
	if err != nil {
		return err
	}
	if ck == nil {
		return nil
	}
	if ck.Lease.IsZero() || ck.BootID == "" || ck.SinceBoot < 0 {
		return errors.New("lease checkpoint is damaged: invalid checkpoint")
	}
	// Anchor before the boot read: its latency must not be given back
	// when the resumed floor is later advanced by elapsed time.
	e.leaseNowLocked()
	boot, since, err := e.bootClock()
	if err != nil {
		return err
	}
	floor := ck.Lease
	if boot == ck.BootID && since >= ck.SinceBoot {
		floor = ck.Lease.Add(since - ck.SinceBoot)
	}
	if floor.After(e.lease.now) {
		e.lease.now = floor.Round(0)
	}
	return nil
}

// saveLeaseLocked records the lease clock and the boot reading taken with
// it. Apply saves after installation; timed block intents save first so
// their new absolute deadlines cannot outlive the authorized duration.
func (e *Engine) saveLeaseLocked() error {
	if e.bootClock == nil {
		return nil
	}
	// Pair a later lease sample with an earlier boot sample. A slow
	// boot read may shorten restoration, but cannot renew a lease.
	boot, since, err := e.bootClock()
	if err != nil {
		return err
	}
	lease := e.leaseNowLocked()
	return e.stateStore().SaveLeaseCheckpoint(LeaseCheckpoint{Lease: lease.UTC(), BootID: boot, SinceBoot: since})
}
