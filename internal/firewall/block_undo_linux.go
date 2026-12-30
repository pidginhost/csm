//go:build linux

package firewall

import (
	"errors"
	"time"
)

// BlockIPForUndo captures both sides of a Web UI bulk block under the
// mutation lock. A later CLI decision must never become part of this undo.
func (e *Engine) BlockIPForUndo(ip, reason string, ttl time.Duration) (before, after *BlockedEntry, resultErr error) {
	op := e.newOp()
	defer func() {
		if e.legacyOutcome(op, resultErr) {
			recordBlockOutcome(ip, reason, SourceWebUI, ttl, BlockOutcomeLive, resultErr, true, "")
		}
	}()
	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return nil, nil, err
	}
	ip = canonical
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.loadStateFile()
	if e.stateReadErr != nil {
		return nil, nil, e.stateReadErr
	}
	if entry, exists := blockedStateEntry(state, ip); exists {
		before = &entry
	}
	_, err = e.blockIPRequestLocked(ip, reason, ttl, false, false,
		ActionRequest{Operation: "block", Target: ip, Reason: reason, Source: SourceWebUI, TTL: ttl, op: op}, nil, true, nil)
	if err != nil && !errors.Is(err, ErrActionAuditPending) {
		return nil, nil, err
	}
	state = e.loadStateFile()
	entry, _ := blockedStateEntry(state, ip)
	return before, &entry, err
}

// UnblockIPForUndo captures the removed block in the same critical section.
func (e *Engine) UnblockIPForUndo(ip string) (before *BlockedEntry, resultErr error) {
	op := e.newOp()
	defer func() { e.legacyFirewallFailure(op, "unblock", ip, "", "", 0, resultErr) }()
	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return nil, err
	}
	ip = canonical
	defer func() { e.released(ip, ReleaseOperator, resultErr, op) }()
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.loadStateFile()
	if e.stateReadErr != nil {
		return nil, e.stateReadErr
	}
	if entry, exists := blockedStateEntry(state, ip); exists {
		before = &entry
	}
	if err := e.unblockIPLocked(ip, op); err != nil {
		if errors.Is(err, ErrActionAuditPending) {
			return before, err
		}
		return nil, err
	}
	return before, nil
}

// RestoreBlockIfUnchanged applies a saved lifetime only while the action's
// firewall snapshot still matches. The comparison and mutation share e.mu.
func (e *Engine) RestoreBlockIfUnchanged(ip string, expected, prior *BlockedEntry) (resultErr error) {
	var action, reason string
	var duration time.Duration
	op := e.newOp()
	defer func() {
		switch action {
		case "block":
			if e.legacyOutcome(op, resultErr) {
				recordBlockOutcome(ip, reason, SourceWebUI, duration, BlockOutcomeLive, resultErr, true, "")
			}
		case "unblock":
			e.legacyFirewallFailure(op, "unblock", ip, "", "", 0, resultErr)
			e.released(ip, ReleaseOperator, resultErr, op)
		}
	}()
	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return err
	}
	ip = canonical
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.loadStateFile()
	if e.stateReadErr != nil {
		return e.stateReadErr
	}
	current, exists := blockedStateEntry(state, ip)
	if exists != (expected != nil) || (exists && !SameBlockedEntry(current, *expected)) {
		return ErrBlockChanged
	}
	if !exists {
		live, err := e.isBlockedLiveLocked(ip)
		if err != nil {
			return err
		}
		if live {
			return ErrBlockChanged
		}
	}
	if prior != nil && e.held.now.IsZero() {
		row := *prior
		row.Held.settle(&row.BlockedAt, &row.ExpiresAt, func(time.Time) time.Duration { return e.addressJump })
		prior = &row
	}
	if prior != nil {
		ttl := time.Duration(0)
		if !prior.ExpiresAt.IsZero() {
			var ok bool
			ttl, ok = blockTimeout(prior.ExpiresAt, e.leaseNowLocked())
			if !ok {
				prior = nil
			}
		}
		if prior != nil {
			action, reason, duration = "block", prior.Reason, ttl
			// Spray undo keeps its eviction preference; other legacy undo
			// continues to create an operator-owned row.
			spray := prior.LoginSpray && prior.Automatic
			_, err := e.blockIPRequestLocked(ip, prior.Reason, ttl, false, false,
				ActionRequest{Operation: "block", Target: ip, Reason: prior.Reason, Source: SourceWebUI, TTL: ttl,
					Automatic: spray, LoginSpray: spray, op: op}, nil, false, prior)
			return err
		}
	}
	if !exists {
		return nil
	}
	action = "unblock"
	return e.unblockIPLocked(ip, op)
}

type allowUndo struct {
	expected  []AllowedEntry
	expiresAt time.Time
}

// RestoreAllowIfUnchanged puts back the allow rule of source that an action
// replaced, or removes the one it added when prior is nil or has lapsed. It
// refuses once the address is blocked or its allow rules differ from expected.
func (e *Engine) RestoreAllowIfUnchanged(ip, source string, expected []AllowedEntry, prior *AllowedEntry) error {
	undo := &allowUndo{expected: expected}
	if prior == nil {
		return e.changeAllow(ip, "", source, 0, "remove_allow", undo)
	}
	if prior.ExpiresAt.IsZero() {
		return e.changeAllow(ip, prior.Reason, source, 0, "allow", undo)
	}
	undo.expiresAt = prior.ExpiresAt
	return e.changeAllow(ip, prior.Reason, source, 0, "temp_allow", undo)
}

func (e *Engine) checkAllowUndoLocked(ip string, expected []AllowedEntry) error {
	state := e.loadStateFile()
	if e.stateReadErr != nil {
		return e.stateReadErr
	}
	if _, blocked := blockedStateEntry(state, ip); blocked {
		return ErrBlockChanged
	}
	live, err := e.isBlockedLiveLocked(ip)
	if err != nil {
		return err
	}
	if live {
		return ErrBlockChanged
	}
	if !state.AllowsUnchanged(ip, expected, time.Now()) {
		return ErrAllowChanged
	}
	return nil
}
