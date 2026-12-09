//go:build linux

package firewall

import (
	"errors"
	"fmt"

	"github.com/google/nftables"
)

// LiftBlockIfUnchanged removes a verified legacy block only while its row
// still matches expected, the snapshot the caller decided on. A lift is not
// an operator release, so it runs no release hook and the address keeps its
// failure history. The file audit records it; the caller writes the action
// log record.
func (e *Engine) LiftBlockIfUnchanged(expected BlockedEntry, reason string) error {
	ip, err := canonicalFirewallIP(expected.IP)
	if err != nil {
		return err
	}
	expected.IP = ip
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.blockBatchesHeld {
		return ErrConfirmPending
	}
	// The cache can merge address aliases and serve the last readable state.
	// Neither view proves that this is still the only row for the address.
	state, readable := e.loadStateFileRawLocked()
	if !readable {
		return errors.Join(errors.New("firewall state unreadable"), e.stateReadErr, e.stateAsideErr)
	}
	state = copyFirewallState(state)
	e.overlayUnverifiedBlockActionsLocked(&state)
	if err := e.checkLiftRowLocked(state, expected); err != nil {
		return err
	}
	req := ActionRequest{Operation: "lift", Target: ip, Reason: reason, Source: SourceAutoResponse, Automatic: true}
	if err := e.removeBlockedIPLocked(req, &state); err != nil {
		return err
	}
	e.legacyFileAuditLocked("lift", ip, reason, SourceAutoResponse, 0)
	return nil
}

func (e *Engine) checkLiftRowLocked(state FirewallState, expected BlockedEntry) error {
	found := false
	at := e.leaseNowLocked()
	for _, row := range state.Blocked {
		if retirementIPKey(row.IP) != expected.IP {
			continue
		}
		if row.Unverified || (!row.ExpiresAt.IsZero() && !row.ExpiresAt.After(at)) {
			return ErrBlockChanged
		}
		if row.ActionID != "" {
			return ErrAdmissionOwnsBlock
		}
		// The engine's public snapshots use canonical addresses. A zoned
		// alias shares the kernel key but is not a removable address row.
		row.IP = stateIPKey(row.IP)
		if found || !SameBlockedEntry(row, expected) {
			return ErrBlockChanged
		}
		found = true
	}
	if !found {
		return ErrBlockChanged
	}
	return nil
}

// LiftBlockActions removes named admission blocks before their expiry: each
// action's own rows, verified or not, and an element no other row claims,
// in one state write and one kernel batch under the engine lock. A lift is
// not an operator release and runs no release hook. An element stays while
// another unexpired row stands at its address; the lifted rows still go.
//
// An action answers true once none of its rows remains and its address
// holds no element that no other row claims, so a lift repeated after a
// crash or the startup gate answers true at once. It answers false while its
// address is one the snapshot cannot read, or its element is too close to
// its own expiry to delete in one transaction; the caller asks again. An
// error answers nothing. Rows already removed stay removed: the address
// stays blocked until a later lift deletes the element.
func (e *Engine) LiftBlockActions(actions []BlockAction) ([]bool, error) {
	if len(actions) > MaxBlockBatchMembers {
		return nil, fmt.Errorf("a lift names at most %d blocks", MaxBlockBatchMembers)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lifecycle != nil {
		return nil, errDurableBlockRows
	}
	canonical, unread, err := e.canonicalBlockActions(actions, "lifting")
	if err != nil {
		return nil, err
	}
	named := make(map[BlockAction]bool, len(canonical))
	for _, m := range canonical {
		if m.Action == "" {
			return nil, fmt.Errorf("lifting %s: no action", m.IP)
		}
		named[m] = true
	}
	if e.blockBatchesHeld {
		return nil, ErrConfirmPending
	}
	if err = e.checkpointBlockRemovalLocked(); err != nil {
		return nil, err
	}
	snap, err := e.blockSnapshotLocked()
	if err != nil {
		return nil, err
	}
	lifted := func(row BlockedEntry) bool {
		return named[BlockAction{Action: row.ActionID, IP: retirementIPKey(row.IP)}]
	}
	claimed := make(map[string]bool)
	next := copyFirewallState(snap.prior)
	kept := next.Blocked[:0]
	gone := make(map[BlockAction]bool)
	for _, row := range next.Blocked {
		ip := retirementIPKey(row.IP)
		if lifted(row) {
			gone[BlockAction{Action: row.ActionID, IP: ip}] = true
			continue
		}
		if row.ExpiresAt.IsZero() || row.ExpiresAt.After(snap.at) {
			claimed[ip] = true
		}
		kept = append(kept, row)
	}
	if len(gone) > 0 || e.blockRemovalPending {
		next.Blocked = kept
		if err = e.saveBlockRemovalLocked(next); err != nil {
			return nil, err
		}
		ids := make(map[string]bool, len(gone))
		for m := range gone {
			ids[m.Action] = true
		}
		e.forgetBlockActionsLocked(ids)
		for _, m := range canonical {
			if gone[m] {
				e.legacyFileAuditLocked("lift", m.IP, "", SourceAutoResponse, 0)
				delete(gone, m)
			}
		}
	}

	out := make([]bool, len(canonical))
	e.leaseNowLocked()
	sendAt := e.lease.at
	deletes := make(map[*nftables.Set][]nftables.SetElement)
	queued := make(map[string]bool)
	for i, m := range canonical {
		observed, live := snap.live[m.IP]
		el := observed.el
		switch {
		case unread[i]:
			continue
		case !live || claimed[m.IP] || queued[m.IP]:
			// Nothing to delete, or another row keeps the element.
		case (el.Timeout != 0 || el.Expires != 0) && el.Expires-sendAt.Sub(observed.before) <= blockBatchMinLifetime:
			// A transaction deleting an element that expired first fails
			// whole: leave this one to expire.
			continue
		default:
			set, key, err := e.resolveIPSet(m.IP, e.setBlocked, e.setBlocked6)
			if err != nil {
				return nil, err
			}
			deletes[set] = append(deletes[set], nftables.SetElement{Key: key})
			queued[m.IP] = true
		}
		out[i] = true
	}
	if len(deletes) == 0 {
		return out, nil
	}
	conn, err := newBlockBatchConn(e)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.CloseLasting() }()
	for set, elements := range deletes {
		if err = conn.SetDeleteElements(set, elements); err != nil {
			return nil, fmt.Errorf("lifting blocks: %w", err)
		}
	}
	if err = conn.Flush(); err != nil {
		return nil, fmt.Errorf("lifting blocks: %w", err)
	}
	return out, nil
}
