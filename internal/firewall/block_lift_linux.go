//go:build linux

package firewall

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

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
	op := e.newOp()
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
	req := ActionRequest{Operation: "lift", Target: ip, Reason: reason, Source: SourceAutoResponse, Automatic: true, op: op}
	if err := e.removeBlockedIPLocked(req, &state); err != nil {
		return err
	}
	e.legacyFileAuditLocked(req.op, "lift", ip, reason, SourceAutoResponse, 0)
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
// The file audit records each removed row with reason.
//
// An action answers true once none of its rows remains and its address
// holds no element that no other row claims, so a lift repeated after a
// crash or the startup gate answers true at once. It answers false while its
// address is one the snapshot cannot read, or its element is too close to
// its own expiry to delete in one transaction; the caller asks again. An
// error answers nothing. Rows already removed stay removed: the address
// stays blocked until a later lift deletes the element. A range's rows go
// and the same batch rebuilds the subnet sets without them.
func (e *Engine) LiftBlockActions(actions []BlockAction, reason string) ([]bool, error) {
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
	snap, err := e.readBlockSnapshotLocked(e.readBlockOwnershipLocked, actionSubnetFamilies(canonical))
	if err != nil {
		return nil, err
	}
	if err = e.removeLiftRowsLocked(&snap.prior, named, canonical, reason); err != nil {
		return nil, err
	}

	// A retry after a completed lift must leave unrelated ranges alone.
	snap.state.BlockedNet = slices.DeleteFunc(snap.state.BlockedNet, func(row SubnetEntry) bool {
		return named[subnetAction(row)]
	})
	var rebuild blockFamilies
	// A permanent claim outlasts every timed claim at the same address.
	claims := make(map[string]time.Time)
	for _, row := range snap.prior.Blocked {
		ip := retirementIPKey(row.IP)
		until, found := claims[ip]
		if !found || (!until.IsZero() && (row.ExpiresAt.IsZero() || row.ExpiresAt.After(until))) {
			claims[ip] = row.ExpiresAt
		}
	}
	plan := func() ([]bool, map[*nftables.Set][]nftables.SetElement) {
		at := e.leaseNowLocked()
		out := make([]bool, len(canonical))
		deletes := make(map[*nftables.Set][]nftables.SetElement)
		queued := make(map[string]bool)
		for i, m := range canonical {
			if unread[i] {
				continue
			}
			// The subnet rebuild below drops a range with its rows.
			if m.Net.IsValid() {
				out[i] = true
				if !snap.prefixClear(m) {
					rebuild.includePrefix(m.Net)
				}
				continue
			}
			observed, live := snap.live[m.IP]
			until, claimed := claims[m.IP]
			switch {
			case !live || (claimed && (until.IsZero() || until.After(at))) || queued[m.IP]:
			case (observed.el.Timeout != 0 || observed.el.Expires != 0) &&
				observed.el.Expires-e.lease.at.Sub(observed.before) <= blockBatchMinLifetime:
				continue
			default:
				set := e.setBlocked
				if len(observed.el.Key) == net.IPv6len {
					set = e.setBlocked6
				}
				deletes[set] = append(deletes[set], nftables.SetElement{Key: observed.el.Key})
				queued[m.IP] = true
			}
			out[i] = true
		}
		return out, deletes
	}
	out, deletes := plan()
	if len(deletes) == 0 && rebuild == (blockFamilies{}) {
		return out, nil
	}
	conn, err := newBlockBatchConn(e)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.CloseLasting() }()
	// Dialing can consume the expiry margin or the last competing claim.
	out, deletes = plan()
	if len(deletes) == 0 && rebuild == (blockFamilies{}) {
		return out, nil
	}
	for set, elements := range deletes {
		if err = conn.SetDeleteElements(set, elements); err != nil {
			return nil, fmt.Errorf("lifting blocks: %w", err)
		}
	}
	if rebuild != (blockFamilies{}) {
		if err = e.queueBlockedSubnetSets(conn, snap.prior.BlockedNet, e.expiryNow(), rebuild); err != nil {
			return nil, fmt.Errorf("lifting blocks: %w", err)
		}
	}
	if err = conn.Flush(); err != nil {
		return nil, fmt.Errorf("lifting blocks: %w", err)
	}
	return out, nil
}

func (e *Engine) removeLiftRowsLocked(state *FirewallState, named map[BlockAction]bool, actions []BlockAction, reason string) error {
	removed := make(map[BlockAction]bool)
	drop := func(m BlockAction) bool {
		if named[m] {
			removed[m] = true
		}
		return named[m]
	}
	state.Blocked = slices.DeleteFunc(state.Blocked, func(row BlockedEntry) bool {
		return drop(BlockAction{Action: row.ActionID, IP: retirementIPKey(row.IP)})
	})
	state.BlockedNet = slices.DeleteFunc(state.BlockedNet, func(row SubnetEntry) bool { return drop(subnetAction(row)) })
	if len(removed) == 0 && !e.blockRemovalPending {
		return nil
	}
	err := e.saveBlockRemovalLocked(*state)
	// Once the rename is visible, a retry cannot identify the removed rows
	// to audit them. The kernel still waits for confirmed durability.
	var visible *stateDurabilityError
	if err != nil && !errors.As(err, &visible) {
		return err
	}
	for _, m := range actions {
		if removed[m] {
			target := m.IP
			if m.Net.IsValid() {
				target = m.Net.String()
			}
			e.legacyFileAuditLocked(nil, "lift", target, reason, SourceAutoResponse, 0)
			delete(removed, m)
		}
	}
	return err
}
