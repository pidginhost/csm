//go:build linux

package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// RemoveBlockActionRows removes, in one state write, the rows the named
// attempts wrote and reports how many went. Startup calls it with the
// ledger's settled attempts once every unproven one is marked, so a
// block the ledger released cannot return on restore. On error the
// next start reads the saved state and tries again. The replaced subset
// gets the same audit as a lift during normal operation.
func (e *Engine) RemoveBlockActionRows(actions []string, replaced ...string) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lifecycle != nil {
		return 0, errDurableBlockRows
	}
	named := make(map[string]bool, len(actions))
	for _, id := range actions {
		if id != "" {
			named[id] = true
		}
	}
	if len(named) == 0 && !e.blockRemovalPending {
		return 0, nil
	}
	state, ok := e.loadStateFileRawLocked()
	if !ok {
		return 0, errors.New("firewall state unavailable")
	}
	removed := 0
	drop := func(id string) bool {
		if named[id] {
			removed++
		}
		return named[id]
	}
	audit := make(map[string]string, len(replaced))
	for _, id := range replaced {
		audit[id] = ""
	}
	kept := slices.DeleteFunc(state.Blocked, func(row BlockedEntry) bool {
		if _, ok := audit[row.ActionID]; ok && named[row.ActionID] {
			audit[row.ActionID] = retirementIPKey(row.IP)
		}
		return drop(row.ActionID)
	})
	nets := slices.DeleteFunc(state.BlockedNet, func(row SubnetEntry) bool { return drop(row.ActionID) })
	if removed == 0 && !e.blockRemovalPending {
		return 0, nil
	}
	if err := e.checkpointBlockRemovalLocked(); err != nil {
		return 0, err
	}
	state.Blocked, state.BlockedNet = kept, nets
	e.overlayUnverifiedBlockActionsLocked(&state)
	err := e.saveBlockRemovalLocked(state)
	// As with a lift, a visible rename leaves no row to audit on retry.
	var visible *stateDurabilityError
	if err == nil || errors.As(err, &visible) {
		for _, ip := range audit {
			if ip != "" {
				e.legacyFileAuditLocked(nil, "lift", ip, RangeReplacementReason, SourceAutoResponse, 0)
			}
		}
	}
	if err != nil {
		return 0, err
	}
	e.forgetBlockActionsLocked(named)
	return removed, nil
}

// RetireBlockActions reports, for each expired unknown attempt or evicted
// import, whether nothing it may have applied can remain in the kernel:
// its address has no element, or the element belongs to a
// verified row of another action. An import stays held while its own row
// proves the live element, even if an alias does too. Each clear row
// (same action ID or import name and address) goes in one state write, under the same
// engine lock as the snapshot, so no batch writes the address in between.
// An element still there otherwise keeps the attempt held, as after a
// forward wall step that made its expiry look past, and so does an address
// whose family the snapshot cannot read. A range is clear when every
// address of its prefix the subnet sets hold is in another verified row.
// An error answers nothing.
func (e *Engine) RetireBlockActions(actions []BlockAction) ([]bool, error) {
	if len(actions) > MaxBlockBatchMembers {
		return nil, fmt.Errorf("a retirement checks at most %d attempts", MaxBlockBatchMembers)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lifecycle != nil {
		return nil, errDurableBlockRows
	}
	canonical, unread, err := e.canonicalBlockActions(actions, "retiring")
	if err != nil {
		return nil, err
	}
	if e.blockBatchesHeld {
		return nil, ErrConfirmPending
	}
	if err = e.checkpointBlockRemovalLocked(); err != nil {
		return nil, err
	}
	snap, err := e.readBlockSnapshotLocked(e.loadStateFileRawLocked, actionSubnetFamilies(canonical))
	if err != nil {
		return nil, err
	}
	out := clearBlockActions(snap, canonical, unread)
	gone := make(map[BlockAction]bool, len(actions))
	for i, m := range canonical {
		if out[i] {
			gone[m] = true
		}
	}
	next := copyFirewallState(snap.prior)
	kept := slices.DeleteFunc(next.Blocked, func(row BlockedEntry) bool {
		return gone[BlockAction{Action: retireID(row), IP: retirementIPKey(row.IP)}]
	})
	nets := slices.DeleteFunc(next.BlockedNet, func(row SubnetEntry) bool { return gone[subnetAction(row)] })
	if len(kept) == len(next.Blocked) && len(nets) == len(next.BlockedNet) && !e.blockRemovalPending {
		return out, nil
	}
	next.Blocked, next.BlockedNet = kept, nets
	if err = e.saveBlockRemovalLocked(next); err != nil {
		return nil, err
	}
	return out, nil
}

// canonicalBlockActions is actions at their canonical addresses, and which
// of them the snapshot cannot read: it skips a missing or disabled IPv6
// set, so it cannot prove such an address absent. A malformed address
// refuses the whole call, named with verb.
func (e *Engine) canonicalBlockActions(actions []BlockAction, verb string) ([]BlockAction, []bool, error) {
	canonical := make([]BlockAction, len(actions))
	unread := make([]bool, len(actions))
	for i, m := range actions {
		if m.Net.IsValid() {
			if m.IP != "" || m.Net != m.Net.Masked() || m.Net.Addr().Is4In6() {
				return nil, nil, fmt.Errorf("%s %s: malformed prefix %s", verb, m.Action, m.Net)
			}
			canonical[i] = m
			unread[i] = (m.Net.Addr().Is4() && e.setBlockedNet == nil) || (m.Net.Addr().Is6() && e.setBlockedNet6 == nil)
			continue
		}
		addr, err := netip.ParseAddr(m.IP)
		if err != nil {
			return nil, nil, fmt.Errorf("%s %s: %w", verb, m.Action, err)
		}
		addr = addr.WithZone("").Unmap()
		unread[i] = addr.Is6() && (!e.cfg.IPv6 || e.setBlocked6 == nil)
		canonical[i] = BlockAction{Action: m.Action, IP: addr.String()}
	}
	return canonical, unread, nil
}

// clearBlockActions reports, for each canonical action, whether nothing it
// may have applied can remain in the kernel: its address has no element,
// or the element belongs to a verified row of another action. An unread
// address is never clear. Aliased imports can prove the same element under
// different names; neither is clear while its own proof holds.
func clearBlockActions(snap blockSnapshot, actions []BlockAction, unread []bool) []bool {
	owners := make(map[string][]string)
	for _, row := range snap.prior.Blocked {
		ip := retirementIPKey(row.IP)
		observed, live := snap.live[ip]
		if snap.proves(row, observed, live) {
			owners[ip] = append(owners[ip], retireID(row))
		}
	}
	out := make([]bool, len(actions))
	for i, m := range actions {
		if unread[i] || (importName(m.Action) && slices.Contains(owners[m.IP], m.Action)) {
			continue
		}
		if m.Net.IsValid() {
			out[i] = snap.prefixClear(m)
			continue
		}
		_, live := snap.live[m.IP]
		out[i] = !live
		for _, owner := range owners[m.IP] {
			if owner != m.Action {
				out[i] = true
				break
			}
		}
	}
	return out
}

// Without its own verified row, a range action is clear once other
// verified rows account for all kernel coverage left in its prefix.
func (snap blockSnapshot) prefixClear(m BlockAction) bool {
	var others []netip.Prefix
	for _, row := range snap.state.BlockedNet {
		if row.Unverified {
			continue
		}
		p, ok := subnetPrefix(row.CIDR)
		if !ok || p.Bits() == 0 || !p.Overlaps(m.Net) || !rangesCover(snap.nets, p) {
			continue
		}
		// Nested rows share kernel boundaries but retain their own leases.
		if row.ActionID == m.Action {
			if p == m.Net {
				return false
			}
			continue
		}
		others = append(others, p)
	}
	want := prefixRange(m.Net)
	for _, r := range snap.nets {
		held := addrRange{lo: maxAddr(r.lo, want.lo), hi: minAddr(r.hi, want.hi)}
		if held.lo.Compare(held.hi) <= 0 && !rangeInside(held, others) {
			return false
		}
	}
	return true
}

func maxAddr(a, b netip.Addr) netip.Addr {
	if a.Compare(b) >= 0 {
		return a
	}
	return b
}

func minAddr(a, b netip.Addr) netip.Addr {
	if a.Compare(b) <= 0 {
		return a
	}
	return b
}

// subnetAction is the name retirement and the lift know a subnet row by.
func subnetAction(row SubnetEntry) BlockAction {
	p, ok := subnetPrefix(row.CIDR)
	if !ok || row.ActionID == "" {
		return BlockAction{}
	}
	return BlockAction{Action: row.ActionID, Net: p}
}

// retireID is the name retirement knows row by: the admission action that
// wrote it or, for a row a legacy automatic block stamped, its effect name
// (an evicted import). Every other row keeps its empty action, which no
// retirement names.
func retireID(row BlockedEntry) string {
	if row.ActionID == "" && row.Automatic {
		return blockEffectID(row)
	}
	return row.ActionID
}

// A failed rename durability check can leave no rows for the retry to
// remove. Keep requiring a full state write until one confirms durability.
func (e *Engine) saveBlockRemovalLocked(state FirewallState) error {
	err := e.writeStateLocked(state)
	e.blockRemovalPending = err != nil
	return err
}

// forgetBlockActionsLocked drops the in-memory marks of attempts whose rows
// are gone.
func (e *Engine) forgetBlockActionsLocked(actions map[string]bool) {
	for id := range actions {
		delete(e.unverifiedBlockActions, id)
		delete(e.failedBlockActions, id)
	}
}

// Recovery compares addresses in the engine's namespace; a legacy row's
// textual zone does not change the address stored in the blocked set.
func retirementIPKey(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	return addr.WithZone("").Unmap().String()
}

// Preserve the lease proof before dropping rows or authorizing retirement.
// A fresh startup engine must resume the old checkpoint before replacing it.
func (e *Engine) checkpointBlockRemovalLocked() error {
	if err := e.resumeLeaseLocked(); err != nil {
		// Cleanup retries must not treat a failed read as a completed resume.
		e.leaseResumed = false
		return fmt.Errorf("resuming removal lease: %w", err)
	}
	if err := e.saveLeaseLocked(); err != nil {
		return fmt.Errorf("saving removal lease: %w", err)
	}
	return nil
}
