//go:build linux

package firewall

import (
	"errors"
	"maps"
)

// BlockedEntries returns active, proven rows from the engine's state owner.
// Consumers of block provenance must not infer it from kernel membership or
// a separate scan tracker, which can lag behind a committed firewall action.
func (e *Engine) BlockedEntries() ([]BlockedEntry, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.loadStateFile()
	if e.stateReadErr != nil {
		return nil, e.stateReadErr
	}
	rows := state.Blocked[:0]
	for _, row := range state.Blocked {
		if !row.Unverified {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func unverifiedRows(entries []BlockedEntry) int {
	n := 0
	for _, entry := range entries {
		if entry.Unverified {
			n++
		}
	}
	return n
}

// MarkBlockActionsUnverified flags the rows written by the named attempts
// as unproven, in one state write, and reports how many changed. Startup
// calls it with the ledger's unresolved attempts before Apply, so their
// rows are neither restored nor reported as blocks. While a failed state
// write holds batches it writes the safe state even when nothing is named,
// and a successful write releases the hold.
func (e *Engine) MarkBlockActionsUnverified(actions []string) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	named := make(map[string]bool, len(actions))
	for _, id := range actions {
		if id != "" {
			named[id] = true
		}
	}
	held := e.blockBatchStateErr != nil
	if len(named) == 0 && !held {
		return 0, nil
	}
	state, ok := e.loadStateFileRawLocked()
	if !ok {
		// The ledger already named these actions. A later successful
		// read by Apply must still hold them back.
		maps.Copy(named, e.unverifiedBlockActions)
		e.unverifiedBlockActions = named
		e.refreshCachedBlockMarksLocked()
		e.blockBatchStateErr = errors.Join(ErrBlockBatchState, e.stateFaultLocked())
		return 0, e.blockBatchStateErr
	}
	marked := 0
	pending := false
	for i, entry := range state.Blocked {
		if named[entry.ActionID] && !entry.Unverified {
			state.Blocked[i].Unverified = true
			marked++
		}
		if named[entry.ActionID] && e.unverifiedBlockActions[entry.ActionID] {
			pending = true
		}
	}
	for i, entry := range state.BlockedNet {
		if named[entry.ActionID] && !entry.Unverified {
			state.BlockedNet[i].Unverified = true
			marked++
		}
		if named[entry.ActionID] && e.unverifiedBlockActions[entry.ActionID] {
			pending = true
		}
	}
	if marked == 0 && !pending && !held {
		return 0, nil
	}
	e.rememberUnverifiedBlockActionsLocked(state)
	// Recovery owns action identities, not the normalized address view.
	// Merging aliases here could erase a different action before retirement.
	e.overlayUnverifiedBlockActionsLocked(&state)
	if err := e.writeStateLocked(state); err != nil {
		e.blockBatchStateErr = errors.Join(ErrBlockBatchState, err)
		return marked, e.blockBatchStateErr
	}
	return marked, nil
}

// SetBlockActionsUnproven records, in memory only, why startup could not
// read the ledger. The rows its attempts wrote are restored as before, but
// none is ever chosen to make room for a new block: nothing proves which
// of them the kernel enforces. The next start reads the ledger again.
func (e *Engine) SetBlockActionsUnproven(cause error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.blockActionsUnproven = cause
}

// BlockActionsUnproven is the cause SetBlockActionsUnproven recorded, or nil.
func (e *Engine) BlockActionsUnproven() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.blockActionsUnproven
}

// filteredRowsLocked is st without the blocked rows whose address family
// has no blocked set, as after IPv6 filtering was turned off.
func (e *Engine) filteredRowsLocked(st FirewallState) FirewallState {
	kept := make([]BlockedEntry, 0, len(st.Blocked))
	for _, row := range st.Blocked {
		if set, _, err := e.resolveIPSet(row.IP, e.setBlocked, e.setBlocked6); err == nil && set != nil {
			kept = append(kept, row)
		}
	}
	st.Blocked = kept
	return st
}

// heldRows is st without the blocked rows whose address is not in live,
// the addresses the limit count found in the kernel: replacing a row with
// no element frees no slot. A nil live, from a count that read no kernel
// image, keeps every row.
func heldRows(st FirewallState, live map[string]bool) FirewallState {
	if live == nil {
		return st
	}
	kept := make([]BlockedEntry, 0, len(st.Blocked))
	for _, row := range st.Blocked {
		if live[stateIPKey(row.IP)] {
			kept = append(kept, row)
		}
	}
	st.Blocked = kept
	return st
}

// evictionVictimLocked picks the temporary block a new one replaces at the
// cap. It leaves out the rows admission actions wrote: no legacy block,
// automatic or operator, removes a block admission owns. An automatic block
// replaces only rows that recorded an automatic origin, so automatic work
// can never lift an operator's temporary block.
// Among the rows left, a mail spray row goes first, so a spray wave replaces
// its own blocks before any other.
func (e *Engine) evictionVictimLocked(st FirewallState, excludeIP string, automatic bool) (string, bool) {
	var kept []BlockedEntry
	for _, row := range st.Blocked {
		if row.ActionID == "" && (!automatic || row.Automatic) {
			kept = append(kept, row)
		}
	}
	st.Blocked = kept
	spray := FirewallState{}
	for _, row := range st.Blocked {
		if row.LoginSpray {
			spray.Blocked = append(spray.Blocked, row)
		}
	}
	if victim, ok := soonestExpiringTempIP(spray, excludeIP); ok {
		return victim, true
	}
	return soonestExpiringTempIP(st, excludeIP)
}

// The in-memory mark survives a failed save and cache replacement until a
// successful full-state write records it. Only then can the hold clear.
func (e *Engine) rememberUnverifiedBlockActionsLocked(state FirewallState) {
	if e.unverifiedBlockActions == nil {
		e.unverifiedBlockActions = make(map[string]bool)
	}
	for _, row := range state.Blocked {
		if row.Unverified && row.ActionID != "" {
			e.unverifiedBlockActions[row.ActionID] = true
		}
	}
	for _, row := range state.BlockedNet {
		if row.Unverified && row.ActionID != "" {
			e.unverifiedBlockActions[row.ActionID] = true
		}
	}
	e.refreshCachedBlockMarksLocked()
}

func (e *Engine) suppressFailedBlockActionsLocked(actions []string) {
	if e.failedBlockActions == nil {
		e.failedBlockActions = make(map[string]bool)
	}
	for _, id := range actions {
		if id != "" {
			e.failedBlockActions[id] = true
		}
	}
	e.refreshCachedBlockMarksLocked()
}

func (e *Engine) refreshCachedBlockMarksLocked() {
	if e.stateCache != nil {
		e.overlayUnverifiedBlockActionsLocked(e.stateCache)
		e.rebuildIndexLocked()
	}
}

func (e *Engine) overlayUnverifiedBlockActionsLocked(state *FirewallState) {
	blocked := state.Blocked[:0]
	for _, row := range state.Blocked {
		if e.failedBlockActions[row.ActionID] {
			continue
		}
		if e.unverifiedBlockActions[row.ActionID] {
			row.Unverified = true
		}
		blocked = append(blocked, row)
	}
	state.Blocked = blocked
	nets := state.BlockedNet[:0]
	for _, row := range state.BlockedNet {
		if e.failedBlockActions[row.ActionID] {
			continue
		}
		if e.unverifiedBlockActions[row.ActionID] {
			row.Unverified = true
		}
		nets = append(nets, row)
	}
	state.BlockedNet = nets
}
