//go:build linux

package firewall

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/nftables"
)

// RetimeBlocks replaces the elements of the blocked address sets with the
// ones the saved rows give, in one transaction: each timed block gets the
// time its row has left. A ruleset restored from a dump gives a timed
// block the time it had left when the dump was taken, so the block would
// outlast its row by the dump's age and no row would prove its element.
// As at Apply, a row held back as unverified gets no element and an
// element no row names goes. Nothing is sent when the rows could not be
// read, or under the durable lifecycle, which changes the kernel only
// through its own actions. The transaction has its own connection, so one
// that cannot be finished is dropped whole.
func (e *Engine) RetimeBlocks() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.retimeBlocksLocked()
}

func (e *Engine) retimeBlocksLocked() error {
	if e.lifecycle != nil {
		e.retimeDue = false
		return nil
	}
	if e.setBlocked == nil {
		return errors.New("blocked sets unavailable")
	}
	conn, err := newLifecycleConn(e)
	if err != nil {
		return err
	}
	if e.stateAsideErr != nil {
		return e.stateAsideErr
	}
	// Missing state after preservation is not proof of an empty policy.
	if e.stateSetAside != "" {
		if _, err := os.Stat(filepath.Join(e.statePath, "state.json")); err != nil {
			return fmt.Errorf("checking preserved firewall state: %w", err)
		}
	}
	state, readable := e.loadStateFileRawLocked()
	if !readable {
		return errors.Join(errors.New("firewall state unreadable"), e.stateAsideErr)
	}
	e.overlayUnverifiedBlockActionsLocked(&state)
	normalizeFirewallStateIPs(&state)
	initial := e.initialBlockStateFromRowsLocked(state, e.expiryNow())
	type setUpdate struct {
		set      *nftables.Set
		elements []nftables.SetElement
	}
	updates := []setUpdate{{e.setBlocked, initial.blocked4}}
	blocked6 := e.setBlocked6
	if e.cfg.IPv6 {
		// A restart inside a window with IPv6 disabled creates no IPv6
		// reference, even when the rollback restores IPv6 filtering.
		if blocked6 == nil {
			blocked6 = &nftables.Set{
				Table: e.table, Name: "blocked_ips6",
				KeyType: nftables.TypeIP6Addr, HasTimeout: true,
			}
		}
		updates = append(updates, setUpdate{blocked6, initial.blocked6})
	}
	if e.retimeDue {
		// Ranges and allows restored during the hold have no kernel timer.
		// Replace their unions in the same transaction as the addresses.
		updates = append(updates, setUpdate{e.setBlockedNet, initial.blockedNet4}, setUpdate{e.setAllowed, initial.allowed4})
		if e.cfg.IPv6 {
			updates = append(updates, setUpdate{e.setBlockedNet6, initial.blockedNet6}, setUpdate{e.setAllowed6, initial.allowed6})
		}
	}
	for _, update := range updates {
		if update.set == nil {
			continue
		}
		conn.FlushSet(update.set)
		if err := addElementsChunked(conn, update.set, update.elements); err != nil {
			return err
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("retiming blocked sets: %w", err)
	}
	e.setBlocked6 = blocked6
	e.retimeDue = false
	return nil
}
