package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// firewallRollbackStore holds the saved rows while the daemon has the
// database open. firewallDeadmanMu guards it. Without it a rollback works on
// state.json, which the next start takes over.
var firewallRollbackStore firewall.StateStore

// firewallStateSnapshotPath is where the apply-confirmed window keeps the
// pre-apply rows, beside the nft ruleset snapshot.
func firewallStateSnapshotPath(rollbackFile string) string {
	return rollbackFile + ".state.json"
}

func firewallStateFileFor(rollbackFile string) string {
	return filepath.Join(filepath.Dir(rollbackFile), "state.json")
}

// snapshotFirewallState saves the rows next to the rollback ruleset. The
// deadman used to restore the kernel snapshot alone, so an address
// unblocked inside the window came back blocked in the kernel while the UI
// and `csm firewall status` still said it was free.
//
// The snapshot never carries our stamp: an older version may be the one that
// puts it back, and its state.json must then count as newer than the
// database. For the same reason no rows are written in full, because an
// older version answers "{}" by removing state.json.
func snapshotFirewallState(rollbackFile string) error {
	state, err := currentFirewallRows(rollbackFile)
	if err != nil {
		return fmt.Errorf("reading firewall state for rollback: %w", err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("writing firewall state snapshot: %w", err)
	}
	if err := atomicio.AtomicWrite(firewallStateSnapshotPath(rollbackFile), 0o600, data); err != nil {
		return fmt.Errorf("writing firewall state snapshot: %w", err)
	}
	return nil
}

func currentFirewallRows(rollbackFile string) (firewall.FirewallState, error) {
	if firewallRollbackStore != nil {
		state, _, err := firewallRollbackStore.ReadFirewallState()
		if errors.Is(err, firewall.ErrStateUninitialized) {
			return firewall.FirewallState{}, nil
		}
		return state, err
	}
	data, err := os.ReadFile(firewallStateFileFor(rollbackFile)) // #nosec G304 -- CSM-owned state dir.
	if errors.Is(err, os.ErrNotExist) {
		return firewall.FirewallState{}, nil
	}
	if err != nil {
		return firewall.FirewallState{}, err
	}
	state, _, err := firewall.DecodeStateFile(data)
	return state, err
}

// restoreFirewallStateSnapshot puts the snapshotted rows back.
// Keep the snapshot until the window owner disarms rollback: a later
// configuration or marker failure must permit the same restore again.
// Older windows can have no snapshot or a zero-length one.
func restoreFirewallStateSnapshot(rollbackFile string) (bool, error) {
	snap := firewallStateSnapshotPath(rollbackFile)
	data, err := os.ReadFile(snap) // #nosec G304 -- CSM-owned state dir.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("reading firewall state snapshot: %w", err)
	}
	// Older versions wrote an empty file for a missing state.json, but a
	// reset can also leave it of a file with saved blocks. Keep what is there.
	if len(data) == 0 {
		csmlog.Warn("firewall state snapshot is empty; keeping the current saved blocks and allows")
		return false, nil
	}
	state, stamp, err := firewall.DecodeStateFile(data)
	if err != nil {
		return false, fmt.Errorf("decoding firewall state snapshot: %w", err)
	}
	if firewallRollbackStore == nil {
		// An older version may have snapshotted a stamped copy verbatim.
		// Restoring the stamp would let the database discard the rollback.
		if stamp != nil {
			data, err = json.MarshalIndent(state, "", "  ")
			if err != nil {
				return false, fmt.Errorf("encoding firewall state snapshot: %w", err)
			}
		}
		if err = atomicio.AtomicWrite(firewallStateFileFor(rollbackFile), 0o600, data); err != nil {
			return false, fmt.Errorf("restoring firewall state: %w", err)
		}
		return true, nil
	}
	// With the monitor attached, the engine holds its lock across the
	// restore. A direct writer can still advance the revision.
	for range 10 {
		revision, readErr := firewallRollbackStore.FirewallRevision()
		if readErr != nil && !errors.Is(readErr, firewall.ErrStateUninitialized) {
			return false, fmt.Errorf("restoring firewall state: %w", readErr)
		}
		if _, err = firewallRollbackStore.ReplaceFirewallState(revision, state); !errors.Is(err, firewall.ErrStateConflict) {
			break
		}
	}
	if err != nil {
		return false, fmt.Errorf("restoring firewall state: %w", err)
	}
	return true, nil
}
