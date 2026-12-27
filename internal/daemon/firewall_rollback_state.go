package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/csm/internal/atomicio"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// noFirewallState is the snapshot of a host without state.json. It is also a
// valid empty state, so an older version that restores it reads it correctly.
const noFirewallState = "{}"

// firewallStateSnapshotPath is where the apply-confirmed window keeps the
// pre-apply copy of state.json, beside the nft ruleset snapshot.
func firewallStateSnapshotPath(rollbackFile string) string {
	return rollbackFile + ".state.json"
}

func firewallStateFileFor(rollbackFile string) string {
	return filepath.Join(filepath.Dir(rollbackFile), "state.json")
}

// snapshotFirewallState copies state.json next to the rollback ruleset. The
// deadman used to restore the kernel snapshot alone, so an address
// unblocked inside the window came back blocked in the kernel while
// state.json, the UI and `csm firewall status` still said it was free.
// A missing state.json is recorded as noFirewallState so the restore removes
// whatever the window wrote.
func snapshotFirewallState(rollbackFile string) error {
	data, err := os.ReadFile(firewallStateFileFor(rollbackFile)) // #nosec G304 -- CSM-owned state dir.
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reading firewall state for rollback: %w", err)
	}
	if err != nil {
		data = []byte(noFirewallState)
	}
	if err := atomicio.AtomicWrite(firewallStateSnapshotPath(rollbackFile), 0o600, data); err != nil {
		return fmt.Errorf("writing firewall state snapshot: %w", err)
	}
	return nil
}

// restoreFirewallStateSnapshot puts the snapshotted state.json back.
// Keep the snapshot until the window owner disarms rollback: a later
// configuration or marker failure must permit the same restore again.
// No snapshot (an older window) or an empty one reports no state restore and
// is not an error.
func restoreFirewallStateSnapshot(rollbackFile string) (bool, error) {
	snap := firewallStateSnapshotPath(rollbackFile)
	data, err := os.ReadFile(snap) // #nosec G304 -- CSM-owned state dir.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("reading firewall state snapshot: %w", err)
	}
	if len(data) == 0 {
		// Older versions wrote this for a missing state.json, but a reset can
		// also leave it of a file with saved blocks. Keep what is there.
		csmlog.Warn("firewall state snapshot is empty; keeping the current saved blocks and allows")
		return false, nil
	}
	stateFile := firewallStateFileFor(rollbackFile)
	if string(data) == noFirewallState {
		if err := os.Remove(stateFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("removing firewall state written inside the window: %w", err)
		}
	} else if err := os.WriteFile(stateFile, data, 0o600); err != nil { // #nosec G306 G703 -- root-only state dir.
		return false, fmt.Errorf("restoring firewall state: %w", err)
	}
	return true, nil
}
