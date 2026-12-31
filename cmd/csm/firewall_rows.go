package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// A running daemon can have refused to open the database. Its error must
// survive even when no file lock would stop us from reading an older copy.
func readFirewallRows(statePath string) (firewall.FirewallState, error) {
	raw, askErr := sendControl(control.CmdFirewallState, nil)
	if askErr == nil {
		// A missing or null state must not decode to four empty lists.
		var got struct {
			StatePath string                  `json:"state_path"`
			Fresh     bool                    `json:"fresh"`
			State     *firewall.FirewallState `json:"state"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			return firewall.FirewallState{}, fmt.Errorf("reading the daemon's firewall state: %w", err)
		}
		if got.StatePath == "" || got.State == nil {
			return firewall.FirewallState{}, errors.New("incomplete firewall state from the daemon")
		}
		if got.StatePath == statePath || sameDir(got.StatePath, statePath) {
			if got.Fresh {
				return firewall.FirewallState{}, firewall.ErrStateUninitialized
			}
			return *got.State, nil
		}
	} else if !errors.Is(askErr, errDaemonNotRunning) {
		return firewall.FirewallState{}, fmt.Errorf("asking the daemon for firewall state: %w", askErr)
	}
	var rows firewall.FirewallState
	err := checkOfflineRowsLock(statePath)
	if err == nil {
		rows, err = store.ReadFirewallRows(statePath)
		if lockErr := checkOfflineRowsLock(statePath); lockErr != nil {
			rows, err = firewall.FirewallState{}, lockErr
		}
	}
	if errors.Is(err, firewall.ErrStateHeld) && askErr != nil {
		return rows, fmt.Errorf("the daemon did not answer: %w", errors.Join(askErr, err))
	}
	return rows, err
}

// A daemon with no listening socket may still hold the state lock even
// when it could not open the database. Test the existing lock without
// creating it or replaying a restore on behalf of a read-only command.
func checkOfflineRowsLock(statePath string) error {
	path := filepath.Join(statePath, daemonStateLockFileName)
	// #nosec G304 -- fixed basename below the configured state directory.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	// #nosec G115 -- a file descriptor fits in int.
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		return firewall.ErrStateHeld
	}
	return err
}

func sameDir(a, b string) bool {
	first, err := os.Stat(a)
	if err != nil {
		return false
	}
	second, err := os.Stat(b)
	return err == nil && os.SameFile(first, second)
}

func warnBlockListUnavailable(r control.TierRunResult) {
	if r.BlockListError != "" {
		fmt.Fprintf(os.Stderr, "csm: the saved block list was not available, so no alert was muted because of it: %s\n", r.BlockListError)
	}
}
