package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// readFirewallRows is how a command reads the saved rows. The daemon answers
// while it runs. Otherwise the database is read here, and its lock refuses
// that if a daemon that did not answer still has it.
func readFirewallRows(statePath string) (firewall.FirewallState, error) {
	var got control.FirewallStateResult
	raw, askErr := sendControl(control.CmdFirewallState, nil)
	if askErr == nil {
		askErr = json.Unmarshal(raw, &got)
	}
	if askErr == nil && sameDir(got.StatePath, statePath) {
		if got.Fresh {
			return firewall.FirewallState{}, firewall.ErrStateUninitialized
		}
		return got.State, nil
	}
	rows, err := store.ReadFirewallRows(statePath)
	if errors.Is(err, firewall.ErrStateHeld) && askErr != nil {
		return rows, fmt.Errorf("the daemon did not answer: %w", errors.Join(askErr, err))
	}
	return rows, err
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
