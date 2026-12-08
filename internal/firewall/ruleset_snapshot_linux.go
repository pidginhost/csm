//go:build linux

package firewall

import (
	"context"
	"os/exec"
	"time"
)

// RulesetSnapshot returns the live rules and the baseline captured immediately
// after the last successful Apply. The engine lock keeps our own concurrent
// reconfiguration from splitting the pair. An empty baseline means capture
// failed or this engine attached to an existing table without applying it.
func (e *Engine) RulesetSnapshot() (RulesetStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, err := e.readRulesetLocked()
	return RulesetStatus{Current: current, Applied: e.appliedRuleset, BlockGateRequired: e.blockGateRequiredLocked()}, err
}

// RebaselineAfterRollback makes the restored rules the baseline. A rollback
// restores a dump CSM wrote, without Apply, so the old baseline describes the
// rolled-back candidate. Its local port locks are no longer proven: drop them.
// A failed read leaves monitoring visibly unbaselined.
func (e *Engine) RebaselineAfterRollback() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lockedLocalPorts, e.lockedLocalUIDs = nil, nil
	snapshot, err := e.readRulesetLocked()
	e.appliedRuleset = snapshot
	if err != nil {
		e.appliedRuleset = ""
	}
	return err
}

func (e *Engine) readRulesetLocked() (string, error) {
	if e.readRuleset != nil {
		out, err := e.readRuleset()
		return StableRuleset(out), err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Terse/stateless output omits members, counters, and elapsed timeouts.
	// Keep transient traffic state out of both the baseline and its memory cost.
	out, err := exec.CommandContext(ctx, "nft", "-s", "-t", "list", "table", "inet", "csm").Output()
	if err != nil {
		return "", err
	}
	return StableRuleset(string(out)), nil
}
