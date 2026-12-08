//go:build linux

package firewall

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

// RulesetSnapshot pairs the live rules with the baseline established by Apply
// or recovered from a confirmation window. An empty baseline means the
// engine has no verified installation to compare against.
func (e *Engine) RulesetSnapshot() (RulesetStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, err := e.readRulesetLocked()
	return RulesetStatus{Current: current, Applied: e.appliedRuleset, BlockGateRequired: e.blockGateRequiredLocked()}, err
}

// AppliedRuleset returns the last installation proof, even if the table has
// since changed. A confirmation window saves it beside its configuration.
func (e *Engine) AppliedRuleset() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.appliedRuleset
}

// RestoreRuleset serializes the kernel replacement and its proofs with Apply
// and lock readers. A monitoring failure must not undo a successful restore.
func (e *Engine) RestoreRuleset(baseline string, restore func() error) (restoreErr, monitorErr error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := restore(); err != nil {
		return err, nil
	}
	e.lockedLocalPorts, e.lockedLocalUIDs = nil, nil
	e.appliedRuleset = baseline
	current, err := e.readRulesetLocked()
	switch {
	case err != nil:
		e.appliedRuleset = ""
	case baseline == "":
		err = errors.New("no integrity baseline saved for this window")
	case baseline != current:
		err = errors.New("restored rules differ from the saved integrity baseline")
	}
	return nil, errors.Join(err, e.resyncBlockGateLocked())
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
