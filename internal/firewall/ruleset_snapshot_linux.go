//go:build linux

package firewall

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/google/nftables"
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

// SMTPRestriction reports the smtp_block policy in force, read from the
// rules CSM installed or a rollback restored, not from the configuration.
// It is nil when there is none or the live rules no longer match.
func (e *Engine) SMTPRestriction() *SMTPRestriction {
	e.mu.Lock()
	defer e.mu.Unlock()
	applied := parseSMTPRestriction(e.appliedRuleset)
	if applied == nil {
		return nil
	}
	if current, err := e.readRulesetLocked(); err != nil || current != e.appliedRuleset {
		return nil
	}
	return applied
}

// CaptureRuleset keeps the kernel dump and its saved rows together. An
// operator change can otherwise fall between them even with admission held.
// The callback reads the store directly and must not call the engine.
func (e *Engine) CaptureRuleset(capture func() error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return capture()
}

// RestoreRuleset serializes the kernel replacement and its proofs with Apply
// and lock readers. A monitoring failure must not undo a successful restore.
func (e *Engine) RestoreRuleset(baseline string, restore func() error) (restoreErr, monitorErr error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	// A failed restore command may have lost the reply after committing.
	e.countryFiles, e.countryLoaded = nil, [sha256.Size]byte{}
	before := loadedModules()
	act, beginErr := e.beginActionLocked(ActionRequest{Operation: "restore_ruleset", Target: "csm", Source: SourceSystem}, "", FirewallState{}, FirewallState{})
	if beginErr != nil {
		return beginErr, nil
	}
	if err := act.finish(act.flushed(restore())); err != nil {
		return err, nil
	}
	// The saved rules can differ from the current configuration.
	var added map[string]uint64
	if baseline != "" {
		use := moduleUse{
			rules: true, limit: strings.Contains(baseline, "limit rate "),
			log: strings.Contains(baseline, "log prefix "), count: strings.Contains(baseline, "ct count "),
			reject: strings.Contains(baseline, "reject with "), counter: strings.Contains(baseline, "counter packets "),
		}
		added = use.added(before)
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
	default:
		saveModuleEvidence(e.statePath, added)
	}
	return nil, errors.Join(err, e.resyncBlockGateLocked(), e.resyncMutableSetsLocked())
}

// A rollback replaces the table without Apply. The candidate configuration
// is still installed here, so read the sets used by live mutations directly.
func (e *Engine) resyncMutableSetsLocked() error {
	e.setCountry = nil
	e.countryFiles, e.countryLoaded = nil, [sha256.Size]byte{}
	e.clearIPv6SetsLocked()
	byName, err := e.mutableSetsLocked()
	if err != nil {
		return err
	}
	e.setCountry = byName["country_blocked"]
	e.setCountry6 = byName["country_blocked6"]
	e.setBlocked6 = byName["blocked_ips6"]
	e.setBlockedNet6 = byName["blocked_nets6"]
	e.setAllowed6 = byName["allowed_ips6"]
	e.setDOSExempt6 = byName["dos_exempt_nets6"]
	return nil
}

func (e *Engine) mutableSetsLocked() (map[string]*nftables.Set, error) {
	conn, err := newLifecycleConn(e)
	if err != nil {
		return nil, err
	}
	sets, err := conn.GetSets(&nftables.Table{Name: "csm", Family: nftables.TableFamilyINet})
	if err != nil {
		return nil, fmt.Errorf("listing firewall sets: %w", err)
	}
	byName := make(map[string]*nftables.Set, len(sets))
	for _, set := range sets {
		byName[set.Name] = set
	}
	return byName, nil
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
