package daemon

import (
	"errors"
	"fmt"
	"maps"
)

// bpfEnforcement moves the kernel from one deny policy to the next. The
// caller serializes apply.
type bpfEnforcement struct {
	installSafeUIDs func() error
	changeInfra     func(infraDest, bool) error
	installPorts    func([]uint16) error
	installPolicy   func(BPFEnforcementPolicy) error

	policy PolicyMapPayload
	infra  map[infraDest]bool
	active bool // the kernel holds the policy with its ports and exemptions
}

func (e *bpfEnforcement) enforcing() bool { return e.policy.Enforce == 1 }

func (e *bpfEnforcement) turnOff() error {
	if err := e.installPolicy(BPFEnforcementPolicy{}); err != nil {
		return err
	}
	e.policy = PolicyMapPayload{}
	e.active = false
	return nil
}

// The trie starts empty and has a single writer. Track each successful
// change so a retry after a partial update starts from the actual contents.
func (e *bpfEnforcement) installInfra(dests map[infraDest]bool) error {
	if e.infra == nil {
		e.infra = make(map[infraDest]bool)
	}
	// Free space before adding replacements to a full trie.
	for dest := range e.infra {
		if dests[dest] {
			continue
		}
		if err := e.changeInfra(dest, false); err != nil {
			return err
		}
		delete(e.infra, dest)
	}
	for dest := range dests {
		if e.infra[dest] {
			continue
		}
		if err := e.changeInfra(dest, true); err != nil {
			return err
		}
		e.infra[dest] = true
	}
	return nil
}

// apply installs pol, or turns denial off when any part of it cannot be
// installed: denial without its exemptions hits the host's own mail daemons.
func (e *bpfEnforcement) apply(pol BPFEnforcementPolicy) error {
	var failed error
	if pol.Enforce == 1 {
		if failed = e.turnOn(pol); failed == nil {
			e.policy, e.active = policyMapPayload(pol), true
			return nil
		}
	}
	offErr := e.turnOff()
	// Without ports a policy the kernel would not give up denies nothing.
	clearErr := e.installPorts(nil)
	if clearErr == nil {
		e.active = false
	}
	return errors.Join(failed, wrapStep("turn policy off", offErr), wrapStep("clear protected ports", clearErr))
}

// turnOn installs the policy last, so the kernel never denies before the
// exemptions and ports it needs are in place.
func (e *bpfEnforcement) turnOn(pol BPFEnforcementPolicy) error {
	// The kernel sees map changes immediately. Never count or deny a relay
	// mid-replacement, or deny a new port intended only for dry run.
	enteringDryRun := e.policy.DryRun == 0 && pol.DryRun != 0
	if e.enforcing() && (enteringDryRun || !maps.Equal(e.infra, pol.Infra)) {
		if err := e.turnOff(); err != nil {
			return wrapStep("pause policy", err)
		}
	}
	if err := e.installSafeUIDs(); err != nil {
		return wrapStep("safe UIDs", err)
	}
	if err := e.installInfra(pol.Infra); err != nil {
		return wrapStep("infra_ips destinations", err)
	}
	if err := e.installPorts(pol.Ports); err != nil {
		return wrapStep("protected ports", err)
	}
	return wrapStep("policy", e.installPolicy(pol))
}

func wrapStep(step string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", step, err)
}

// PolicyMapPayload is the wire-shape of struct policy_state in the BPF
// program. Mirrors the C layout exactly: three uint32 fields, no
// alignment surprises (all fields are 4 bytes).
type PolicyMapPayload struct {
	Enforce        uint32
	DryRun         uint32
	ProtectedPorts uint32
}

// policyMapPayload converts the userspace policy into the wire shape
// the BPF program reads. Pure function; tests drive it without loading
// any actual BPF program.
func policyMapPayload(pol BPFEnforcementPolicy) PolicyMapPayload {
	return PolicyMapPayload{
		Enforce: pol.Enforce,
		DryRun:  pol.DryRun,
		// #nosec G115 -- bounded by config.MaxSMTPEnforcePorts
		ProtectedPorts: uint32(len(pol.Ports)),
	}
}

// staleSafeUIDs returns the installed hosted UIDs (>= 1000) that next no
// longer exempts, so a deleted account's UID cannot stay exempt for whoever
// gets it next. System UIDs stay: hosted accounts never receive them, and
// keeping them means a bad passwd read cannot deny the host's mail daemons.
func staleSafeUIDs(installed []uint32, next map[uint32]bool) []uint32 {
	var stale []uint32
	for _, uid := range installed {
		if uid >= 1000 && !next[uid] {
			stale = append(stale, uid)
		}
	}
	return stale
}
