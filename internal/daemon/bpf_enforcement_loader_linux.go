//go:build linux && bpf

package daemon

import (
	"errors"
	"slices"

	"github.com/cilium/ebpf"
)

// installBPFEnforcementPolicy writes the policy map, which switches denial on,
// to dry run, or off.
func installBPFEnforcementPolicy(m *ebpf.Map, pol BPFEnforcementPolicy) error {
	return m.Update(uint32(0), policyMapPayload(pol), ebpf.UpdateAny)
}

// installProtectedPorts syncs the protected_ports BPF map to ports.
func installProtectedPorts(m *ebpf.Map, ports []uint16) error {
	var installed []uint16
	var port uint16
	var present uint8
	it := m.Iterate()
	for it.Next(&port, &present) {
		installed = append(installed, port)
	}
	if err := it.Err(); err != nil {
		return err
	}
	// Delete first so a full map still has room for the new ports.
	for _, port := range installed {
		if slices.Contains(ports, port) {
			continue
		}
		if err := m.Delete(port); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	for _, port := range ports {
		if err := m.Update(port, uint8(1), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	return nil
}

// installSafeUIDs syncs the safe_uids BPF map to uids. Called at startup, on
// a reload and periodically.
func installSafeUIDs(m *ebpf.Map, uids map[uint32]bool) error {
	var installed []uint32
	var uid uint32
	var present uint8
	it := m.Iterate()
	for it.Next(&uid, &present) {
		installed = append(installed, uid)
	}
	if err := it.Err(); err != nil {
		return err
	}
	// Delete first so a full map still has room for the new UIDs.
	for _, uid := range staleSafeUIDs(installed, uids) {
		if err := m.Delete(uid); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	for uid := range uids {
		if err := m.Update(uid, uint8(1), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	return nil
}

// installInfraDests syncs the infra_dests BPF map to dests.
func installInfraDests(m *ebpf.Map, dests map[infraDest]bool) error {
	var installed []infraDest
	var dest infraDest
	var present uint8
	it := m.Iterate()
	for it.Next(&dest, &present) {
		installed = append(installed, dest)
	}
	if err := it.Err(); err != nil {
		return err
	}
	// Add first: a relay stays allowed while a new range replaces its old one.
	for dest := range dests {
		if err := m.Update(dest, uint8(1), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	for _, dest := range installed {
		if dests[dest] {
			continue
		}
		if err := m.Delete(dest); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}
