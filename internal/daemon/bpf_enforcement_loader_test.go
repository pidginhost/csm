package daemon

import (
	"errors"
	"slices"
	"testing"
)

func TestPopulatePolicyMapMatchesPolicy(t *testing.T) {
	pol := BPFEnforcementPolicy{Enforce: 1, DryRun: 0, Ports: []uint16{25, 587}}
	got := policyMapPayload(pol)
	if got.Enforce != 1 {
		t.Errorf("Enforce: want 1, got %d", got.Enforce)
	}
	if got.DryRun != 0 {
		t.Errorf("DryRun: want 0, got %d", got.DryRun)
	}
	if got.ProtectedPorts != 2 {
		t.Errorf("ProtectedPorts count: want 2, got %d", got.ProtectedPorts)
	}
}

func TestPopulatePolicyMapEmptyPolicyDisables(t *testing.T) {
	got := policyMapPayload(BPFEnforcementPolicy{})
	if got.Enforce != 0 || got.DryRun != 0 || got.ProtectedPorts != 0 {
		t.Errorf("zero policy must yield zero payload; got %+v", got)
	}
}

func TestStaleSafeUIDsDropsOnlyHostedUIDs(t *testing.T) {
	installed := []uint32{0, 89, 999, 1000, 1005, 1006}
	next := map[uint32]bool{0: true, 89: true, 1005: true}
	got := staleSafeUIDs(installed, next)
	slices.Sort(got)
	if want := []uint32{1000, 1006}; !slices.Equal(got, want) {
		t.Fatalf("stale UIDs = %v, want %v", got, want)
	}
}

// fakeDenyMaps stands in for the three kernel maps. A step named in fails
// refuses every write.
type fakeDenyMaps struct {
	fails    map[string]bool
	safeUIDs bool
	ports    []uint16
	policy   BPFEnforcementPolicy
}

func (m *fakeDenyMaps) step(name string, write func()) error {
	if m.fails[name] {
		return errors.New(name + " refused")
	}
	write()
	return nil
}

func (m *fakeDenyMaps) enforcement(t *testing.T) *bpfEnforcement {
	return &bpfEnforcement{
		installSafeUIDs: func() error { return m.step("uids", func() { m.safeUIDs = true }) },
		installPorts:    func(p []uint16) error { return m.step("ports", func() { m.ports = p }) },
		installPolicy: func(p BPFEnforcementPolicy) error {
			return m.step("policy", func() {
				if p.Enforce == 1 && (!m.safeUIDs || !slices.Equal(m.ports, p.Ports)) {
					t.Errorf("policy %+v went in with exemptions=%v ports=%v", p, m.safeUIDs, m.ports)
				}
				m.policy = p
			})
		},
	}
}

func TestEnforcementTurnsOnOnlyWhenComplete(t *testing.T) {
	want := BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25, 465}}
	for _, failing := range []string{"", "uids", "ports", "policy"} {
		t.Run("failing "+failing, func(t *testing.T) {
			m := &fakeDenyMaps{fails: map[string]bool{failing: true}}
			e := m.enforcement(t)
			err := e.apply(want)
			on := failing == ""
			if (err == nil) != on {
				t.Errorf("apply error = %v", err)
			}
			if got := m.policy.Enforce == 1; got != on || e.enforcing != on || e.active != on {
				t.Errorf("kernel enforces=%v enforcing=%v active=%v, want all %v", got, e.enforcing, e.active, on)
			}
		})
	}
}

// A failed change must not leave the old policy denying with half of the new
// setup, nor keep denying after the operator asked for dry run or off.
func TestEnforcementChangeFailureStopsDenial(t *testing.T) {
	live := BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25}}
	for _, tc := range []struct {
		name          string
		next          BPFEnforcementPolicy
		failing       string
		wantEnforcing bool // the kernel kept a policy, so refreshes must go on
	}{
		{"new port", BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25, 465}}, "ports", false},
		{"dry run without exemptions", BPFEnforcementPolicy{Enforce: 1, DryRun: 1, Ports: []uint16{25}}, "uids", false},
		{"dry run refused", BPFEnforcementPolicy{Enforce: 1, DryRun: 1, Ports: []uint16{25}}, "policy", true},
		{"off refused", BPFEnforcementPolicy{}, "policy", true},
		{"off with ports left", BPFEnforcementPolicy{}, "ports", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &fakeDenyMaps{}
			e := m.enforcement(t)
			if err := e.apply(live); err != nil {
				t.Fatal(err)
			}
			m.fails = map[string]bool{tc.failing: true}
			if err := e.apply(tc.next); err == nil {
				t.Error("failure was not reported")
			}
			if m.policy.Enforce == 1 && len(m.ports) > 0 {
				t.Errorf("kernel still denies: policy %+v ports %v", m.policy, m.ports)
			}
			if e.active {
				t.Error("incomplete enforcement reported active")
			}
			if e.enforcing != tc.wantEnforcing || e.enforcing != (m.policy.Enforce == 1) {
				t.Errorf("enforcing = %v, kernel policy %+v, want %v", e.enforcing, m.policy, tc.wantEnforcing)
			}
			m.fails = nil
			if err := e.apply(live); err != nil || !e.active || m.policy.Enforce != 1 {
				t.Errorf("next reload did not recover: err=%v active=%v policy=%+v", err, e.active, m.policy)
			}
		})
	}
}

// When nothing can be written the kernel still denies, and status says so.
func TestEnforcementStaysActiveWhenKernelRefusesEveryChange(t *testing.T) {
	m := &fakeDenyMaps{}
	e := m.enforcement(t)
	if err := e.apply(BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25}}); err != nil {
		t.Fatal(err)
	}
	m.fails = map[string]bool{"policy": true, "ports": true}
	if err := e.apply(BPFEnforcementPolicy{}); err == nil {
		t.Error("failure was not reported")
	}
	if !e.active || !e.enforcing {
		t.Errorf("active=%v enforcing=%v while the kernel still denies", e.active, e.enforcing)
	}
}
