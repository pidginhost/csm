package daemon

import (
	"errors"
	"maps"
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

// fakeDenyMaps stands in for the kernel maps. A step named in fails
// refuses every write.
type fakeDenyMaps struct {
	fails    map[string]bool
	safeUIDs bool
	infra    map[infraDest]bool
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
		changeInfra: func(dest infraDest, present bool) error {
			return m.step("infra", func() {
				if !present {
					delete(m.infra, dest)
					return
				}
				if m.infra == nil {
					m.infra = make(map[infraDest]bool)
				}
				m.infra[dest] = true
			})
		},
		installPorts: func(p []uint16) error { return m.step("ports", func() { m.ports = p }) },
		installPolicy: func(p BPFEnforcementPolicy) error {
			return m.step("policy", func() {
				if p.Enforce == 1 && (!m.safeUIDs || !maps.Equal(m.infra, p.Infra) || !slices.Equal(m.ports, p.Ports)) {
					t.Errorf("policy %+v went in with exemptions=%v infra=%v ports=%v", p, m.safeUIDs, m.infra, m.ports)
				}
				m.policy = p
			})
		},
	}
}

func TestEnforcementTurnsOnOnlyWhenComplete(t *testing.T) {
	want := BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25, 465}, Infra: map[infraDest]bool{{PrefixLen: 64, Family: 2, Addr: [16]byte{192, 0, 2, 7}}: true}}
	for _, failing := range []string{"", "uids", "infra", "ports", "policy"} {
		t.Run("failing "+failing, func(t *testing.T) {
			m := &fakeDenyMaps{fails: map[string]bool{failing: true}}
			e := m.enforcement(t)
			err := e.apply(want)
			on := failing == ""
			if (err == nil) != on {
				t.Errorf("apply error = %v", err)
			}
			if got := m.policy.Enforce == 1; got != on || e.enforcing() != on || e.active != on {
				t.Errorf("kernel enforces=%v enforcing=%v active=%v, want all %v", got, e.enforcing(), e.active, on)
			}
		})
	}
}

func TestEnforcementReloadKeepsInstalledRelays(t *testing.T) {
	m := &fakeDenyMaps{}
	e := m.enforcement(t)
	live := BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25}, Infra: infraDests([]string{"192.0.2.7"})}
	if err := e.apply(live); err != nil {
		t.Fatal(err)
	}
	// A full trie may reject writes. Adoption and unrelated reloads
	// should not need a single destination write.
	m.fails = map[string]bool{"infra": true}
	live.Infra = infraDests([]string{"::ffff:192.0.2.7"})
	if err := e.apply(live); err != nil || !e.active || !maps.Equal(m.infra, live.Infra) {
		t.Fatalf("unchanged relay list disabled enforcement: active=%v err=%v", e.active, err)
	}
}

func TestEnforcementReplacesFullRelayMapAndRetries(t *testing.T) {
	m := &fakeDenyMaps{}
	e := m.enforcement(t)
	live := BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25}, Infra: infraDests([]string{"192.0.2.7", "2001:db8::7"})}
	if err := e.apply(live); err != nil {
		t.Fatal(err)
	}
	change := e.changeInfra
	refused := errors.New("write refused")
	fail := true
	e.changeInfra = func(dest infraDest, present bool) error {
		if m.policy.Enforce == 1 {
			t.Fatal("a relay can be counted or denied while its prefix is being replaced")
		}
		if present {
			if len(m.infra) >= 2 {
				t.Fatal("no room for replacement relay")
			}
			if fail {
				return refused
			}
		}
		return change(dest, present)
	}
	live.Infra = infraDests([]string{"192.0.2.0/24", "2001:db8::7"})
	if err := e.apply(live); !errors.Is(err, refused) || e.active || m.policy.Enforce != 0 {
		t.Fatalf("failed replacement: err=%v active=%v policy=%+v", err, e.active, m.policy)
	}
	if !maps.Equal(m.infra, infraDests([]string{"2001:db8::7"})) {
		t.Fatalf("after partial update, relays = %v", m.infra)
	}
	fail = false
	if err := e.apply(live); err != nil || !e.active || !maps.Equal(m.infra, live.Infra) {
		t.Fatalf("retry: err=%v active=%v relays=%v", err, e.active, m.infra)
	}
	dry := live
	dry.DryRun = 1
	if err := e.apply(dry); err != nil {
		t.Fatal(err)
	}
	dry.Infra = infraDests([]string{"192.0.2.7", "2001:db8::7"})
	if err := e.apply(dry); err != nil || !e.active || !maps.Equal(m.infra, dry.Infra) {
		t.Fatalf("dry run: err=%v active=%v relays=%v", err, e.active, m.infra)
	}
}

func TestEnforcementReloadDoesNotDenyDuringDryRunChange(t *testing.T) {
	m := &fakeDenyMaps{}
	e := m.enforcement(t)
	live := BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25}, Infra: infraDests([]string{"192.0.2.7"})}
	if err := e.apply(live); err != nil {
		t.Fatal(err)
	}
	installPorts := e.installPorts
	e.installPorts = func(ports []uint16) error {
		if m.policy.Enforce == 1 && m.policy.DryRun == 0 && (slices.Contains(ports, 587) || !maps.Equal(m.infra, live.Infra)) {
			t.Error("old live policy can deny a newly protected port or removed relay")
		}
		return installPorts(ports)
	}
	for _, infra := range []map[infraDest]bool{live.Infra, nil} {
		next := BPFEnforcementPolicy{Enforce: 1, DryRun: 1, Ports: []uint16{25, 587}, Infra: infra}
		if err := e.apply(next); err != nil || !e.active || m.policy.DryRun != 1 {
			t.Fatalf("dry run: policy=%+v active=%v err=%v", m.policy, e.active, err)
		}
		if err := e.apply(live); err != nil {
			t.Fatal(err)
		}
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
		{"new infra list", BPFEnforcementPolicy{Enforce: 1, Ports: []uint16{25}, Infra: map[infraDest]bool{{PrefixLen: 32, Family: 2}: true}}, "infra", false},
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
			if e.enforcing() != tc.wantEnforcing || e.enforcing() != (m.policy.Enforce == 1) {
				t.Errorf("enforcing = %v, kernel policy %+v, want %v", e.enforcing(), m.policy, tc.wantEnforcing)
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
	if !e.active || !e.enforcing() {
		t.Errorf("active=%v enforcing=%v while the kernel still denies", e.active, e.enforcing())
	}
}
