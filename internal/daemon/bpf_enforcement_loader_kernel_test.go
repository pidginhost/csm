//go:build linux && bpf && kernelintegration

package daemon

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestKernelInstallSafeUIDsRemovesStaleHostedUIDs(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 1, MaxEntries: 16})
	if err != nil {
		t.Fatalf("create safe_uids map: %v", err)
	}
	defer func() { _ = m.Close() }()
	if err := installSafeUIDs(m, map[uint32]bool{0: true, 89: true, 1005: true, 1006: true}); err != nil {
		t.Fatal(err)
	}
	// 89 left /etc/passwd and 1006 was deleted or reassigned.
	if err := installSafeUIDs(m, map[uint32]bool{0: true, 1005: true}); err != nil {
		t.Fatal(err)
	}
	got := map[uint32]bool{}
	var uid uint32
	var v uint8
	it := m.Iterate()
	for it.Next(&uid, &v) {
		got[uid] = true
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	if want := map[uint32]bool{0: true, 89: true, 1005: true}; !maps.Equal(got, want) {
		t.Fatalf("safe_uids = %v, want %v", got, want)
	}
}

// kernelEnforcement reads the policy and ports the shipped program consults.
func kernelEnforcement(t *testing.T, c *connectionBPF) (PolicyMapPayload, []uint16) {
	t.Helper()
	var pol PolicyMapPayload
	if err := c.objs.Policy.Lookup(uint32(0), &pol); err != nil {
		t.Fatal(err)
	}
	var ports []uint16
	var port uint16
	var present uint8
	it := c.objs.ProtectedPorts.Iterate()
	for it.Next(&port, &present) {
		ports = append(ports, port)
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(ports)
	return pol, ports
}

func TestKernelReloadAppliesEnforcementPolicy(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	live := false
	publish := func(enabled, dryRun bool, ports ...int) *config.Config {
		cfg := &config.Config{}
		cfg.BPFEnforcement.Enabled = enabled
		cfg.BPFEnforcement.DirectSMTPEgress = true
		cfg.BPFEnforcement.DryRun = &live
		cfg.AutoResponse.DryRun = &dryRun
		cfg.Detection.DirectSMTPEgress.Enabled = true
		cfg.Detection.DirectSMTPEgress.DryRun = &live
		cfg.Detection.DirectSMTPEgress.Ports = ports
		config.SetActive(cfg)
		return cfg
	}

	backend, err := startConnectionBPF(context.Background(), make(chan alert.Finding, 1), publish(false, false, 25))
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{}
	d.adoptBPFEnforcer(backend)

	for _, tc := range []struct {
		name            string
		enabled, dryRun bool
		ports           []int
		wantPolicy      PolicyMapPayload
		wantPorts       []uint16
	}{
		{"enable", true, false, []int{25, 465}, PolicyMapPayload{Enforce: 1, ProtectedPorts: 2}, []uint16{25, 465}},
		{"change ports", true, false, []int{25, 587}, PolicyMapPayload{Enforce: 1, ProtectedPorts: 2}, []uint16{25, 587}},
		{"dry run", true, true, []int{25}, PolicyMapPayload{Enforce: 1, DryRun: 1, ProtectedPorts: 1}, []uint16{25}},
		{"disable", false, false, []int{25}, PolicyMapPayload{}, nil},
		{"enable again", true, false, []int{25}, PolicyMapPayload{Enforce: 1, ProtectedPorts: 1}, []uint16{25}},
	} {
		publish(tc.enabled, tc.dryRun, tc.ports...)
		d.reconcileHotReloadables()
		pol, ports := kernelEnforcement(t, backend)
		if pol != tc.wantPolicy || !slices.Equal(ports, tc.wantPorts) {
			t.Errorf("%s: kernel policy = %+v ports %v, want %+v ports %v", tc.name, pol, ports, tc.wantPolicy, tc.wantPorts)
		}
		if got := d.BPFEnforcementActive(); got != tc.enabled {
			t.Errorf("%s: enforcement active = %v, want %v", tc.name, got, tc.enabled)
		}
		if refreshing := backend.uidRefresher != nil; refreshing != tc.enabled {
			t.Errorf("%s: safe-UID refresher running = %v, want %v", tc.name, refreshing, tc.enabled)
		}
		var present uint8
		if err := backend.objs.SafeUids.Lookup(uint32(0), &present); tc.enabled && err != nil {
			t.Errorf("%s: root is not exempt: %v", tc.name, err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	backend.Run(ctx)
	// A reload that lands during shutdown must not touch the closed maps.
	d.reconcileHotReloadables()
	if d.BPFEnforcementActive() {
		t.Error("stopped tracker still reports enforcement active")
	}
}
