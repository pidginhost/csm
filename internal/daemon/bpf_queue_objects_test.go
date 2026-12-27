//go:build linux && bpf

package daemon

import (
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/pidginhost/csm/internal/config"
	connection "github.com/pidginhost/csm/internal/daemon/connection_bpfprog"
	execution "github.com/pidginhost/csm/internal/daemon/exec_bpfprog"
	placement "github.com/pidginhost/csm/internal/daemon/placement_bpfprog"
	sensitive "github.com/pidginhost/csm/internal/daemon/sensitive_file_bpfprog"
	unexplainedroot "github.com/pidginhost/csm/internal/daemon/unexplained_root_bpfprog"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgzerocopy"
)

func TestBPFProgramsCarryKernelLossCounters(t *testing.T) {
	for _, tc := range []struct {
		name string
		dir  string
		load func() (*ebpf.CollectionSpec, error)
	}{
		{"af_alg", "../kmitigation/catalog/afalgblock", afalgblock.LoadAFAlgBlock},
		{"af_alg_zerocopy", "../kmitigation/catalog/afalgzerocopy", afalgzerocopy.LoadAFAlgZerocopy},
		{"connection", "connection_bpfprog", connection.LoadConnection},
		{"execution", "exec_bpfprog", execution.LoadExec},
		{"placement", "placement_bpfprog", placement.LoadPlacement},
		{"sensitive_files", "sensitive_file_bpfprog", sensitive.LoadSensitiveFile},
		{"unexplained_root", "unexplained_root_bpfprog", unexplainedroot.LoadUnexplainedRoot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native, err := tc.load()
			if err != nil {
				t.Fatal(err)
			}
			specs := []*ebpf.CollectionSpec{native}
			objects, err := filepath.Glob(filepath.Join(tc.dir, "*_bpfel.o"))
			if err != nil || len(objects) != 2 {
				t.Fatalf("architecture objects=%v err=%v", objects, err)
			}
			for _, path := range objects {
				spec, err := ebpf.LoadCollectionSpec(path)
				if err != nil {
					t.Fatal(err)
				}
				specs = append(specs, spec)
			}
			for _, spec := range specs {
				counters := spec.Maps["queue_stats"]
				if counters == nil {
					t.Fatal("shipped BPF object cannot report kernel reservation loss")
				}
				if counters.Type != ebpf.Array || counters.KeySize != 4 || counters.ValueSize != 16 || counters.MaxEntries != 1 {
					t.Fatalf("kernel counters do not match the userspace wire contract: %+v", counters)
				}
				producers := 0
				for name, program := range spec.Programs {
					ring, referenced := false, false
					for _, insn := range program.Instructions {
						if m := spec.Maps[insn.Reference()]; m != nil && m.Type == ebpf.RingBuf {
							ring = true
						}
						referenced = referenced || insn.Reference() == "queue_stats"
					}
					// A program that never reserves ring space has no loss to count.
					if !ring {
						continue
					}
					producers++
					if !referenced {
						t.Errorf("%s has no kernel loss accounting instructions", name)
					}
				}
				if producers == 0 {
					t.Error("no program writes the ring buffer")
				}
			}
		})
	}
}

// The config promises this many enforced ports; both shipped objects must hold
// them.
func TestProtectedPortsMapHoldsConfiguredLimit(t *testing.T) {
	objects, err := filepath.Glob("connection_bpfprog/*_bpfel.o")
	if err != nil || len(objects) != 2 {
		t.Fatalf("architecture objects=%v err=%v", objects, err)
	}
	for _, path := range objects {
		spec, err := ebpf.LoadCollectionSpec(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := spec.Maps[connection.ConnectionMapProtectedPorts].MaxEntries; got != config.MaxSMTPEnforcePorts {
			t.Errorf("%s holds %d ports, config allows %d", path, got, config.MaxSMTPEnforcePorts)
		}
	}
}
