//go:build linux && bpf

package daemon

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"

	bpfprog "github.com/pidginhost/csm/internal/daemon/unexplained_root_bpfprog"
)

// unexplainedRootSpecs returns the native spec plus the spec of each shipped
// architecture object: CI never regenerates them, so they are what runs.
func unexplainedRootSpecs(t *testing.T) map[string]*ebpf.CollectionSpec {
	t.Helper()
	native, err := bpfprog.LoadUnexplainedRoot()
	if err != nil {
		t.Fatal(err)
	}
	specs := map[string]*ebpf.CollectionSpec{"native": native}
	objects, err := filepath.Glob(filepath.Join("unexplained_root_bpfprog", "*_bpfel.o"))
	if err != nil || len(objects) != 2 {
		t.Fatalf("architecture objects=%v err=%v", objects, err)
	}
	for _, path := range objects {
		spec, err := ebpf.LoadCollectionSpec(path)
		if err != nil {
			t.Fatal(err)
		}
		specs[filepath.Base(path)] = spec
	}
	return specs
}

func TestUnexplainedRootProgramsAttachWhereTheDesignSays(t *testing.T) {
	want := map[string]struct {
		typ    ebpf.ProgramType
		attach ebpf.AttachType
		to     string
	}{
		"csm_root_fork":   {ebpf.RawTracepoint, ebpf.AttachNone, "sched_process_fork"},
		"csm_root_exit":   {ebpf.RawTracepoint, ebpf.AttachNone, "sched_process_exit"},
		"csm_root_free":   {ebpf.RawTracepoint, ebpf.AttachNone, "sched_process_free"},
		"csm_root_exec":   {ebpf.Kprobe, ebpf.AttachNone, "security_bprm_committing_creds"},
		"csm_root_setuid": {ebpf.Kprobe, ebpf.AttachNone, "security_task_fix_setuid"},
		"csm_root_abort":  {ebpf.Kprobe, ebpf.AttachNone, "abort_creds"},
		"csm_root_commit": {ebpf.Kprobe, ebpf.AttachNone, "commit_creds"},
		"csm_root_helper": {ebpf.Kprobe, ebpf.AttachNone, "security_bprm_check"},
		"csm_root_seed":   {ebpf.Tracing, ebpf.AttachTraceIter, "task"},
	}
	for name, spec := range unexplainedRootSpecs(t) {
		t.Run(name, func(t *testing.T) {
			if len(spec.Programs) != len(want) {
				t.Errorf("programs = %d, want %d", len(spec.Programs), len(want))
			}
			for prog, w := range want {
				p := spec.Programs[prog]
				if p == nil {
					t.Errorf("%s missing", prog)
					continue
				}
				if p.Type != w.typ || p.AttachType != w.attach || p.AttachTo != w.to {
					t.Errorf("%s = %v/%v/%q, want %v/%v/%q", prog, p.Type, p.AttachType, p.AttachTo, w.typ, w.attach, w.to)
				}
				// Kernels before 5.2 refuse a program longer than 4096
				// instructions; a wide load takes two slots.
				if n := p.Instructions.Size() / asm.InstructionSize; n >= 4096 {
					t.Errorf("%s has %d instructions, want under 4096", prog, n)
				}
			}
		})
	}
}

func TestUnexplainedRootMapsAndConstant(t *testing.T) {
	for name, spec := range unexplainedRootSpecs(t) {
		t.Run(name, func(t *testing.T) {
			for _, table := range []string{"root_ok", "root_miss"} {
				m := spec.Maps[table]
				if m == nil || m.Type != ebpf.Hash || m.KeySize != 8 || m.ValueSize != 16 || m.Flags&unix.BPF_F_NO_PREALLOC != 0 || m.Flags&unix.BPF_F_WRONLY == 0 {
					t.Errorf("%s = %+v, want a preallocated task hash with a write-only loader descriptor", table, m)
				}
			}
			ctl := spec.Maps["root_ctl"]
			if ctl == nil || ctl.Type != ebpf.Array || ctl.KeySize != 4 || ctl.ValueSize != 8 || ctl.MaxEntries != 7 {
				t.Errorf("root_ctl = %+v, want an array of 7 u64", ctl)
			}
			if ev := spec.Maps["events"]; ev == nil || ev.Type != ebpf.RingBuf {
				t.Errorf("events = %+v, want a ring buffer", ev)
			}
			comm := spec.Variables["csm_test_comm"]
			if comm == nil || comm.Size() != 16 || !comm.Constant() {
				t.Fatalf("csm_test_comm = %+v, want a 16-byte load-time constant", comm)
			}
			var got [16]byte
			if err := comm.Get(&got); err != nil || !bytes.Equal(got[:], make([]byte, 16)) {
				t.Fatalf("shipped csm_test_comm = %q, err=%v, want all zero", got, err)
			}
		})
	}
}

func TestUnexplainedRootAttachOrder(t *testing.T) {
	if len(unexplainedRootHooks) < 2 ||
		unexplainedRootHooks[0].prog != bpfprog.UnexplainedRootProgCsmRootFree ||
		unexplainedRootHooks[1].prog != bpfprog.UnexplainedRootProgCsmRootCommit {
		t.Error("free and credential revocation must attach before any other hook can record a privilege grant")
	}
	fork := false
	for _, hook := range unexplainedRootHooks {
		if hook.prog == bpfprog.UnexplainedRootProgCsmRootFork {
			fork = true
		} else if fork {
			t.Errorf("%s attaches after fork can create a tracking entry", hook.target)
		}
	}
	if !fork {
		t.Fatal("missing fork hook")
	}
}
