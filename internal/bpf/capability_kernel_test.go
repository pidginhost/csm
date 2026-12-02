//go:build linux && bpf && kernelintegration

package bpf

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

// The kernel runner boots with bpf in its LSM list, so the hook the probe
// attaches must run while the probe holds it. A probe that only proves
// attach would pass on kernels that never run the hook.
func TestKernelLSMProbeSeesItsHookRun(t *testing.T) {
	if caps := Probe(); !caps.LSMAttach {
		t.Fatalf("no active LSM hook: %s", caps.LSMProbeError)
	}

	// A pass-through hook leaves the fresh map untouched, just as on a
	// kernel that accepts attachment but never calls the program.
	err := probeLSM(func(int) asm.Instructions {
		return asm.Instructions{asm.LoadMem(asm.R0, asm.R1, 4*8, asm.DWord), asm.Return()}
	})
	if err == nil || !strings.Contains(err.Error(), "hook did not run") {
		t.Fatalf("attached without observing a hook: got %v", err)
	}
}

// Run the probe instructions against a synthetic socket_create context.
// This checks a prior denial without installing a policy on the host.
func TestKernelLSMProbePreservesVerdict(t *testing.T) {
	flag, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = flag.Close() }()

	for _, verdict := range []int32{0, -int32(unix.EACCES)} {
		if err := flag.Put(uint32(0), uint32(0)); err != nil {
			t.Fatal(err)
		}
		// Four arguments followed by the verdict, each in a 64-bit slot.
		ctx := asm.Instructions{
			asm.Mov.Imm(asm.R2, verdict),
			asm.StoreMem(asm.R10, -16, asm.R2, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.R10),
			asm.Add.Imm(asm.R1, -48),
		}
		prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
			Type: ebpf.SocketFilter, License: "GPL",
			Instructions: append(ctx, socketCreateProbeInstructions(flag.FD())...),
		})
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := prog.Test(make([]byte, 64))
		_ = prog.Close()
		if err != nil || int32(got) != verdict {
			t.Fatalf("incoming verdict %d: returned %d, error %v", verdict, int32(got), err)
		}
		var seen uint32
		if err := flag.Lookup(uint32(0), &seen); err != nil || seen != 1 {
			t.Fatalf("incoming verdict %d: flag = %d, error %v", verdict, seen, err)
		}
	}
}
