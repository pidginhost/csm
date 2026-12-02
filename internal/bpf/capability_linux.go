//go:build linux && bpf

package bpf

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// probeKernel loads a throwaway program of each BPF type CSM may use and
// reports which ones the kernel accepts. Where the eventual backend needs an
// attachment, the probe attaches too, and for LSM it also proves the hook
// runs. Kernel config and BTF files are not read: they cannot show what the
// running kernel does with a program.
//
// Each sub-probe cleans up what it created. Failures (kernel too old, BPF
// disabled at boot, missing BTF, missing trampoline, no cgroup v2 mount)
// leave the matching cap false. Probe() in capability.go caches this result
// for the process lifetime.
func probeKernel() Capabilities {
	return Capabilities{
		LSMAttach:  probeLSM(),
		CgroupSock: probeCgroupSock(),
		Tracepoint: probeTracepoint(),
		Ringbuf:    probeRingbuf(),
	}
}

// probeLSM reports whether BPF LSM hooks run, not only attach. A kernel
// built with BPF LSM accepts the attach even when bpf is missing from its
// active LSM list, and then never calls the program.
func probeLSM() bool {
	ran, err := lsmSocketCreateRuns()
	return err == nil && ran
}

// lsmSocketCreateRuns attaches an lsm/socket_create program that sets a flag,
// opens one socket, and reports whether the flag was set. A socket opened by
// another process also sets it, which equally proves the hook runs.
func lsmSocketCreateRuns() (bool, error) {
	flag, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	})
	if err != nil {
		return false, fmt.Errorf("create flag map: %w", err)
	}
	defer func() { _ = flag.Close() }()

	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:       "csm_cap_lsm",
		Type:       ebpf.LSM,
		AttachType: ebpf.AttachLSMMac,
		AttachTo:   "socket_create",
		License:    "GPL",
		Instructions: asm.Instructions{
			asm.StoreImm(asm.R10, -4, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, flag.FD()),
			asm.Mov.Reg(asm.R2, asm.R10),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "allow"),
			asm.StoreImm(asm.R0, 0, 1, asm.Word),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("allow"),
			asm.Return(),
		},
	})
	if err != nil {
		return false, fmt.Errorf("load lsm/socket_create: %w", err)
	}
	defer func() { _ = prog.Close() }()

	l, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		return false, fmt.Errorf("attach lsm/socket_create: %w", err)
	}
	// The flag is the proof: a failed socket call only leaves it unset.
	if fd, sockErr := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); sockErr == nil {
		_ = unix.Close(fd)
	}
	if err = l.Close(); err != nil {
		return false, fmt.Errorf("detach lsm/socket_create: %w", err)
	}

	var set uint32
	if err = flag.Lookup(uint32(0), &set); err != nil {
		return false, fmt.Errorf("read flag map: %w", err)
	}
	return set == 1, nil
}

func probeCgroupSock() bool {
	cgroupPath := firstCgroupV2Path()
	if cgroupPath == "" {
		return false
	}

	return probeCgroupSockAttach(cgroupPath, ebpf.AttachCGroupInet4Connect) &&
		probeCgroupSockAttach(cgroupPath, ebpf.AttachCGroupInet6Connect)
}

func probeCgroupSockAttach(cgroupPath string, attach ebpf.AttachType) bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:       "csm_cap_cgsock",
		Type:       ebpf.CGroupSockAddr,
		AttachType: attach,
		License:    "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 1),
			asm.Return(),
		},
	})
	if err != nil {
		return false
	}
	defer func() { _ = prog.Close() }()

	l, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  attach,
		Program: prog,
	})
	if err != nil {
		return false
	}
	return l.Close() == nil
}

func firstCgroupV2Path() string {
	for _, p := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"} {
		if st, err := os.Stat(p); err != nil || !st.IsDir() {
			continue
		}
		if _, err := os.Stat(p + "/cgroup.controllers"); err == nil {
			return p
		}
	}
	return ""
}

func probeTracepoint() bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:    "csm_cap_tp",
		Type:    ebpf.TracePoint,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	})
	if err != nil {
		return false
	}
	defer func() { _ = prog.Close() }()
	l, err := link.Tracepoint("sched", "sched_process_exec", prog, nil)
	if err != nil {
		return false
	}
	return l.Close() == nil
}

func probeRingbuf() bool {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.RingBuf,
		MaxEntries: 4096,
	})
	if err != nil {
		return false
	}
	return m.Close() == nil
}
