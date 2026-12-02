//go:build linux && bpf

package bpf

import (
	"errors"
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
	caps := Capabilities{
		CgroupSock: probeCgroupSock(),
		Tracepoint: probeTracepoint(),
		Ringbuf:    probeRingbuf(),
	}
	err := probeLSM(socketCreateProbeInstructions)
	caps.LSMAttach = err == nil
	if err != nil {
		caps.LSMProbeError = err.Error()
	}
	return caps
}

// probeLSM succeeds only if an attached socket_create hook sets its flag.
// A socket opened by another process is equally good evidence.
func probeLSM(instructions func(int) asm.Instructions) error {
	flag, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	})
	if err != nil {
		return fmt.Errorf("create flag map: %w", err)
	}
	defer func() { _ = flag.Close() }()

	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "csm_cap_lsm",
		Type:         ebpf.LSM,
		AttachType:   ebpf.AttachLSMMac,
		AttachTo:     "socket_create",
		License:      "GPL",
		Instructions: instructions(flag.FD()),
	})
	if err != nil {
		return fmt.Errorf("load lsm/socket_create: %w", err)
	}
	defer func() { _ = prog.Close() }()

	l, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		return fmt.Errorf("attach lsm/socket_create: %w", err)
	}
	fd, socketErr := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if socketErr == nil {
		_ = unix.Close(fd)
	}
	if err = l.Close(); err != nil {
		return fmt.Errorf("detach lsm/socket_create: %w", err)
	}

	var set uint32
	if err = flag.Lookup(uint32(0), &set); err != nil {
		return fmt.Errorf("read flag map: %w", err)
	}
	return lsmProbeResult(set, socketErr)
}

func socketCreateProbeInstructions(flagFD int) asm.Instructions {
	return asm.Instructions{
		asm.LoadMapValue(asm.R2, flagFD, 0),
		asm.StoreImm(asm.R2, 0, 1, asm.Word),
		// socket_create has four arguments. The next slot holds the
		// preceding LSM program's verdict, which the probe must preserve.
		asm.LoadMem(asm.R0, asm.R1, 4*8, asm.DWord),
		asm.Return(),
	}
}

func lsmProbeResult(flag uint32, socketErr error) error {
	if flag == 1 {
		return nil
	}
	if socketErr != nil {
		return fmt.Errorf("open probe socket: %w", socketErr)
	}
	return errors.New("socket_create hook did not run. Check the host's lsm= boot setting for bpf")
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
