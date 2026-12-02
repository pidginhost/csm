package bpf

import (
	"strings"
	"sync"
)

// Capabilities reports which BPF program types the running kernel can
// actually load and attach. Populated once at daemon startup by Probe.
//
// A monitor can require several kernel features. For example, AF_ALG
// blocking needs both LSMAttach and Ringbuf.
type Capabilities struct {
	LSMAttach     bool   // BPF LSM programs attach and run (bpf in the active LSM list, kernel >= 5.7)
	LSMProbeError string // failing operation or inactive hook; empty on success
	CgroupSock    bool   // BPF_PROG_TYPE_CGROUP_SOCK_ADDR can attach to cgroup/connect4 (>= 4.10)
	Tracepoint    bool   // BPF_PROG_TYPE_TRACEPOINT can attach to sched/sched_process_exec (>= 4.7)
	Ringbuf       bool   // BPF_MAP_TYPE_RINGBUF available (>= 5.8)
}

// MissingLSMFeatures describes unmet requirements for LSM-backed monitors.
func (c Capabilities) MissingLSMFeatures(needHook, needRingbuf bool) string {
	var missing []string
	if needHook && !c.LSMAttach {
		reason := "BPF LSM unavailable"
		if c.LSMProbeError != "" {
			reason = "BPF LSM probe: " + c.LSMProbeError
		}
		missing = append(missing, reason)
	}
	if needRingbuf && !c.Ringbuf {
		missing = append(missing, "BPF ring buffer unavailable")
	}
	return strings.Join(missing, ", ")
}

// Any reports whether at least one capability is true. Used by callers that
// only need to know "any BPF surface is usable" before deciding on legacy
// vs auto.
func (c Capabilities) Any() bool {
	return c.LSMAttach || c.CgroupSock || c.Tracepoint || c.Ringbuf
}

var (
	probeOnce   sync.Once
	probeResult Capabilities
)

// Probe returns the cached BPF capability result for this process. The first
// call performs the privileged load/attach probes; later calls return the same
// value without touching the kernel again.
func Probe() Capabilities {
	probeOnce.Do(func() {
		probeResult = probeKernel()
	})
	return probeResult
}
