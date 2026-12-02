//go:build linux && bpf && kernelintegration

package bpf

import "testing"

// The kernel runner boots with bpf in its LSM list, so the hook the probe
// attaches must run while the probe holds it. A probe that only proves
// attach would pass on kernels that never run the hook.
func TestKernelLSMProbeSeesItsHookRun(t *testing.T) {
	ran, err := lsmSocketCreateRuns()
	if err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("lsm/socket_create hook attached but never ran; is bpf missing from /sys/kernel/security/lsm?")
	}
	if !probeLSM() {
		t.Fatal("probeLSM reports false although the hook runs")
	}
}
