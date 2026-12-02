//go:build linux && bpf

package bpf

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestProbeOnLinuxBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("BPF probe needs CAP_BPF / root; skipping in unprivileged env")
	}
	caps := Probe()
	t.Logf("kernel caps: %+v", caps)

	// The cached answer must be what the kernel says now, on any kernel:
	// a stale or zeroed cache would send every coordinator to the wrong
	// backend.
	if fresh := probeKernel(); caps != fresh {
		t.Fatalf("Probe() = %+v, fresh kernel probe = %+v", caps, fresh)
	}
}

func TestProbeIsIdempotent(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs CAP_BPF")
	}
	a := Probe()
	b := Probe()
	if a != b {
		t.Fatalf("Probe is not idempotent: %+v vs %+v", a, b)
	}
}

func TestLSMProbeResult(t *testing.T) {
	for _, tc := range []struct {
		name         string
		flag         uint32
		socketErr    error
		wantErr      error
		wantListHint bool
	}{
		{name: "observed", flag: 1},
		{name: "observed despite socket error", flag: 1, socketErr: syscall.EPERM},
		{name: "attached but silent", wantListHint: true},
		{name: "socket failed without observation", socketErr: syscall.EPERM, wantErr: syscall.EPERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := lsmProbeResult(tc.flag, tc.socketErr)
			if tc.wantListHint {
				if err == nil || !strings.Contains(err.Error(), "lsm=") {
					t.Fatalf("missing active LSM guidance: %v", err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("probe result = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
