//go:build linux && nftkernel

package challenge

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func isolatedNetns(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		_ = unix.Close(fd)
		runtime.UnlockOSThread()
		t.Fatalf("kernel port gate tests require CAP_SYS_ADMIN and CAP_NET_ADMIN: %v", err)
	}
	t.Cleanup(func() {
		err := unix.Setns(fd, unix.CLONE_NEWNET)
		_ = unix.Close(fd)
		if err != nil {
			t.Fatalf("restore network namespace: %v", err)
		}
		runtime.UnlockOSThread()
	})
}

// infra_ips may name a range and an address inside it. The gate must install
// all the same: the kernel refuses overlapping intervals.
func TestKernelPortGateInstallsWithNestedInfraEntries(t *testing.T) {
	for name, infra := range map[string][]string{
		"control":       {"203.0.113.0/24", "198.51.100.5"},
		"v4 net first":  {"203.0.113.0/24", "203.0.113.5"},
		"v4 host first": {"203.0.113.5", "203.0.113.0/24"},
		"v6":            {"2001:db8::/32", "2001:db8::5"},
		"everything":    {"0.0.0.0/0", "::/0", "203.0.113.5"},
	} {
		t.Run(name, func(t *testing.T) {
			isolatedNetns(t)
			gate, err := NewPortGate(PortGateConfig{ListenAddr: "::", ListenPort: 8439, InfraCIDRs: infra})
			if err != nil {
				t.Fatalf("gate not installed: %v", err)
			}
			if err := gate.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
