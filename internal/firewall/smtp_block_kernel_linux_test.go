//go:build linux && nftkernel

package firewall

import (
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// dialsOut reports whether a connection opened by uid to dst:port leaves the
// host through the TUN device.
func dialsOut(t *testing.T, tun int, uid int, dst string, port int) bool {
	t.Helper()
	ip := net.ParseIP(dst)
	family, addr := unix.AF_INET6, unix.Sockaddr(&unix.SockaddrInet6{Port: port, Addr: [16]byte(ip.To16())})
	if ip4 := ip.To4(); ip4 != nil {
		family, addr = unix.AF_INET, &unix.SockaddrInet4{Port: port, Addr: [4]byte(ip4)}
	}
	// The caller is locked to its thread; the filesystem uid is per thread
	// and is the one the socket's file carries.
	if _, _, errno := unix.RawSyscall(unix.SYS_SETFSUID, uintptr(uid), 0, 0); int(errno) != 0 {
		t.Fatal(errno)
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	_ = unix.Connect(fd, addr) // EINPROGRESS, or EPERM for a dropped SYN
	local, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	var sport int
	switch sa := local.(type) {
	case *unix.SockaddrInet4:
		sport = sa.Port
	case *unix.SockaddrInet6:
		sport = sa.Port
	}
	return readTUNTCP(t, tun, uint16(sport), ip, 300*time.Millisecond) != nil
}

func TestKernelSMTPBlockWithoutAPortList(t *testing.T) {
	isolatedFirewallNamespace(t)
	kernelLoopbackUp(t)
	withSMTPUsers(t, map[string]string{"mailnull": "47", "relay": "990"})
	tun := gateTUN(t, "csmc0", "203.0.113.1/24", "2001:db8:c::1")
	const v4, v6 = "203.0.113.30", "2001:db8:c::30"

	for _, tc := range []struct {
		name   string
		cfg    FirewallConfig
		v6Open bool
		other  bool // a port no list names
	}{
		{"no port list, IPv6 managed", FirewallConfig{IPv6: true}, false, true},
		{"no port list, IPv6 not managed", FirewallConfig{}, true, true},
		{"port list, IPv6 managed", FirewallConfig{IPv6: true, TCPOut: []int{443}}, false, false},
		{"port list, IPv6 not managed", FirewallConfig{TCPOut: []int{443}}, true, false},
	} {
		cfg := tc.cfg
		cfg.Enabled, cfg.SMTPBlock, cfg.SMTPPorts, cfg.SMTPAllowUsers = true, true, []int{25, 465, 587}, []string{"relay"}
		// An infrastructure address gives an account no way around the block.
		cfg.InfraIPs = []string{v4, v6}
		e := gateKernelEngine(t, &cfg)

		for _, port := range cfg.SMTPPorts {
			for _, uid := range []int{0, 47, 990} {
				if !dialsOut(t, tun, uid, v4, port) || !dialsOut(t, tun, uid, v6, port) {
					t.Errorf("%s: allowed uid %d cannot reach port %d", tc.name, uid, port)
				}
			}
			if dialsOut(t, tun, 1500, v4, port) {
				t.Errorf("%s: an account reached IPv4 port %d", tc.name, port)
			}
			if got := dialsOut(t, tun, 1500, v6, port); got != tc.v6Open {
				t.Errorf("%s: account to IPv6 port %d leaves=%v, want %v", tc.name, port, got, tc.v6Open)
			}
		}
		for _, dst := range []string{v4, v6} {
			if want := tc.other || dst == v6 && tc.v6Open; dialsOut(t, tun, 1500, dst, 2525) != want {
				t.Errorf("%s: account to %s port 2525 leaves=%v, want %v", tc.name, dst, !want, want)
			}
			if !dialsOut(t, tun, 1500, dst, 443) {
				t.Errorf("%s: account cannot reach %s port 443", tc.name, dst)
			}
		}

		listener, err := net.Listen("tcp", "127.0.0.1:25")
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, 1500, 0, 0)
		conn, err := net.DialTimeout("tcp", "127.0.0.1:25", 2*time.Second)
		_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, 0, 0, 0)
		if err != nil {
			t.Errorf("%s: an account cannot reach the local mail server: %v", tc.name, err)
		} else {
			_ = conn.Close()
		}
		_ = listener.Close()

		got := e.SMTPRestriction()
		if got == nil || !slices.Equal(got.Ports, cfg.SMTPPorts) || !slices.Equal(got.UIDs, []uint32{0, 47, 990}) || got.IPv6 == tc.v6Open {
			t.Errorf("%s: applied restriction = %+v", tc.name, got)
		}
	}
}
