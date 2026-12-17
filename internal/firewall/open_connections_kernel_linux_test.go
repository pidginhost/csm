//go:build linux && nftkernel

package firewall

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// readTUNTCP returns the next TCP segment this host sends out of fd from
// port sport, or nil if none appears in time.
func readTUNTCP(t *testing.T, fd int, sport uint16, wait time.Duration) []byte {
	t.Helper()
	buf := make([]byte, 2048)
	for deadline := time.Now().Add(wait); ; {
		left := time.Until(deadline)
		if left <= 0 {
			return nil
		}
		ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(left.Milliseconds())+1)
		if errors.Is(err, unix.EINTR) || ready == 0 {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			t.Fatal(err)
		}
		proto, segment := buf[9], buf[20:n]
		if buf[0]>>4 == 6 {
			proto, segment = buf[6], buf[40:n]
		}
		if proto == unix.IPPROTO_TCP && binary.BigEndian.Uint16(segment) == sport {
			return append([]byte(nil), segment...)
		}
	}
}

func sendClientTCP(t *testing.T, fd int, src, dst string, sport, dport uint16, seq, ack uint32, flags byte) {
	t.Helper()
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment[0:], sport)
	binary.BigEndian.PutUint16(segment[2:], dport)
	binary.BigEndian.PutUint32(segment[4:], seq)
	binary.BigEndian.PutUint32(segment[8:], ack)
	segment[12], segment[13] = 0x50, flags
	binary.BigEndian.PutUint16(segment[14:], 64240)
	writeGatePacket(t, fd, gatePacket(t, src, dst, unix.IPPROTO_TCP, segment, 16))
}

// Nothing tracks connections until the first ruleset loads. A session opened
// before that must survive its next packet coming from this host, as an SSH
// session waiting for a command's output does.
func TestKernelFirstApplyKeepsOpenConnections(t *testing.T) {
	isolatedFirewallNamespace(t)
	kernelLoopbackUp(t)
	client := gateTUN(t, "csmc0", "203.0.113.1/24", "2001:db8:c::1")

	type session struct {
		name string
		conn net.Conn
	}
	var sessions []session
	for _, tc := range []struct{ name, host, client string }{
		{"ipv4", "203.0.113.1", "203.0.113.30"},
		{"ipv6", "2001:db8:c::1", "2001:db8:c::30"},
	} {
		listener, err := net.Listen("tcp", net.JoinHostPort(tc.host, "22"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		sendClientTCP(t, client, tc.client, tc.host, 40100, 22, 1, 0, tcpSYN)
		synAck := readTUNTCP(t, client, 22, 2*time.Second)
		if synAck == nil {
			t.Fatalf("%s: no SYN-ACK", tc.name)
		}
		sendClientTCP(t, client, tc.client, tc.host, 40100, 22, 2, binary.BigEndian.Uint32(synAck[4:])+1, tcpACK)
		if err = listener.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		sessions = append(sessions, session{tc.name, conn})
	}

	gateKernelEngine(t, &FirewallConfig{Enabled: true, IPv6: true, TCPIn: []int{22}, TCPOut: []int{443}})

	for _, s := range sessions {
		if _, err := s.conn.Write([]byte("output")); err != nil {
			t.Fatal(err)
		}
		segment := readTUNTCP(t, client, 22, 2*time.Second)
		if segment == nil || string(segment[int(segment[12]>>4)*4:]) != "output" {
			t.Errorf("%s: the open session's next packet did not leave the host: %x", s.name, segment)
		}
	}

	// A new connection to a port outside tcp_out stays refused.
	for _, target := range []string{"203.0.113.30:4444", "[2001:db8:c::30]:4444"} {
		conn, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err == nil {
			_ = conn.Close()
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("dial %s: %v, want connection refused", target, err)
		}
	}
}
