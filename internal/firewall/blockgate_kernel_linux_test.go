//go:build linux && nftkernel

package firewall

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

type gateOutcome int

const (
	gateDropped gateOutcome = iota
	gateForwarded
	gateDelivered
	gateInputDropped
)

const (
	tcpSYN byte = 0x02
	tcpACK byte = 0x10
)

// gateBed is a client-side and a server-side TUN device in the test's
// namespace, with forwarding on, a foreign DNAT table and counter-only probe
// chains around the gate. A packet written to the client descriptor is a
// packet received on csmc0.
type gateBed struct {
	conn                                 *nftables.Conn
	client, server                       int
	arrived, gated, forwarded, delivered *nftables.Chain
}

type gateCounts struct{ arrived, gated, forwarded, delivered uint64 }

func newGateBed(t *testing.T) *gateBed {
	t.Helper()
	isolatedFirewallNamespace(t)
	kernelLoopbackUp(t)
	b := &gateBed{client: gateTUN(t, "csmc0", "203.0.113.1/24", "2001:db8:c::1")}
	b.server = gateTUN(t, "csms0", "198.51.100.1/24", "2001:db8:5::1")

	// /proc/sys is read-only in the container; a fresh proc mount is not.
	procDir := t.TempDir()
	if err := unix.Mount("proc", procDir, "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(procDir, unix.MNT_DETACH) })
	for _, key := range []string{"sys/net/ipv4/ip_forward", "sys/net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile(filepath.Join(procDir, key), []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	b.conn = conn
	// A foreign owner's DNAT, as a container runtime publishes ports.
	natTable := conn.AddTable(&nftables.Table{Name: "csmnat", Family: nftables.TableFamilyIPv4})
	nat := conn.AddChain(&nftables.Chain{Table: natTable, Name: "prerouting", Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest})
	for _, port := range []uint16{443, 8443, 9000} {
		conn.AddRule(&nftables.Rule{Table: natTable, Chain: nat,
			Exprs: gateDNATExprs([]byte{203, 0, 113, 1}, port, []byte{198, 51, 100, 2}, 8080)})
	}
	probes := conn.AddTable(&nftables.Table{Name: "csmprobe", Family: nftables.TableFamilyINet})
	probe := func(name string, hook *nftables.ChainHook, priority int32) *nftables.Chain {
		chain := conn.AddChain(&nftables.Chain{Table: probes, Name: name, Type: nftables.ChainTypeFilter,
			Hooknum: hook, Priority: nftables.ChainPriorityRef(nftables.ChainPriority(priority))})
		conn.AddRule(&nftables.Rule{Table: probes, Chain: chain, Exprs: []expr.Any{&expr.Counter{}}})
		return chain
	}
	b.arrived = probe("arrived", nftables.ChainHookPrerouting, -350)
	b.gated = probe("gated", nftables.ChainHookPrerouting, -250)
	b.forwarded = probe("forwarded", nftables.ChainHookForward, 10)
	b.delivered = probe("delivered", nftables.ChainHookInput, 10)
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	return b
}

// gateDNATExprs translates IPv4 TCP to dst:dport into to:toPort.
func gateDNATExprs(dst []byte, dport uint16, to []byte, toPort uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: dst},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, dport)},
		&expr.Immediate{Register: 1, Data: to},
		&expr.Immediate{Register: 2, Data: binary.BigEndian.AppendUint16(nil, toPort)},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegProtoMin: 2},
	}
}

// gateTUN creates an up TUN device with one address per family and returns
// its descriptor, open until the test ends.
func gateTUN(t *testing.T, name, cidr4, addr6 string) int {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatal(err)
	}

	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(sock) }()
	if err = unix.IoctlIfreq(sock, unix.SIOCGIFFLAGS, ifr); err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err = unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, ifr); err != nil {
		t.Fatal(err)
	}
	ip, network, err := net.ParseCIDR(cidr4)
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []struct {
		op   uint
		addr net.IP
	}{{unix.SIOCSIFADDR, ip.To4()}, {unix.SIOCSIFNETMASK, net.IP(network.Mask)}} {
		if err = ifr.SetInet4Addr(req.addr); err != nil {
			t.Fatal(err)
		}
		if err = unix.IoctlIfreq(sock, req.op, ifr); err != nil {
			t.Fatal(err)
		}
	}

	if err = unix.IoctlIfreq(sock, unix.SIOCGIFINDEX, ifr); err != nil {
		t.Fatal(err)
	}
	in6 := struct {
		addr      [16]byte
		prefixlen uint32
		ifindex   int32
	}{addr: [16]byte(net.ParseIP(addr6).To16()), prefixlen: 64, ifindex: int32(ifr.Uint32())}
	sock6, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(sock6) }()
	// x/sys has no wrapper for struct in6_ifreq.
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(sock6), unix.SIOCSIFADDR, uintptr(unsafe.Pointer(&in6))); errno != 0 {
		t.Fatal(errno)
	}
	awaitIPv6Address(t, in6.addr)
	return fd
}

// The kernel ends the duplicate check of a new address in a background task,
// even on a device without neighbors. Until then a bind to it fails.
func awaitIPv6Address(t *testing.T, addr [16]byte) {
	t.Helper()
	want := hex.EncodeToString(addr[:])
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		table, err := os.ReadFile("/proc/thread-self/net/if_inet6")
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(table)) {
			// Address, interface index, prefix length, scope, flags, name.
			f := strings.Fields(line)
			if len(f) != 6 || f[0] != want {
				continue
			}
			flags, parseErr := strconv.ParseUint(f[4], 16, 32)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			if flags&unix.IFA_F_TENTATIVE == 0 {
				return
			}
		}
	}
	t.Fatalf("address %s is still not ready", net.IP(addr[:]))
}

func (b *gateBed) sendTCP(t *testing.T, src, dst string, sport, dport uint16, flags byte) {
	t.Helper()
	sendGateTCP(t, b.client, src, dst, sport, dport, flags)
}

func sendGateTCP(t *testing.T, fd int, src, dst string, sport, dport uint16, flags byte) {
	t.Helper()
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment[0:2], sport)
	binary.BigEndian.PutUint16(segment[2:4], dport)
	binary.BigEndian.PutUint32(segment[4:8], 1)
	if flags&tcpACK != 0 {
		binary.BigEndian.PutUint32(segment[8:12], 2)
		if flags&tcpSYN == 0 {
			binary.BigEndian.PutUint32(segment[4:8], 2)
		}
	}
	segment[12], segment[13] = 0x50, flags
	binary.BigEndian.PutUint16(segment[14:16], 64240)
	writeGatePacket(t, fd, gatePacket(t, src, dst, unix.IPPROTO_TCP, segment, 16))
}

func (b *gateBed) sendUDP(t *testing.T, src, dst string, sport, dport uint16) {
	t.Helper()
	datagram := make([]byte, 12)
	binary.BigEndian.PutUint16(datagram[0:2], sport)
	binary.BigEndian.PutUint16(datagram[2:4], dport)
	binary.BigEndian.PutUint16(datagram[4:6], uint16(len(datagram)))
	writeGatePacket(t, b.client, gatePacket(t, src, dst, unix.IPPROTO_UDP, datagram, 6))
}

// sendProto sends a portless protocol with a zero payload and no checksum.
func (b *gateBed) sendProto(t *testing.T, src, dst string, proto byte) {
	t.Helper()
	writeGatePacket(t, b.client, gatePacket(t, src, dst, proto, make([]byte, 20), -1))
}

func writeGatePacket(t *testing.T, fd int, packet []byte) {
	t.Helper()
	if n, err := unix.Write(fd, packet); err != nil || n != len(packet) {
		t.Fatalf("write to TUN: n=%d err=%v", n, err)
	}
}

// gatePacket builds an IPv4 or IPv6 packet around an L4 payload, filling the
// header checksum and, at checksumAt, the L4 checksum.
func gatePacket(t *testing.T, src, dst string, proto byte, l4 []byte, checksumAt int) []byte {
	t.Helper()
	s, d := net.ParseIP(src), net.ParseIP(dst)
	if s == nil || d == nil || (s.To4() == nil) != (d.To4() == nil) {
		t.Fatalf("bad packet addresses %q -> %q", src, dst)
	}
	var header, pseudo []byte
	if s4, d4 := s.To4(), d.To4(); s4 != nil {
		header = make([]byte, 20)
		header[0], header[8], header[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(header[2:4], uint16(20+len(l4)))
		copy(header[12:16], s4)
		copy(header[16:20], d4)
		binary.BigEndian.PutUint16(header[10:12], optionsPacketChecksum(header))
		pseudo = append(append(append(pseudo, s4...), d4...), 0, proto)
		pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(l4)))
	} else {
		header = make([]byte, 40)
		header[0], header[6], header[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(header[4:6], uint16(len(l4)))
		copy(header[8:24], s.To16())
		copy(header[24:40], d.To16())
		pseudo = append(append(pseudo, s.To16()...), d.To16()...)
		pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(l4)))
		pseudo = append(pseudo, 0, 0, 0, proto)
	}
	if checksumAt >= 0 {
		binary.BigEndian.PutUint16(l4[checksumAt:], optionsPacketChecksum(append(pseudo, l4...)))
	}
	return append(header, l4...)
}

func (b *gateBed) counts(t *testing.T) gateCounts {
	t.Helper()
	return gateCounts{
		arrived:   optionsChainPackets(t, b.conn, b.arrived),
		gated:     optionsChainPackets(t, b.conn, b.gated),
		forwarded: optionsChainPackets(t, b.conn, b.forwarded),
		delivered: optionsChainPackets(t, b.conn, b.delivered),
	}
}

// measure returns how far each probe moved while send ran.
func (b *gateBed) measure(t *testing.T, send func()) gateCounts {
	t.Helper()
	before := b.counts(t)
	send()
	deadline := time.Now().Add(time.Second)
	for b.counts(t).arrived == before.arrived {
		if time.Now().After(deadline) {
			t.Fatal("the packet never reached prerouting")
		}
		time.Sleep(time.Millisecond)
	}
	// A drop is a count that never moves, so let the rest of the path finish.
	time.Sleep(20 * time.Millisecond)
	after := b.counts(t)
	return gateCounts{
		arrived:   after.arrived - before.arrived,
		gated:     after.gated - before.gated,
		forwarded: after.forwarded - before.forwarded,
		delivered: after.delivered - before.delivered,
	}
}

func (b *gateBed) expect(t *testing.T, name string, want gateOutcome, send func()) {
	t.Helper()
	got := b.measure(t, send)
	wantCounts := gateCounts{arrived: 1}
	switch want {
	case gateForwarded:
		wantCounts.gated, wantCounts.forwarded = 1, 1
	case gateDelivered:
		wantCounts.gated, wantCounts.delivered = 1, 1
	case gateInputDropped:
		wantCounts.gated = 1
	}
	if got != wantCounts {
		t.Errorf("%s: arrived/gated/forwarded/delivered = %d/%d/%d/%d, want %d/%d/%d/%d", name,
			got.arrived, got.gated, got.forwarded, got.delivered,
			wantCounts.arrived, wantCounts.gated, wantCounts.forwarded, wantCounts.delivered)
	}
}

func gateKernelConfig() *FirewallConfig {
	return &FirewallConfig{Enabled: true, BlockForwarded: true, IPv6: true, TCPIn: []int{22, 443, 8443}}
}

func gateKernelEngine(t *testing.T, cfg *FirewallConfig) *Engine {
	t.Helper()
	e, err := newFileStoreEngine(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	return e
}

func gateKernelBlock(t *testing.T, e *Engine, ips ...string) {
	t.Helper()
	action := strings.NewReplacer(".", "_", ":", "_")
	members := make([]BlockMember, len(ips))
	for i, ip := range ips {
		members[i] = kernelBlockMember("act_"+action.Replace(ip), ip, time.Hour)
	}
	results, err := e.ApplyBlockBatch(members)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(ips) {
		t.Fatalf("received %d block results for %d addresses", len(results), len(ips))
	}
	for i, result := range results {
		if result.Effect != BlockApplied {
			t.Fatalf("block %s: %+v", ips[i], result)
		}
	}
}

func gateKernelChains(t *testing.T, e *Engine) map[string]bool {
	t.Helper()
	chains, err := e.conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, chain := range chains {
		if chain.Table.Name == e.table.Name {
			names[chain.Name] = true
		}
	}
	return names
}

func TestKernelGateDropsBlockedSourcesOnEveryPath(t *testing.T) {
	b := newGateBed(t)
	e := gateKernelEngine(t, gateKernelConfig())
	gateKernelBlock(t, e, "203.0.113.10", "2001:db8:c::10")
	for i, tc := range []struct {
		name     string
		src, dst string
		dport    uint16
		udp      bool
		want     gateOutcome
	}{
		{"routed, blocked", "203.0.113.10", "198.51.100.2", 8080, false, gateDropped},
		{"routed, other", "203.0.113.20", "198.51.100.2", 8080, false, gateForwarded},
		{"translated, blocked", "203.0.113.10", "203.0.113.1", 9000, false, gateDropped},
		{"translated, other", "203.0.113.20", "203.0.113.1", 9000, false, gateForwarded},
		{"host, blocked", "203.0.113.10", "203.0.113.1", 22, false, gateDropped},
		{"host, other", "203.0.113.20", "203.0.113.1", 22, false, gateDelivered},
		{"IPv6 routed, blocked", "2001:db8:c::10", "2001:db8:5::2", 8080, false, gateDropped},
		{"IPv6 routed, other", "2001:db8:c::20", "2001:db8:5::2", 8080, false, gateForwarded},
		{"UDP routed, blocked", "203.0.113.10", "198.51.100.2", 5353, true, gateDropped},
		{"UDP routed, other", "203.0.113.20", "198.51.100.2", 5353, true, gateForwarded},
	} {
		sport := uint16(40000 + i)
		b.expect(t, tc.name, tc.want, func() {
			if tc.udp {
				b.sendUDP(t, tc.src, tc.dst, sport, tc.dport)
				return
			}
			b.sendTCP(t, tc.src, tc.dst, sport, tc.dport, tcpSYN)
		})
	}
	snap, err := e.RulesetSnapshot()
	if err != nil || snap.Applied == "" || snap.Current != snap.Applied {
		t.Errorf("ruleset snapshot after traffic: err=%v, applied empty=%t, current matches=%t", err, snap.Applied == "", snap.Current == snap.Applied)
	}
}

func TestKernelGateCutsLiveFlow(t *testing.T) {
	b := newGateBed(t)
	e := gateKernelEngine(t, gateKernelConfig())
	established := b.conn.AddChain(&nftables.Chain{Table: b.forwarded.Table, Name: "established", Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter})
	b.conn.AddRule(&nftables.Rule{Table: established.Table, Chain: established, Exprs: []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.NativeEndian.AppendUint32(nil, expr.CtStateBitESTABLISHED)},
		&expr.Counter{},
	}})
	if err := b.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	b.expect(t, "SYN before the block", gateForwarded, func() {
		b.sendTCP(t, "203.0.113.30", "198.51.100.2", 40100, 8080, tcpSYN)
	})
	b.expect(t, "SYN-ACK before the block", gateForwarded, func() {
		sendGateTCP(t, b.server, "198.51.100.2", "203.0.113.30", 8080, 40100, tcpSYN|tcpACK)
	})
	b.expect(t, "ACK before the block", gateForwarded, func() {
		b.sendTCP(t, "203.0.113.30", "198.51.100.2", 40100, 8080, tcpACK)
	})
	if got := optionsChainPackets(t, b.conn, established); got != 2 {
		t.Fatalf("conntrack forwarded %d established packets before the block, want SYN-ACK and ACK", got)
	}
	gateKernelBlock(t, e, "203.0.113.30")
	b.expect(t, "ACK after the block", gateDropped, func() {
		b.sendTCP(t, "203.0.113.30", "198.51.100.2", 40100, 8080, tcpACK)
	})
}

var gateCloudflare4, gateCloudflare6 = []string{"203.0.113.80/32"}, []string{"2001:db8:c::80/128"}

// gateExemptEngine blocks every exempt source in both families: the infra
// source through a range, the rest one by one as well, plus the plain
// 203.0.113.10. The engine refuses a range over infra or over a host address,
// so the ranges avoid 203.0.113.1 and 2001:db8:c::1 and infra arrives after
// the ranges, as when an operator lists an already blocked address.
func gateExemptEngine(t *testing.T, blockForwarded bool) (*Engine, *FirewallConfig) {
	t.Helper()
	cfg := gateKernelConfig()
	cfg.BlockForwarded = blockForwarded
	cfg.TCPInAllow = []InAllowRule{{Port: 8443, Sources: []string{"203.0.113.90/32", "2001:db8:c::90/128"}}}
	cfg.ProtocolAllow = vrrpPeers("203.0.113.95", "2001:db8:c::95")
	e := gateKernelEngine(t, cfg)
	for _, cidr := range []string{"203.0.113.64/26", "2001:db8:c:0:1::/80"} {
		if err := e.BlockSubnet(cidr, "via CLI", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	withInfra := *cfg
	withInfra.InfraIPs = []string{"203.0.113.64/28", "2001:db8:c:0:1::/96"}
	e.SetConfig(&withInfra)
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	gateKernelBlock(t, e, "203.0.113.10", "203.0.113.80", "203.0.113.90", "203.0.113.95",
		"2001:db8:c::80", "2001:db8:c::90", "2001:db8:c::95")
	if err := e.UpdateCloudflareSet(gateCloudflare4, gateCloudflare6); err != nil {
		t.Fatal(err)
	}
	return e, &withInfra
}

func TestKernelGateKeepsExemptions(t *testing.T) {
	b := newGateBed(t)
	gateExemptEngine(t, true)
	for i, tc := range []struct {
		name     string
		src, dst string
		dport    uint16
		want     gateOutcome
	}{
		{"infra source in a blocked range", "203.0.113.70", "198.51.100.2", 8080, gateForwarded},
		{"other source in the range", "203.0.113.100", "198.51.100.2", 8080, gateDropped},
		{"Cloudflare source on 443", "203.0.113.80", "203.0.113.1", 443, gateForwarded},
		{"Cloudflare source on 9000", "203.0.113.80", "203.0.113.1", 9000, gateDropped},
		{"tcp_in_allow source on its port", "203.0.113.90", "203.0.113.1", 8443, gateForwarded},
		{"tcp_in_allow source on 443", "203.0.113.90", "203.0.113.1", 443, gateDropped},
		{"protocol_allow peer over TCP", "203.0.113.95", "203.0.113.1", 22, gateDropped},
		// No IPv6 DNAT in the bed, so the IPv6 cases are routed; the gate
		// matches the port either way.
		{"IPv6 infra source in a blocked range", "2001:db8:c:0:1::70", "2001:db8:5::2", 8080, gateForwarded},
		{"IPv6 other source in the range", "2001:db8:c:0:1:1:0:10", "2001:db8:5::2", 8080, gateDropped},
		{"IPv6 Cloudflare source on 443", "2001:db8:c::80", "2001:db8:5::2", 443, gateForwarded},
		{"IPv6 Cloudflare source on 8080", "2001:db8:c::80", "2001:db8:5::2", 8080, gateDropped},
		{"IPv6 tcp_in_allow source on its port", "2001:db8:c::90", "2001:db8:5::2", 8443, gateForwarded},
		{"IPv6 tcp_in_allow source on 8080", "2001:db8:c::90", "2001:db8:5::2", 8080, gateDropped},
		{"IPv6 protocol_allow peer over TCP", "2001:db8:c::95", "2001:db8:5::2", 8080, gateDropped},
	} {
		sport := uint16(40200 + i)
		b.expect(t, tc.name, tc.want, func() { b.sendTCP(t, tc.src, tc.dst, sport, tc.dport, tcpSYN) })
	}
	b.expect(t, "protocol_allow peer on its protocol", gateDelivered, func() {
		b.sendProto(t, "203.0.113.95", "203.0.113.1", 112)
	})
	b.expect(t, "IPv6 protocol_allow peer on its protocol", gateForwarded, func() {
		b.sendProto(t, "2001:db8:c::95", "2001:db8:5::2", 112)
	})
}

// What gets past the input chain must not depend on the key. 198.51.100.1 is
// a host address the foreign DNAT leaves alone; the packets arrive on csmc0.
func TestKernelGateHostVerdictsMatchKeyOff(t *testing.T) {
	b := newGateBed(t)
	e, cfg := gateExemptEngine(t, false)
	type probe struct {
		name string
		send func(sport uint16)
	}
	var probes []probe
	// Infra in a blocked range, the range, Cloudflare, tcp_in_allow, the
	// protocol peer, a plain source, a blocked plain source.
	for _, src := range []string{"203.0.113.70", "203.0.113.100", "203.0.113.80", "203.0.113.90", "203.0.113.95", "203.0.113.20", "203.0.113.10"} {
		for _, port := range []uint16{22, 443, 8443} {
			probes = append(probes, probe{fmt.Sprintf("%s:%d", src, port), func(sport uint16) {
				b.sendTCP(t, src, "198.51.100.1", sport, port, tcpSYN)
			}})
		}
	}
	probes = append(probes, probe{"203.0.113.95 protocol 112", func(uint16) {
		b.sendProto(t, "203.0.113.95", "198.51.100.1", 112)
	}})

	run := func(round int) []gateCounts {
		out := make([]gateCounts, len(probes))
		for i, p := range probes {
			out[i] = b.measure(t, func() { p.send(uint16(41000 + 100*round + i)) })
			if out[i].arrived != 1 {
				t.Fatalf("round %d %s: %d packets arrived, want 1", round, p.name, out[i].arrived)
			}
		}
		return out
	}
	off := run(0)
	if gateKernelChains(t, e)[preblockChain] {
		t.Fatal("gate built with the key off")
	}
	// SetConfig keeps the pointer, so switch the key on a copy.
	keyOn := *cfg
	keyOn.BlockForwarded = true
	e.SetConfig(&keyOn)
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	if err := e.UpdateCloudflareSet(gateCloudflare4, gateCloudflare6); err != nil {
		t.Fatal(err)
	}
	if !gateKernelChains(t, e)[preblockChain] {
		t.Fatal("gate not built with the key on")
	}
	on := run(1)

	delivered := map[string]uint64{}
	for i, p := range probes {
		delivered[p.name] = off[i].delivered
		t.Logf("%-28s delivered off=%d on=%d, gated off=%d on=%d", p.name, off[i].delivered, on[i].delivered, off[i].gated, on[i].gated)
		if off[i].delivered != on[i].delivered {
			t.Errorf("%s: delivered %d with the key off, %d with it on", p.name, off[i].delivered, on[i].delivered)
		}
	}
	// The matrix proves nothing unless the blocks and exemptions are live.
	for name, want := range map[string]uint64{
		"203.0.113.20:22": 1, "203.0.113.10:22": 0, "203.0.113.100:22": 0, "203.0.113.70:22": 1,
		"203.0.113.80:443": 1, "203.0.113.80:22": 0, "203.0.113.90:8443": 1, "203.0.113.90:443": 0,
		"203.0.113.95:22": 0, "203.0.113.95 protocol 112": 1,
	} {
		if delivered[name] != want {
			t.Errorf("key off, %s: delivered %d, want %d", name, delivered[name], want)
		}
	}
}

// The gate judges the port the client dialed. A blocked source exempt on one
// port that dials another port the host redirects to the exempt one passes
// the input chain with the key off and is dropped by the gate with it on.
// In the other direction the input chain still checks the translated port.
func TestKernelGateJudgesTheDialedPortBeforeLocalRedirect(t *testing.T) {
	b := newGateBed(t)
	host := []byte{198, 51, 100, 1}
	redirect := b.conn.AddTable(&nftables.Table{Name: "csmredirect", Family: nftables.TableFamilyIPv4})
	nat := b.conn.AddChain(&nftables.Chain{Table: redirect, Name: "prerouting", Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest})
	for from, to := range map[uint16]uint16{9443: 8443, 9080: 443, 80: 8443} {
		b.conn.AddRule(&nftables.Rule{Table: redirect, Chain: nat, Exprs: gateDNATExprs(host, from, host, to)})
	}
	if err := b.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	e, cfg := gateExemptEngine(t, false)
	cases := []struct {
		name    string
		src     string
		dport   uint16
		off, on gateOutcome
	}{
		{"tcp_in_allow source on its port", "203.0.113.90", 8443, gateDelivered, gateDelivered},
		{"tcp_in_allow source redirected to its port", "203.0.113.90", 9443, gateDelivered, gateDropped},
		{"Cloudflare source on 443", "203.0.113.80", 443, gateDelivered, gateDelivered},
		{"Cloudflare source redirected to 443", "203.0.113.80", 9080, gateDelivered, gateDropped},
		{"Cloudflare source redirected from 80 to a nonexempt port", "203.0.113.80", 80, gateInputDropped, gateInputDropped},
	}
	for i, tc := range cases {
		b.expect(t, "key off, "+tc.name, tc.off, func() {
			b.sendTCP(t, tc.src, "198.51.100.1", uint16(42000+i), tc.dport, tcpSYN)
		})
	}
	keyOn := *cfg
	keyOn.BlockForwarded = true
	e.SetConfig(&keyOn)
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	if err := e.UpdateCloudflareSet(gateCloudflare4, gateCloudflare6); err != nil {
		t.Fatal(err)
	}
	if !gateKernelChains(t, e)[preblockChain] {
		t.Fatal("gate not built with the key on")
	}
	for i, tc := range cases {
		b.expect(t, "key on, "+tc.name, tc.on, func() {
			b.sendTCP(t, tc.src, "198.51.100.1", uint16(42100+i), tc.dport, tcpSYN)
		})
	}
}

func TestKernelGateSparesLoopback(t *testing.T) {
	b := newGateBed(t)
	e := gateKernelEngine(t, gateKernelConfig())
	if !gateKernelChains(t, e)[preblockChain] {
		t.Fatal("gate not built")
	}
	results, err := e.ApplyBlockBatch([]BlockMember{kernelBlockMember("act_loop", "127.0.0.2", time.Hour)})
	if err != nil || len(results) != 1 || results[0].Refusal != BlockRefusedProtected {
		t.Fatalf("engine loopback block: %+v, %v", results, err)
	}
	// The engine refuses loopback, so put the address in the set directly.
	if err = e.conn.SetAddElements(e.setBlocked, []nftables.SetElement{{Key: net.ParseIP("127.0.0.2").To4()}}); err != nil {
		t.Fatal(err)
	}
	if err = e.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, ok := kernelBlockElements(t, e, e.setBlocked)["127.0.0.2"]; !ok {
		t.Fatal("127.0.0.2 is not in blocked_ips")
	}
	// The same source off lo meets the gate: prerouting runs before the
	// martian check.
	b.expect(t, "127.0.0.2 on csmc0", gateDropped, func() {
		b.sendTCP(t, "127.0.0.2", "203.0.113.1", 40500, 22, tcpSYN)
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	dialer := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	conn, err := dialer.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("blocked loopback source could not connect: %v", err)
	}
	_ = conn.Close()
}

func TestKernelGateOffLeavesForwardingAlone(t *testing.T) {
	b := newGateBed(t)
	cfg := gateKernelConfig()
	cfg.BlockForwarded = false
	e := gateKernelEngine(t, cfg)
	gateKernelBlock(t, e, "203.0.113.10")
	b.expect(t, "blocked source with the key off", gateForwarded, func() {
		b.sendTCP(t, "203.0.113.10", "198.51.100.2", 40300, 8080, tcpSYN)
	})
	chains := gateKernelChains(t, e)
	if !chains["input"] || chains[preblockChain] || chains[blockgateChain] {
		t.Errorf("table %s chains with the key off: %v", e.table.Name, chains)
	}
}

func TestKernelGateIPv6OffPassesIPv6(t *testing.T) {
	b := newGateBed(t)
	cfg := gateKernelConfig()
	cfg.IPv6 = false
	e := gateKernelEngine(t, cfg)
	gateKernelBlock(t, e, "203.0.113.10")
	// The gate is live for IPv4 in the same config.
	b.expect(t, "IPv4 blocked source", gateDropped, func() {
		b.sendTCP(t, "203.0.113.10", "198.51.100.2", 40400, 8080, tcpSYN)
	})
	b.expect(t, "IPv6 with IPv6 filtering off", gateForwarded, func() {
		b.sendTCP(t, "2001:db8:c::10", "2001:db8:5::2", 40401, 8080, tcpSYN)
	})
}

// Without the gate's final drop a batch writes and sends nothing; a new
// Apply restores the gate, the batch runs and the gate drops the source.
func TestKernelBlockBatchRefusesABrokenGate(t *testing.T) {
	b := newGateBed(t)
	e := gateKernelEngine(t, gateKernelConfig())
	if err := e.ProbeBlockState(); err != nil {
		t.Fatalf("probe after Apply = %v", err)
	}
	rules, err := e.conn.GetRules(e.table, e.chainGate)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) == 0 {
		t.Fatal("blockgate holds no rules")
	}
	last := rules[len(rules)-1]
	if len(last.Exprs) != 1 {
		t.Fatalf("blockgate ends with %d expressions, want one", len(last.Exprs))
	}
	if verdict, ok := last.Exprs[0].(*expr.Verdict); !ok || verdict.Kind != expr.VerdictDrop {
		t.Fatalf("blockgate's last rule = %+v, want the lone drop", last.Exprs)
	}
	if err = e.conn.DelRule(last); err != nil {
		t.Fatal(err)
	}
	if err = e.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	m := kernelBlockMember("act_gate", "203.0.113.72", time.Hour)
	if results, refused := e.ApplyBlockBatch([]BlockMember{m}); !errors.Is(refused, ErrBlockRules) || results != nil {
		t.Fatalf("batch without the gate drop = %+v, %v; want ErrBlockRules", results, refused)
	}
	if v4 := kernelBlockElements(t, e, e.setBlocked); len(v4) != 0 {
		t.Fatalf("refused batch reached the kernel: %v", v4)
	}
	if state, ok := e.loadStateFileRawLocked(); !ok || len(state.Blocked) != 0 {
		t.Fatalf("refused batch wrote rows: %+v, readable=%v", state.Blocked, ok)
	}
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	results, err := e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(results) != 1 || results[0].Effect != BlockApplied {
		t.Fatalf("batch after Apply = %+v, %v", results, err)
	}
	b.expect(t, "routed from the blocked source", gateDropped, func() {
		b.sendTCP(t, "203.0.113.72", "198.51.100.2", 40500, 8080, tcpSYN)
	})
}

// The apply-confirmed rollback reloads an nft dump of the csm table. The
// gate's jump and regular chain must survive that round trip, and the engine
// must keep working on the reloaded table.
func TestKernelGateSurvivesRulesetReload(t *testing.T) {
	b := newGateBed(t)
	e := gateKernelEngine(t, gateKernelConfig())
	gateKernelBlock(t, e, "203.0.113.10")
	dump, err := exec.Command("nft", "list", "table", "inet", "csm").Output()
	if err != nil {
		t.Fatal(err)
	}
	// Same payload as the daemon's rollback file.
	payload := append([]byte("add table inet csm\ndelete table inet csm\n"), dump...)
	if len(dump) > 0 && dump[len(dump)-1] != '\n' {
		payload = append(payload, '\n')
	}
	rollback := filepath.Join(t.TempDir(), "rollback.nft")
	if err = os.WriteFile(rollback, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	// Roll back a candidate with a working input chain and no gate.
	candidate := gateKernelConfig()
	candidate.BlockForwarded = false
	e.SetConfig(candidate)
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	if err = e.ProbeBlockState(); err != nil {
		t.Fatalf("probe on the gate-disabled candidate: %v", err)
	}
	b.expect(t, "blocked source on the gate-disabled candidate", gateForwarded, func() {
		b.sendTCP(t, "203.0.113.10", "198.51.100.2", 40599, 8080, tcpSYN)
	})
	// #nosec G204 -- nft is literal; the path is the test's own temp file.
	out, err := exec.Command("nft", "-f", rollback).CombinedOutput()
	if err != nil {
		t.Fatalf("nft -f of the table dump: %v: %s", err, out)
	}
	if err = e.ResyncBlockGate(); err != nil {
		t.Fatal(err)
	}
	if err = e.ProbeBlockState(); err != nil {
		t.Fatalf("probe after the reload = %v", err)
	}
	b.expect(t, "blocked source after the reload", gateDropped, func() {
		b.sendTCP(t, "203.0.113.10", "198.51.100.2", 40600, 8080, tcpSYN)
	})
	b.expect(t, "other source after the reload", gateForwarded, func() {
		b.sendTCP(t, "203.0.113.20", "198.51.100.2", 40601, 8080, tcpSYN)
	})
	gateKernelBlock(t, e, "203.0.113.11")
	b.expect(t, "source blocked after the reload", gateDropped, func() {
		b.sendTCP(t, "203.0.113.11", "198.51.100.2", 40602, 8080, tcpSYN)
	})

	// Input still drops blocked sources. Admission must also check the
	// restored gate, even though the last Apply disabled it.
	e.conn.FlushChain(&nftables.Chain{Table: e.table, Name: blockgateChain})
	if err = e.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	if err = e.ProbeBlockState(); !errors.Is(err, ErrBlockRules) {
		t.Fatalf("probe with an empty restored gate = %v, want ErrBlockRules", err)
	}
}
