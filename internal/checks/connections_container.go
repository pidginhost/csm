package checks

import (
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Route flags from the kernel's route tables.
const (
	routeUp      = 0x1
	routeGateway = 0x2
)

// ContainerNetworkPeer reports whether dst is a private address that the
// process reaches directly on a network of its own network namespace, when
// that namespace is not the host's: another container on the same network,
// or the host end of it. Such a connection never leaves the machine.
//
// Only root on the host can attach a namespace to a network, so a hosting
// account cannot build one to hide a connection: a namespace it creates
// itself reaches nothing. An address behind a gateway is still reported, and
// so is a public one, since the neighbours on a public network are other
// people's servers.
func ContainerNetworkPeer(pid uint32, dst net.IP) bool {
	if dst == nil || !dst.IsPrivate() {
		return false
	}
	host, err := osFS.Readlink("/proc/self/ns/net")
	if err != nil {
		return false
	}
	proc := fmt.Sprintf("/proc/%d", pid)
	if ns, err := osFS.Readlink(proc + "/ns/net"); err != nil || ns == host {
		return false
	}
	if ip4 := dst.To4(); ip4 != nil {
		data, _ := osFS.ReadFile(proc + "/net/route")
		return onLinkIPv4(string(data), ip4)
	}
	data, _ := osFS.ReadFile(proc + "/net/ipv6_route")
	return onLinkIPv6(string(data), dst)
}

// onLinkIPv4 reads a /proc/net/route table. Its addresses are 32-bit values
// printed in the byte order of the machine, which is little-endian on every
// architecture CSM builds for.
func onLinkIPv4(table string, dst net.IP) bool {
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[0] == "lo" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&routeUp == 0 || flags&routeGateway != 0 {
			continue
		}
		network, okNet := procRouteIPv4(f[1])
		mask, okMask := procRouteIPv4(f[7])
		if !okNet || !okMask || net.IP(mask).Equal(net.IPv4zero) {
			continue
		}
		if (&net.IPNet{IP: network, Mask: net.IPMask(mask)}).Contains(dst) {
			return true
		}
	}
	return false
}

func procRouteIPv4(field string) ([]byte, bool) {
	b, err := hex.DecodeString(field)
	if err != nil || len(b) != net.IPv4len {
		return nil, false
	}
	return []byte{b[3], b[2], b[1], b[0]}, true
}

// onLinkIPv6 reads a /proc/net/ipv6_route table, whose addresses are printed
// in network order.
func onLinkIPv6(table string, dst net.IP) bool {
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[9] == "lo" {
			continue
		}
		flags, err := strconv.ParseUint(f[8], 16, 32)
		if err != nil || flags&routeUp == 0 || flags&routeGateway != 0 {
			continue
		}
		network, errNet := hex.DecodeString(f[0])
		bits, errBits := strconv.ParseUint(f[1], 16, 8)
		if errNet != nil || errBits != nil || len(network) != net.IPv6len || bits == 0 || bits > 128 {
			continue
		}
		if (&net.IPNet{IP: network, Mask: net.CIDRMask(int(bits), 128)}).Contains(dst) {
			return true
		}
	}
	return false
}
