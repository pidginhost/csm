package checks

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
)

// localContainerAddress reports whether dst is a container on this host: a
// private address the host reaches directly over a bridge whose every port
// leads into another namespace. Such a packet never leaves the machine. The
// host decides alone: the connecting process has often exited before its
// connection is examined, and its own routes cannot move a local address.
var localContainerAddress = func(dst net.IP) bool {
	if !dst.IsPrivate() {
		return false
	}
	path := "/proc/self/net/ipv6_route"
	if dst.To4() != nil {
		path = "/proc/self/net/route"
	}
	data, err := osFS.ReadFile(path)
	if err != nil {
		return false
	}
	bridge := directInterface(string(data), dst)
	return bridge != "" && containerBridge(bridge)
}

// Linux fib_route_seq_show prints IPv4 network bytes as native integers.
// ipv6_route_native_seq_show prints raw bytes, then hexadecimal lengths.
// Reject competing routes at the longest matching prefix regardless of
// metric: procfs cannot resolve policy routing or multipath selection.
func directInterface(table string, dst net.IP) string {
	best := 0
	device := ""
	for line := range strings.SplitSeq(table, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "Iface" {
			continue
		}
		var network net.IPNet
		var iface, flags string
		var direct bool
		if dst.To4() != nil {
			if len(f) != 11 {
				return ""
			}
			network.IP = procRouteIPv4(f[1])
			network.Mask = procRouteIPv4(f[7])
			if network.IP == nil || network.Mask == nil {
				return ""
			}
			iface, flags, direct = f[0], f[3], f[2] == "00000000"
		} else {
			if len(f) != 10 {
				return ""
			}
			addr, err := hex.DecodeString(f[0])
			bits, errBits := strconv.ParseUint(f[1], 16, 8)
			if err != nil || errBits != nil || len(addr) != net.IPv6len || bits > 128 {
				return ""
			}
			network = net.IPNet{IP: addr, Mask: net.CIDRMask(int(bits), 128)}
			iface, flags = f[9], f[8]
			direct = f[3] == "00" && f[4] == "00000000000000000000000000000000"
		}
		bits, width := network.Mask.Size()
		if width == 0 {
			return ""
		}
		if bits == 0 || bits < best || !network.Contains(dst) {
			continue
		}
		const up, gateway, reject = 0x1, 0x2, 0x200
		value, err := strconv.ParseUint(flags, 16, 32)
		device = ""
		if bits > best && direct && iface != "lo" && iface != "*" && err == nil && value&(up|gateway|reject) == up {
			device = iface
		}
		best = bits
	}
	return device
}

func procRouteIPv4(field string) []byte {
	n, err := strconv.ParseUint(field, 16, 32)
	if err != nil || len(field) != 8 {
		return nil
	}
	return binary.NativeEndian.AppendUint32(nil, uint32(n))
}
