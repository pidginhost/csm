package checks

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ContainerNetworkPeer requires host evidence. An on-link private route
// alone says nothing about whether the network has a physical uplink.
func ContainerNetworkPeer(pid uint32, dst net.IP) bool {
	if pid == 0 || !dst.IsPrivate() {
		return false
	}
	host, err := osFS.Readlink("/proc/self/ns/net")
	if err != nil {
		return false
	}
	proc := fmt.Sprintf("/proc/%d", pid)
	ns, err := osFS.Readlink(proc + "/ns/net")
	if err != nil || ns == host {
		return false
	}
	user, err := osFS.Readlink("/proc/self/ns/user")
	if err != nil {
		return false
	}
	owner, err := osFS.Readlink(proc + "/ns/user")
	if err != nil || owner != user {
		return false
	}

	path := "/net/ipv6_route"
	if dst.To4() != nil {
		path = "/net/route"
	}
	data, err := osFS.ReadFile(proc + path)
	if err != nil {
		return false
	}
	dev := directInterface(string(data), dst)
	if dev == "" {
		return false
	}
	// The host sees the peer namespace of a veth, not its remote
	// interface name. With multiple interfaces the pairing is ambiguous.
	devices, err := osFS.ReadFile(proc + "/net/dev")
	if err != nil || !singleInterface(string(devices), dev) {
		return false
	}
	data, err = osFS.ReadFile("/proc/self" + path)
	if err != nil {
		return false
	}
	bridge := directInterface(string(data), dst)
	if bridge == "" || !containerBridge(pid, bridge) {
		return false
	}
	current, err := osFS.Readlink(proc + "/ns/net")
	return err == nil && current == ns
}

func singleInterface(table, dev string) bool {
	found := false
	for line := range strings.SplitSeq(table, "\n") {
		name, _, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "lo" {
			continue
		}
		if strings.TrimSpace(name) != dev || found {
			return false
		}
		found = true
	}
	return found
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
