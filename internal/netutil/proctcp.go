package netutil

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// ParseProcSocketAddress reads one address column of /proc/net/tcp or tcp6.
// An IPv4-mapped address is returned as IPv4.
func ParseProcSocketAddress(raw string) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(raw, ":")
	if !ok {
		return netip.AddrPort{}, errors.New("invalid socket address")
	}
	b, err := hex.DecodeString(host)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.AddrPort{}, errors.New("invalid socket address")
	}
	// procfs renders each native-endian 32-bit word as hexadecimal.
	for i := 0; i < len(b); i += 4 {
		word := binary.BigEndian.Uint32(b[i : i+4])
		binary.NativeEndian.PutUint32(b[i:i+4], word)
	}
	ip, _ := netip.AddrFromSlice(b)
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, errors.New("invalid socket port")
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(p)), nil
}
