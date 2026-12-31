// Package geoiptest builds small GeoLite2 databases for tests.
package geoiptest

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

const built = 1_790_000_000

// Database returns an IPv6 database that says which country each range is in.
// Ranges of an empty country have a record without one. Ranges must not
// overlap.
func Database(t testing.TB, countries map[string][]string) []byte {
	t.Helper()
	type node [2]int // child node when positive, record -(n+1) when negative, 0 when empty
	nodes := []node{{}}
	var data []byte
	for code, ranges := range countries {
		// Two records for one country: neighbours in a real database differ in
		// their city, not in their country.
		var refs [2]int
		for i := range refs {
			refs[i] = -(len(data) + 1)
			record := field("city", append([]byte{0xe1}, small("geoname_id", 0xc1, byte(i))...))
			if code == "" {
				data = append(append(data, 0xe1), record...)
			} else {
				data = append(append(append(data, 0xe2), record...), field("country", append([]byte{0xe1}, field("iso_code", str(code))...))...)
			}
		}
		for i, text := range ranges {
			p := netip.MustParsePrefix(text)
			addr, bits := p.Addr().As16(), p.Bits()
			if p.Addr().Is4() {
				addr, bits = netip.AddrFrom16([16]byte{}).As16(), bits+96
				v4 := p.Addr().As4()
				copy(addr[12:], v4[:])
			}
			at := 0
			for b := range bits {
				side := addr[b/8] >> (7 - b%8) & 1
				if b == bits-1 {
					nodes[at][side] = refs[i%2]
					break
				}
				if nodes[at][side] == 0 {
					nodes = append(nodes, node{})
					nodes[at][side] = len(nodes) - 1
				}
				at = nodes[at][side]
			}
		}
	}
	var out []byte
	for _, n := range nodes {
		for _, child := range n {
			switch {
			case child == 0:
				child = len(nodes)
			case child < 0:
				child = len(nodes) + 16 - child - 1
			}
			out = append(out, byte(child>>16), byte(child>>8), byte(child)) // #nosec G115 -- a 24-bit record.
		}
	}
	out = append(append(out, make([]byte, 16)...), data...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...)
	out = append(out, 0xe8)
	out = append(out, field("description", append([]byte{0xe1}, field("en", str("Test database"))...))...)
	out = append(out, field("node_count", binary.BigEndian.AppendUint32([]byte{0xc4}, uint32(len(nodes))))...) // #nosec G115 -- a small test tree.
	out = append(out, small("record_size", 0xa1, 24)...)
	out = append(out, small("ip_version", 0xa1, 6)...)
	out = append(out, small("binary_format_major_version", 0xa1, 2)...)
	out = append(out, small("binary_format_minor_version", 0xa0)...)
	out = append(out, field("build_epoch", binary.BigEndian.AppendUint64([]byte{0x08, 0x02}, built))...)
	return append(out, field("database_type", str("GeoLite2-City"))...)
}

// str encodes strings of up to 28 bytes, which is all there are here.
func str(s string) []byte {
	return append([]byte{0x40 | byte(len(s))}, s...) // #nosec G115 -- see above.
}

func field(name string, value []byte) []byte { return append(str(name), value...) }

func small(name string, value ...byte) []byte { return field(name, value) }
