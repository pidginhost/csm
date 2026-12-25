package firewall

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func FuzzDownloadedCIDRs(f *testing.F) {
	f.Add("# ranges\n192.0.2.0/24\n2001:db8::/32\n", "198.51.100.0/24\n")
	f.Add("<html>192.0.2.0/24</html>\n", " 192.0.2.1/32 \r\n")
	f.Add("192.0.2.0/33\n192.0.2.1\n/\n", "::ffff:192.0.2.0/120")
	f.Add("#"+strings.Repeat("a", bufio.MaxScanTokenSize), "192.0.2.0/24\n")
	f.Add("192.0.2.7/024", "2001:db8::7/032")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, a, b string) {
		cidrs, err := fetchCIDRList(t.Context(), geoIPTestClient(200, io.NopCloser(strings.NewReader(a))), "https://ranges.example/")
		if (err == nil) != (len(cidrs) > 0) {
			t.Fatalf("%d ranges with error %v", len(cidrs), err)
		}
		for _, cidr := range cidrs {
			want := netip.MustParsePrefix(cidr)
			listed := slices.ContainsFunc(strings.Split(a, "\n"), func(line string) bool {
				ip, network, parseErr := net.ParseCIDR(strings.TrimSpace(line))
				if parseErr != nil {
					return false
				}
				ones, bits := network.Mask.Size()
				return ip.Equal(want.Addr().AsSlice()) && bits == want.Addr().BitLen() && ones == want.Bits()
			})
			if !listed {
				t.Fatalf("range %q from %q", cidr, a)
			}
		}

		dir := t.TempDir()
		contains := func(list string, ip net.IP) bool {
			path := filepath.Join(dir, "XX.cidr")
			if err := os.WriteFile(path, []byte(list), 0o600); err != nil {
				t.Fatal(err)
			}
			return containsIP(path, ip)
		}
		for _, ip := range []net.IP{net.IPv4(192, 0, 2, 1).To4(), net.ParseIP("2001:db8::1")} {
			inA, inB := contains(a, ip), contains(b, ip)
			if inA && !strings.Contains(a, "/") {
				t.Fatalf("%s found in a list without ranges: %q", ip, a)
			}
			// One list cannot hide or add ranges of another.
			if got := contains(a+"\n"+b, ip); got != (inA || inB) {
				t.Fatalf("%s: %v in both lists, %v and %v alone", ip, got, inA, inB)
			}
		}
	})
}

func FuzzOutAllowDst(f *testing.F) {
	for _, dst := range []string{"192.0.2.1", "192.0.2.77/24", "2001:db8::1/32", "::ffff:192.0.2.0/120", "::ffff:0:0/95", "::ffff:192.0.2.1", "192.0.2.1/33", "fe80::1%eth0", ""} {
		f.Add(dst)
	}
	f.Fuzz(func(t *testing.T, dst string) {
		network, err := ParseOutAllowDst(dst)
		if err != nil {
			if network != nil {
				t.Fatalf("%v with error %v", network, err)
			}
			return
		}
		ones, bits := network.Mask.Size()
		if bits != 8*len(network.IP) || !network.IP.Mask(network.Mask).Equal(network.IP) {
			t.Fatalf("%q gives address %v with mask %v", dst, network.IP, network.Mask)
		}
		if ip := net.ParseIP(dst); ip != nil && (ones != bits || !network.IP.Equal(ip)) {
			t.Fatalf("address %q gives %v", dst, network)
		}
		if again, err := ParseOutAllowDst(network.String()); err != nil || again.String() != network.String() {
			t.Fatalf("%v reads back as %v, %v", network, again, err)
		}
	})
}
