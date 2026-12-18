package checks

import (
	"net"
	"strings"
	"testing"
)

func FuzzContainerRoute(f *testing.F) {
	f.Add("eth0 000200C0 00000000 0001 0 0 0 00FFFFFF 0 0 0", "lo: 0\neth0: 0")
	f.Add("20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0", "eth0: 0")
	f.Fuzz(func(t *testing.T, table, devices string) {
		for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
			ip := net.ParseIP(addr)
			dev := directInterface(table, ip)
			if dev == "" {
				continue
			}
			if dev == "lo" || dev == "*" || !strings.Contains(table, dev) {
				t.Fatalf("invalid interface %q", dev)
			}
			if directInterface(table+"\n"+table, ip) != "" {
				t.Fatal("duplicate route was unambiguous")
			}
			if singleInterface(devices, dev) && singleInterface(devices+"\n"+dev+": 0", dev) {
				t.Fatal("duplicate device was unambiguous")
			}
		}
	})
}
