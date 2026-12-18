package checks

import (
	"net"
	"os"
	"testing"
)

// A process in a container reaches its neighbours on the container network
// without the packet ever leaving the host. That is not an account phoning
// home. Everything the container cannot reach directly still is.
func TestContainerNetworkPeer(t *testing.T) {
	const route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" + // default via 172.18.0.1
		"eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" + // 172.18.0.0/16 on link
		"eth1\t006433C6\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 198.51.100.0/24 on link, public
		"eth0\t0000A8C0\t010012AC\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n" + // 192.168.0.0/16 via gateway
		"eth2\t00000A0A\t00000000\t0000\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 10.10.0.0/24 on link, down
		"lo\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n" // 10.0.0.0/8 on loopback
	const route6 = "fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n" +
		"fd010000000000000000000000000000 40 00000000000000000000000000000000 00 fd000000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n" +
		"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n" +
		"fd020000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001       lo\n"

	netns := map[string]string{
		"/proc/self/ns/net": "net:[4026531840]",
		"/proc/100/ns/net":  "net:[4026532999]", // container
		"/proc/200/ns/net":  "net:[4026531840]", // host process
		"/proc/400/ns/net":  "net:[4026533111]", // container, tables unreadable
	}
	withMockOS(t, &mockOS{
		readlink: func(name string) (string, error) {
			if v, ok := netns[name]; ok {
				return v, nil
			}
			return "", os.ErrNotExist
		},
		readFile: func(name string) ([]byte, error) {
			switch name {
			case "/proc/100/net/route", "/proc/200/net/route":
				return []byte(route), nil
			case "/proc/100/net/ipv6_route", "/proc/200/net/ipv6_route":
				return []byte(route6), nil
			}
			return nil, os.ErrNotExist
		},
	})

	for _, tc := range []struct {
		name string
		pid  uint32
		dst  string
		want bool
	}{
		{"neighbour on the container network", 100, "172.18.0.3", true},
		{"mapped form of the same neighbour", 100, "::ffff:172.18.0.3", true},
		{"IPv6 neighbour on the container network", 100, "fd00::3", true},
		{"private address behind the gateway", 100, "192.168.5.5", false},
		{"IPv6 private address behind a gateway", 100, "fd01::3", false},
		{"public address by the default route", 100, "203.0.113.9", false},
		{"public neighbour on a directly attached network", 100, "198.51.100.7", false},
		{"public IPv6 neighbour on a directly attached network", 100, "2001:db8::7", false},
		{"network on a link that is down", 100, "10.10.0.7", false},
		{"network routed to loopback", 100, "10.1.2.3", false},
		{"IPv6 network routed to loopback", 100, "fd02::3", false},
		{"same route, process in the host namespace", 200, "172.18.0.3", false},
		{"process already gone", 300, "172.18.0.3", false},
		{"container whose routes cannot be read", 400, "172.18.0.3", false},
	} {
		if got := ContainerNetworkPeer(tc.pid, net.ParseIP(tc.dst)); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	if ContainerNetworkPeer(100, nil) {
		t.Error("nil destination reported as a neighbour")
	}
}
