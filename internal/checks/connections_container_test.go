package checks

import (
	"net"
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

// A connection to a container on this host never leaves the machine, so it
// is not an account phoning home. The host decides this alone: the process
// that connected may be gone before its connection is examined.
func TestLocalContainerAddress(t *testing.T) {
	const route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" + // default via 192.0.2.1
		"bridge0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" + // 172.18.0.0/16 on link
		"bridge1\t000013AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" + // 172.19.0.0/16 on link, bridge has an uplink
		"eth1\t006433C6\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 198.51.100.0/24 on link, public
		"eth0\t0000A8C0\t010200C0\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n" + // 192.168.0.0/16 via gateway
		"bridge0\t00000A0A\t00000000\t0000\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 10.10.0.0/24 on link, down
		"lo\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n" // 10.0.0.0/8 on loopback
	const route6 = "fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001  bridge0\n" +
		"fd010000000000000000000000000000 40 00000000000000000000000000000000 00 fd000000000000000000000000000001 00000400 00000001 00000000 00000003  bridge0\n" +
		"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001  bridge0\n" +
		"fd020000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001       lo\n"

	previous := containerBridge
	t.Cleanup(func() { containerBridge = previous })
	containerBridge = func(name string) bool { return name == "bridge0" }
	var routeErr error
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			switch name {
			case "/proc/self/net/route":
				return []byte(route), routeErr
			case "/proc/self/net/ipv6_route":
				return []byte(route6), routeErr
			}
			return nil, os.ErrNotExist
		},
	})

	for _, tc := range []struct {
		name string
		dst  string
		want bool
	}{
		{"container on a local bridge", "172.18.0.3", true},
		{"mapped form of the same container", "::ffff:172.18.0.3", true},
		{"IPv6 container on a local bridge", "fd00::3", true},
		{"bridge that also has an uplink", "172.19.0.3", false},
		{"private address behind the gateway", "192.168.5.5", false},
		{"IPv6 private address behind a gateway", "fd01::3", false},
		{"public address by the default route", "203.0.113.9", false},
		{"public address on a directly attached network", "198.51.100.7", false},
		{"public IPv6 address on the bridge", "2001:db8::7", false},
		{"network on a link that is down", "10.10.0.7", false},
		{"network routed to loopback", "10.1.2.3", false},
		{"IPv6 network routed to loopback", "fd02::3", false},
	} {
		if got := localContainerAddress(net.ParseIP(tc.dst)); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	if localContainerAddress(nil) {
		t.Error("nil destination reported as a container")
	}
	routeErr = os.ErrPermission
	if localContainerAddress(net.ParseIP("172.18.0.3")) {
		t.Error("unreadable route table excused a connection")
	}
}

func TestEvaluateConnectionLocalContainer(t *testing.T) {
	previous := localContainerAddress
	t.Cleanup(func() { localContainerAddress = previous })
	localContainerAddress = func(dst net.IP) bool { return dst.Equal(net.ParseIP("172.18.0.3")) }

	if _, report := EvaluateConnection(&config.Config{}, 1001, net.ParseIP("172.18.0.3"), 3306, 0, "tcp", "alice"); report {
		t.Error("connection to a container on this host reported as outbound")
	}
	if _, report := EvaluateConnection(&config.Config{}, 1001, net.ParseIP("172.18.0.4"), 3306, 0, "tcp", "alice"); !report {
		t.Error("connection to another private address not reported")
	}
}

func TestContainerRoutesWithConflictingEntries(t *testing.T) {
	const direct = "eth0 000200C0 00000000 0001 0 0 0 00FFFFFF 0 0 0\n"
	const direct6 = "20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"
	if directInterface(direct, net.ParseIP("192.0.2.3")) != "eth0" || directInterface(direct6, net.ParseIP("2001:db8::3")) != "eth0" {
		t.Fatal("expected direct routes without conflicts")
	}
	for name, extra := range map[string]string{
		"more specific gateway": "eth0 030200C0 010200C0 0007 0 0 0 FFFFFFFF 0 0 0\n",
		"conflicting route":     "eth1 000200C0 010200C0 0003 0 0 0 00FFFFFF 0 0 0\n",
		"reject":                "* 030200C0 00000000 0205 0 0 0 FFFFFFFF 0 0 0\n",
	} {
		for _, data := range []string{direct + extra, extra + direct} {
			if directInterface(data, net.ParseIP("192.0.2.3")) != "" {
				t.Errorf("%s mistaken for a neighbour", name)
			}
		}
	}
	const via6 = "20010db8000000000000000000000003 80 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000100 00000001 00000000 00000003 eth0\n"
	if directInterface(direct6+via6, net.ParseIP("2001:db8::3")) != "" {
		t.Error("IPv6 host route via a gateway mistaken for a neighbour")
	}
}
