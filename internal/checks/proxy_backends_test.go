package checks

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

func TestProxyDNSOnlyGlobalUnicastInFamily(t *testing.T) {
	stubHAProxyBackends(t, haproxyPortsRead, time.Now)
	private := netip.AddrFrom4([4]byte{10, 0, 0, 1})
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	proxyLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{
			private, netip.AddrFrom16(private.As16()), netip.AddrFrom16([16]byte{0xfd}),
			netip.IPv6Loopback(), netip.IPv6Unspecified(), v4, v6,
			netip.MustParseAddr("2001:db8::2").WithZone("eth0"),
		}, nil
	}
	var b proxyBackends
	targets := b.resolve([]config.ProxyBackend{
		{Host: "app.example", Network: "tcp4", Port: 8080},
		{Host: "app.example", Network: "tcp6", Port: 8081},
	})
	if len(targets) != 2 || !targets.contains(netip.AddrPortFrom(v4, 8080), time.Now()) || !targets.contains(netip.AddrPortFrom(v6, 8081), time.Now()) {
		t.Fatalf("unexpected DNS targets %v", targets)
	}
}

func TestProxyDNSCacheScope(t *testing.T) {
	for _, change := range []string{"port", "account", "failure", "pending", "expiry"} {
		t.Run(change, func(t *testing.T) {
			now := time.Unix(1000, 0)
			stubHAProxyBackends(t, haproxyPortsRead, func() time.Time { return now })
			dns := stubProxyLookup(t, map[string][]string{"ip app.example": {"192.0.2.1"}})
			var b proxyBackends
			uid, port := uint32(33), uint16(8080)
			known := true
			exempt := func(ip string) bool {
				return b.has(uid, net.ParseIP(ip), port, func() (proxyDials, bool) {
					return proxyDials{
						workers:  map[int]time.Duration{11: time.Second},
						uids:     map[uint32]bool{uid: true},
						backends: []config.ProxyBackend{{Host: "app.example", Port: int(port)}},
					}, known
				}, false)
			}
			if !exempt("192.0.2.1") {
				t.Fatal("missing initial address")
			}
			now = now.Add(time.Minute)
			dns.set("ip app.example", "192.0.2.2")
			switch change {
			case "port":
				port++
			case "account":
				uid++
			case "failure":
				dns.set("ip app.example")
			case "pending":
				known = false
				if exempt("192.0.2.2") {
					t.Error("new address added with no verified configuration")
				}
				return
			case "expiry":
				now = now.Add(proxyNameKeep - time.Minute - time.Second)
				if !exempt("192.0.2.2") {
					t.Fatal("missing new address")
				}
				now = now.Add(2 * time.Second)
			}
			if exempt("192.0.2.1") {
				t.Error("stale address still exempt")
			}
			if change != "failure" && !exempt("192.0.2.2") {
				t.Error("lost fresh address")
			}
		})
	}
}

func TestLiveConnectionSkipsBlockingRefresh(t *testing.T) {
	for _, slow := range []string{"config", "DNS"} {
		t.Run(slow, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			block := func() { close(started); <-release }
			stubHAProxyBackends(t, func() (proxyDials, bool) {
				if slow == "config" {
					block()
				}
				return proxyDials{backends: []config.ProxyBackend{{Host: "app.example", Port: 8080}}}, true
			}, time.Now)
			haproxyProcs(t)
			proxyLookup = func(context.Context, string, string) ([]netip.Addr, error) {
				if slow == "DNS" {
					block()
				}
				return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
			}
			reported := make(chan bool, 1)
			go func() {
				_, report := LiveConnections.EvaluateConnection(&config.Config{}, 109, net.ParseIP("192.0.2.1"), 8080, 0, "tcp", "haproxy")
				reported <- report
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				close(release)
				t.Fatal("no refresh")
			}
			select {
			case report := <-reported:
				if !report {
					t.Error("unverified destination was exempt")
				}
			case <-time.After(250 * time.Millisecond):
				t.Error("live tracker blocked on refresh")
			}
			close(release)
			if scanConnections.nginxBackend(109, net.ParseIP("192.0.2.1"), 8080) {
				t.Error("absent nginx excused the connection")
			}
			if !haproxyBackend(109, "haproxy", net.ParseIP("192.0.2.1"), 8080) {
				t.Error("missing refreshed destination")
			}
		})
	}
}

func TestHAProxyBackendChangedWorkerGeneration(t *testing.T) {
	for _, pending := range []bool{false, true} {
		path := haproxyConfig(t, "backend app\n server a app.example:8080\n")
		now := time.Now()
		stubHAProxyBackends(t, haproxyPortsRead, func() time.Time { return now })
		dns := stubProxyLookup(t, map[string][]string{"ip app.example": {"192.0.2.1"}})
		exempt := func(ip string) bool { return haproxyBackend(109, "haproxy", net.ParseIP(ip), 8080) }
		if !exempt("192.0.2.1") {
			t.Fatal("configured destination reported")
		}
		haproxyProcs(t, haproxyProc{12, 0, "/usr/sbin/haproxy", haproxyServiceCgroup, []string{"haproxy", "-f", path}})
		if pending {
			future := now.Add(time.Hour)
			if err := os.Chtimes(path, future, future); err != nil {
				t.Fatal(err)
			}
		}
		now = now.Add(2 * time.Minute)
		dns.set("ip app.example", "192.0.2.2")
		if exempt("192.0.2.1") || exempt("192.0.2.2") == pending {
			t.Errorf("wrong addresses after restart, pending edit = %v", pending)
		}
	}
}
