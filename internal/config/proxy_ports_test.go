package config

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/netutil"
)

// useProxy makes the probe see one reverse proxy with these ports and an
// otherwise idle host.
func useProxy(t *testing.T, listen []ProxyListen, backends []ProxyBackend) {
	t.Helper()
	t.Cleanup(SetProxyPortsProbe(func() ProxyPorts {
		return ProxyPorts{Name: "haproxy", Listen: listen, Backends: backends}
	}))
	t.Cleanup(netutil.SetHostAddressLookup(func() ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")}, nil
	}))
}

// A proxy with no traffic yet has no open connection to judge, and that is
// when the firewall is usually switched on. Its own configuration says which
// ports it needs.
func TestProxyListenPortNotAllowed(t *testing.T) {
	useProxy(t, []ProxyListen{{Port: 8443, IPv4: true}, {Port: 443, IPv4: true}}, nil)
	wantOneWarning(t, openConnConfig(t), "firewall.tcp_in", "haproxy listens on port 8443", "tcp_in ", "tcp_in_allow")
}

func TestProxyListenPortAllowed(t *testing.T) {
	for name, edit := range map[string]func(fw *firewall.FirewallConfig){
		"public": func(fw *firewall.FirewallConfig) { fw.TCPIn = append(fw.TCPIn, 8443) },
		"chosen sources": func(fw *firewall.FirewallConfig) {
			fw.TCPInAllow = []firewall.InAllowRule{{Port: 8443, Sources: []string{"198.51.100.0/24"}}}
		},
		"kept private":     func(fw *firewall.FirewallConfig) { fw.RestrictedTCP = []int{8443} },
		"passive FTP":      func(fw *firewall.FirewallConfig) { fw.PassiveFTPStart, fw.PassiveFTPEnd = 8000, 9000 },
		"firewall off":     func(fw *firewall.FirewallConfig) { fw.Enabled = false },
		"IPv6 not managed": nil,
	} {
		listen := ProxyListen{Port: 8443, IPv4: true}
		if edit == nil {
			listen = ProxyListen{Port: 8443, IPv6: true}
		}
		useProxy(t, []ProxyListen{listen}, nil)
		cfg := openConnConfig(t)
		if edit != nil {
			edit(cfg.Firewall)
		}
		if got := openConnWarnings(cfg); len(got) != 0 {
			t.Errorf("%s: want no warning, got %v", name, got)
		}
	}
}

func TestProxyListenPortPerFamily(t *testing.T) {
	useProxy(t, []ProxyListen{{Port: 8443, IPv4: true, IPv6: true}}, nil)
	cfg := openConnConfig(t)
	cfg.Firewall.IPv6 = true
	// Without a separate IPv6 list one entry fixes both families.
	wantOneWarning(t, cfg, "firewall.tcp_in", "port 8443")

	cfg.Firewall.TCPIn = append(cfg.Firewall.TCPIn, 8443)
	cfg.Firewall.TCP6In = []int{22, 443}
	wantOneWarning(t, cfg, "firewall.tcp6_in", "port 8443", "tcp6_in ")
}

func TestProxyBackendPortNotAllowed(t *testing.T) {
	useProxy(t, nil, []ProxyBackend{
		{Host: "198.51.100.5", Port: 30080}, {Host: "198.51.100.6", Port: 30080},
		{Host: "198.51.100.5", Port: 443},
		{Host: "192.0.2.10", Port: 9000}, // this host
		{Host: "127.0.0.1", Port: 9001},
		{Host: "localhost", Port: 9002},
	})
	wantOneWarning(t, openConnConfig(t), "firewall.tcp_out",
		"haproxy sends to port 30080", "198.51.100.5, 198.51.100.6", "tcp_out ", "tcp_out_allow")
}

func TestProxyBackendAllowed(t *testing.T) {
	for name, edit := range map[string]func(fw *firewall.FirewallConfig){
		"port listed": func(fw *firewall.FirewallConfig) { fw.TCPOut = append(fw.TCPOut, 30080) },
		"destination allowed": func(fw *firewall.FirewallConfig) {
			fw.TCPOutAllow = []firewall.OutAllowRule{{Dst: "198.51.100.0/24", PortStart: 30000, PortEnd: 30100}}
		},
		"egress unfiltered": func(fw *firewall.FirewallConfig) { fw.TCPOut = nil },
		"firewall off":      func(fw *firewall.FirewallConfig) { fw.Enabled = false },
	} {
		useProxy(t, nil, []ProxyBackend{{Host: "198.51.100.5", Port: 30080}})
		cfg := openConnConfig(t)
		edit(cfg.Firewall)
		if got := openConnWarnings(cfg); len(got) != 0 {
			t.Errorf("%s: want no warning, got %v", name, got)
		}
	}
}

// A destination rule elsewhere must not hide a backend it does not cover.
func TestProxyBackendOutsideDestinationRule(t *testing.T) {
	useProxy(t, nil, []ProxyBackend{{Host: "198.51.100.5", Port: 30080}})
	cfg := openConnConfig(t)
	cfg.Firewall.TCPOutAllow = []firewall.OutAllowRule{{Dst: "203.0.113.0/24", PortStart: 30080, PortEnd: 30080}}
	wantOneWarning(t, cfg, "firewall.tcp_out", "port 30080", "198.51.100.5")
}

// A backend named by hostname has no address to match a destination rule
// against, so any rule for the port leaves it alone.
func TestProxyBackendByName(t *testing.T) {
	useProxy(t, nil, []ProxyBackend{{Host: "app.example.com", Port: 30080}})
	cfg := openConnConfig(t)
	wantOneWarning(t, cfg, "firewall.tcp_out", "port 30080", "app.example.com")

	cfg.Firewall.TCPOutAllow = []firewall.OutAllowRule{{Dst: "203.0.113.0/24", PortStart: 30080, PortEnd: 30080}}
	wantNoWarning(t, cfg)
}

// With traffic the open-connection warning already names the port. One
// warning per port is enough.
func TestProxyPortsAlreadyReportedByOpenConnections(t *testing.T) {
	useTCPTable(t,
		listening("0.0.0.0:8443"),
		open("192.0.2.10:8443", "198.51.100.7:51000"),
		open("192.0.2.10:40000", "198.51.100.5:30080"),
	)
	useProxy(t, []ProxyListen{{Port: 8443, IPv4: true}}, []ProxyBackend{{Host: "198.51.100.5", Port: 30080}})
	got := openConnWarnings(openConnConfig(t))
	if len(got) != 2 {
		t.Fatalf("want the two open-connection warnings only, got %v", got)
	}
	for _, r := range got {
		if !strings.Contains(r.Message, "open") {
			t.Errorf("unexpected warning %v", r)
		}
	}
}

func TestProxyProbeUnset(t *testing.T) {
	t.Cleanup(SetProxyPortsProbe(nil))
	wantNoWarning(t, openConnConfig(t))
}

func TestProxyScopedListeners(t *testing.T) {
	useProxy(t, []ProxyListen{{Port: 8443, IPv4: true, IPv6: true}}, nil)
	cfg := openConnConfig(t)
	cfg.Firewall.IPv6 = true
	cfg.Firewall.TCPInAllow = []firewall.InAllowRule{{Port: 8443, Sources: []string{"198.51.100.7"}}}
	wantNoWarning(t, cfg)

	cfg.Firewall.TCPInAllow = nil
	writeFirewallState(t, cfg, "state.json", `{"port_allowed":[{"ip":"198.51.100.7","port":8443,"proto":"tcp"}]}`)
	wantNoWarning(t, cfg)

	useProxy(t, []ProxyListen{{Port: 8443, IPv6: true}}, nil)
	wantOneWarning(t, cfg, "firewall.tcp_in", "port 8443")
}

func TestProxyCloudflareListener(t *testing.T) {
	useProxy(t, []ProxyListen{{Port: 443, IPv4: true}}, nil)
	cfg := openConnConfig(t)
	cfg.Firewall.TCPIn = []int{22}
	cfg.Cloudflare.Enabled = true
	writeFirewallState(t, cfg, "cf_whitelist.txt", "# ipv4\n198.51.100.0/24\n")
	wantNoWarning(t, cfg)
	writeFirewallState(t, cfg, "cf_whitelist.txt", "# ipv6\n2001:db8::/64\n")
	wantOneWarning(t, cfg, "firewall.tcp_in", "port 443")
}

func TestProxyBackendFamilyPolicy(t *testing.T) {
	useProxy(t, nil, []ProxyBackend{
		{Host: "app.example.com", Port: 30080},
		{Host: "localhost.", Port: 30081},
		{Host: "2001:db8::1", Port: 30080},
		{Host: "198.51.100.1", Port: 25},
		{Host: "mail.example.com", Port: 25},
	})
	cfg := openConnConfig(t)
	cfg.Firewall.SMTPBlock = true
	cfg.Firewall.SMTPPorts = []int{25}
	cfg.Firewall.IPv6 = true
	cfg.Firewall.TCP6Out = []int{30080}
	wantNoWarning(t, cfg)

	cfg.Firewall.TCP6Out = []int{443}
	cfg.Firewall.TCPOutAllow = []firewall.OutAllowRule{{Dst: "2001:db8::/64", PortStart: 30080, PortEnd: 30080}}
	wantNoWarning(t, cfg)
	cfg.Firewall.IPv6 = false
	wantOneWarning(t, cfg, "firewall.tcp_out", "app.example.com")
}

func TestProxyPortOmittedFromOpenConnectionSummary(t *testing.T) {
	var sockets []testSocket
	for i := 0; i <= maxOpenConnectionWarnings; i++ {
		sockets = append(sockets, open(fmt.Sprintf("192.0.2.10:%d", 45000+i), fmt.Sprintf("198.51.100.7:%d", 30000+i)))
	}
	useTCPTable(t, sockets...)
	port := 30000 + maxOpenConnectionWarnings
	useProxy(t, nil, []ProxyBackend{{Host: "198.51.100.7", Port: port}})
	got := openConnWarnings(openConnConfig(t))
	if len(got) != maxOpenConnectionWarnings+2 || !strings.Contains(got[len(got)-1].Message, fmt.Sprintf("haproxy sends to port %d ", port)) {
		t.Errorf("summary did not name the proxy port, want its warning: %v", got)
	}
}

func TestProxyBackendUnknownLocalAddresses(t *testing.T) {
	useProxy(t, nil, []ProxyBackend{{Host: "192.0.2.10", Port: 30080}})
	t.Cleanup(netutil.SetHostAddressLookup(func() ([]net.IP, error) {
		return nil, fmt.Errorf("interface lookup failed")
	}))
	wantNoWarning(t, openConnConfig(t))
}
