package config

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/netutil"
)

// TestMain keeps the open-connection probe off the test host's own socket
// table: a developer's SSH session must not add a warning to another test.
func TestMain(m *testing.M) {
	procNetPath = filepath.Join(os.TempDir(), "csm-config-test-no-proc-net")
	os.Exit(m.Run())
}

// procAddr renders an address the way /proc/net/tcp[6] does.
func procAddr(t *testing.T, raw string) string {
	t.Helper()
	ap := netip.MustParseAddrPort(raw)
	b := ap.Addr().AsSlice()
	var hex strings.Builder
	for i := 0; i < len(b); i += 4 {
		fmt.Fprintf(&hex, "%08X", binary.NativeEndian.Uint32(b[i:i+4]))
	}
	return fmt.Sprintf("%s:%04X", hex.String(), ap.Port())
}

type testSocket struct {
	local, remote string
	listen        bool
	uid           int
}

func listening(local string) testSocket { return testSocket{local: local, listen: true} }

func open(local, remote string) testSocket { return testSocket{local: local, remote: remote} }

// useTCPTable writes the sockets as the host's TCP tables and pins the host's
// own addresses to 192.0.2.10 and 2001:db8::10.
func useTCPTable(t *testing.T, sockets ...testSocket) {
	t.Helper()
	dir := t.TempDir()
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tables := map[string]*strings.Builder{"tcp": {}, "tcp6": {}}
	for _, b := range tables {
		b.WriteString(header)
	}
	for i, s := range sockets {
		state, remote := "01", s.remote
		if s.listen {
			state = "0A"
			remote = "0.0.0.0:0"
			if strings.HasPrefix(s.local, "[") {
				remote = "[::]:0"
			}
		}
		name := "tcp"
		if strings.HasPrefix(s.local, "[") {
			name = "tcp6"
		}
		fmt.Fprintf(tables[name], "%4d: %s %s %s 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0\n",
			i, procAddr(t, s.local), procAddr(t, remote), state, s.uid, 1000+i)
	}
	for name, b := range tables {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(SetProcNetPath(dir))
	t.Cleanup(netutil.SetHostAddressLookup(func() ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")}, nil
	}))
}

// openConnConfig is an enabled firewall with a short, explicit policy and an
// empty state directory.
func openConnConfig(t *testing.T) *Config {
	t.Helper()
	cfg := lockoutTestConfig(&firewall.FirewallConfig{
		Enabled: true,
		TCPIn:   []int{22, 80, 443, 9443},
		TCPOut:  []int{53, 80, 443},
	})
	cfg.StatePath = t.TempDir()
	return cfg
}

func writeFirewallState(t *testing.T, cfg *Config, name, content string) {
	t.Helper()
	dir := filepath.Join(cfg.StatePath, "firewall")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func openConnWarnings(cfg *Config) []ValidationResult {
	var out []ValidationResult
	for _, r := range probeOpenConnections(cfg) {
		if r.Level != "warn" {
			panic("open-connection results must be warnings, got " + r.String())
		}
		out = append(out, r)
	}
	return out
}

func wantOneWarning(t *testing.T, cfg *Config, field string, mentions ...string) {
	t.Helper()
	got := openConnWarnings(cfg)
	if len(got) != 1 {
		t.Fatalf("want exactly one warning, got %d: %v", len(got), got)
	}
	if got[0].Field != field {
		t.Errorf("field = %q, want %q", got[0].Field, field)
	}
	for _, m := range mentions {
		if !strings.Contains(got[0].Message, m) {
			t.Errorf("message %q should mention %q", got[0].Message, m)
		}
	}
}

func wantNoWarning(t *testing.T, cfg *Config) {
	t.Helper()
	if got := openConnWarnings(cfg); len(got) != 0 {
		t.Fatalf("want no warning, got %v", got)
	}
}

var proxyClient = []testSocket{
	listening("0.0.0.0:8080"),
	open("192.0.2.10:8080", "198.51.100.7:51000"),
}

func TestOpenConnectionsInboundPortNotAllowed(t *testing.T) {
	useTCPTable(t, proxyClient...)
	wantOneWarning(t, openConnConfig(t), "firewall.tcp_in", "1 connection is open", "port 8080", "198.51.100.7", "tcp_in ")
}

// A listener bound to one address serves its own port only.
func TestOpenConnectionsListenerBoundToOneAddress(t *testing.T) {
	useTCPTable(t, listening("192.0.2.10:8080"), open("192.0.2.10:8080", "198.51.100.7:51000"))
	wantOneWarning(t, openConnConfig(t), "firewall.tcp_in", "port 8080")
}

func TestOpenConnectionsSilentWhenFirewallDisabled(t *testing.T) {
	useTCPTable(t, proxyClient...)
	cfg := openConnConfig(t)
	cfg.Firewall.Enabled = false
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsSilentWithoutSocketTables(t *testing.T) {
	t.Cleanup(SetProcNetPath(filepath.Join(t.TempDir(), "absent")))
	wantNoWarning(t, openConnConfig(t))
}

// Every way the input chain accepts the peer must silence the warning, or a
// host that already runs the firewall would warn about its own traffic.
func TestOpenConnectionsInboundAccepted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, cfg *Config)
	}{
		{"port in tcp_in", func(_ *testing.T, cfg *Config) { cfg.Firewall.TCPIn = append(cfg.Firewall.TCPIn, 8080) }},
		{"peer in infra_ips", func(_ *testing.T, cfg *Config) { cfg.InfraIPs = []string{"198.51.100.0/24"} }},
		{"peer in firewall.infra_ips", func(_ *testing.T, cfg *Config) { cfg.Firewall.InfraIPs = []string{"198.51.100.7"} }},
		{"tcp_in_allow source", func(_ *testing.T, cfg *Config) {
			cfg.Firewall.TCPInAllow = []firewall.InAllowRule{{Port: 8080, Sources: []string{"198.51.100.0/28"}}}
		}},
		{"passive FTP range", func(_ *testing.T, cfg *Config) {
			cfg.Firewall.PassiveFTPStart, cfg.Firewall.PassiveFTPEnd = 8000, 8100
		}},
		{"saved allow", func(t *testing.T, cfg *Config) {
			writeFirewallState(t, cfg, "state.json", `{"allowed":[{"ip":"198.51.100.7","reason":"office"}]}`)
		}},
		{"saved port allow", func(t *testing.T, cfg *Config) {
			writeFirewallState(t, cfg, "state.json", `{"port_allowed":[{"ip":"198.51.100.7","port":8080,"proto":"tcp"}]}`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTCPTable(t, proxyClient...)
			cfg := openConnConfig(t)
			tc.setup(t, cfg)
			wantNoWarning(t, cfg)
		})
	}
}

// An allow that does not reach this peer on this port leaves the warning.
func TestOpenConnectionsInboundAllowDoesNotCover(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, cfg *Config)
	}{
		{"tcp_in_allow for another source", func(_ *testing.T, cfg *Config) {
			cfg.Firewall.TCPInAllow = []firewall.InAllowRule{{Port: 8080, Sources: []string{"203.0.113.0/24"}}}
		}},
		{"tcp_in_allow for another port", func(_ *testing.T, cfg *Config) {
			cfg.Firewall.TCPInAllow = []firewall.InAllowRule{{Port: 8081, Sources: []string{"198.51.100.7"}}}
		}},
		{"saved port allow for another port", func(t *testing.T, cfg *Config) {
			writeFirewallState(t, cfg, "state.json", `{"port_allowed":[{"ip":"198.51.100.7","port":3306,"proto":"tcp"}]}`)
		}},
		{"saved udp port allow", func(t *testing.T, cfg *Config) {
			writeFirewallState(t, cfg, "state.json", `{"port_allowed":[{"ip":"198.51.100.7","port":8080,"proto":"udp"}]}`)
		}},
		{"expired saved allow", func(t *testing.T, cfg *Config) {
			writeFirewallState(t, cfg, "state.json", `{"allowed":[{"ip":"198.51.100.7","reason":"x","expires_at":"2001-01-01T00:00:00Z"}]}`)
		}},
		{"infra hostname", func(_ *testing.T, cfg *Config) { cfg.InfraIPs = []string{"office.example.com"} }},
		{"cloudflare range on another port", func(t *testing.T, cfg *Config) {
			cfg.Cloudflare.Enabled = true
			writeFirewallState(t, cfg, "cf_whitelist.txt", "# ipv4\n198.51.100.0/24\n")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTCPTable(t, proxyClient...)
			cfg := openConnConfig(t)
			tc.setup(t, cfg)
			wantOneWarning(t, cfg, "firewall.tcp_in", "port 8080")
		})
	}
}

// Without the saved lists the connection still warns, and the result says
// that an allow could have covered it.
func TestOpenConnectionsWithoutTheSavedLists(t *testing.T) {
	useTCPTable(t, proxyClient...)
	cfg := openConnConfig(t)
	writeFirewallState(t, cfg, "state.json", `{not json`)
	got := probeOpenConnections(cfg)
	if len(got) != 2 || got[0].Field != "firewall" || !strings.Contains(got[0].Message, "saved blocks and allows are not available") ||
		got[1].Field != "firewall.tcp_in" || !strings.Contains(got[1].Message, "port 8080") {
		t.Fatalf("results = %v", got)
	}
}

// Cloudflare ranges are accepted on 80 and 443 only, and only while the
// feature loads them.
func TestOpenConnectionsCloudflareRange(t *testing.T) {
	sockets := []testSocket{listening("0.0.0.0:443"), open("192.0.2.10:443", "198.51.100.7:51000")}
	closed := func(t *testing.T) *Config {
		cfg := openConnConfig(t)
		cfg.Firewall.TCPIn = []int{22}
		writeFirewallState(t, cfg, "cf_whitelist.txt", "# ipv4\n198.51.100.0/24\n")
		return cfg
	}
	t.Run("enabled", func(t *testing.T) {
		useTCPTable(t, sockets...)
		cfg := closed(t)
		cfg.Cloudflare.Enabled = true
		wantNoWarning(t, cfg)
	})
	t.Run("disabled", func(t *testing.T) {
		useTCPTable(t, sockets...)
		wantOneWarning(t, closed(t), "firewall.tcp_in", "port 443")
	})
}

// Traffic that never leaves the host crosses the loopback device, which both
// chains accept ahead of any port rule.
func TestOpenConnectionsIgnoreHostLocalTraffic(t *testing.T) {
	useTCPTable(t,
		listening("0.0.0.0:8080"),
		listening("127.0.0.1:6379"),
		open("127.0.0.1:8080", "127.0.0.1:51000"),
		open("127.0.0.1:51000", "127.0.0.1:8080"),
		open("127.0.0.1:6379", "127.0.0.1:51001"),
		open("192.0.2.10:8080", "192.0.2.10:51002"),
		open("192.0.2.10:51002", "192.0.2.10:8080"),
	)
	wantNoWarning(t, openConnConfig(t))
}

func TestOpenConnectionsRestrictedPort(t *testing.T) {
	useTCPTable(t, listening("0.0.0.0:2087"), open("192.0.2.10:2087", "203.0.113.9:51000"))
	cfg := openConnConfig(t)
	cfg.Firewall.TCPIn = append(cfg.Firewall.TCPIn, 2087)
	cfg.Firewall.RestrictedTCP = []int{2087}
	wantOneWarning(t, cfg, "firewall.restricted_tcp", "port 2087", "203.0.113.9", "infra_ips")

	cfg.InfraIPs = []string{"203.0.113.9"}
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsIPv6Inbound(t *testing.T) {
	sockets := []testSocket{listening("[::]:8080"), open("[2001:db8::10]:8080", "[2001:db8:1::7]:51000")}

	t.Run("unmanaged IPv6 is accepted wholesale", func(t *testing.T) {
		useTCPTable(t, sockets...)
		wantNoWarning(t, openConnConfig(t))
	})
	t.Run("inherited list names tcp_in", func(t *testing.T) {
		useTCPTable(t, sockets...)
		cfg := openConnConfig(t)
		cfg.Firewall.IPv6 = true
		wantOneWarning(t, cfg, "firewall.tcp_in", "port 8080", "2001:db8:1::7")
	})
	t.Run("explicit list names tcp6_in", func(t *testing.T) {
		useTCPTable(t, sockets...)
		cfg := openConnConfig(t)
		cfg.Firewall.IPv6 = true
		cfg.Firewall.TCPIn = append(cfg.Firewall.TCPIn, 8080)
		cfg.Firewall.TCP6In = []int{22, 443}
		wantOneWarning(t, cfg, "firewall.tcp6_in", "port 8080", "tcp6_in ")
	})
	t.Run("explicit list allows it", func(t *testing.T) {
		useTCPTable(t, sockets...)
		cfg := openConnConfig(t)
		cfg.Firewall.IPv6 = true
		cfg.Firewall.TCP6In = []int{8080}
		wantNoWarning(t, cfg)
	})
}

// An IPv4 client of a dual-stack listener is listed in tcp6 as a mapped
// address, and the IPv4 policy decides it.
func TestOpenConnectionsMappedIPv4Client(t *testing.T) {
	useTCPTable(t, listening("[::]:8080"), open("[::ffff:192.0.2.10]:8080", "[::ffff:198.51.100.7]:51000"))
	cfg := openConnConfig(t)
	cfg.Firewall.IPv6 = true
	cfg.Firewall.TCP6In = []int{8080}
	wantOneWarning(t, cfg, "firewall.tcp_in", "port 8080", "198.51.100.7")
}

var backendDial = []testSocket{open("192.0.2.10:45678", "192.0.2.20:30080")}

func TestOpenConnectionsOutboundPortNotAllowed(t *testing.T) {
	useTCPTable(t, backendDial...)
	wantOneWarning(t, openConnConfig(t), "firewall.tcp_out", "1 connection is open", "from this host", "port 30080", "192.0.2.20", "tcp_out ")
}

func TestOpenConnectionsOutboundAccepted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(cfg *Config)
	}{
		{"port in tcp_out", func(cfg *Config) { cfg.Firewall.TCPOut = append(cfg.Firewall.TCPOut, 30080) }},
		{"no outbound lists", func(cfg *Config) { cfg.Firewall.TCPOut = nil }},
		{"tcp_out_allow covers the destination", func(cfg *Config) {
			cfg.Firewall.TCPOutAllow = []firewall.OutAllowRule{{Dst: "192.0.2.16/28", PortStart: 30000, PortEnd: 32767}}
		}},
		{"only IPv6 lists set", func(cfg *Config) {
			cfg.Firewall.IPv6 = true
			cfg.Firewall.TCPOut = nil
			cfg.Firewall.TCP6Out = []int{443}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTCPTable(t, backendDial...)
			cfg := openConnConfig(t)
			tc.setup(cfg)
			wantNoWarning(t, cfg)
		})
	}
}

func TestOpenConnectionsOutboundAllowDoesNotCover(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule firewall.OutAllowRule
	}{
		{"another destination", firewall.OutAllowRule{Dst: "203.0.113.0/24", PortStart: 30000, PortEnd: 32767}},
		{"another port range", firewall.OutAllowRule{Dst: "192.0.2.20", PortStart: 8000, PortEnd: 9000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTCPTable(t, backendDial...)
			cfg := openConnConfig(t)
			cfg.Firewall.TCPOutAllow = []firewall.OutAllowRule{tc.rule}
			wantOneWarning(t, cfg, "firewall.tcp_out", "port 30080")
		})
	}
}

// With only udp_out set the chain still drops every outbound TCP port.
func TestOpenConnectionsOutboundOnlyUDPListSet(t *testing.T) {
	useTCPTable(t, backendDial...)
	cfg := openConnConfig(t)
	cfg.Firewall.TCPOut = nil
	cfg.Firewall.UDPOut = []int{53}
	wantOneWarning(t, cfg, "firewall.tcp_out", "port 30080")
}

// smtp_block decides mail ports per user, which a socket table cannot judge.
func TestOpenConnectionsSkipSMTPBlockedPorts(t *testing.T) {
	useTCPTable(t, open("192.0.2.10:45678", "203.0.113.25:2525"))
	cfg := openConnConfig(t)
	wantOneWarning(t, cfg, "firewall.tcp_out", "port 2525")

	cfg.Firewall.SMTPBlock = true
	cfg.Firewall.SMTPPorts = []int{25, 2525}
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsIPv6Outbound(t *testing.T) {
	sockets := []testSocket{open("[2001:db8::10]:45678", "[2001:db8:2::20]:30080")}

	t.Run("unmanaged IPv6 is accepted wholesale", func(t *testing.T) {
		useTCPTable(t, sockets...)
		wantNoWarning(t, openConnConfig(t))
	})
	t.Run("inherited list names tcp_out", func(t *testing.T) {
		useTCPTable(t, sockets...)
		cfg := openConnConfig(t)
		cfg.Firewall.IPv6 = true
		wantOneWarning(t, cfg, "firewall.tcp_out", "port 30080", "2001:db8:2::20")
	})
	t.Run("explicit list names tcp6_out", func(t *testing.T) {
		useTCPTable(t, sockets...)
		cfg := openConnConfig(t)
		cfg.Firewall.IPv6 = true
		cfg.Firewall.TCPOut = append(cfg.Firewall.TCPOut, 30080)
		cfg.Firewall.TCP6Out = []int{443}
		wantOneWarning(t, cfg, "firewall.tcp6_out", "port 30080", "tcp6_out ")
	})
}

// A passive FTP data connection has no listener left. Reading it as a dial to
// the client's random port would warn during every transfer.
func TestOpenConnectionsDataConnectionOfServedClient(t *testing.T) {
	data := open("192.0.2.10:50000", "198.51.100.7:61522")
	passive := func(t *testing.T) *Config {
		cfg := openConnConfig(t)
		cfg.Firewall.TCPIn = append(cfg.Firewall.TCPIn, 21)
		cfg.Firewall.PassiveFTPStart, cfg.Firewall.PassiveFTPEnd = 49152, 65534
		return cfg
	}

	t.Run("client with a control session", func(t *testing.T) {
		useTCPTable(t, listening("0.0.0.0:21"), open("192.0.2.10:21", "198.51.100.7:51000"), data)
		wantNoWarning(t, passive(t))
	})
	t.Run("no session from that peer is a dial", func(t *testing.T) {
		useTCPTable(t, listening("0.0.0.0:21"), data)
		wantOneWarning(t, passive(t), "firewall.tcp_out", "port 61522", "198.51.100.7")
	})
	t.Run("client port the inbound policy refuses is a dial", func(t *testing.T) {
		useTCPTable(t, listening("0.0.0.0:21"), open("192.0.2.10:21", "198.51.100.7:51000"),
			open("192.0.2.10:45678", "198.51.100.7:30080"))
		wantOneWarning(t, passive(t), "firewall.tcp_out", "port 30080")
	})
}

func TestOpenConnectionsGroupPerPort(t *testing.T) {
	sockets := []testSocket{listening("0.0.0.0:8080")}
	for i := 1; i <= 5; i++ {
		sockets = append(sockets, open("192.0.2.10:8080", fmt.Sprintf("198.51.100.%d:51000", i)))
	}
	// A second connection from the first peer counts, but adds no address.
	sockets = append(sockets, open("192.0.2.10:8080", "198.51.100.1:51001"))
	useTCPTable(t, sockets...)
	wantOneWarning(t, openConnConfig(t), "firewall.tcp_in",
		"6 connections are open", "from 198.51.100.1, 198.51.100.2, 198.51.100.3 and 2 more,")
}

func TestOpenConnectionsCapWarnings(t *testing.T) {
	var sockets []testSocket
	for i := 0; i < maxOpenConnectionWarnings+3; i++ {
		sockets = append(sockets, open(fmt.Sprintf("192.0.2.10:%d", 45000+i), fmt.Sprintf("192.0.2.20:%d", 30000+i)))
	}
	useTCPTable(t, sockets...)
	got := openConnWarnings(openConnConfig(t))
	if len(got) != maxOpenConnectionWarnings+1 {
		t.Fatalf("want %d port warnings and one summary, got %d: %v", maxOpenConnectionWarnings, len(got), got)
	}
	if !strings.Contains(got[0].Message, "port 30000") {
		t.Errorf("warnings should start at the lowest port, got %q", got[0].Message)
	}
	last := got[len(got)-1]
	if last.Field != "firewall" || !strings.Contains(last.Message, "3 more ports") {
		t.Errorf("summary should count the 3 ports left out, got %q: %q", last.Field, last.Message)
	}
}

func TestOpenConnectionsInboundBeforeOutbound(t *testing.T) {
	useTCPTable(t, append(append([]testSocket{}, backendDial...), proxyClient...)...)
	got := openConnWarnings(openConnConfig(t))
	if len(got) != 2 || got[0].Field != "firewall.tcp_in" || got[1].Field != "firewall.tcp_out" {
		t.Fatalf("want the inbound warning, then the outbound one, got %v", got)
	}
}

// The probe has to reach every surface an operator reads before enabling the
// firewall: csm doctor and the Web UI save use the section, validate --deep
// the whole list.
func TestValidateDeepIncludesOpenConnections(t *testing.T) {
	useMissingSSHDConfig(t)
	useTCPTable(t, proxyClient...)
	cfg := openConnConfig(t)
	for name, results := range map[string][]ValidationResult{
		"ValidateDeepSection": ValidateDeepSection(cfg, "firewall"),
		"ValidateDeep":        ValidateDeep(cfg),
	} {
		res, ok := findResult(results, "warn", "firewall.tcp_in")
		if !ok || !strings.Contains(res.Message, "port 8080") {
			t.Errorf("%s should carry the open-connection warning, got %v", name, results)
		}
	}
}

func TestOpenConnectionsListenerTable(t *testing.T) {
	for _, tc := range []struct {
		name, listener, local, remote string
	}{
		{"IPv4 listener and IPv6 dial", "0.0.0.0:45678", "[2001:db8::10]:45678", "[2001:db8::20]:30080"},
		{"IPv6 listener and IPv4 dial", "[::]:45678", "192.0.2.10:45678", "192.0.2.20:30080"},
		{"IPv4 listener and mapped dial", "192.0.2.10:45678", "[::ffff:192.0.2.10]:45678", "[::ffff:192.0.2.20]:30080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTCPTable(t, listening(tc.listener), open(tc.local, tc.remote))
			cfg := openConnConfig(t)
			cfg.Firewall.IPv6 = true
			cfg.Firewall.TCPIn = append(cfg.Firewall.TCPIn, 45678)
			wantOneWarning(t, cfg, "firewall.tcp_out", "port 30080")
			cfg.Firewall.TCPIn = nil
			cfg.Firewall.TCPOut = []int{30080}
			wantNoWarning(t, cfg)
		})
	}
}

func TestOpenConnectionsDialToServedPeer(t *testing.T) {
	for _, tc := range []struct {
		name, listener, local string
	}{
		{"infra client", "192.0.2.10:443", "192.0.2.10:45678"},
		{"web client with overlapping ephemeral port", "192.0.2.10:443", "192.0.2.10:50000"},
		{"FTP on a different address", "192.0.2.11:21", "192.0.2.10:50000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTCPTable(t, listening(tc.listener), open(tc.listener, "198.51.100.7:51000"), open(tc.local, "198.51.100.7:30080"))
			cfg := openConnConfig(t)
			cfg.InfraIPs = []string{"198.51.100.7"}
			cfg.Firewall.PassiveFTPStart, cfg.Firewall.PassiveFTPEnd = 49152, 65534
			wantOneWarning(t, cfg, "firewall.tcp_out", "port 30080")
		})
	}
}

func TestOpenConnectionsFTPSMappedClient(t *testing.T) {
	useTCPTable(t, listening("[::]:990"), open("[::ffff:192.0.2.10]:990", "[::ffff:198.51.100.7]:51000"),
		open("192.0.2.10:50000", "198.51.100.7:61522"))
	cfg := openConnConfig(t)
	cfg.Firewall.TCPIn = []int{990}
	cfg.Firewall.PassiveFTPStart, cfg.Firewall.PassiveFTPEnd = 50000, 50001
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsRestrictedOutsidePublicList(t *testing.T) {
	useTCPTable(t, proxyClient...)
	cfg := openConnConfig(t)
	cfg.Firewall.RestrictedTCP = []int{8080}
	wantOneWarning(t, cfg, "firewall.restricted_tcp", "port 8080", "tcp_in_allow")
	cfg.Firewall.PassiveFTPStart, cfg.Firewall.PassiveFTPEnd = 8079, 8080
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsSavedAllowsMatchRestoredSets(t *testing.T) {
	useTCPTable(t, proxyClient...)
	for _, state := range []string{
		`{"allowed":[{"ip":"198.51.100.0/24"}]}`,
		`{"port_allowed":[{"ip":"198.51.100.7","port":0}]}`,
		`{"port_allowed":[{"ip":"198.51.100.0/24","port":8080}]}`,
	} {
		cfg := openConnConfig(t)
		writeFirewallState(t, cfg, "state.json", state)
		wantOneWarning(t, cfg, "firewall.tcp_in", "port 8080")
	}
	cfg := openConnConfig(t)
	// The engine seeds the whole-address set from every allowed row.
	writeFirewallState(t, cfg, "state.json", `{"allowed":[{"ip":"198.51.100.7","port":22}]}`)
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsInboundOrder(t *testing.T) {
	useTCPTable(t, proxyClient...)
	cfg := openConnConfig(t)
	cfg.Firewall.TCPIn = []int{8080}
	cfg.Firewall.CountryBlock = []string{"us"}
	cfg.Firewall.CountryDBPath = t.TempDir()
	if err := os.WriteFile(filepath.Join(cfg.Firewall.CountryDBPath, "US.cidr"), []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantOneWarning(t, cfg, "firewall.country_block", "port 8080", "198.51.100.7")
	writeFirewallState(t, cfg, "state.json", `{"port_allowed":[{"ip":"198.51.100.7","port":8080}]}`)
	wantNoWarning(t, cfg)
	cfg.InfraIPs = []string{"office.example.com"}
	cfg.Firewall.DynDNSHosts = []string{"office.example.com"}
	writeFirewallState(t, cfg, "state.json", `{"allowed":[{"ip":"198.51.100.7","source":"dyndns"}]}`)
	wantNoWarning(t, cfg)
	cfg.Firewall.TCPInAllow = []firewall.InAllowRule{{Port: 8080, Sources: []string{"198.51.100.7"}}}
	wantNoWarning(t, cfg)
	cfg.Firewall.TCPInAllow = nil
	cfg.InfraIPs = []string{"198.51.100.7"}
	wantNoWarning(t, cfg)
}

// A blocked peer's sockets stay open until they time out. The block is
// deliberate, so it is never reported, whatever the port policy says.
func TestOpenConnectionsBlockedPeerIsNotReported(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		tcpIn       []int
	}{
		{"address block on an open port", `{"blocked":[{"ip":"198.51.100.7"}]}`, []int{8080}},
		{"address block on a closed port", `{"blocked":[{"ip":"198.51.100.7"}]}`, []int{22}},
		{"subnet block on an open port", `{"blocked_nets":[{"cidr":"198.51.100.0/24"}]}`, []int{8080}},
		{"subnet block on a closed port", `{"blocked_nets":[{"cidr":"198.51.100.0/24"}]}`, []int{22}},
		{"blocked country as well", `{"blocked":[{"ip":"198.51.100.7"}]}`, []int{8080}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTCPTable(t, proxyClient...)
			cfg := openConnConfig(t)
			cfg.Firewall.TCPIn = tc.tcpIn
			cfg.Firewall.CountryBlock = []string{"US"}
			cfg.Firewall.CountryDBPath = t.TempDir()
			if err := os.WriteFile(filepath.Join(cfg.Firewall.CountryDBPath, "US.cidr"), []byte("198.51.100.0/24\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			writeFirewallState(t, cfg, "state.json", tc.state)
			wantNoWarning(t, cfg)
		})
	}
}

// Another peer on the same closed port is still reported next to a blocked one.
func TestOpenConnectionsBlockedPeerDoesNotHideOthers(t *testing.T) {
	useTCPTable(t, append(append([]testSocket{}, proxyClient...), open("192.0.2.10:8080", "203.0.113.4:51000"))...)
	cfg := openConnConfig(t)
	writeFirewallState(t, cfg, "state.json", `{"blocked":[{"ip":"198.51.100.7"}]}`)
	got := openConnWarnings(cfg)
	if len(got) != 1 || !strings.Contains(got[0].Message, "203.0.113.4") || strings.Contains(got[0].Message, "198.51.100.7") {
		t.Fatalf("want one warning naming only the peer that is not blocked, got %v", got)
	}
}

func TestOpenConnectionsCloudflareFamilies(t *testing.T) {
	useTCPTable(t, listening("[::]:80"), open("[2001:db8::10]:80", "[2001:db8:1::7]:51000"))
	cfg := openConnConfig(t)
	cfg.Cloudflare.Enabled = true
	cfg.Firewall.IPv6 = true
	cfg.Firewall.TCP6In = []int{22}
	for _, cache := range []string{"# ipv4\n2001:db8:1::/64\n", "# ipv6\n2001:db8:1::7\n"} {
		writeFirewallState(t, cfg, "cf_whitelist.txt", cache)
		wantOneWarning(t, cfg, "firewall.tcp6_in", "port 80")
	}
	writeFirewallState(t, cfg, "state.json", `{"blocked":[{"ip":"2001:db8:1::7"}]}`)
	writeFirewallState(t, cfg, "cf_whitelist.txt", "# ipv6\n2001:db8:1::/64\n")
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsSummaryCountsDistinctPorts(t *testing.T) {
	var sockets []testSocket
	for i := range maxOpenConnectionWarnings {
		sockets = append(sockets, open(fmt.Sprintf("192.0.2.10:%d", 45000+i), fmt.Sprintf("192.0.2.20:%d", 30000+i)))
	}
	sockets = append(sockets, open("192.0.2.10:46000", "192.0.2.20:31000"), open("[2001:db8::10]:46000", "[2001:db8::20]:31000"))
	useTCPTable(t, sockets...)
	cfg := openConnConfig(t)
	cfg.Firewall.IPv6 = true
	cfg.Firewall.TCP6Out = []int{443}
	got := openConnWarnings(cfg)
	if len(got) != maxOpenConnectionWarnings+1 || !strings.Contains(got[maxOpenConnectionWarnings].Message, "1 more port has") {
		t.Fatalf("want one omitted port for both families, got %v", got)
	}
}

func TestOpenConnectionsIgnoreInvalidRows(t *testing.T) {
	useTCPTable(t, backendDial...)
	bad := "1: " + procAddr(t, "192.0.2.10:45678") + " " + procAddr(t, "192.0.2.20:0") + " 01\n"
	if err := os.WriteFile(filepath.Join(procNetPath, "tcp6"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	wantOneWarning(t, openConnConfig(t), "firewall.tcp_out", "port 30080")
}

func TestOpenConnectionsCountryUsesUpdateDirectory(t *testing.T) {
	useTCPTable(t, listening("[::]:443"), open("[2001:db8::10]:443", "[2001:db8:1::7]:51000"))
	cfg := openConnConfig(t)
	cfg.Firewall.IPv6 = true
	cfg.Firewall.CountryBlock = []string{"US"}
	dir := filepath.Join(cfg.StatePath, "geoip")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "US.cidr6"), []byte("2001:db8:1::/64\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantOneWarning(t, cfg, "firewall.country_block", "port 443", "2001:db8:1::7")
	cfg.Firewall.IPv6 = false
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsFTPDataAllowedPerPort(t *testing.T) {
	useTCPTable(t, listening("192.0.2.10:21"), open("192.0.2.10:21", "198.51.100.7:51000"),
		open("192.0.2.10:50000", "198.51.100.7:61522"))
	cfg := openConnConfig(t)
	cfg.Firewall.TCPIn = []int{21, 50000}
	wantNoWarning(t, cfg)
	cfg.Firewall.TCPIn = []int{21}
	cfg.Firewall.TCPInAllow = []firewall.InAllowRule{{Port: 50000, Sources: []string{"198.51.100.7"}}}
	wantNoWarning(t, cfg)
}

func TestOpenConnectionsMappedWildcardDoesNotServeNativeIPv6(t *testing.T) {
	useTCPTable(t, listening("[::ffff:0.0.0.0]:45678"), open("[2001:db8::10]:45678", "[2001:db8::20]:30080"))
	cfg := openConnConfig(t)
	cfg.Firewall.IPv6 = true
	wantOneWarning(t, cfg, "firewall.tcp_out", "port 30080")
}
