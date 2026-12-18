package checks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

func TestHAProxyConfigPorts(t *testing.T) {
	haproxyProcs(t)
	cfg := `
global
    stats socket /run/haproxy/admin.sock mode 660
defaults
    mode http
frontend web
    bind *:80
    bind :443,:8443 ssl crt /etc/ssl/site.pem
    bind ipv4@192.0.2.10:9000-9002 name ranged
    bind [::]:8444 v4v6
    bind :::8445 v6only
    bind 2001:db8::10:8446
    bind ipv6@:8447
    bind 127.0.0.1:8500        # loopback: no other host connects
    bind [::1]:8501
    bind localhost:8502
    bind /run/haproxy/web.sock
    bind unix@/run/haproxy/web2.sock
    bind abns@web
    bind fd@3
    bind quic4@:8503           # UDP
    bind "${LISTEN}"
    bind :1024-65000           # too wide to list
    bind :0
    bind
listen stats
    bind *:8404
    server local 127.0.0.1:9100
backend app
    server a1 198.51.100.5:30080 check
    server a2 198.51.100.6:30080 check port 30081
    server a3 app.example.com:30443 ssl verify none
    server a4 [2001:db8::5]:30080
    server a5 ipv4@198.51.100.7:30090
    server a6 198.51.100.8          # port of the client connection
    server a7 unix@/run/app.sock
    server a8 /run/app2.sock
    server a9 "${BACKEND}:30080"
    server a10 198.51.100.9:+10     # relative to the client port
    server-template pool 1-3 pool.example.com:30100 check
    server
peers cluster
    server lb2 198.51.100.20:10000
`
	got := haproxyConfigPorts(cfg)
	wantListen := []config.ProxyListen{
		{Port: 80, IPv4: true}, {Port: 443, IPv4: true}, {Port: 8443, IPv4: true},
		{Port: 9000, IPv4: true}, {Port: 9001, IPv4: true}, {Port: 9002, IPv4: true},
		{Port: 8444, IPv4: true, IPv6: true}, {Port: 8445, IPv6: true}, {Port: 8446, IPv6: true},
		{Port: 8447, IPv6: true}, {Port: 8404, IPv4: true},
	}
	if !slices.Equal(got.Listen, wantListen) {
		t.Errorf("listen:\n got %+v\nwant %+v", got.Listen, wantListen)
	}
	wantBackends := []config.ProxyBackend{
		{Host: "127.0.0.1", Port: 9100},
		{Host: "198.51.100.5", Port: 30080}, {Host: "198.51.100.6", Port: 30080},
		{Host: "app.example.com", Port: 30443}, {Host: "2001:db8::5", Port: 30080},
		{Host: "198.51.100.7", Port: 30090}, {Host: "pool.example.com", Port: 30100},
		{Host: "198.51.100.20", Port: 10000},
	}
	if !slices.Equal(got.Backends, wantBackends) {
		t.Errorf("backends:\n got %+v\nwant %+v", got.Backends, wantBackends)
	}
}

func TestHAProxyPortsIgnoreAmbiguousAddresses(t *testing.T) {
	haproxyProcs(t)
	got := haproxyConfigPorts(`
frontend web
    bind ipv6@[::1]:8000,tcp6@::1:8001,tcp6@localhost:8002
    bind localhost.:8003
    bind :+8004
    bind :8005-+8006
    bind tcp4@[2001:db8::1]:8007
    bind [2001:db8::2:8008
    bind 192.0.2.999:8009
    bind dgram+ipv4@:8010
    bind 2001:db8::42
backend app
    default-server check port 9001
    server bare 2001:db8::17
    server loop ::1
    server bracket [2001:db8::42]
    server empty 2001:db8::17:
    server relative 2001:db8::17:-12
    server noport 198.51.100.8 port 9002
    server mismatch tcp6@198.51.100.7:9003
    server bad app.example.com:9004:9005
    server bad2 [invalid]:9006
    server bad3 "broken host:9007"
    server bad4 198.51.100.5:9008-9009
    server bad5 stream+unix@local:9010
    server-template bad 3-1 app.example.com:9011
    server-template bad 0 app.example.com:9012
`)
	if len(got.Listen)+len(got.Backends) != 0 {
		t.Errorf("unexpected ports: %+v", got)
	}
}

func TestHAProxyPortsTCPFamilies(t *testing.T) {
	haproxyProcs(t)
	got := haproxyConfigPorts(`
frontend web
    bind stream+ipv4@:8080-8081,ip@192.0.2.1:8082
    bind tcp6@[::]:8083 v4v6
    bind ipv6@:::8084 v6only
    bind mptcp6@[2001:db8::1]:8085
    bind tcp6@[::ffff:192.0.2.1]:8086
    bind [0:0:0:0:0:0:0:0]:8087 v4v6
    bind :65535
backend app
    default-server port 9000
    server s1 stream+ipv6@2001:db8::1:30080
    server s2 mptcp4@198.51.100.7:30081
    server-template s3 1-3 ip@app.example.com:30082 check port 9001
`)
	want := []config.ProxyListen{
		{Port: 8080, IPv4: true}, {Port: 8081, IPv4: true}, {Port: 8082, IPv4: true},
		{Port: 8083, IPv4: true, IPv6: true}, {Port: 8084, IPv6: true},
		{Port: 8085, IPv6: true}, {Port: 8086, IPv4: true},
		{Port: 8087, IPv4: true, IPv6: true}, {Port: 65535, IPv4: true},
	}
	backends := []config.ProxyBackend{
		{Host: "2001:db8::1", Port: 30080}, {Host: "198.51.100.7", Port: 30081},
		{Host: "app.example.com", Port: 30082},
	}
	if !slices.Equal(got.Listen, want) || !slices.Equal(got.Backends, backends) {
		t.Errorf("got %+v, want %+v and %+v", got, want, backends)
	}
}

func TestHAProxyPortsInactiveSections(t *testing.T) {
	haproxyProcs(t)
	got := haproxyConfigPorts(`
defaults
    disabled
frontend offline
    bind :8000
listen active
    enabled
    bind :8001
    .if defined(OTHER)
        bind :8002
    .else
        bind :8003
    .endif
    default-server disabled
    server a 198.51.100.1:9001
    server b 198.51.100.2:9002 enabled
    default-server enabled
    server-template c 1-2 app.example.com:9003 disabled
defaults
listen retired
    bind :8004
    server d 198.51.100.3:9004
    disabled
`)
	if !slices.Equal(got.Listen, []config.ProxyListen{{Port: 8001, IPv4: true}}) ||
		!slices.Equal(got.Backends, []config.ProxyBackend{{Host: "198.51.100.2", Port: 9002}}) {
		t.Errorf("unexpected enabled ports: %+v", got)
	}
}

func TestHAProxyPortsPackagedService(t *testing.T) {
	haproxyConfig(t, `
frontend web
    bind :8080 accept-proxy
backend app
    server a tcp6@app.example.com:9001
    server b tcp4@app.example.com:9002
`)
	t.Cleanup(config.SetProcNetPath(t.TempDir()))
	t.Cleanup(config.SetSSHDConfigPath(filepath.Join(t.TempDir(), "sshd_config")))
	t.Cleanup(config.SetProxyPortsProbe(HAProxyPorts))
	cfg := &config.Config{StatePath: t.TempDir(), Firewall: &firewall.FirewallConfig{
		Enabled: true, TCPIn: []int{22, 8080}, TCPOut: []int{443, 9002}, TCP6Out: []int{443},
	}}
	for _, managed := range []bool{false, true} {
		cfg.Firewall.IPv6 = managed
		for _, results := range [][]config.ValidationResult{config.ValidateDeep(cfg), config.ValidateDeepSection(cfg, "firewall")} {
			var warnings []config.ValidationResult
			for _, r := range results {
				if strings.Contains(r.Message, "haproxy") {
					warnings = append(warnings, r)
				}
			}
			if !managed && len(warnings) != 0 || managed && (len(warnings) != 1 || warnings[0].Field != "firewall.tcp6_out" ||
				warnings[0].Level != "warn" || !strings.Contains(warnings[0].Message, "port 9001")) {
				t.Errorf("IPv6 managed=%t: got %v", managed, warnings)
			}
		}
	}
}

func TestHAProxyPortsWildcardDefault(t *testing.T) {
	haproxyConfig(t, `
frontend web
    bind ipv6@:8000
    bind :::8001 name v6only
    bind [::]:8002 v4v6
    bind tcp6@:8003 v4v6 v6only
`)
	dir := filepath.Join(haproxyProcPath, "sys/net/ipv6")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, setting := range []string{"0", "1"} {
		if err := os.WriteFile(filepath.Join(dir, "bindv6only"), []byte(setting+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		want := []config.ProxyListen{
			{Port: 8000, IPv4: setting == "0", IPv6: true},
			{Port: 8001, IPv4: setting == "0", IPv6: true},
			{Port: 8002, IPv4: true, IPv6: true},
			{Port: 8003, IPv6: true},
		}
		if got := HAProxyPorts().Listen; !slices.Equal(got, want) {
			t.Errorf("bindv6only=%s got %+v, want %+v", setting, got, want)
		}
	}
}

func TestHAProxyNamedBindFamily(t *testing.T) {
	haproxyConfig(t, `
frontend web
    bind web.example.com:8080
    bind tcp4@web.example.com:8081
    bind tcp6@web.example.com:8082
`)
	t.Cleanup(config.SetProcNetPath(t.TempDir()))
	t.Cleanup(config.SetSSHDConfigPath(filepath.Join(t.TempDir(), "sshd_config")))
	t.Cleanup(config.SetProxyPortsProbe(HAProxyPorts))
	cfg := &config.Config{StatePath: t.TempDir(), Firewall: &firewall.FirewallConfig{
		Enabled: true, IPv6: true, TCPIn: []int{22, 8082}, TCP6In: []int{22, 8080, 8081},
	}}
	var got []string
	for _, r := range config.ValidateDeepSection(cfg, "firewall") {
		if strings.Contains(r.Message, "haproxy") {
			got = append(got, r.Field+" "+strings.SplitN(r.Message, ",", 2)[0])
		}
	}
	want := []string{"firewall.tcp_in haproxy listens on port 8081", "firewall.tcp6_in haproxy listens on port 8082"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
