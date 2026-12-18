package checks

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestHAProxyConfigPorts(t *testing.T) {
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
