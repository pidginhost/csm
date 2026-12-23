package checks

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

// haproxy dials the backends the operator configured, on whatever port they
// chose. Anything else the same account dials is still reported.
func TestEvaluateConnectionHAProxyBackend(t *testing.T) {
	now := time.Unix(1000, 0)
	backends := []config.ProxyBackend{{Host: "203.0.113.20", Port: 30080}, {Host: "2001:db8::20", Port: 30080}, {Host: "app.example", Port: 30443}}
	reads := 0
	stubHAProxyBackends(t, func() (config.ProxyPorts, bool) {
		reads++
		return config.ProxyPorts{Backends: backends}, true
	}, func() time.Time { return now })

	reported := func(uid uint32, user, dst string, port uint16) bool {
		_, report := EvaluateConnection(&config.Config{}, uid, net.ParseIP(dst), port, 0, "tcp", user)
		return report
	}
	for _, tc := range []struct {
		name string
		uid  uint32
		user string
		dst  string
		port uint16
		want bool
	}{
		{"configured backend", 109, "haproxy", "203.0.113.20", 30080, false},
		{"mapped form of the backend", 109, "haproxy", "::ffff:203.0.113.20", 30080, false},
		{"IPv6 backend", 109, "haproxy", "2001:db8::20", 30080, false},
		{"other port on the backend", 109, "haproxy", "203.0.113.20", 30081, true},
		{"other address on the backend port", 109, "haproxy", "203.0.113.21", 30080, true},
		{"first hosting uid", 1000, "haproxy", "203.0.113.20", 30080, true},
		{"last system uid", 999, "haproxy", "203.0.113.20", 30080, false},
		{"hosting account with the same name", 1001, "haproxy", "203.0.113.20", 30080, true},
		{"another system account", 99, "nobody", "203.0.113.20", 30080, true},
	} {
		if got := reported(tc.uid, tc.user, tc.dst, tc.port); got != tc.want {
			t.Errorf("%s: reported = %v, want %v", tc.name, got, tc.want)
		}
	}

	// A backend added by a reload is picked up on the next miss, but the
	// configuration is not read again for every connection.
	reads = 0
	backends = append(backends, config.ProxyBackend{Host: "203.0.113.30", Port: 30090})
	if !reported(109, "haproxy", "203.0.113.30", 30090) {
		t.Error("configuration read again within the refresh interval")
	}
	now = now.Add(10 * time.Second)
	if reported(109, "haproxy", "203.0.113.30", 30090) {
		t.Error("backend added by a reload still reported")
	}
	for range 50 {
		reported(109, "haproxy", "203.0.113.30", 30090)
		reported(109, "haproxy", "203.0.113.99", 30090)
	}
	if reads != 1 {
		t.Errorf("configuration read %d times, want 1", reads)
	}
}

func stubHAProxyBackends(t *testing.T, read func() (config.ProxyPorts, bool), clock func() time.Time) {
	t.Helper()
	previousRead, previousClock := haproxyPortsRead, haproxyClock
	haproxyPortsRead, haproxyClock = read, clock
	resetProxyBackends(t)
	stubProxyLookup(t, nil)
	// The fixtures belong to the user who runs the tests.
	previousInput := siteConfigInput
	siteConfigInput = func() webConfigInput { return auditWebConfigInput{} }
	t.Cleanup(func() {
		haproxyPortsRead, haproxyClock, siteConfigInput = previousRead, previousClock, previousInput
	})
}

func resetProxyBackends(t *testing.T) {
	reset := func() {
		for _, b := range []*proxyBackends{&haproxyBackends, &nginxBackends} {
			b.Lock()
			b.read, b.set, b.dials, b.names = time.Time{}, nil, proxyDials{}, nil
			b.Unlock()
		}
		nginxRunning = nginxConfigRead{}
	}
	reset()
	t.Cleanup(reset)
}

// proxyLookups is a DNS zone: "ip4 app.example" or "ip app.example" gives
// that query's addresses.
type proxyLookups struct {
	sync.Mutex
	zone  map[string][]string
	asked int
}

func (l *proxyLookups) set(query string, addrs ...string) {
	l.Lock()
	defer l.Unlock()
	l.zone[query] = addrs
}

func (l *proxyLookups) takeAsked() int {
	l.Lock()
	defer l.Unlock()
	n := l.asked
	l.asked = 0
	return n
}

func stubProxyLookup(t *testing.T, zone map[string][]string) *proxyLookups {
	t.Helper()
	l := &proxyLookups{zone: zone}
	previous := proxyLookup
	t.Cleanup(func() { proxyLookup = previous })
	proxyLookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		l.Lock()
		defer l.Unlock()
		l.asked++
		var addrs []netip.Addr
		for _, addr := range l.zone[network+" "+host] {
			addrs = append(addrs, netip.MustParseAddr(addr))
		}
		if len(addrs) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return addrs, nil
	}
	return l
}

func TestHAProxyBackendRunningConfig(t *testing.T) {
	path := haproxyConfig(t, `
frontend web
 bind :8080 accept-proxy
backend app
 server-template s 1-3 [2001:db8::1]:30080
 server retired 192.0.2.3:30080 disabled
 server dns app.example:30080
`)
	now := time.Now()
	stubHAProxyBackends(t, haproxyPortsRead, func() time.Time { return now })
	ip := net.ParseIP("2001:db8::1")
	if !haproxyBackend(109, "haproxy", ip, 30080) || haproxyBackend(109, "haproxy", net.ParseIP("192.0.2.3"), 30080) {
		t.Fatal("wrong backend selection for the packaged service")
	}
	if err := os.WriteFile(path, []byte("backend app\n server new 192.0.2.2:30080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if haproxyBackend(109, "haproxy", net.ParseIP("192.0.2.2"), 30080) {
		t.Error("configuration edited after startup excused a connection")
	}
	// The service has not reloaded: it still dials what it started with.
	if !haproxyBackend(109, "haproxy", ip, 30080) {
		t.Error("backend of the running service reported while an edit waits for a reload")
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	if !haproxyBackend(109, "haproxy", net.ParseIP("192.0.2.2"), 30080) {
		t.Fatal("new running configuration not picked up")
	}
	if haproxyBackend(109, "haproxy", ip, 30080) {
		t.Error("backend removed by the reload still exempt")
	}
	haproxyProcs(t)
	now = now.Add(time.Minute)
	if haproxyBackend(109, "haproxy", net.ParseIP("192.0.2.2"), 30080) {
		t.Error("stopped service excused a connection")
	}
}

func TestHAProxyBackendConcurrentRefresh(t *testing.T) {
	now := time.Now()
	reads := 0
	stubHAProxyBackends(t, func() (config.ProxyPorts, bool) {
		if reads == 0 {
			if !haproxyBackends.TryLock() {
				t.Error("cache locked during process and file reads")
			} else {
				haproxyBackends.Unlock()
			}
		}
		reads++
		return config.ProxyPorts{Backends: []config.ProxyBackend{{Host: "192.0.2.1", Port: 30080}}}, true
	}, func() time.Time { return now })
	ip := net.ParseIP("192.0.2.1")
	if !haproxyBackend(109, "haproxy", ip, 30080) {
		t.Fatal("cold lookup failed")
	}
	now = now.Add(2 * time.Minute)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if !haproxyBackend(109, "haproxy", ip, 30080) {
				t.Error("concurrent lookup missed a backend")
			}
		})
	}
	wg.Wait()
	if reads != 2 {
		t.Errorf("got %d reads, want 2", reads)
	}
}

func TestHAProxyBackendPartialConfig(t *testing.T) {
	path := haproxyConfig(t, "backend app\n server a 192.0.2.1:30080\n")
	haproxyProcs(t, haproxyProc{10, 0, "/usr/sbin/haproxy", haproxyServiceCgroup, []string{"haproxy", "-f", path, "-f", filepath.Join(t.TempDir(), "missing.cfg")}})
	stubHAProxyBackends(t, haproxyPortsRead, time.Now)
	if haproxyBackend(109, "haproxy", net.ParseIP("192.0.2.1"), 30080) {
		t.Fatal("partial configuration excused a connection")
	}
}

// Any host the running configuration names is exempt while its name
// resolves, for the proxy's own account and port only.
func TestHAProxyBackendByName(t *testing.T) {
	haproxyConfig(t, `
backend app
 server a app.example:30080
 server b tcp4@four.example:30081
 server c tcp6@six.example:30082
 server d gone.example:30083
 server e web.example:443
`)
	now := time.Now()
	stubHAProxyBackends(t, haproxyPortsRead, func() time.Time { return now })
	dns := stubProxyLookup(t, map[string][]string{
		"ip app.example":   {"203.0.113.20", "::ffff:203.0.113.21", "2001:db8::20"},
		"ip4 four.example": {"203.0.113.22"},
		"ip6 six.example":  {"2001:db8::22"},
	})
	reported := func(uid uint32, user, dst string, port uint16) bool {
		_, report := EvaluateConnection(&config.Config{}, uid, net.ParseIP(dst), port, 0, "tcp", user)
		return report
	}
	for _, tc := range []struct {
		dst  string
		port uint16
		want bool
	}{
		{"203.0.113.20", 30080, false}, {"203.0.113.21", 30080, false}, {"2001:db8::20", 30080, false},
		{"203.0.113.22", 30081, false}, {"2001:db8::22", 30082, false},
		{"203.0.113.20", 30081, true}, {"203.0.113.23", 30080, true}, {"203.0.113.23", 30083, true},
	} {
		if got := reported(109, "haproxy", tc.dst, tc.port); got != tc.want {
			t.Errorf("%s port %d: reported = %v, want %v", tc.dst, tc.port, got, tc.want)
		}
		if !reported(1001, "haproxy", tc.dst, tc.port) || !reported(99, "nobody", tc.dst, tc.port) {
			t.Errorf("%s port %d: another account not reported", tc.dst, tc.port)
		}
	}
	// One lookup per name, and none for a port that is never reported.
	if asked := dns.takeAsked(); asked != 4 {
		t.Errorf("%d lookups, want 4", asked)
	}

	// A new address counts at the next refresh. The name that failed is
	// left alone for a minute.
	dns.set("ip app.example", "203.0.113.30")
	now = now.Add(5 * time.Second)
	if reported(109, "haproxy", "203.0.113.30", 30080) {
		t.Error("address the name changed to still reported")
	}
	if asked := dns.takeAsked(); asked != 3 {
		t.Errorf("%d lookups, want 3", asked)
	}
	// The proxy keeps the address it resolved when it started.
	if reported(109, "haproxy", "203.0.113.20", 30080) {
		t.Error("address the running proxy resolved earlier reported")
	}
	now = now.Add(proxyNameKeep)
	if reported(109, "haproxy", "203.0.113.30", 30080) || !reported(109, "haproxy", "203.0.113.20", 30080) {
		t.Error("wrong addresses kept once the old answer expired")
	}
	// A name that stops resolving exempts nothing once its answers expire.
	dns.set("ip app.example")
	now = now.Add(proxyNameKeep + time.Second)
	if !reported(109, "haproxy", "203.0.113.30", 30080) {
		t.Error("name that no longer resolves excused a connection")
	}
}

func TestProxyBackendNameLimits(t *testing.T) {
	now := time.Unix(1000, 0)
	var backends []config.ProxyBackend
	zone := make(map[string][]string)
	for i := range proxyNamesMax + 1 {
		host := fmt.Sprintf("n%d.example", i)
		backends = append(backends, config.ProxyBackend{Host: host, Port: 30080}, config.ProxyBackend{Host: host, Port: 30081})
		zone["ip "+host] = []string{fmt.Sprintf("2001:db8:1::%x", i+1)}
	}
	stubHAProxyBackends(t, func() (config.ProxyPorts, bool) {
		return config.ProxyPorts{Backends: backends}, true
	}, func() time.Time { return now })
	dns := stubProxyLookup(t, zone)
	exempt := func(dst string, port uint16) bool { return haproxyBackend(109, "haproxy", net.ParseIP(dst), port) }
	last := fmt.Sprintf("2001:db8:1::%x", proxyNamesMax)
	if !exempt(last, 30080) || !exempt(last, 30081) || exempt(fmt.Sprintf("2001:db8:1::%x", proxyNamesMax+1), 30080) {
		t.Error("wrong names exempt at the limit")
	}
	if asked := dns.takeAsked(); asked != proxyNamesMax {
		t.Errorf("%d lookups, want %d", asked, proxyNamesMax)
	}

	// An oversized answer is cut, and changing answers do not pile up.
	backends = backends[:1]
	for round := range 3 {
		var many []string
		for i := range proxyNameAddrsMax + 1 {
			many = append(many, fmt.Sprintf("2001:db8:2:%x::%x", round, i+1))
		}
		dns.set("ip n0.example", many...)
		now = now.Add(5 * time.Second)
		if !exempt(many[0], 30080) || exempt(many[proxyNameAddrsMax], 30080) {
			t.Errorf("round %d: wrong addresses exempt", round)
		}
		if got := len(haproxyBackends.set); got != proxyNameAddrsMax {
			t.Errorf("round %d: %d addresses kept, want %d", round, got, proxyNameAddrsMax)
		}
	}
	// A name dropped from the configuration takes its addresses along.
	backends = nil
	now = now.Add(time.Minute)
	if exempt("2001:db8:2:2::1", 30080) || len(haproxyBackends.names) != 0 {
		t.Error("name no longer configured still exempt")
	}
}

// A resolver that never answers must not hold up the connection tracker.
func TestProxyBackendLookupDeadline(t *testing.T) {
	haproxyConfig(t, "backend app\n server a app.example:30080\n server b 203.0.113.20:30080\n")
	stubHAProxyBackends(t, haproxyPortsRead, time.Now)
	proxyLookup = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		if left, ok := ctx.Deadline(); !ok || time.Until(left) > proxyLookupBudget {
			t.Error("lookup without a deadline")
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	if haproxyBackend(109, "haproxy", net.ParseIP("203.0.113.21"), 30080) {
		t.Error("unresolved name excused a connection")
	}
	if !haproxyBackend(109, "haproxy", net.ParseIP("203.0.113.20"), 30080) {
		t.Error("literal backend lost to a slow resolver")
	}
	if took := time.Since(start); took > 10*proxyLookupBudget {
		t.Errorf("took %v", took)
	}
}

// Each want was observed on haproxy 2.6 with the same server line.
func TestHAProxyHealthCheckTargets(t *testing.T) {
	haproxyProcs(t)
	for name, tc := range map[string]struct {
		lines string
		want  []string
	}{
		"own port":                 {"server a 192.0.2.2:9001 check port 9002", []string{"192.0.2.2 9002"}},
		"own address":              {"server a 192.0.2.2:9003 check addr 192.0.2.3", []string{"192.0.2.3 9003"}},
		"address with port":        {"server a 192.0.2.2:9004 check addr 192.0.2.3:9005", []string{"192.0.2.3 9005"}},
		"port over address's port": {"server a 192.0.2.2:9004 check addr 192.0.2.3:9005 port 9009", []string{"192.0.2.3 9009"}},
		"server without a port":    {"server a 192.0.2.4 check port 9001", []string{"192.0.2.4 9001"}},
		"relative server port":     {"server a 192.0.2.4:+1 check port 9002", []string{"192.0.2.4 9002"}},
		"IPv6 address":             {"server a 192.0.2.5:9001 check addr [2001:db8::1] port 9001", []string{"2001:db8::1 9001"}},
		"named address":            {"server a 192.0.2.5:9003 check addr health.example port 9003", []string{"health.example 9003"}},
		"last option wins": {"server a 192.0.2.5:9004 check port 9005 addr 192.0.2.6 port 9006 no-check check",
			[]string{"192.0.2.6 9006"}},
		"from default-server": {"default-server check port 9005\nserver a 192.0.2.4:9006\nserver b 192.0.2.4:9007 no-check",
			[]string{"192.0.2.4 9005"}},
		"template":            {"server-template s 1-3 pool.example:9001 check port 9002", []string{"pool.example 9002"}},
		"socket server":       {"server a /run/app.sock check addr 192.0.2.3 port 9002", []string{"192.0.2.3 9002"}},
		"no check":            {"server a 192.0.2.4:9003 port 9004 addr 192.0.2.5", nil},
		"disabled":            {"server a 192.0.2.5:9004 disabled check port 9005", nil},
		"environment port":    {`server a 192.0.2.5:9004 check port "${P}"`, nil},
		"environment address": {`server a 192.0.2.5:9004 check addr "${A}" port 9005`, nil},
		"no fixed port":       {"server a 192.0.2.5:+1 check", nil},
		"names spelling options": {"server a 192.0.2.5:9004 check cookie no-check sni addr resolvers port",
			[]string{"192.0.2.5 9004"}},
	} {
		var got []string
		for _, b := range haproxyConfigPorts("backend app\n" + tc.lines + "\n").Checks {
			got = append(got, fmt.Sprintf("%s %d", b.Host, b.Port))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	// Defaults reach the sections after them, not a later defaults section.
	inherited := haproxyConfigPorts("defaults\n default-server check port 9002\nbackend a\n server a 192.0.2.2:9001\n" +
		"defaults\nbackend b\n server b 192.0.2.3:9001\n").Checks
	if len(inherited) != 1 || inherited[0].Host != "192.0.2.2" {
		t.Errorf("inherited checks: %+v", inherited)
	}
}

func TestEvaluateConnectionHAProxyHealthCheck(t *testing.T) {
	haproxyConfig(t, "backend app\n server a 203.0.113.20:30080 check addr 203.0.113.21 port 30081\n")
	stubHAProxyBackends(t, haproxyPortsRead, time.Now)
	for _, tc := range []struct {
		uid  uint32
		user string
		dst  string
		port uint16
		want bool
	}{
		{109, "haproxy", "203.0.113.21", 30081, false},
		{109, "haproxy", "203.0.113.20", 30080, false},
		{109, "haproxy", "203.0.113.20", 30081, true},
		{109, "haproxy", "203.0.113.22", 30081, true},
		{99, "nobody", "203.0.113.21", 30081, true},
		{1001, "haproxy", "203.0.113.21", 30081, true},
	} {
		if _, got := EvaluateConnection(&config.Config{}, tc.uid, net.ParseIP(tc.dst), tc.port, 0, "tcp", tc.user); got != tc.want {
			t.Errorf("%s to %s port %d: reported = %v, want %v", tc.user, tc.dst, tc.port, got, tc.want)
		}
	}
}
