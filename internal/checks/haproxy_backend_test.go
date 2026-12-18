package checks

import (
	"net"
	"os"
	"path/filepath"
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
	b := &haproxyBackends
	previousRead, previousClock := haproxyPortsRead, haproxyClock
	haproxyPortsRead, haproxyClock = read, clock
	b.Lock()
	b.read, b.set = time.Time{}, nil
	b.Unlock()
	t.Cleanup(func() {
		haproxyPortsRead, haproxyClock = previousRead, previousClock
		b.Lock()
		b.read, b.set = time.Time{}, nil
		b.Unlock()
	})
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
