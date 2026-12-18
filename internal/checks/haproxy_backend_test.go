package checks

import (
	"net"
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
	stubHAProxyBackends(t, func() config.ProxyPorts {
		reads++
		return config.ProxyPorts{Backends: backends}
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

func stubHAProxyBackends(t *testing.T, read func() config.ProxyPorts, clock func() time.Time) {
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
