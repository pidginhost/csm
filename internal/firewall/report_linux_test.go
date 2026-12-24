//go:build linux

package firewall

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// reportRefused is how a new report reads the answer: unknown refuses too.
func reportRefused(e *Engine, addr net.IP) bool {
	protected, known := e.ReportProtection(addr)
	return protected || !known
}

func TestReportProtectedUsesCurrentAllows(t *testing.T) {
	const ip = "192.0.2.10"
	addr := net.ParseIP(ip)
	clock := &expiryTestClock{now: time.Now()}
	e := &Engine{cfg: &FirewallConfig{}, statePath: t.TempDir(), expiryClock: clock.Now}
	state := FirewallState{Allowed: []AllowedEntry{{IP: "192.0.2.0/24", ExpiresAt: clock.now.Add(time.Minute)}}}
	writeRawFirewallState(t, e, state)
	// Warm the ordinary cache before checking the range and its expiry.
	e.IsAllowed(ip)
	if !reportRefused(e, addr) {
		t.Fatal("cached range did not protect address")
	}
	clock.now = clock.now.Add(time.Minute)
	if reportRefused(e, addr) {
		t.Fatal("cached range still protected address at expiry")
	}
	if err := os.WriteFile(filepath.Join(e.statePath, "state.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if !reportRefused(e, addr) {
		t.Fatal("used stale cache after a read error")
	}

	current := FirewallState{}
	e.lifecycle = &Lifecycle{Store: committedStateOnlyStore{current: &current}}
	if reportRefused(e, addr) {
		t.Fatal("ignored readable committed state")
	}
	current.PortAllowed = []PortAllowEntry{{IP: ip, Port: 22, Proto: "tcp"}}
	if !reportRefused(e, addr) {
		t.Fatal("missed committed port allow")
	}
	e.lifecycle.Store = unreadableSprayStore{err: errors.New("state unavailable")}
	if !reportRefused(e, net.ParseIP("203.0.113.1")) {
		t.Fatal("reported without committed state")
	}
}
