//go:build linux

package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func writeRawFirewallState(t *testing.T, e *Engine, state FirewallState) {
	t.Helper()
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(e.statePath, "state.json"), data, 0o600); err != nil {
		t.Fatalf("write state.json: %v", err)
	}
}

func readRawFirewallState(t *testing.T, e *Engine) FirewallState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.statePath, "state.json"))
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var state FirewallState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode state.json: %v", err)
	}
	return state
}

func anonymousIPv4Set(name string) *nftables.Set {
	return &nftables.Set{
		Table:     &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet},
		Name:      name,
		KeyType:   nftables.TypeIPAddr,
		Anonymous: true,
	}
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stderr: %v", err)
	}
	os.Stderr = w
	defer func() {
		os.Stderr = old
		_ = r.Close()
	}()

	fn()
	if closeErr := w.Close(); closeErr != nil {
		t.Fatalf("close stderr writer: %v", closeErr)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read captured stderr: %v", err)
	}
	return string(out)
}

func TestCleanExpiredAllowsUsesRawStateForMixedSourceExpiry(t *testing.T) {
	e := &Engine{
		conn:      &nftables.Conn{},
		statePath: t.TempDir(),
		cfg:       &FirewallConfig{},
	}
	// Seed state.json directly: saveAllowedEntry calls loadStateFile
	// which prunes expired entries before append, so the expired row
	// would never reach disk. CleanExpiredAllows is the function under
	// test; it needs to see the raw expired row as if a prior daemon
	// had already written it.
	writeRawFirewallState(t, e, FirewallState{
		Allowed: []AllowedEntry{
			{IP: "10.0.0.42", Reason: "expired cli", Source: SourceCLI, ExpiresAt: time.Now().Add(-time.Hour)},
			{IP: "10.0.0.42", Reason: "active dyndns", Source: SourceDynDNS, ExpiresAt: time.Now().Add(time.Hour)},
		},
	})

	if removed := e.CleanExpiredAllows(); removed != 1 {
		t.Fatalf("CleanExpiredAllows removed %d, want 1", removed)
	}

	state := readRawFirewallState(t, e)
	if len(state.Allowed) != 1 {
		t.Fatalf("allowed entries = %d, want 1: %+v", len(state.Allowed), state.Allowed)
	}
	if state.Allowed[0].Source != SourceDynDNS {
		t.Fatalf("remaining source = %q, want %q", state.Allowed[0].Source, SourceDynDNS)
	}
}

func TestCleanExpiredAllowsKeepsCanonicalActiveAllow(t *testing.T) {
	e := &Engine{
		conn:       &nftables.Conn{},
		statePath:  t.TempDir(),
		cfg:        &FirewallConfig{},
		setAllowed: anonymousIPv4Set("allowed_ips"),
	}
	writeRawFirewallState(t, e, FirewallState{
		Allowed: []AllowedEntry{
			{IP: "::ffff:10.0.0.42", Reason: "expired cli", Source: SourceCLI, ExpiresAt: time.Now().Add(-time.Hour)},
			{IP: "10.0.0.42", Reason: "active dyndns", Source: SourceDynDNS, ExpiresAt: time.Now().Add(time.Hour)},
		},
	})

	if removed := e.CleanExpiredAllows(); removed != 1 {
		t.Fatalf("CleanExpiredAllows removed %d, want 1", removed)
	}

	state := readRawFirewallState(t, e)
	if len(state.Allowed) != 1 {
		t.Fatalf("allowed entries = %d, want 1: %+v", len(state.Allowed), state.Allowed)
	}
	if state.Allowed[0].IP != "10.0.0.42" || state.Allowed[0].Source != SourceDynDNS {
		t.Fatalf("remaining allow = %+v, want active canonical dyndns row", state.Allowed[0])
	}
}

func TestCleanExpiredAllowsQueueErrorKeepsState(t *testing.T) {
	e := &Engine{
		conn:       &nftables.Conn{},
		statePath:  t.TempDir(),
		cfg:        &FirewallConfig{},
		setAllowed: anonymousIPv4Set("allowed_ips"),
	}
	if err := e.saveAllowedEntry(AllowedEntry{
		IP:        "10.0.0.43",
		Reason:    "expired cli",
		Source:    SourceCLI,
		ExpiresAt: time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	var removed int
	stderr := captureStderr(t, func() {
		removed = e.CleanExpiredAllows()
	})
	if removed != 0 {
		t.Fatalf("CleanExpiredAllows removed %d after queue error, want 0", removed)
	}
	if !strings.Contains(stderr, "firewall: expired-allow cleanup failed: removing allow for 10.0.0.43") {
		t.Fatalf("stderr missing nft cleanup error, got %q", stderr)
	}

	state := readRawFirewallState(t, e)
	if len(state.Allowed) != 1 {
		t.Fatalf("allowed entries after queue error = %d, want 1", len(state.Allowed))
	}
}

// An expired allow whose address family has no kernel set (IPv6 with v6
// disabled) has nothing to delete from the kernel; the state row must still
// be dropped instead of surviving every cleanup tick forever.
func TestCleanExpiredAllowsDropsRowWithoutKernelSet(t *testing.T) {
	e := &Engine{
		conn:      &nftables.Conn{},
		statePath: t.TempDir(),
		cfg:       &FirewallConfig{},
	}
	writeRawFirewallState(t, e, FirewallState{
		Allowed: []AllowedEntry{
			{IP: "2001:db8::5", Reason: "expired v6", Source: SourceCLI, ExpiresAt: time.Now().Add(-time.Hour)},
		},
	})

	if removed := e.CleanExpiredAllows(); removed != 1 {
		t.Fatalf("CleanExpiredAllows removed %d, want 1", removed)
	}
	state := readRawFirewallState(t, e)
	if len(state.Allowed) != 0 {
		t.Fatalf("expired allow without kernel set survived cleanup: %+v", state.Allowed)
	}
}

func TestCleanExpiredSubnetsUsesRawState(t *testing.T) {
	e := &Engine{
		conn:      &nftables.Conn{},
		statePath: t.TempDir(),
		cfg:       &FirewallConfig{},
	}
	future := time.Now().Add(time.Hour)
	_ = e.saveState(&FirewallState{
		BlockedNet: []SubnetEntry{
			{CIDR: "192.0.2.0/24", Reason: "expired", ExpiresAt: time.Now().Add(-time.Hour)},
			{CIDR: "198.51.100.0/24", Reason: "active", ExpiresAt: future},
		},
	})

	if removed := e.CleanExpiredSubnets(); removed != 1 {
		t.Fatalf("CleanExpiredSubnets removed %d, want 1", removed)
	}

	state := readRawFirewallState(t, e)
	if len(state.BlockedNet) != 1 {
		t.Fatalf("blocked subnets = %d, want 1: %+v", len(state.BlockedNet), state.BlockedNet)
	}
	if state.BlockedNet[0].CIDR != "198.51.100.0/24" {
		t.Fatalf("remaining CIDR = %q, want 198.51.100.0/24", state.BlockedNet[0].CIDR)
	}
}

func TestAllowMethodsReturnBlockedDeleteQueueError(t *testing.T) {
	tests := []struct {
		name string
		call func(*Engine) error
	}{
		{
			name: "AllowIP",
			call: func(e *Engine) error {
				return e.AllowIP("10.0.0.44", "manual", "")
			},
		},
		{
			name: "TempAllowIP",
			call: func(e *Engine) error {
				return e.TempAllowIP("10.0.0.44", "manual", "", time.Minute)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := &Engine{
				conn:       &nftables.Conn{},
				statePath:  t.TempDir(),
				cfg:        &FirewallConfig{},
				setBlocked: anonymousIPv4Set("blocked_ips"),
				setAllowed: anonymousIPv4Set("allowed_ips"),
			}
			_ = e.saveBlockedEntry(BlockedEntry{
				IP:        "10.0.0.44",
				Reason:    "test block",
				BlockedAt: time.Now(),
			})

			err := tc.call(e)
			if err == nil || !strings.Contains(err.Error(), "removing from blocked set") {
				t.Fatalf("%s error = %v, want blocked-delete error", tc.name, err)
			}
			if !strings.Contains(err.Error(), "anonymous sets cannot be updated") {
				t.Fatalf("%s error = %v, want anonymous-set update error", tc.name, err)
			}

			state := readRawFirewallState(t, e)
			if len(state.Blocked) != 1 {
				t.Fatalf("blocked entries after failed %s = %d, want 1", tc.name, len(state.Blocked))
			}
			if len(state.Allowed) != 0 {
				t.Fatalf("allowed entries after failed %s = %d, want 0", tc.name, len(state.Allowed))
			}
		})
	}
}

func TestAddElementsChunkedReturnsQueueError(t *testing.T) {
	e := &Engine{conn: &nftables.Conn{}}
	err := e.addElementsChunked(anonymousIPv4Set("blocked_ips"), []nftables.SetElement{
		{Key: []byte{10, 0, 0, 45}},
	})
	if err == nil || !strings.Contains(err.Error(), "adding initial elements") {
		t.Fatalf("addElementsChunked error = %v, want queue error", err)
	}
}

// The allow and range sets carry no kernel timeout. A change saved between
// expiry and cleanup must leave cleanup the rows whose elements still exist.
func TestExpiredRowsOutliveUnrelatedChangesUntilCleanup(t *testing.T) {
	block := func(e *Engine, ip string) error {
		_, err := e.BlockIPOutcome(ip, "test", time.Hour)
		return err
	}
	for name, change := range map[string]func(*Engine) error{
		"none":           func(*Engine) error { return nil },
		"unblock":        func(e *Engine) error { return e.UnblockIP("203.0.113.9") },
		"block":          func(e *Engine) error { return block(e, "203.0.113.9") },
		"allow":          func(e *Engine) error { return e.AllowIP("203.0.113.9", "test", SourceCLI) },
		"remove allow":   func(e *Engine) error { return e.RemoveAllowIP("203.0.113.9") },
		"remove source":  func(e *Engine) error { return e.RemoveAllowIPBySource("203.0.113.9", SourceDynDNS) },
		"allow port":     func(e *Engine) error { return e.AllowIPPort("203.0.113.9", 22, "tcp", "test", SourceCLI) },
		"flush":          func(e *Engine) error { return e.FlushBlocked() },
		"block subnet":   func(e *Engine) error { return e.BlockSubnet("203.0.113.0/28", "test", 0) },
		"unblock subnet": func(e *Engine) error { return e.UnblockSubnet("203.0.113.0/28") },
		"two changes": func(e *Engine) error {
			return errors.Join(block(e, "203.0.113.9"), e.UnblockIP("203.0.113.9"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			conn, captured := nftConnCapturingRules(t)
			e := newBlockedSetWireTestEngine(t, conn)
			now := time.Now()
			e.expiryClock = func() time.Time { return now }
			e.setAllowed = &nftables.Set{Table: e.table, Name: "allowed_ips", KeyType: nftables.TypeIPAddr}
			e.setBlockedNet = &nftables.Set{Table: e.table, Name: "blocked_nets", KeyType: nftables.TypeIPAddr, Interval: true}
			if err := e.TempAllowIP("192.0.2.10", "contractor", SourceCLI, time.Millisecond); err != nil {
				t.Fatal(err)
			}
			if err := e.BlockSubnet("198.51.100.0/24", "manual", time.Millisecond); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Millisecond)
			now = now.Add(time.Second)
			if err := change(e); err != nil {
				t.Fatal(err)
			}
			if e.IsAllowed("192.0.2.10") || e.IsSubnetBlocked("198.51.100.0/24") {
				t.Fatal("an expired row is reported as active")
			}

			*captured = nil
			if n := e.CleanExpiredAllows(); n != 1 {
				t.Errorf("allows cleaned = %d, want 1", n)
			}
			if n := setMessages(*captured, unix.NFT_MSG_DELSETELEM, "allowed_ips"); n != 1 {
				t.Errorf("kernel allow deletes = %d, want 1", n)
			}
			if n := e.CleanExpiredSubnets(); n != 1 {
				t.Errorf("subnets cleaned = %d, want 1", n)
			}
			if n := setMessages(*captured, unix.NFT_MSG_DELSETELEM, "blocked_nets"); n != 1 {
				t.Errorf("kernel subnet rebuilds = %d, want 1", n)
			}
			if a, s := e.CleanExpiredAllows(), e.CleanExpiredSubnets(); a != 0 || s != 0 {
				t.Errorf("second cleanup removed %d allows and %d subnets, want none", a, s)
			}
			for _, row := range readRawFirewallState(t, e).Allowed {
				if row.IP == "192.0.2.10" {
					t.Error("cleanup left the expired allow in state")
				}
			}
		})
	}
}

// A renewed allow replaces the expired row it renews.
func TestRenewedAllowReplacesExpiredRow(t *testing.T) {
	conn, _ := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = nil
	e.setAllowed = &nftables.Set{Table: e.table, Name: "allowed_ips", KeyType: nftables.TypeIPAddr}
	if err := e.TempAllowIP("192.0.2.10", "contractor", SourceCLI, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	if err := e.TempAllowIP("192.0.2.10", "contractor", SourceCLI, time.Hour); err != nil {
		t.Fatal(err)
	}
	if rows := readRawFirewallState(t, e).Allowed; len(rows) != 1 {
		t.Fatalf("allow rows = %+v, want only the renewed one", rows)
	}
	if n := e.CleanExpiredAllows(); n != 0 || !e.IsAllowed("192.0.2.10") {
		t.Fatalf("cleanup removed %d rows, renewed allow active = %v", n, e.IsAllowed("192.0.2.10"))
	}
}

func setMessages(msgs []netlink.Message, op int, set string) int {
	n := 0
	for _, m := range msgs {
		if m.Header.Type == netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8|op) && bytes.Contains(m.Data, []byte(set+"\x00")) {
			n++
		}
	}
	return n
}
