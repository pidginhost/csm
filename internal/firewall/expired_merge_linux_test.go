//go:build linux

package firewall

import (
	"fmt"
	"testing"
	"time"
)

func TestExpiredRowMergeScalesWithRows(t *testing.T) {
	const n = 200
	var e Engine
	expired := time.Now().Add(-time.Hour)
	for i := 1; i <= n; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		e.expiredRows.Allowed = append(e.expiredRows.Allowed, AllowedEntry{IP: ip, Source: SourceCLI, ExpiresAt: expired})
		e.expiredRows.BlockedNet = append(e.expiredRows.BlockedNet, SubnetEntry{CIDR: ip + "/32", ExpiresAt: expired})
	}
	var state FirewallState
	allocs := testing.AllocsPerRun(3, func() {
		state = FirewallState{
			Allowed:    []AllowedEntry{{IP: "::ffff:192.0.2.1", Source: SourceCLI}, {IP: "192.0.2.2", Source: SourceDynDNS}},
			BlockedNet: []SubnetEntry{{CIDR: "192.0.2.1/32"}, {CIDR: "192.0.2.2/32", ActionID: "owned"}},
		}
		e.keepExpiredRowsLocked(&state)
	})
	if len(state.Allowed) != n+1 || len(state.BlockedNet) != n+1 ||
		state.Allowed[2].IP != "192.0.2.2" || state.BlockedNet[2].CIDR != "192.0.2.2/32" {
		t.Fatalf("wrong replacement or ownership after merge: %d allows, %d ranges", len(state.Allowed), len(state.BlockedNet))
	}
	// A repeated scan canonicalizes each address once per pair while
	// holding the engine lock. Leave room for several allocations per row.
	if allocs > 16*n {
		t.Errorf("merging %d expired allows allocated %.0f times", n, allocs)
	}
}
