//go:build linux && nftkernel

package firewall

import (
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

func TestKernelRulesetSnapshotTracksApplyAndDetectsTamper(t *testing.T) {
	isolatedFirewallNamespace(t)
	e, err := NewEngine(&FirewallConfig{Enabled: true, IPv6: true}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	snap, err := e.RulesetSnapshot()
	if err != nil || snap.Applied == "" || snap.Current != snap.Applied {
		t.Fatalf("initial snapshot current=%q applied=%q err=%v", snap.Current, snap.Applied, err)
	}
	if err = e.BlockIPForce("198.51.100.9", "test", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	applied := snap.Applied
	if snap, err = e.RulesetSnapshot(); err != nil || snap.Current != applied {
		t.Fatalf("dynamic set membership changed structural snapshot: err=%v", err)
	}
	e.conn.InsertRule(&nftables.Rule{Table: e.table, Chain: e.chainIn, Exprs: []expr.Any{
		&expr.Verdict{Kind: expr.VerdictAccept},
	}})
	if err = e.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	snap, err = e.RulesetSnapshot()
	if err != nil || snap.Current == applied || snap.Applied != applied {
		t.Fatalf("external accept was not distinguishable from applied rules: err=%v", err)
	}
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	if snap, err := e.RulesetSnapshot(); err != nil || snap.Current != snap.Applied {
		t.Fatalf("re-apply did not restore the snapshot: err=%v", err)
	}
}

// A rollback replaces the table without Apply. Live changes must then use
// the IPv6 sets of the restored table, whichever way IPv6 changed.
func TestKernelRollbackFollowsRestoredIPv6Sets(t *testing.T) {
	for _, restoredIPv6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "restored IPv6 off", true: "restored IPv6 on"}[restoredIPv6], func(t *testing.T) {
			isolatedFirewallNamespace(t)
			e, err := NewEngine(&FirewallConfig{Enabled: true, IPv6: !restoredIPv6}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err = e.Apply(); err != nil {
				t.Fatal(err)
			}
			snapshot, err := NewEngine(&FirewallConfig{Enabled: true, IPv6: restoredIPv6}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			e.readRuleset = func() (string, error) { return "restored", nil }
			if restoreErr, monitorErr := e.RestoreRuleset("restored", snapshot.Apply); restoreErr != nil || monitorErr != nil {
				t.Fatalf("restore = %v, monitor = %v", restoreErr, monitorErr)
			}
			if (e.setBlockedNet6 != nil) != restoredIPv6 || (e.setBlocked6 != nil) != restoredIPv6 {
				t.Fatalf("IPv6 sets after rollback: blocked %v, nets %v; want present = %v", e.setBlocked6, e.setBlockedNet6, restoredIPv6)
			}
			if err = e.BlockSubnet("198.51.100.0/24", "via CLI", 0); err != nil {
				t.Fatalf("IPv4 subnet block: %v", err)
			}
			if !restoredIPv6 {
				return
			}
			if err = e.BlockSubnet("2001:db8:1::/64", "via CLI", 0); err != nil {
				t.Fatalf("IPv6 subnet block: %v", err)
			}
			assertKernelIntervalSet(t, e, e.setBlockedNet6, map[string]bool{"2001:db8:1::": false, "2001:db8:1:1::": true})
		})
	}
}
