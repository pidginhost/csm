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
