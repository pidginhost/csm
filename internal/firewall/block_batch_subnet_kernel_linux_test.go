//go:build linux && nftkernel

package firewall

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// The kernel's own dump of the subnet sets proves a range: a range member
// is applied by its readback, it joins an adjacent legacy block without
// hiding a gap, a covering block is its existing effect, and the lift
// takes it out of the kernel again.
func TestKernelBlockBatchPrefixMember(t *testing.T) {
	e := newKernelBatchEngine(t)
	for _, cidr := range []string{"198.51.100.64/26", "2001:db8:2::/64"} {
		if err := e.BlockSubnet(cidr, "operator", 0); err != nil {
			t.Fatal(err)
		}
	}
	member := func(action, cidr string) BlockMember {
		return BlockMember{Action: action, Net: netip.MustParsePrefix(cidr), Reason: "lane general", ExpiresAt: time.Now().Add(time.Hour)}
	}
	v4, v6 := member("act_v4", "198.51.100.0/26"), member("act_v6", "2001:db8:1::/64")
	for _, m := range []BlockMember{v4, v6} {
		results, err := e.ApplyBlockBatch([]BlockMember{m})
		if err != nil || results[0].Effect != BlockApplied {
			t.Fatalf("%s: ApplyBlockBatch = %+v, %v; want applied", m.Net, results, err)
		}
	}
	e.mu.Lock()
	snap, err := e.blockSnapshotLocked()
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, cidr := range []string{"198.51.100.0/25", "2001:db8:1::/64", "2001:db8:2::/64"} {
		if !rangesCover(snap.nets, netip.MustParsePrefix(cidr)) {
			t.Fatalf("kernel ranges %+v do not cover %s", snap.nets, cidr)
		}
	}
	if rangesCover(snap.nets, netip.MustParsePrefix("198.51.100.0/24")) || rangesCover(snap.nets, netip.MustParsePrefix("2001:db8::/46")) {
		t.Fatalf("kernel ranges %+v cover a gap", snap.nets)
	}
	results, err := e.ApplyBlockBatch([]BlockMember{member("act_inside", "198.51.100.96/27")})
	if err != nil || results[0].Refusal != BlockRefusedExisting {
		t.Fatalf("a range inside a legacy block = %+v, %v; want existing effect", results, err)
	}
	lifted, err := e.LiftBlockActions([]BlockAction{{Action: v4.Action, Net: v4.Net}, {Action: v6.Action, Net: v6.Net}}, "")
	if err != nil || !slices.Equal(lifted, []bool{true, true}) {
		t.Fatalf("Lift = %v, %v", lifted, err)
	}
	held, err := e.HeldBlockActions([]BlockAction{{Action: v4.Action, Net: v4.Net}, {Action: v6.Action, Net: v6.Net}})
	if err != nil || !slices.Equal(held, []bool{false, false}) {
		t.Fatalf("Held after the lift = %v, %v", held, err)
	}
	if got := e.BlockedSubnets(); len(got) != 2 {
		t.Fatalf("subnet rows after the lift = %+v, want the two legacy rows", got)
	}
}

func TestKernelSubnetCoverageRequiresEachFamilyJump(t *testing.T) {
	isolatedFirewallNamespace(t)
	e := gateKernelEngine(t, gateKernelConfig())
	for _, cidr := range []string{"198.51.100.0/24", "2001:db8:1::/64"} {
		if err := e.BlockSubnet(cidr, "operator", 0); err != nil {
			t.Fatal(err)
		}
	}
	members := []BlockMember{
		kernelBlockMember("act_four", "198.51.100.20", time.Hour),
		kernelBlockMember("act_six", "2001:db8:1::20", time.Hour),
	}
	before, err := e.CheckBlockBatchEffects(members)
	if err != nil || len(before) != 2 || before[0].Refusal != BlockRefusedExisting || before[1].Refusal != BlockRefusedExisting {
		t.Fatalf("with both jumps: checks=%+v, err=%v", before, err)
	}
	rules, err := e.conn.GetRules(e.table, e.chainPre)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if set, ok := blockJumpSet(rule, 2); ok && set == e.setBlockedNet.Name {
			if err = e.conn.DelRule(rule); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err = e.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	after, err := e.CheckBlockBatchEffects(members)
	if err != nil || len(after) != 2 || after[0] != (BlockCheck{}) || after[1] != before[1] {
		t.Fatalf("without IPv4 subnet jump: checks=%+v, err=%v", after, err)
	}
}
