//go:build linux

package firewall

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/nftables"
)

// Only a proved subnet that lasts the entire requested lifetime can
// replace the member's own element.
func TestAddressNeedsEnforcedSubnetForWholeLifetime(t *testing.T) {
	const cidr = "198.51.100.0/24"
	for _, tc := range []string{"short by a millisecond", "missing drop", "missing gate jump", "failed dump"} {
		t.Run(tc, func(t *testing.T) {
			row := SubnetEntry{CIDR: cidr}
			if tc == "short by a millisecond" {
				row.ExpiresAt = time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC).Add(-time.Millisecond)
			}
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{row}})
			f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
			switch tc {
			case "missing drop":
				f.rules = slices.DeleteFunc(f.rules, func(r *nftables.Rule) bool {
					name, _ := blockDropSet(r, 2)
					return name == f.e.setBlockedNet.Name
				})
			case "missing gate jump":
				gate := newGateProofFixture(t)
				f.e.chainGate, f.e.gateRuleDump = gate.e.chainGate, gate.e.gateRuleDump
			case "failed dump":
				dump := f.e.liveBlockedDump
				f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
					els, err := dump(set)
					if set == f.e.setBlockedNet {
						return els, errors.New("incomplete dump")
					}
					return els, err
				}
			}
			m := f.member("act_address", "198.51.100.20")
			members := []BlockMember{m}
			checks, err := f.e.CheckBlockBatchEffects(members)
			if err != nil || len(checks) != 1 || checks[0] != (BlockCheck{}) {
				t.Errorf("check = %+v, %v, want eligible", checks, err)
			}
			adm, err := f.e.BlockAdmissionSnapshot(members, nil)
			if err != nil || len(adm.Answers) != 1 || adm.Answers[0].BlockCheck != (BlockCheck{}) {
				t.Errorf("snapshot = %+v, %v, want eligible", adm.Answers, err)
			}
			f.onFlush = func() { f.live[m.IP] = time.Hour }
			results, err := f.e.ApplyBlockBatch(members)
			if err != nil || len(results) != 1 || results[0].Effect != BlockApplied || f.sends != 1 {
				t.Fatalf("apply = %+v, %v, sends=%d, want address applied", results, err, f.sends)
			}
		})
	}
}

func TestAddressExpiresDuringSubnetDump(t *testing.T) {
	const cidr = "198.51.100.0/24"
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: cidr}}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
	m := f.member("act_address", "198.51.100.20")
	dump := f.e.liveBlockedDump
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == f.e.setBlockedNet {
			f.at = m.ExpiresAt
		}
		return dump(set)
	}
	checks, err := f.e.CheckBlockBatchEffects([]BlockMember{m})
	if err != nil || len(checks) != 1 || checks[0] != (BlockCheck{Refusal: BlockRefusedExpired}) {
		t.Fatalf("after slow dump = %+v, %v, want expired", checks, err)
	}
}

func TestAddressCoverageAgesThroughBatch(t *testing.T) {
	for _, stage := range []string{"protection", "rule recheck", "send"} {
		t.Run(stage, func(t *testing.T) {
			const cidr = "198.51.100.0/24"
			until := time.Date(2026, 3, 4, 5, 6, 9, 0, time.UTC)
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: cidr, ExpiresAt: until}}})
			f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
			m := f.member("act_address", "198.51.100.20")
			m.ExpiresAt = until
			switch stage {
			case "protection":
				f.e.localAddrsLookup = func() ([]string, error) {
					f.at = until
					return nil, nil
				}
			case "rule recheck":
				f.onRuleDump = func(n int) {
					if n == 2 {
						f.at = until
					}
				}
			}
			if stage != "send" {
				checks, err := f.e.CheckBlockBatchEffects([]BlockMember{m})
				if err != nil || len(checks) != 1 || checks[0] != (BlockCheck{Refusal: BlockRefusedExpired}) {
					t.Fatalf("check = %+v, %v, want expired without a link", checks, err)
				}
				return
			}
			other := f.member("act_other", "192.0.2.20")
			f.onFlush = func() {
				f.at = until
				f.live[other.IP] = time.Hour
			}
			results, err := f.e.ApplyBlockBatch([]BlockMember{m, other})
			if err != nil || len(results) != 2 || results[0].Refusal != BlockRefusedExpired || results[0].Existing != (ExistingBlock{}) || results[1].Effect != BlockApplied {
				t.Fatalf("results = %+v, %v, want expired without a link and applied", results, err)
			}
		})
	}
}

func TestMixedBatchRechecksSubnetRules(t *testing.T) {
	const cidr = "198.51.100.0/24"
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: cidr}}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
	f.onRuleDump = func(n int) {
		if n == 2 {
			f.rules = inputRules(f.e.setBlocked, f.e.setBlocked6)
		}
	}
	writes := f.countWrites(t)
	results, err := f.e.ApplyBlockBatch([]BlockMember{
		f.member("act_covered", "198.51.100.20"),
		f.member("act_other", "192.0.2.20"),
	})
	if !errors.Is(err, ErrBlockRules) || results != nil || *writes != 0 || f.sends != 0 {
		t.Fatalf("changed subnet rules = %+v, %v, writes=%d sends=%d, want refusal before writing", results, err, *writes, f.sends)
	}
}

// A replacement can keep the rule's handle. The later IPv6 match keeps
// the length of the rule prefix unchanged as well.
func TestMixedBatchDetectsReplacedSubnetRule(t *testing.T) {
	const cidr = "198.51.100.0/24"
	for _, chain := range []string{"input", preblockChain} {
		t.Run(chain, func(t *testing.T) {
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: cidr}}})
			f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
			gate := newGateProofFixture(t)
			f.e.chainGate, f.e.gateRuleDump = gate.e.chainGate, gate.e.gateRuleDump
			gate.rules[preblockChain] = append(gate.rules[preblockChain],
				&nftables.Rule{Handle: 44, Exprs: blockJumpRuleExprs(f.e.setBlockedNet, 2, 12, 4)},
				&nftables.Rule{Handle: 45, Exprs: blockJumpRuleExprs(f.e.setBlockedNet6, 10, 8, 16)})
			f.onRuleDump = func(n int) {
				if n == 2 {
					if chain == "input" {
						f.rules[3].Exprs = nil
					} else {
						gate.rules[preblockChain][3].Exprs = nil
					}
				}
			}
			writes := f.countWrites(t)
			results, err := f.e.ApplyBlockBatch([]BlockMember{
				f.member("act_covered", "198.51.100.20"),
				f.member("act_other", "192.0.2.20"),
			})
			if !errors.Is(err, ErrBlockRules) || results != nil || *writes != 0 || f.sends != 0 {
				t.Fatalf("replaced rule = %+v, %v, writes=%d sends=%d, want refusal before writing", results, err, *writes, f.sends)
			}
		})
	}
}

// A covered address can end without a write. A rule change during the
// set dump must invalidate the proof even if no other member runs.
func TestCoveredAddressLosesDropDuringDump(t *testing.T) {
	const cidr = "198.51.100.0/24"
	for _, path := range []string{"check", "snapshot", "apply"} {
		t.Run(path, func(t *testing.T) {
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: cidr}}})
			f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
			dump := f.e.liveBlockedDump
			f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
				if set == f.e.setBlockedNet {
					f.rules = inputRules(f.e.setBlocked, f.e.setBlocked6)
				}
				return dump(set)
			}
			members := []BlockMember{f.member("act_covered", "198.51.100.20")}
			switch path {
			case "check":
				if checks, err := f.e.CheckBlockBatchEffects(members); !errors.Is(err, ErrBlockRules) || checks != nil {
					t.Fatalf("changed rules: checks=%+v, err=%v", checks, err)
				}
			case "snapshot":
				if adm, err := f.e.BlockAdmissionSnapshot(members, nil); err != nil || len(adm.Answers) != 1 || adm.Answers[0].BlockCheck != (BlockCheck{}) {
					t.Fatalf("snapshot = %+v, %v, want eligible", adm.Answers, err)
				}
			case "apply":
				writes := f.countWrites(t)
				if result, err := f.e.ApplyBlockBatch(members); !errors.Is(err, ErrBlockRules) || result != nil || *writes != 0 || f.sends != 0 {
					t.Fatalf("changed rules: result=%+v, err=%v, writes=%d sends=%d", result, err, *writes, f.sends)
				}
			}
		})
	}
}

func TestSnapshotRequiresOnlyPrefixFamilyDump(t *testing.T) {
	const v4, v6 = "198.51.100.0/24", "2001:db8:1::/64"
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: v4}, {CIDR: v6}}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(v4), netip.MustParsePrefix(v6)}
	fault := errors.New("incomplete subnet dump")
	dump := f.e.liveBlockedDump
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		els, err := dump(set)
		if set == f.e.setBlockedNet6 {
			return els, fault
		}
		return els, err
	}
	members := []BlockMember{
		f.prefixMember("act_range", v4),
		f.member("act_four", "198.51.100.20"),
		f.member("act_six", "2001:db8:1::20"),
	}
	adm, err := f.e.BlockAdmissionSnapshot(members, nil)
	if err != nil || len(adm.Answers) != 3 || adm.Answers[0].Refusal != BlockRefusedExisting ||
		adm.Answers[1].Refusal != BlockRefusedExisting || adm.Answers[2].BlockCheck != (BlockCheck{}) {
		t.Fatalf("optional IPv6 dump: answers=%+v, err=%v", adm.Answers, err)
	}
	members[0] = f.prefixMember("act_range", v6)
	if adm, err = f.e.BlockAdmissionSnapshot(members, nil); !errors.Is(err, fault) || len(adm.Answers) != 0 {
		t.Fatalf("required IPv6 dump: answers=%+v, err=%v", adm.Answers, err)
	}
}
