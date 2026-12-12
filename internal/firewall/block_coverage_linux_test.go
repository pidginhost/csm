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
	for _, stage := range []string{"protection", "send"} {
		t.Run(stage, func(t *testing.T) {
			const cidr = "198.51.100.0/24"
			until := time.Date(2026, 3, 4, 5, 6, 9, 0, time.UTC)
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: cidr, ExpiresAt: until}}})
			f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
			m := f.member("act_address", "198.51.100.20")
			m.ExpiresAt = until
			if stage == "protection" {
				f.e.localAddrsLookup = func() ([]string, error) {
					f.at = until
					return nil, nil
				}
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
