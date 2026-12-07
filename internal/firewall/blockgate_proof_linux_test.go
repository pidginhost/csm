//go:build linux

package firewall

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
)

// gateProofFixture is a batch fixture whose last apply built the gate.
// rules holds each gate chain as the dump returns it; onDump, when set, runs
// before the nth dump of a chain returns.
type gateProofFixture struct {
	*batchFixture
	rules  map[string][]*nftables.Rule
	dumps  map[string]int
	onDump func(chain string, n int)
	err    map[string]error
}

func newGateProofFixture(t *testing.T) *gateProofFixture {
	t.Helper()
	f := &gateProofFixture{batchFixture: newBatchFixture(t, FirewallState{}), dumps: map[string]int{}, err: map[string]error{}}
	e := f.e
	e.chainGate = &nftables.Chain{Name: blockgateChain, Table: e.setBlocked.Table}
	e.chainPre = &nftables.Chain{Name: preblockChain, Table: e.setBlocked.Table}
	loopback := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("lo\x00")},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
	f.rules = map[string][]*nftables.Rule{
		preblockChain: {
			{Handle: 41, Exprs: loopback},
			{Handle: 42, Exprs: blockJumpRuleExprs(e.setBlocked, 2, 12, 4)},
			{Handle: 43, Exprs: blockJumpRuleExprs(e.setBlocked6, 10, 8, 16)},
		},
		blockgateChain: {
			{Handle: 51, Exprs: []expr.Any{&expr.Counter{}}},
			{Handle: 52, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}},
		},
	}
	e.gateRuleDump = func(chain string) ([]*nftables.Rule, error) {
		f.dumps[chain]++
		if f.onDump != nil {
			f.onDump(chain, f.dumps[chain])
		}
		if err := f.err[chain]; err != nil {
			return nil, err
		}
		return append([]*nftables.Rule(nil), f.rules[chain]...), nil
	}
	return f
}

func (f *gateProofFixture) refused(t *testing.T, want string) {
	t.Helper()
	results, writes, err := applyOne(t, f.batchFixture)
	if !errors.Is(err, ErrBlockRules) || results != nil || writes != 0 || f.sends != 0 {
		t.Fatalf("batch = %+v, %v, writes=%d sends=%d; want ErrBlockRules and nothing written", results, err, writes, f.sends)
	}
	if !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("batch error = %q, want it to end in %q", err, want)
	}
}

func TestBlockBatchRefusesMissingPreblock(t *testing.T) {
	f := newGateProofFixture(t)
	f.rules[preblockChain] = nil
	f.refused(t, "no preblock rule jumps on blocked_ips, blocked_ips6")
}

func TestBlockBatchRefusesMissingJump(t *testing.T) {
	f := newGateProofFixture(t)
	pre := f.rules[preblockChain]
	f.rules[preblockChain] = []*nftables.Rule{pre[0], pre[2]}
	f.refused(t, "no preblock rule jumps on blocked_ips")
}

// A jump elsewhere, or a drop where the jump belongs, is not the gate's
// jump: the gate's exemptions and drop would not run.
func TestBlockBatchRefusesJumpToOtherChain(t *testing.T) {
	for name, verdict := range map[string]*expr.Verdict{
		"other chain": {Kind: expr.VerdictJump, Chain: "input"},
		"goto":        {Kind: expr.VerdictGoto, Chain: blockgateChain},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateProofFixture(t)
			f.rules[preblockChain][1].Exprs[4] = verdict
			f.refused(t, "no preblock rule jumps on blocked_ips")
		})
	}
}

func TestBlockBatchRefusesGateWithoutDrop(t *testing.T) {
	f := newGateProofFixture(t)
	f.rules[blockgateChain] = append(f.rules[blockgateChain], &nftables.Rule{Handle: 53, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}})
	f.refused(t, "blockgate does not end in a drop")
}

func TestBlockBatchRefusesEmptyGate(t *testing.T) {
	f := newGateProofFixture(t)
	f.rules[blockgateChain] = nil
	f.refused(t, "blockgate does not end in a drop")
}

// A gate rule added during the batch, ahead of the drop, can accept what
// the drop would have dropped.
func TestBlockBatchRefusesGateChangedMidBatch(t *testing.T) {
	f := newGateProofFixture(t)
	f.onDump = func(chain string, n int) {
		if chain == blockgateChain && n == 2 {
			f.rules[chain] = append([]*nftables.Rule{{Handle: 54, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}}}, f.rules[chain]...)
		}
	}
	f.refused(t, "the block rules changed during the batch")
	if f.dumps[blockgateChain] != 2 {
		t.Fatalf("blockgate dumps = %d, want 2", f.dumps[blockgateChain])
	}
}

func TestBlockBatchRefusesGateDumpError(t *testing.T) {
	for _, chain := range []string{preblockChain, blockgateChain} {
		t.Run(chain, func(t *testing.T) {
			f := newGateProofFixture(t)
			f.err[chain] = errors.New("dump unavailable")
			f.refused(t, "listing the "+chain+" rules: dump unavailable")
		})
	}
}

func TestBlockBatchIgnoresGateWhenNotBuilt(t *testing.T) {
	f := newGateProofFixture(t)
	f.e.chainPre, f.e.chainGate = nil, nil
	f.e.gateRuleDump = func(chain string) ([]*nftables.Rule, error) {
		t.Fatalf("read the %s chain without a gate", chain)
		return nil, nil
	}
	results, _, err := applyOne(t, f.batchFixture)
	if err != nil || len(results) != 1 || results[0].Effect != BlockApplied {
		t.Fatalf("batch without a gate = %+v, %v", results, err)
	}
}

// With IPv6 filtering off the gate holds no IPv6 jump and needs none.
func TestBlockBatchAcceptsWholeGate(t *testing.T) {
	for _, ipv6 := range []bool{true, false} {
		t.Run(map[bool]string{true: "IPv6", false: "IPv4 only"}[ipv6], func(t *testing.T) {
			f := newGateProofFixture(t)
			if !ipv6 {
				f.e.cfg.IPv6 = false
				f.rules[preblockChain] = f.rules[preblockChain][:2]
			}
			results, _, err := applyOne(t, f.batchFixture)
			if err != nil || len(results) != 1 || results[0].Effect != BlockApplied {
				t.Fatalf("batch with the whole gate = %+v, %v", results, err)
			}
			if f.dumps[preblockChain] != 2 || f.dumps[blockgateChain] != 2 {
				t.Fatalf("gate dumps = %v, want each chain read twice", f.dumps)
			}
		})
	}
}

func TestBlockBatchRefusesPartiallyRestoredGate(t *testing.T) {
	for _, missing := range []string{preblockChain, blockgateChain} {
		t.Run(missing, func(t *testing.T) {
			f := newGateProofFixture(t)
			e, captured := gateTestEngine(t, gateTestConfig(true, true))
			var restored []netlink.Message
			for _, msg := range applyCaptured(t, e, captured) {
				if msg.Header.Type == newChainMsg && msgChainName(t, msg) != missing {
					restored = append(restored, msg)
				}
			}
			batchConn := f.e.conn
			f.e.conn = chainListing(t, restored, nil)
			delete(f.rules, missing)
			if err := f.e.ResyncBlockGate(); !errors.Is(err, ErrBlockRules) {
				t.Errorf("resync without %s = %v, want ErrBlockRules", missing, err)
			}
			f.e.conn = batchConn
			results, writes, err := applyOne(t, f.batchFixture)
			if !errors.Is(err, ErrBlockRules) || results != nil || writes != 0 || f.sends != 0 {
				t.Fatalf("batch after partial restore = %+v, %v, writes=%d sends=%d", results, err, writes, f.sends)
			}
		})
	}
}
