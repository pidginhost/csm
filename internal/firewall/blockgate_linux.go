//go:build linux

package firewall

import (
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

const (
	preblockChain  = "preblock"
	blockgateChain = "blockgate"
)

// createBlockGate drops blocked sources at prerouting, after defragmentation
// and before conntrack and the DNAT that hands published ports to containers,
// so a block also covers traffic the host forwards. Only blocked sources jump
// to blockgate, which repeats the input chain's exemptions, built by the same
// calls in the same order, before its drop. An accept there ends this chain
// only: the packet still meets the input chain, so the gate opens nothing.
func (e *Engine) createBlockGate() {
	if !e.cfg.BlockForwarded {
		return
	}
	// Created first so the jumps below can name it.
	e.chainGate = e.conn.AddChain(&nftables.Chain{Name: blockgateChain, Table: e.table})
	gate := [][]expr.Any{
		buildSetMatchRuleExprs(e.setInfra, expr.VerdictAccept, 2, 12, 4),
		buildSetMatchRuleExprs(e.setInfra6, expr.VerdictAccept, 10, 8, 16),
	}
	protocolIn, _ := protocolAllowRuleExprs(e.cfg.ProtocolAllow, e.cfg.IPv6)
	gate = append(gate, protocolIn...)
	gate = append(gate, inAllowRuleExprs(e.cfg.TCPInAllow, e.cfg.IPv6)...)
	for _, cf := range []struct {
		set  *nftables.Set
		ipv6 bool
	}{{e.setCFWhitelist, false}, {e.setCFWhitelist6, true}} {
		if cf.set == nil {
			continue
		}
		for _, port := range []uint16{80, 443} {
			gate = append(gate, cfWhitelistRuleExprs(cf.set, cf.ipv6, port))
		}
	}
	gate = append(gate, []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}})
	e.addGateRules(e.chainGate, gate)

	policy := nftables.ChainPolicyAccept
	e.chainPre = e.conn.AddChain(&nftables.Chain{
		Name:     preblockChain,
		Table:    e.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRef(-300),
		Policy:   &policy,
	})
	pre := [][]expr.Any{
		// Loopback first, as in the input chain.
		{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("lo\x00")},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
		blockJumpRuleExprs(e.setBlocked, 2, 12, 4),
	}
	if e.cfg.IPv6 {
		pre = append(pre, blockJumpRuleExprs(e.setBlocked6, 10, 8, 16))
	}
	pre = append(pre, blockJumpRuleExprs(e.setBlockedNet, 2, 12, 4))
	if e.cfg.IPv6 {
		pre = append(pre, blockJumpRuleExprs(e.setBlockedNet6, 10, 8, 16))
	}
	e.addGateRules(e.chainPre, pre)
}

// addGateRules appends each non-nil rule to chain; a nil list is a set the
// current config did not create.
func (e *Engine) addGateRules(chain *nftables.Chain, rules [][]expr.Any) {
	for _, exprs := range rules {
		if exprs != nil {
			e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: chain, Exprs: exprs})
		}
	}
}

// blockJumpRuleExprs is the input chain's set match with the drop replaced by
// a jump to blockgate.
func blockJumpRuleExprs(set *nftables.Set, nfproto byte, sourceOffset, sourceLen uint32) []expr.Any {
	exprs := buildSetMatchRuleExprs(set, expr.VerdictDrop, nfproto, sourceOffset, sourceLen)
	if exprs == nil {
		return nil
	}
	exprs[len(exprs)-1] = &expr.Verdict{Kind: expr.VerdictJump, Chain: blockgateChain}
	return exprs
}

// ResyncBlockGate sets the engine's view of the gate from the kernel. A
// rollback restores a ruleset dump without Apply, so the view can describe
// the rolled-back candidate. A listing that fails keeps the gate required:
// the batch proof then refuses until the gate or the next Apply is seen.
func (e *Engine) ResyncBlockGate() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.resyncBlockGateLocked()
}

func (e *Engine) resyncBlockGateLocked() error {
	conn, err := newLifecycleConn(e)
	var chains []*nftables.Chain
	if err == nil {
		chains, err = conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	}
	if err != nil {
		e.chainPre = &nftables.Chain{Name: preblockChain, Table: e.table}
		e.chainGate = &nftables.Chain{Name: blockgateChain, Table: e.table}
		return fmt.Errorf("listing the firewall chains: %w", err)
	}
	e.chainPre, e.chainGate = nil, nil
	for _, chain := range chains {
		if chain.Table.Name != "csm" {
			continue
		}
		switch chain.Name {
		case preblockChain:
			e.chainPre = chain
		case blockgateChain:
			e.chainGate = chain
		}
	}
	if (e.chainPre == nil) != (e.chainGate == nil) {
		return fmt.Errorf("%w: incomplete block gate after rollback", ErrBlockRules)
	}
	return nil
}

func (e *Engine) blockGateRequiredLocked() bool {
	// Either surviving chain identifies a restored gate that batches must prove.
	return e.chainPre != nil || e.chainGate != nil
}
