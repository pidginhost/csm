//go:build linux

package firewall

import (
	"encoding/binary"
	"errors"
	"reflect"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

const (
	newChainMsg = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWCHAIN)
	newRuleMsg  = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWRULE)
	newSetMsg   = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSET)
	newElemMsg  = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSETELEM)
)

func gateTestConfig(on, ipv6 bool) *FirewallConfig {
	return &FirewallConfig{
		TCPOut:         []int{443},
		BlockForwarded: on,
		IPv6:           ipv6,
		InfraIPs:       []string{"192.0.2.0/28", "2001:db8:1::/64"},
		TCPInAllow:     inAllow(8443, "203.0.113.90/32"),
		ProtocolAllow:  vrrpPeers("192.0.2.7"),
	}
}

func gateTestEngine(t *testing.T, cfg *FirewallConfig) (*Engine, *[]netlink.Message) {
	t.Helper()
	conn, captured := nftConnCapturingRules(t)
	return &Engine{conn: conn, cfg: cfg, statePath: t.TempDir(),
		listTables: func() ([]*nftables.Table, error) { return nil, nil }}, captured
}

func applyCaptured(t *testing.T, e *Engine, captured *[]netlink.Message) []netlink.Message {
	t.Helper()
	*captured = nil
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	return append([]netlink.Message(nil), *captured...)
}

// capturedRules decodes every NEWRULE message, in batch order, with the
// library's own dump decoder. Lookup set IDs are zeroed: they come from a
// process-wide counter and say nothing about the rule.
func capturedRules(t *testing.T, msgs []netlink.Message) []*nftables.Rule {
	t.Helper()
	var ruleMsgs []netlink.Message
	for _, m := range msgs {
		if m.Header.Type == newRuleMsg {
			ruleMsgs = append(ruleMsgs, m)
		}
	}
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		reply := make([]netlink.Message, 0, len(ruleMsgs)+1)
		for _, m := range ruleMsgs {
			reply = append(reply, netlink.Message{Header: netlink.Header{Type: m.Header.Type, Sequence: req[0].Header.Sequence, PID: req[0].Header.PID}, Data: m.Data})
		}
		return nltest.Multipart(append(reply, netlink.Message{Header: netlink.Header{Sequence: req[0].Header.Sequence, PID: req[0].Header.PID}}))
	}))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := conn.GetRules(&nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}, &nftables.Chain{Name: "input"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != len(ruleMsgs) {
		t.Fatalf("decoded %d of %d rule messages", len(rules), len(ruleMsgs))
	}
	for _, r := range rules {
		for _, ex := range r.Exprs {
			if l, ok := ex.(*expr.Lookup); ok {
				l.SetID = 0
			}
		}
	}
	return rules
}

func chainExprs(rules []*nftables.Rule, chain string) [][]expr.Any {
	var out [][]expr.Any
	for _, r := range rules {
		if r.Chain.Name == chain {
			out = append(out, r.Exprs)
		}
	}
	return out
}

// roundTrip passes expression lists through the same encoder and decoder as
// a captured apply, so expectations compare field for field.
func roundTrip(t *testing.T, lists ...[]expr.Any) [][]expr.Any {
	t.Helper()
	conn, captured := nftConnCapturingRules(t)
	table := conn.AddTable(&nftables.Table{Name: "csm", Family: nftables.TableFamilyINet})
	chain := conn.AddChain(&nftables.Chain{Name: "want", Table: table})
	for _, exprs := range lists {
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: exprs})
	}
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	return chainExprs(capturedRules(t, *captured), "want")
}

func loopbackAcceptExprs() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("lo\x00")},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

func preblockChainMsg(t *testing.T) []byte {
	t.Helper()
	accept := nftables.ChainPolicyAccept
	return capturedMessage(t, unix.NFT_MSG_NEWCHAIN, func(conn *nftables.Conn, table *nftables.Table) {
		conn.AddChain(&nftables.Chain{Name: "preblock", Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityRef(-300), Policy: &accept})
	})
}

func blockgateChainMsg(t *testing.T) []byte {
	t.Helper()
	return capturedMessage(t, unix.NFT_MSG_NEWCHAIN, func(conn *nftables.Conn, table *nftables.Table) {
		conn.AddChain(&nftables.Chain{Name: "blockgate", Table: table})
	})
}

func TestBlockJumpRuleExprs(t *testing.T) {
	set := &nftables.Set{Name: "blocked_ips", ID: 7}
	got := blockJumpRuleExprs(set, 2, 12, 4)
	match := buildSetMatchRuleExprs(set, expr.VerdictDrop, 2, 12, 4)
	if len(got) != 5 || !reflect.DeepEqual(got[:4], match[:4]) {
		t.Fatalf("jump rule = %#v, want the set match %#v", got, match[:4])
	}
	if !reflect.DeepEqual(got[4], &expr.Verdict{Kind: expr.VerdictJump, Chain: "blockgate"}) {
		t.Fatalf("verdict = %#v, want jump to blockgate", got[4])
	}
	if blockJumpRuleExprs(nil, 2, 12, 4) != nil {
		t.Fatal("a nil set must render no rule")
	}
}

func TestApplyBuildsBlockGate(t *testing.T) {
	e, captured := gateTestEngine(t, gateTestConfig(true, true))
	msgs := applyCaptured(t, e, captured)

	gateAt := outputRuleIndex(msgs, blockgateChainMsg(t))
	preAt := outputRuleIndex(msgs, preblockChainMsg(t))
	if gateAt < 0 || preAt < 0 || gateAt > preAt {
		t.Fatalf("blockgate chain at %d, preblock chain at %d: want both, blockgate first", gateAt, preAt)
	}

	rules := capturedRules(t, msgs)
	want := roundTrip(t,
		loopbackAcceptExprs(),
		blockJumpRuleExprs(e.setBlocked, 2, 12, 4),
		blockJumpRuleExprs(e.setBlocked6, 10, 8, 16),
		blockJumpRuleExprs(e.setBlockedNet, 2, 12, 4),
		blockJumpRuleExprs(e.setBlockedNet6, 10, 8, 16),
	)
	if got := chainExprs(rules, "preblock"); !reflect.DeepEqual(got, want) {
		t.Fatalf("preblock rules = %d %#v, want %d", len(got), got, len(want))
	}

	gate := chainExprs(rules, "blockgate")
	drop := roundTrip(t, []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}})[0]
	if len(gate) == 0 || !reflect.DeepEqual(gate[len(gate)-1], drop) {
		t.Fatalf("blockgate does not end with the lone drop: %#v", gate)
	}
	if e.chainPre == nil || e.chainGate == nil {
		t.Fatalf("chainPre=%v chainGate=%v, want both set", e.chainPre, e.chainGate)
	}
}

// The gate's exemptions are the input chain's own, rule for rule, so the
// key never changes what reaches the host.
func TestBlockGateExemptionsMatchInput(t *testing.T) {
	e, captured := gateTestEngine(t, gateTestConfig(true, true))
	rules := capturedRules(t, applyCaptured(t, e, captured))

	input := chainExprs(rules, "input")
	invalid := -1
	for i, exprs := range input {
		if ct, ok := exprs[0].(*expr.Ct); ok && ct.Key == expr.CtKeySTATE {
			invalid = i
			break
		}
	}
	blockedDrop := roundTrip(t, buildSetMatchRuleExprs(e.setBlocked, expr.VerdictDrop, 2, 12, 4))[0]
	firstDrop := -1
	for i := invalid + 1; invalid >= 0 && i < len(input); i++ {
		if reflect.DeepEqual(input[i], blockedDrop) {
			firstDrop = i
			break
		}
	}
	if invalid < 0 || firstDrop < 0 {
		t.Fatalf("input chain: INVALID drop at %d, blocked_ips drop at %d", invalid, firstDrop)
	}
	exemptions := input[invalid+1 : firstDrop]
	// infra v4 and v6, one VRRP peer, one tcp_in_allow source, Cloudflare v4
	// and v6 on 80 and 443.
	if len(exemptions) != 8 {
		t.Fatalf("input holds %d exemptions, want 8", len(exemptions))
	}
	gate := chainExprs(rules, "blockgate")
	if len(gate) == 0 || !reflect.DeepEqual(gate[:len(gate)-1], exemptions) {
		t.Fatalf("blockgate exemptions = %#v, want the input chain's %#v", gate, exemptions)
	}
}

func TestApplyBlockGateFollowsKey(t *testing.T) {
	e, captured := gateTestEngine(t, gateTestConfig(true, true))
	preMsg, gateMsg := preblockChainMsg(t), blockgateChainMsg(t)
	for _, on := range []bool{true, false, true} {
		e.SetConfig(gateTestConfig(on, true))
		msgs := applyCaptured(t, e, captured)
		gotPre := outputRuleIndex(msgs, preMsg) >= 0
		gotGate := outputRuleIndex(msgs, gateMsg) >= 0
		rules := capturedRules(t, msgs)
		gotRules := len(chainExprs(rules, "preblock")) > 0 || len(chainExprs(rules, "blockgate")) > 0
		if gotPre != on || gotGate != on || gotRules != on {
			t.Fatalf("block_forwarded=%t: preblock=%t blockgate=%t gate rules=%t", on, gotPre, gotGate, gotRules)
		}
		if (e.chainPre != nil) != on || (e.chainGate != nil) != on {
			t.Fatalf("block_forwarded=%t: chainPre=%v chainGate=%v", on, e.chainPre, e.chainGate)
		}
	}
}

// A refused apply leaves the kernel on the previous ruleset, so the engine
// must keep describing the gate that ruleset holds.
func TestFailedApplyKeepsBlockGateState(t *testing.T) {
	for _, from := range []bool{false, true} {
		e, _ := gateTestEngine(t, gateTestConfig(from, true))
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		pre, gate := e.chainPre, e.chainGate
		e.SetConfig(gateTestConfig(!from, true))
		e.conn = nftConnReturningErr(t, syscall.EPERM)
		if err := e.Apply(); err == nil {
			t.Fatal("apply on a refusing kernel succeeded")
		}
		if e.chainPre != pre || e.chainGate != gate {
			t.Fatalf("block_forwarded %t -> %t refused: chainPre=%v chainGate=%v, want %v %v", from, !from, e.chainPre, e.chainGate, pre, gate)
		}
	}
}

func TestBlockGateHasNoIPv6JumpsWhenIPv6Off(t *testing.T) {
	e, captured := gateTestEngine(t, gateTestConfig(true, false))
	pre := chainExprs(capturedRules(t, applyCaptured(t, e, captured)), "preblock")
	want := roundTrip(t,
		loopbackAcceptExprs(),
		blockJumpRuleExprs(e.setBlocked, 2, 12, 4),
		blockJumpRuleExprs(e.setBlockedNet, 2, 12, 4),
	)
	if !reflect.DeepEqual(pre, want) {
		t.Fatalf("preblock rules = %d %#v, want loopback and two IPv4 jumps", len(pre), pre)
	}
	for _, exprs := range pre {
		for i := 0; i+1 < len(exprs); i++ {
			meta, isMeta := exprs[i].(*expr.Meta)
			cmp, isCmp := exprs[i+1].(*expr.Cmp)
			if isMeta && isCmp && meta.Key == expr.MetaKeyNFPROTO && reflect.DeepEqual(cmp.Data, []byte{unix.NFPROTO_IPV6}) {
				t.Fatalf("preblock matches IPv6 with IPv6 filtering off: %#v", exprs)
			}
		}
	}
}

func TestBlockGateLeavesInputUntouched(t *testing.T) {
	off, offCaptured := gateTestEngine(t, gateTestConfig(false, true))
	on, onCaptured := gateTestEngine(t, gateTestConfig(true, true))
	offMsgs := normalizeSetIDs(t, applyCaptured(t, off, offCaptured))
	var onMsgs []netlink.Message
	for _, m := range normalizeSetIDs(t, applyCaptured(t, on, onCaptured)) {
		if name := msgChainName(t, m); name == "preblock" || name == "blockgate" {
			continue
		}
		onMsgs = append(onMsgs, m)
	}
	if len(onMsgs) != len(offMsgs) {
		t.Fatalf("gate on leaves %d other messages, gate off sends %d", len(onMsgs), len(offMsgs))
	}
	for i := range offMsgs {
		if onMsgs[i].Header.Type != offMsgs[i].Header.Type || !reflect.DeepEqual(onMsgs[i].Data, offMsgs[i].Data) {
			t.Fatalf("message %d differs with the gate on: type %#x vs %#x", i, onMsgs[i].Header.Type, offMsgs[i].Header.Type)
		}
	}
}

// msgChainName returns the chain a NEWCHAIN or NEWRULE message names, or "".
func msgChainName(t *testing.T, m netlink.Message) string {
	t.Helper()
	var attr uint16
	switch m.Header.Type {
	case newChainMsg:
		attr = unix.NFTA_CHAIN_NAME
	case newRuleMsg:
		attr = unix.NFTA_RULE_CHAIN
	default:
		return ""
	}
	ad, err := netlink.NewAttributeDecoder(m.Data[4:])
	if err != nil {
		t.Fatal(err)
	}
	for ad.Next() {
		if ad.Type() == attr {
			return ad.String()
		}
	}
	if err := ad.Err(); err != nil {
		t.Fatal(err)
	}
	return ""
}

// normalizeSetIDs replaces every set ID with its set's position in the batch.
// The library draws set IDs from a process-wide counter, so two applies never
// share them even when everything else is equal.
func normalizeSetIDs(t *testing.T, msgs []netlink.Message) []netlink.Message {
	t.Helper()
	ordinal := map[uint32]uint32{}
	for _, m := range msgs {
		if m.Header.Type == newSetMsg {
			for _, a := range mustAttrs(t, m.Data[4:]) {
				if a.Type == unix.NFTA_SET_ID {
					ordinal[binary.BigEndian.Uint32(a.Data)] = uint32(len(ordinal) + 1)
				}
			}
		}
	}
	remap := func(attrs []netlink.Attribute, idType uint16) {
		for i := range attrs {
			if attrs[i].Type == idType {
				id, ok := ordinal[binary.BigEndian.Uint32(attrs[i].Data)]
				if !ok {
					t.Fatalf("set ID %x names no set in the batch", attrs[i].Data)
				}
				attrs[i].Data = binaryutil.BigEndian.PutUint32(id)
			}
		}
	}
	out := make([]netlink.Message, 0, len(msgs))
	for _, m := range msgs {
		var attrs []netlink.Attribute
		switch m.Header.Type {
		case newSetMsg:
			attrs = mustAttrs(t, m.Data[4:])
			remap(attrs, unix.NFTA_SET_ID)
		case newElemMsg:
			attrs = mustAttrs(t, m.Data[4:])
			remap(attrs, unix.NFTA_SET_ELEM_LIST_SET_ID)
		case newRuleMsg:
			attrs = mustAttrs(t, m.Data[4:])
			for i := range attrs {
				if attrs[i].Type&^unix.NLA_F_NESTED != unix.NFTA_RULE_EXPRESSIONS {
					continue
				}
				elems := mustAttrs(t, attrs[i].Data)
				for j := range elems {
					fields := mustAttrs(t, elems[j].Data)
					var name string
					for _, f := range fields {
						if f.Type == unix.NFTA_EXPR_NAME {
							name = string(f.Data)
						}
					}
					for k := range fields {
						if fields[k].Type&^unix.NLA_F_NESTED != unix.NFTA_EXPR_DATA {
							continue
						}
						body := mustAttrs(t, fields[k].Data)
						switch name {
						case "lookup\x00":
							remap(body, unix.NFTA_LOOKUP_SET_ID)
						case "dynset\x00":
							remap(body, unix.NFTA_DYNSET_SET_ID)
						}
						fields[k].Data = mustMarshal(t, body)
					}
					elems[j].Data = mustMarshal(t, fields)
				}
				attrs[i].Data = mustMarshal(t, elems)
			}
		default:
			out = append(out, m)
			continue
		}
		out = append(out, netlink.Message{Header: m.Header, Data: append(append([]byte(nil), m.Data[:4]...), mustMarshal(t, attrs)...)})
	}
	return out
}

func mustAttrs(t *testing.T, b []byte) []netlink.Attribute {
	t.Helper()
	attrs, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		t.Fatal(err)
	}
	return attrs
}

func mustMarshal(t *testing.T, attrs []netlink.Attribute) []byte {
	t.Helper()
	b, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// chainListing answers chain and set dumps from the captured table.
func chainListing(t *testing.T, msgs []netlink.Message, fail error) *nftables.Conn {
	t.Helper()
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		if fail != nil {
			return nil, fail
		}
		kind := newChainMsg
		if req[0].Header.Type == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETSET {
			kind = newSetMsg
		}
		var reply []netlink.Message
		for _, m := range msgs {
			if m.Header.Type == kind {
				reply = append(reply, netlink.Message{Header: netlink.Header{Type: m.Header.Type, Sequence: req[0].Header.Sequence, PID: req[0].Header.PID}, Data: m.Data})
			}
		}
		return nltest.Multipart(append(reply, netlink.Message{Header: netlink.Header{Sequence: req[0].Header.Sequence, PID: req[0].Header.PID}}))
	}))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// A rollback restores a ruleset dump without Apply. The engine's view of
// the gate then follows what the kernel holds, whichever way the restore
// moved it.
func TestResyncBlockGateFollowsTheKernel(t *testing.T) {
	for _, kernel := range []bool{true, false} {
		t.Run(map[bool]string{true: "gate restored", false: "gate removed"}[kernel], func(t *testing.T) {
			src, srcCaptured := gateTestEngine(t, gateTestConfig(kernel, true))
			restored := applyCaptured(t, src, srcCaptured)
			e, captured := gateTestEngine(t, gateTestConfig(!kernel, true))
			applyCaptured(t, e, captured)
			e.conn = chainListing(t, restored, nil)
			if err := e.ResyncBlockGate(); err != nil {
				t.Fatal(err)
			}
			if !kernel {
				if e.chainPre != nil || e.chainGate != nil {
					t.Fatalf("view after the gate was removed = %v, %v; want none", e.chainPre, e.chainGate)
				}
				return
			}
			if e.chainPre == nil || e.chainPre.Name != preblockChain || e.chainGate == nil || e.chainGate.Name != blockgateChain {
				t.Fatalf("view after the gate was restored = %v, %v; want both chains", e.chainPre, e.chainGate)
			}
		})
	}
}

// A listing that fails cannot show the gate is gone, so the proof keeps
// demanding it.
func TestResyncBlockGateListingFailureRequiresTheGate(t *testing.T) {
	e, captured := gateTestEngine(t, gateTestConfig(false, true))
	applyCaptured(t, e, captured)
	e.conn = chainListing(t, nil, errors.New("listing unavailable"))
	if err := e.ResyncBlockGate(); err == nil {
		t.Fatal("a failed listing reported success")
	}
	if e.chainPre == nil || e.chainPre.Name != preblockChain || e.chainGate == nil || e.chainGate.Name != blockgateChain {
		t.Fatalf("view after a failed listing = %v, %v; want the gate required", e.chainPre, e.chainGate)
	}
}
