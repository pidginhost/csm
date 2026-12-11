//go:build linux

package firewall

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
)

// subnetFixture is a batch fixture whose kernel also has subnet sets.
// nets is what those sets hold; a test changes it to model the kernel.
type subnetFixture struct {
	*batchFixture
	nets []netip.Prefix
}

func newSubnetFixture(t *testing.T, state FirewallState) *subnetFixture {
	t.Helper()
	f := &subnetFixture{batchFixture: newBatchFixture(t, state)}
	f.e.cfg.InfraIPs = []string{"203.0.113.0/28"}
	table := f.e.setBlocked.Table
	f.e.setBlockedNet = &nftables.Set{Table: table, Name: "blocked_nets", KeyType: nftables.TypeIPAddr, Interval: true}
	f.e.setBlockedNet6 = &nftables.Set{Table: table, Name: "blocked_nets6", KeyType: nftables.TypeIP6Addr, Interval: true}
	addresses := f.e.liveBlockedDump
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set != f.e.setBlockedNet && set != f.e.setBlockedNet6 {
			return addresses(set)
		}
		if f.err != nil {
			return nil, f.err
		}
		var rows []SubnetEntry
		for _, p := range f.nets {
			rows = append(rows, SubnetEntry{CIDR: p.String()})
		}
		v4, v6 := subnetIntervalElements(rows, true, f.at)
		out := v4
		if set == f.e.setBlockedNet6 {
			out = v6
		}
		// The kernel need not dump boundaries in insertion order.
		slices.Reverse(out)
		return out, nil
	}
	return f
}

func (f *subnetFixture) prefixMember(action, cidr string) BlockMember {
	return BlockMember{Action: action, Net: netip.MustParsePrefix(cidr), Reason: "lane general", ExpiresAt: f.at.Add(time.Hour)}
}

func (f *subnetFixture) storedNets(t *testing.T) []SubnetEntry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.e.statePath, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state FirewallState
	if err = json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	return state.BlockedNet
}

// A prefix member writes its subnet row, carrying its action, before the
// kernel change: the rebuild of the subnet set it belongs to. The member
// is applied only when reading that set back shows the prefix. A legacy
// row is kept as it was, and encodes as an older build wrote it.
func TestApplyBlockBatchPrefixMember(t *testing.T) {
	legacy := SubnetEntry{CIDR: "192.0.2.128/25", Reason: "operator", BlockedAt: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)}
	for _, cidr := range []string{"198.51.100.0/24", "2001:db8:1::/64"} {
		t.Run(cidr, func(t *testing.T) {
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{legacy}})
			f.nets = []netip.Prefix{netip.MustParsePrefix(legacy.CIDR)}
			m := f.prefixMember("act_range", cidr)
			var atSend []SubnetEntry
			f.onFlush = func() {
				atSend = f.storedNets(t)
				f.nets = append(f.nets, m.Net)
			}
			results, err := f.e.ApplyBlockBatch([]BlockMember{m})
			if err != nil || len(results) != 1 || results[0].Effect != BlockApplied || results[0].Err != nil {
				t.Fatalf("ApplyBlockBatch = %+v, %v; want applied", results, err)
			}
			want := []SubnetEntry{legacy, {CIDR: cidr, Reason: m.Reason, Source: SourceAutoResponse, BlockedAt: f.at, ExpiresAt: m.ExpiresAt, ActionID: m.Action}}
			if len(atSend) != 2 || atSend[1] != want[1] {
				t.Fatalf("rows at the kernel send = %+v, want the member's row %+v", atSend, want[1])
			}
			if got := f.storedNets(t); !slices.Equal(got, want) {
				t.Fatalf("stored rows = %+v, want %+v", got, want)
			}
			set := "blocked_nets"
			if !m.Net.Addr().Is4() {
				set = "blocked_nets6"
			}
			if got := strings.Join(setChanges(t, f.sent, set), ","); got != "flush,add" {
				t.Fatalf("%s changes = %s, want one rebuild", set, got)
			}
			raw, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "action_id") || strings.Contains(string(raw), "unverified") {
				t.Fatalf("a legacy row encodes new fields: %s", raw)
			}
		})
	}
}

// A readback that does not show the prefix, or no readback, leaves the
// member unknown and its row unverified; a kernel rejection fails it and
// restores the prior state.
func TestApplyBlockBatchPrefixMemberOutcomes(t *testing.T) {
	for name, tc := range map[string]struct {
		reply  func([]netlink.Message) ([]netlink.Message, error)
		effect BlockEffect
	}{
		"not in readback": {effect: BlockUnknown},
		"uncertain reply": {reply: func([]netlink.Message) ([]netlink.Message, error) { return nil, os.ErrDeadlineExceeded }, effect: BlockUnknown},
		"rejected": {reply: func(req []netlink.Message) ([]netlink.Message, error) {
			return nltest.Error(int(syscall.EINVAL), req)
		}, effect: BlockFailed},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSubnetFixture(t, FirewallState{})
			f.reply = tc.reply
			m := f.prefixMember("act_range", "198.51.100.0/24")
			results, err := f.e.ApplyBlockBatch([]BlockMember{m})
			if err != nil || len(results) != 1 || results[0].Effect != tc.effect {
				t.Fatalf("ApplyBlockBatch = %+v, %v; want %s", results, err, tc.effect)
			}
			rows := f.storedNets(t)
			if tc.effect == BlockFailed {
				if len(rows) != 0 || !errors.Is(results[0].Err, ErrBlockBatchRejected) {
					t.Fatalf("rows %+v, error %v; want the prior state restored after a rejection", rows, results[0].Err)
				}
				return
			}
			if len(rows) != 1 || rows[0].ActionID != m.Action || !rows[0].Unverified {
				t.Fatalf("rows = %+v, want the member's row kept unverified", rows)
			}
			if v4, _ := subnetIntervalElements(rows, true, f.at); len(v4) != 0 {
				t.Fatalf("an unverified row is rebuilt into the kernel: %+v", v4)
			}
		})
	}
}

// The subnet guard refuses a range that covers an address the host must
// reach. The refusal is the one an address gets from the guard's
// protection, which the owner reads as ErrIPProtected; no row is written
// and nothing is sent.
func TestApplyBlockBatchPrefixGuardRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		state FirewallState
		cidr  string
	}{
		"allowed address":      {FirewallState{Allowed: []AllowedEntry{{IP: "198.51.100.7", Reason: "operator"}}}, "198.51.100.0/24"},
		"port-allowed address": {FirewallState{PortAllowed: []PortAllowEntry{{IP: "198.51.100.8", Port: 22, Proto: "tcp"}}}, "198.51.100.0/24"},
		"local address":        {FirewallState{}, "192.0.2.0/24"},
		"infra range":          {FirewallState{}, "203.0.113.0/24"},
		"default route":        {FirewallState{}, "0.0.0.0/0"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSubnetFixture(t, tc.state)
			writes := f.countWrites(t)
			m := f.prefixMember("act_range", tc.cidr)
			checks, err := f.e.CheckBlockBatch([]BlockMember{m})
			if err != nil || len(checks) != 1 || checks[0] != BlockRefusedProtected {
				t.Fatalf("CheckBlockBatch = %v, %v; want protected", checks, err)
			}
			results, err := f.e.ApplyBlockBatch([]BlockMember{m})
			if err != nil || len(results) != 1 || results[0].Effect != BlockFailed || results[0].Refusal != BlockRefusedProtected {
				t.Fatalf("ApplyBlockBatch = %+v, %v; want protected", results, err)
			}
			if *writes != 0 || f.sends != 0 || len(f.storedNets(t)) != 0 {
				t.Fatalf("a refused range wrote %d times and sent %d batches", *writes, f.sends)
			}
		})
	}
}

// An equal or covering subnet row the kernel enforces for the member's
// lifetime is the member's existing effect, named as an address's is. An
// equal row that proves less holds the prefix pending; a covering one that
// ends first leaves room for the member's own row.
func TestApplyBlockBatchPrefixCoveredIsExistingEffect(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	operator := SubnetEntry{CIDR: "198.51.100.0/24", Reason: "operator", BlockedAt: at.Add(-time.Hour)}
	owned := SubnetEntry{CIDR: "198.51.100.0/25", Reason: "lane general", BlockedAt: at, ExpiresAt: at.Add(2 * time.Hour), ActionID: "act_0123456789abcdef0123456789abcdef"}
	short := SubnetEntry{CIDR: "198.51.100.0/24", Reason: "netblock", BlockedAt: at, ExpiresAt: at.Add(time.Minute)}
	unverified := owned
	unverified.Unverified = true
	for name, tc := range map[string]struct {
		row      SubnetEntry
		inKernel bool
		refusal  BlockRefusal
		id       string
	}{
		"covering /24":        {operator, true, BlockRefusedExisting, subnetEffectID(operator)},
		"equal row":           {owned, true, BlockRefusedExisting, owned.ActionID},
		"not in the kernel":   {owned, false, BlockRefusedPending, ""},
		"equal unverified":    {unverified, true, BlockRefusedPending, ""},
		"covering ends first": {short, true, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{tc.row}})
			if tc.inKernel {
				f.nets = []netip.Prefix{netip.MustParsePrefix(tc.row.CIDR)}
			}
			m := f.prefixMember("act_range", "198.51.100.0/25")
			f.onFlush = func() { f.nets = append(f.nets, m.Net) }
			results, err := f.e.ApplyBlockBatch([]BlockMember{m})
			if err != nil || len(results) != 1 || results[0].Refusal != tc.refusal || results[0].Existing.ID != tc.id {
				t.Fatalf("ApplyBlockBatch = %+v, %v; want refusal %q naming %q", results, err, tc.refusal, tc.id)
			}
			if tc.refusal != "" {
				if f.sends != 0 || len(f.storedNets(t)) != 1 {
					t.Fatalf("a refused member sent %d batches, rows %+v", f.sends, f.storedNets(t))
				}
				return
			}
			if results[0].Effect != BlockApplied || len(f.storedNets(t)) != 2 {
				t.Fatalf("result %+v, rows %+v; want the member's own row applied", results[0], f.storedNets(t))
			}
		})
	}
}

// A batch holds either address members or one prefix member: a rebuild
// replaces the whole subnet set, and ranges are rare.
func TestApplyBlockBatchRefusesMixedMembers(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	writes := f.countWrites(t)
	for name, members := range map[string][]BlockMember{
		"address and prefix": {f.member("act_one", "198.51.100.20"), f.prefixMember("act_two", "198.51.100.128/25")},
		"two prefixes":       {f.prefixMember("act_one", "198.51.100.0/25"), f.prefixMember("act_two", "198.51.100.128/25")},
	} {
		if _, err := f.e.ApplyBlockBatch(members); err == nil {
			t.Errorf("%s: ApplyBlockBatch ran a mixed batch", name)
		}
		if _, err := f.e.CheckBlockBatch(members); err == nil {
			t.Errorf("%s: CheckBlockBatch checked a mixed batch", name)
		}
	}
	both := f.prefixMember("act_one", "198.51.100.0/24")
	both.IP = "198.51.100.1"
	results, err := f.e.ApplyBlockBatch([]BlockMember{both})
	if err != nil || results[0].Refusal != BlockRefusedInvalid {
		t.Fatalf("a member with an address and a prefix = %+v, %v; want invalid", results, err)
	}
	if *writes != 0 || f.sends != 0 {
		t.Fatalf("refused batches wrote %d times and sent %d batches", *writes, f.sends)
	}
}

// A timed subnet row an admission action wrote is admission's own: two
// elements, as the ledger charges a range. Any other timed subnet row is
// unclaimed. Neither is counted twice, and only the unclaimed row bounds
// the drain.
func TestOccupantsCountAdmissionSubnetOnce(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{
		{CIDR: "198.51.100.0/25", Reason: "lane general", BlockedAt: at, ExpiresAt: at.Add(3 * time.Hour), ActionID: "act_0123456789abcdef0123456789abcdef"},
		{CIDR: "198.51.100.128/25", Reason: "auto-netblock", BlockedAt: at, ExpiresAt: at.Add(time.Hour)},
	}})
	got, err := f.e.BlockAdmissionSnapshot(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Admission != 2 || got.Unclaimed != 2 || got.Imported != 0 || got.Temporary != 0 || got.Drain != time.Hour {
		t.Fatalf("occupants = %+v; want 2 admission, 2 unclaimed, draining in 1h", got)
	}
}

// Retirement, the held check and the lift find a range action's subnet
// row by its action and prefix. A range is clear when no address of its
// prefix is in the subnet sets, or every one held there is inside another
// action's verified row; held is the reverse. A lift removes the row and
// rebuilds the subnet set without it.
func TestRetireHeldLiftSubnetActions(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	row := func(action, cidr string, unverified bool) SubnetEntry {
		return SubnetEntry{CIDR: cidr, Reason: "lane general", BlockedAt: at, ExpiresAt: at.Add(time.Hour), ActionID: action, Unverified: unverified}
	}
	action := func(id, cidr string) BlockAction {
		return BlockAction{Action: id, Net: netip.MustParsePrefix(cidr)}
	}
	gone := row("act_gone", "198.51.100.0/26", true)
	held := row("act_held", "198.51.100.64/26", true)
	claimed := row("act_claimed", "198.51.100.128/27", true)
	operator := SubnetEntry{CIDR: "198.51.100.128/26", Reason: "operator"}
	live := row("act_live", "2001:db8:1::/64", false)
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{gone, held, claimed, operator, live}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(held.CIDR), netip.MustParsePrefix(operator.CIDR), netip.MustParsePrefix(live.CIDR)}

	retire := []BlockAction{action("act_gone", gone.CIDR), action("act_held", held.CIDR), action("act_claimed", claimed.CIDR)}
	clear, err := f.e.RetireBlockActions(retire)
	if err != nil || !slices.Equal(clear, []bool{true, false, true}) {
		t.Fatalf("Retire = %v, %v; want gone and claimed clear, held not", clear, err)
	}
	if got := f.storedNets(t); !slices.Equal(got, []SubnetEntry{held, operator, live}) {
		t.Fatalf("rows after retirement = %+v", got)
	}

	heldNow, err := f.e.HeldBlockActions([]BlockAction{action("act_live", live.CIDR), action("act_held", held.CIDR), action("act_gone", gone.CIDR)})
	if err != nil || !slices.Equal(heldNow, []bool{true, true, false}) {
		t.Fatalf("Held = %v, %v; want live and held held, gone not", heldNow, err)
	}

	f.onFlush = func() { f.nets = []netip.Prefix{netip.MustParsePrefix(operator.CIDR)} }
	lifted, err := f.e.LiftBlockActions([]BlockAction{action("act_live", live.CIDR)})
	if err != nil || !slices.Equal(lifted, []bool{true}) {
		t.Fatalf("Lift = %v, %v", lifted, err)
	}
	if got := f.storedNets(t); !slices.Equal(got, []SubnetEntry{held, operator}) {
		t.Fatalf("rows after the lift = %+v", got)
	}
	if got := strings.Join(setChanges(t, f.sent, "blocked_nets6"), ","); got != "flush" {
		t.Fatalf("blocked_nets6 changes = %s, want a rebuild without the lifted range", got)
	}
	if heldNow, err = f.e.HeldBlockActions([]BlockAction{action("act_live", live.CIDR)}); err != nil || heldNow[0] {
		t.Fatalf("Held after the lift = %v, %v", heldNow, err)
	}
}

// Marks kept in memory after a failed write reach the next state write for
// subnet rows as for address rows: an unknown range stays unverified and
// a failed one's row goes.
func TestRemoveBlockActionRowsCarriesSubnetMarks(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	row := func(action, cidr string) SubnetEntry {
		return SubnetEntry{CIDR: cidr, BlockedAt: at, ExpiresAt: at.Add(time.Hour), ActionID: action}
	}
	settled, unknown, failed := row("act_settled", "198.51.100.0/26"), row("act_unknown", "198.51.100.64/26"), row("act_failed", "198.51.100.128/26")
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{settled, unknown, failed}})
	prev := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = prev })
	writeFirewallStateJSON = func(string, os.FileMode, any) error { return errors.New("fixture mark failure") }
	if _, err := f.e.MarkBlockActionsUnverified([]string{unknown.ActionID}); err == nil {
		t.Fatal("marking did not fail")
	}
	writeFirewallStateJSON = prev
	f.e.mu.Lock()
	f.e.suppressFailedBlockActionsLocked([]string{failed.ActionID})
	f.e.mu.Unlock()
	if removed, err := f.e.RemoveBlockActionRows([]string{settled.ActionID}); err != nil || removed != 1 {
		t.Fatalf("remove = %d, %v", removed, err)
	}
	unknown.Unverified = true
	if got := f.storedNets(t); !slices.Equal(got, []SubnetEntry{unknown}) {
		t.Fatalf("rows after removal = %+v, want only the unknown range, unverified", got)
	}
}
