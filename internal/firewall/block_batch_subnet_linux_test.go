//go:build linux

package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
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
	subnetDrops := inputRules(f.e.setBlockedNet, f.e.setBlockedNet6)[1:3]
	subnetDrops[0].Handle, subnetDrops[1].Handle = 15, 16
	f.rules = slices.Insert(f.rules, len(f.rules)-1, subnetDrops...)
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
		v4, v6 := subnetIntervalElements(rows, true, f.at, f.at)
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
			intent := want[1]
			intent.Unverified = true
			if len(atSend) != 2 || atSend[1] != intent {
				t.Fatalf("rows at the kernel send = %+v, want the member's row %+v", atSend, intent)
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
			if v4, _ := subnetIntervalElements(rows, true, f.at, f.at); len(v4) != 0 {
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
	lifted, err := f.e.LiftBlockActions([]BlockAction{action("act_live", live.CIDR)}, "")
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

func TestPrefixRequiresSubnetDrop(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	m := f.prefixMember("act_range", "198.51.100.0/24")
	f.onRuleDump = func(n int) {
		if n == 2 {
			f.rules = inputRules(f.e.setBlocked, f.e.setBlocked6)
		}
	}
	results, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if !errors.Is(err, ErrBlockRules) || results != nil || f.sends != 0 || len(f.storedNets(t)) != 0 {
		t.Fatalf("missing subnet drop: results=%v err=%v sends=%d", results, err, f.sends)
	}
}

func TestPrefixProofWriteFailure(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	m := f.prefixMember("act_range", "198.51.100.0/24")
	prev := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = prev })
	f.onFlush = func() {
		f.nets = []netip.Prefix{m.Net}
		writeFirewallStateJSON = func(string, os.FileMode, any) error { return errors.New("proof write failed") }
	}
	results, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(results) != 1 || results[0].Effect != BlockUnknown || !errors.Is(results[0].Err, ErrBlockBatchState) {
		t.Fatalf("failed proof write: results=%+v err=%v", results, err)
	}
	if got := f.storedNets(t); len(got) != 1 || !got[0].Unverified || f.e.IsSubnetBlocked(m.Net.String()) {
		t.Fatalf("unproven row exposed: %+v", got)
	}
}

func TestPrefixExpiryDuringIntentWrite(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	m := f.prefixMember("act_range", "198.51.100.0/24")
	prev := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = prev })
	writeFirewallStateJSON = func(path string, perm os.FileMode, v any) error {
		f.at = m.ExpiresAt
		return prev(path, perm, v)
	}
	results, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(results) != 1 || results[0].Refusal != BlockRefusedExpired || results[0].Effect != BlockFailed || f.sends != 0 || len(f.storedNets(t)) != 0 {
		t.Fatalf("expired before send: results=%+v err=%v sends=%d", results, err, f.sends)
	}
}

func TestPrefixCapacityIgnoresAddressSlots(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	a := f.prefixMember("act_a", "198.51.100.0/25")
	b := f.prefixMember("act_b", "198.51.100.128/25")
	ip := f.member("act_ip", "192.0.2.1")
	snapshot := BlockAdmission{Limit: 1}
	for _, used := range []int{0, 1} {
		snapshot.Temporary = used
		last := BlockRefusal("")
		if used == 1 {
			last = BlockRefusedFull
		}
		if got := snapshot.ReadyCapacity([]BlockMember{a, b, a, ip}); !slices.Equal(got, []BlockRefusal{"", "", BlockRefusedDuplicate, last}) {
			t.Fatalf("occupancy %d: refusals %v", used, got)
		}
	}
}

func TestLegacyBlockBesideUnverifiedSubnet(t *testing.T) {
	cidr := "198.51.100.0/24"
	now := time.Now().UTC()
	unknown := SubnetEntry{CIDR: cidr, ActionID: "act_unknown", Unverified: true, ExpiresAt: now.Add(time.Hour)}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{unknown}})
	f.at = now
	if f.e.IsSubnetBlocked(cidr) || len(f.e.BlockedSubnets()) != 0 || f.e.RuleCounts().Subnets != 0 {
		t.Error("unverified subnet reported as enforced")
	}
	if _, found := f.e.BlockedSubnetCovering("198.51.100.1"); found {
		t.Error("unverified subnet reported as covering address")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "firewall"), 0700); err != nil {
		t.Fatal(err)
	}
	writeEngineStateFile(t, filepath.Join(dir, "firewall"), FirewallState{BlockedNet: []SubnetEntry{unknown}})
	if state, err := LoadState(dir); err != nil || len(state.BlockedNet) != 0 {
		t.Errorf("offline state reported unverified subnet: %+v, %v", state, err)
	}
	if err := f.e.BlockSubnet(cidr, "operator", 0); err != nil {
		t.Fatal(err)
	}
	visible := f.e.BlockedSubnets()
	if len(visible) != 1 || visible[0].Reason != "operator" || visible[0].ActionID != "" || !f.e.IsSubnetBlocked(cidr) {
		t.Fatalf("visible legacy block = %+v", visible)
	}
	if got := f.storedNets(t); len(got) != 2 || got[0].ActionID != unknown.ActionID || !got[0].Unverified {
		t.Fatalf("legacy block lost recovery row: %+v", got)
	}
	if got := strings.Join(setChanges(t, f.sent, "blocked_nets"), ","); got != "flush,add" {
		t.Fatalf("legacy block sent %s", got)
	}
	if err := f.e.UnblockSubnetIfUnchanged(visible[0]); err != nil {
		t.Fatal(err)
	}
	if got := f.storedNets(t); len(got) != 1 || got[0].ActionID != unknown.ActionID || !got[0].Unverified {
		t.Fatalf("conditional unblock lost recovery row: %+v", got)
	}
}

// The automatic legacy writer, too, blocks a range an unverified admission
// row holds, and the unknown attempt still retires: the legacy row now
// holds the prefix, and only the attempt's own row goes.
func TestLegacyAutoBlockBesideUnverifiedRangeRetires(t *testing.T) {
	cidr := "198.51.100.0/24"
	unknown := SubnetEntry{CIDR: cidr, ActionID: "act_unknown", Unverified: true, ExpiresAt: time.Now().Add(time.Hour)}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{unknown}})
	req := ActionRequest{Operation: "block_subnet", Target: cidr, Reason: "auto", TTL: time.Hour, Source: SourceAutoResponse, Automatic: true}
	if err := f.e.BlockSubnetRequest(req); err != nil {
		t.Fatal(err)
	}
	got := f.storedNets(t)
	if len(got) != 2 || !got[1].Automatic || got[1].ActionID != "" || !f.e.IsSubnetBlocked(cidr) {
		t.Fatalf("automatic block beside the unverified range = %+v", got)
	}
	if changes := strings.Join(setChanges(t, f.sent, "blocked_nets"), ","); changes != "flush,add" {
		t.Fatalf("automatic block sent %s", changes)
	}
	f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
	cleared, err := f.e.RetireBlockActions([]BlockAction{{Action: unknown.ActionID, Net: netip.MustParsePrefix(cidr)}})
	if err != nil || !slices.Equal(cleared, []bool{true}) {
		t.Fatalf("RetireBlockActions = %v, %v; want the unknown attempt clear", cleared, err)
	}
	if after := f.storedNets(t); !slices.Equal(after, got[1:]) {
		t.Fatalf("rows after retirement = %+v, want only the automatic row", after)
	}
}

func TestSubnetLeaseFloorSurvivesRestore(t *testing.T) {
	at := time.Now().UTC()
	expiry := at.Add(time.Hour)
	owned := SubnetEntry{CIDR: "198.51.100.0/25", ActionID: "act_old", ExpiresAt: expiry}
	legacy := SubnetEntry{CIDR: "198.51.100.128/25", ExpiresAt: expiry}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{owned, legacy}})
	f.at = at
	f.e.SetLeaseFloor(expiry)
	if ids, err := f.e.BlockActionIDsForStartup(); err != nil || len(ids) != 0 {
		t.Fatalf("startup actions %v, %v", ids, err)
	}
	ranges := intervalRanges(f.e.computeInitialBlockStateLocked().blockedNet4)
	if rangesCover(ranges, netip.MustParsePrefix(owned.CIDR)) || !rangesCover(ranges, netip.MustParsePrefix(legacy.CIDR)) {
		t.Fatalf("restored ranges %+v; only legacy row is active", ranges)
	}
	if f.e.IsSubnetBlocked(owned.CIDR) || !f.e.IsSubnetBlocked(legacy.CIDR) {
		t.Fatal("state lookup disagrees with restored ranges")
	}
}

func TestPrefixPreservesAddressRecoveryRows(t *testing.T) {
	rows := []BlockedEntry{
		{IP: "192.0.2.9", ActionID: "act_old", Unverified: true},
		{IP: "192.0.2.9", ActionID: "act_new"},
	}
	f := newSubnetFixture(t, FirewallState{Blocked: rows})
	m := f.prefixMember("act_range", "198.51.100.0/25")
	f.onFlush = func() { f.nets = []netip.Prefix{m.Net} }
	result, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(result) != 1 || result[0].Effect != BlockApplied {
		t.Fatalf("apply = %+v, %v", result, err)
	}
	if got := readRawFirewallState(t, f.e).Blocked; !slices.Equal(got, rows) {
		t.Fatalf("prefix write changed address ownership: %+v", got)
	}
}

func TestExpiredSubnetKeepsCleanupRow(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	m := f.prefixMember("act_range", "198.51.100.0/25")
	f.onFlush = func() { f.nets = []netip.Prefix{m.Net} }
	result, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(result) != 1 || result[0].Effect != BlockApplied {
		t.Fatalf("apply = %+v, %v", result, err)
	}
	f.at = m.ExpiresAt
	if f.e.IsSubnetBlocked(m.Net.String()) {
		t.Fatal("expired subnet reported active")
	}
	if err := f.e.saveSubnetEntry(SubnetEntry{CIDR: "192.0.2.0/25"}); err != nil {
		t.Fatal(err)
	}
	if n := f.e.CleanExpiredSubnets(); n != 1 {
		t.Fatalf("cleaned %d subnets, want one", n)
	}
	if got := f.storedNets(t); len(got) != 1 || got[0].CIDR != "192.0.2.0/25" {
		t.Fatalf("rows after cleanup = %+v", got)
	}
}

func TestSubnetCleanupHonorsPendingMarks(t *testing.T) {
	at := time.Now().UTC()
	expired := SubnetEntry{CIDR: "198.51.100.0/25", ExpiresAt: at.Add(-time.Hour)}
	pending := SubnetEntry{CIDR: "198.51.100.128/25", ActionID: "act_pending", ExpiresAt: at.Add(time.Hour)}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{expired, pending}})
	f.at = at
	prev := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = prev })
	writeFirewallStateJSON = func(string, os.FileMode, any) error { return errors.New("mark failed") }
	if _, err := f.e.MarkBlockActionsUnverified([]string{pending.ActionID}); err == nil {
		t.Fatal("expected mark failure")
	}
	writeFirewallStateJSON = prev
	if n := f.e.CleanExpiredSubnets(); n != 1 {
		t.Fatalf("cleanup count = %d", n)
	}
	if got := strings.Join(setChanges(t, f.sent, "blocked_nets"), ","); got != "flush" {
		t.Fatalf("cleanup restored an unverified row: %s", got)
	}
}

func TestPartialCoveringRowCannotProveExistingPrefix(t *testing.T) {
	parent := SubnetEntry{CIDR: "198.51.100.0/24"}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{parent}})
	m := f.prefixMember("act_child", "198.51.100.0/25")
	f.nets = []netip.Prefix{m.Net}
	checks, err := f.e.CheckBlockBatchEffects([]BlockMember{m})
	if err != nil || len(checks) != 1 || checks[0] != (BlockCheck{}) {
		t.Fatalf("partial parent blocked a new range attempt: %+v, %v", checks, err)
	}
	action := BlockAction{Action: m.Action, Net: m.Net}
	clear, err := f.e.RetireBlockActions([]BlockAction{action})
	if err != nil || !slices.Equal(clear, []bool{false}) {
		t.Fatalf("partial parent block cleared the range: %v, %v", clear, err)
	}
}

func TestLiftClearedPrefixLeavesOtherRangesAlone(t *testing.T) {
	other := SubnetEntry{CIDR: "198.51.100.128/25", ActionID: "act_unknown", Unverified: true}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{other}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(other.CIDR)}
	gone := BlockAction{Action: "act_gone", Net: netip.MustParsePrefix("198.51.100.0/25")}
	got, err := f.e.LiftBlockActions([]BlockAction{gone}, "")
	if err != nil || !slices.Equal(got, []bool{true}) || f.sends != 0 {
		t.Fatalf("lift of absent range: %v, %v, sends=%d", got, err, f.sends)
	}
}

func TestPrefixBatchLeavesOtherFamilyAlone(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	m := f.prefixMember("act_range", "198.51.100.0/25")
	other := f.e.setBlockedNet6
	dump := f.e.liveBlockedDump
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == other {
			return nil, errors.New("unrelated subnet set unavailable")
		}
		return dump(set)
	}
	f.onFlush = func() { f.nets = []netip.Prefix{m.Net} }
	result, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(result) != 1 || result[0].Effect != BlockApplied {
		t.Fatalf("apply = %+v, %v", result, err)
	}
	action := BlockAction{Action: m.Action, Net: m.Net}
	if got, err := f.e.HeldBlockActions([]BlockAction{action}); err != nil || !slices.Equal(got, []bool{true}) {
		t.Fatalf("held = %v, %v", got, err)
	}
	if got, err := f.e.LiftBlockActions([]BlockAction{action}, ""); err != nil || !slices.Equal(got, []bool{true}) {
		t.Fatalf("lift = %v, %v", got, err)
	}
	if changes := setChanges(t, f.sent, other.Name); len(changes) != 0 {
		t.Fatalf("unrelated kernel changes: %v", changes)
	}
}

func TestAddressBatchDoesNotDependOnSubnetDump(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	dump := f.e.liveBlockedDump
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set.Interval {
			return nil, errors.New("unrelated subnet set unavailable")
		}
		return dump(set)
	}
	m := f.member("act_ip", "198.51.100.9")
	f.kernelHolds(map[string]time.Duration{m.IP: time.Hour})
	got, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(got) != 1 || got[0].Effect != BlockApplied {
		t.Fatalf("apply = %+v, %v", got, err)
	}
}

// A snapshot answer names the prefix it answers, so the owner can match
// its answers to range members as it matches address members.
func TestSnapshotAnswerNamesPrefix(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	m := f.prefixMember("act_range", "198.51.100.0/24")
	got, err := f.e.BlockAdmissionSnapshot([]BlockMember{m}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Answers) != 1 || got.Answers[0].Action != m.Action || got.Answers[0].Net != m.Net || got.Answers[0].IP != "" {
		t.Fatalf("answers = %+v, want one naming %s", got.Answers, m.Net)
	}
}

// An admission range row whose effect is unproven is not in the kernel,
// yet it still counts as two admission slots: the ledger holds both for
// the unknown attempt until it is retired, so the two sides agree.
func TestOccupantsCountUnverifiedAdmissionSubnet(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{
		{CIDR: "198.51.100.0/24", Reason: "lane general", BlockedAt: at, ExpiresAt: at.Add(3 * time.Hour), ActionID: "act_0123456789abcdef0123456789abcdef", Unverified: true},
	}})
	got, err := f.e.BlockAdmissionSnapshot(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Admission != 2 || got.Unclaimed != 0 {
		t.Fatalf("occupants = %+v; want 2 admission and none unclaimed", got)
	}
}

func TestHeldRangeKeepsItsOwnLeaseUnderWiderBlock(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	narrow := SubnetEntry{CIDR: "198.51.100.0/25", ActionID: "act_narrow", ExpiresAt: at.Add(time.Hour)}
	wide := SubnetEntry{CIDR: "198.51.100.0/24", ExpiresAt: at.Add(5 * time.Minute)}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{narrow, wide}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(wide.CIDR)}
	held, err := f.e.HeldBlockActions([]BlockAction{subnetAction(narrow)})
	if err != nil || !slices.Equal(held, []bool{true}) {
		t.Fatalf("held = %v, %v; the wider block expires first", held, err)
	}
	f.nets = nil
	held, err = f.e.HeldBlockActions([]BlockAction{subnetAction(narrow)})
	if err != nil || !slices.Equal(held, []bool{false}) {
		t.Fatalf("held after kernel flush = %v, %v", held, err)
	}
}

// An unban removes a confirmed range by its row as read, and the held
// check then answers the range's action gone, so its owner stops counting
// it. An unconfirmed range is not an enforced row: the removal refuses it
// and leaves its row for retirement.
func TestUnbanRemovedRangeIsNotHeld(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	confirmed := SubnetEntry{CIDR: "198.51.100.0/24", Reason: "lane general", Source: SourceAutoResponse, BlockedAt: at, ExpiresAt: at.Add(time.Hour), ActionID: "act_confirmed"}
	unconfirmed := SubnetEntry{CIDR: "2001:db8:1::/64", Reason: "lane general", Source: SourceAutoResponse, BlockedAt: at, ExpiresAt: at.Add(time.Hour), ActionID: "act_unconfirmed", Unverified: true}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{confirmed, unconfirmed}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(confirmed.CIDR)}
	actions := []BlockAction{subnetAction(confirmed)}
	if held, err := f.e.HeldBlockActions(actions); err != nil || !slices.Equal(held, []bool{true}) {
		t.Fatalf("held before the unban = %v, %v; want held", held, err)
	}
	if err := f.e.UnblockSubnetIfUnchanged(unconfirmed); !errors.Is(err, ErrBlockChanged) {
		t.Fatalf("removing the unconfirmed range = %v, want ErrBlockChanged", err)
	}
	f.onFlush = func() { f.nets = nil }
	if err := f.e.UnblockSubnetIfUnchanged(confirmed); err != nil {
		t.Fatal(err)
	}
	if got := f.storedNets(t); !slices.Equal(got, []SubnetEntry{unconfirmed}) {
		t.Fatalf("rows after the unban = %+v, want only the unconfirmed range", got)
	}
	if held, err := f.e.HeldBlockActions(actions); err != nil || !slices.Equal(held, []bool{false}) {
		t.Fatalf("held after the unban = %v, %v; want gone", held, err)
	}
}

// followRows makes each acknowledged batch leave the subnet sets holding
// the prefixes of the stored rows a rebuild installs.
func (f *subnetFixture) followRows(t *testing.T) {
	f.onFlush = func() {
		f.nets = nil
		for _, row := range f.storedNets(t) {
			if !row.Unverified {
				f.nets = append(f.nets, netip.MustParsePrefix(row.CIDR))
			}
		}
	}
}

// An operator block of a range an automatic block already holds becomes
// the operator's row. The automatic block's unban, lift or retirement then
// leaves the operator's block in place.
func TestOperatorSubnetBlockTakesOverAutomaticRow(t *testing.T) {
	const cidr = "198.51.100.0/24"
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	legacy := SubnetEntry{CIDR: cidr, Reason: "auto-netblock", Source: SourceAutoResponse, Automatic: true, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	admission := SubnetEntry{CIDR: cidr, Reason: "lane general", Source: SourceAutoResponse, ActionID: "act_range", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	for name, auto := range map[string]SubnetEntry{"legacy": legacy, "admission": admission} {
		t.Run(name, func(t *testing.T) {
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{auto}})
			f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
			f.followRows(t)
			if err := f.e.BlockSubnet(cidr, "manual", 0); err != nil {
				t.Fatal(err)
			}
			rows := f.storedNets(t)
			if len(rows) != 1 || rows[0].Automatic || rows[0].ActionID != "" || rows[0].Unverified || rows[0].Reason != "manual" || !rows[0].ExpiresAt.IsZero() {
				t.Fatalf("rows after the operator block = %+v; want one permanent operator row", rows)
			}
			if err := f.e.UnblockSubnetIfUnchanged(auto); !errors.Is(err, ErrBlockChanged) || len(f.storedNets(t)) != 1 {
				t.Fatalf("removing the automatic row = %v; want ErrBlockChanged and the operator row kept", err)
			}
			if name == "legacy" {
				return
			}
			actions := []BlockAction{subnetAction(admission)}
			if held, err := f.e.HeldBlockActions(actions); err != nil || !slices.Equal(held, []bool{false}) {
				t.Fatalf("held = %v, %v; want the range's own block gone", held, err)
			}
			if lifted, err := f.e.LiftBlockActions(actions, "lifted"); err != nil || !slices.Equal(lifted, []bool{true}) {
				t.Fatalf("lift = %v, %v; want lifted", lifted, err)
			}
			if !slices.Contains(f.nets, netip.MustParsePrefix(cidr)) || len(f.storedNets(t)) != 1 {
				t.Fatalf("after the lift the kernel holds %v and the rows are %+v; want the operator block", f.nets, f.storedNets(t))
			}
		})
	}
}

// The operator's row lasts as long as the longest block it replaces. An
// enforced operator row already holds the range, so nothing is rewritten.
func TestOperatorSubnetTakeoverKeepsTheLongerBlock(t *testing.T) {
	const cidr = "198.51.100.0/24"
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	permanent := SubnetEntry{CIDR: cidr, Reason: "auto-netblock", Source: SourceAutoResponse, Automatic: true, BlockedAt: at}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{permanent}})
	if err := f.e.BlockSubnet(cidr, "manual", time.Hour); err != nil {
		t.Fatal(err)
	}
	if rows := f.storedNets(t); len(rows) != 1 || rows[0].Automatic || !rows[0].ExpiresAt.IsZero() {
		t.Fatalf("rows = %+v; want one permanent operator row", rows)
	}
	operator := SubnetEntry{CIDR: cidr, Reason: "operator deny", Source: SourceCLI, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	f = newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{operator, permanent}})
	if err := f.e.BlockSubnet(cidr, "manual", 0); err != nil {
		t.Fatal(err)
	}
	if rows := f.storedNets(t); !slices.Equal(rows, []SubnetEntry{operator, permanent}) {
		t.Fatalf("rows = %+v; want them unchanged", rows)
	}
}

// A legacy automatic row and an admission range can share a prefix. An
// unban removes the row it read; the other row and its prefix stay.
func TestUnblockExpectedRowKeepsSiblingRow(t *testing.T) {
	const cidr = "198.51.100.0/24"
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	legacy := SubnetEntry{CIDR: cidr, Reason: "auto-netblock", Source: SourceAutoResponse, Automatic: true, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	admission := SubnetEntry{CIDR: cidr, Reason: "lane general", Source: SourceAutoResponse, ActionID: "act_range", BlockedAt: at, ExpiresAt: at.Add(2 * time.Hour)}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{legacy, admission}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(cidr)}
	f.followRows(t)
	if err := f.e.UnblockSubnetIfUnchanged(legacy); err != nil {
		t.Fatal(err)
	}
	if rows := f.storedNets(t); !slices.Equal(rows, []SubnetEntry{admission}) {
		t.Fatalf("rows = %+v; want only the admission range", rows)
	}
	if !slices.Contains(f.nets, netip.MustParsePrefix(cidr)) {
		t.Fatalf("kernel holds %v; want the prefix kept", f.nets)
	}
}

// The range path and the legacy subnet path pick the same set for a
// prefix, with IPv6 filtering on or off.
func TestRangeAndLegacySubnetSetsAgree(t *testing.T) {
	name := func(s *nftables.Set) string {
		if s == nil {
			return "none"
		}
		return s.Name
	}
	for _, ipv6 := range []bool{true, false} {
		f := newSubnetFixture(t, FirewallState{})
		if !ipv6 {
			f.e.cfg.IPv6, f.e.setBlockedNet6 = false, nil
		}
		for _, cidr := range []string{"198.51.100.0/24", "2001:db8::/48", "2001:db8:1::/64"} {
			p := netip.MustParsePrefix(cidr)
			_, network, err := net.ParseCIDR(cidr)
			if err != nil {
				t.Fatal(err)
			}
			legacy, _, _ := f.e.resolveSubnetSet(network)
			want := f.e.setBlockedNet
			if p.Addr().Is6() {
				want = f.e.setBlockedNet6
			}
			if got := f.e.subnetSetFor(p); got != legacy || got != want {
				t.Errorf("ipv6=%v %s: range set %s, legacy set %s, want %s", ipv6, cidr, name(got), name(legacy), name(want))
			}
		}
	}
}

// sentNames reports whether a message in msgs of type typ, or of any type
// when typ is 0, names the set.
func sentNames(msgs []netlink.Message, typ netlink.HeaderType, set string) bool {
	return slices.ContainsFunc(msgs, func(m netlink.Message) bool {
		return (typ == 0 || m.Header.Type == typ) && bytes.Contains(m.Data, []byte(set+"\x00"))
	})
}

// Apply replaces the whole table, so after a reload with IPv6 off the
// IPv6 block, allow and infra sets are gone. The kernel refuses a dump of
// a missing set and a batch that names one. A range the engine can no longer read stays held for its
// owner, and the rest of each call and every IPv4 subnet change work.
func TestIPv6OffReapplyDropsV6Sets(t *testing.T) {
	v4 := SubnetEntry{CIDR: "198.51.100.0/24", Reason: "operator", BlockedAt: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)}
	v6 := SubnetEntry{CIDR: "2001:db8:1::/64", Reason: "lane general", Source: SourceAutoResponse, ActionID: "act_v6",
		BlockedAt: time.Date(2026, 3, 4, 5, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 3, 4, 7, 0, 0, 0, time.UTC)}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{v4, v6}})
	f.nets = []netip.Prefix{netip.MustParsePrefix(v4.CIDR), netip.MustParsePrefix(v6.CIDR)}
	f.e.listTables = func() ([]*nftables.Table, error) { return nil, nil }
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	off := *f.e.cfg
	off.IPv6 = false
	f.e.SetConfig(&off)
	// A refused reload leaves the old table, IPv6 sets included, in place.
	f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, syscall.ENOMEM }
	if err := f.e.Apply(); err == nil || f.e.setBlocked6 == nil || f.e.setBlockedNet6 == nil || f.e.setAllowed6 == nil || f.e.setDOSExempt6 == nil {
		t.Fatalf("refused reload = %v; want an error and the IPv6 sets kept", err)
	}
	f.reply = nil
	f.sent = nil
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	installed := slices.Clone(f.sent)
	dump := f.e.liveBlockedDump
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if !sentNames(installed, newSetMsg, set.Name) {
			return nil, syscall.ENOENT
		}
		return dump(set)
	}

	actions := []BlockAction{{Action: "act_v4", IP: "203.0.113.70"}, subnetAction(v6)}
	if held, err := f.e.HeldBlockActions(actions); err != nil || !slices.Equal(held, []bool{false, true}) {
		t.Fatalf("held = %v, %v; want the address gone and the range held", held, err)
	}
	if clear, err := f.e.RetireBlockActions(actions); err != nil || !slices.Equal(clear, []bool{true, false}) {
		t.Fatalf("retire = %v, %v; want the address clear and the range not", clear, err)
	}
	if lifted, err := f.e.LiftBlockActions(actions, "lifted"); err != nil || !slices.Equal(lifted, []bool{true, false}) {
		t.Fatalf("lift = %v, %v; want the address lifted and the range not", lifted, err)
	}
	if err := f.e.BlockSubnet("192.0.2.128/25", "operator", 0); err != nil {
		t.Fatalf("IPv4 subnet block: %v", err)
	}
	if err := f.e.UnblockSubnet(v4.CIDR); err != nil {
		t.Fatalf("IPv4 subnet unblock: %v", err)
	}
	for _, name := range []string{"blocked_ips6", "blocked_nets6", "allowed_ips6", "infra_ips6"} {
		if sentNames(f.sent, 0, name) {
			t.Errorf("a batch after the IPv6-off reload names %s", name)
		}
	}
}

// An intent write that fails leaves the range nothing to enforce: no row
// and no kernel change. The batch hold stays until the owner writes the
// safe state again, which does not bring the range's row back. When the
// write's durability is unknown and the restore fails, the file holds the
// range's unverified row until then.
func TestPrefixIntentWriteFailure(t *testing.T) {
	for _, failure := range []string{"refused", "durability unknown"} {
		t.Run(failure, func(t *testing.T) {
			f := newSubnetFixture(t, FirewallState{})
			m := f.prefixMember("act_range", "198.51.100.0/24")
			prev := writeFirewallStateJSON
			t.Cleanup(func() { writeFirewallStateJSON = prev })
			writes := 0
			writeFirewallStateJSON = func(path string, perm os.FileMode, v any) error {
				writes++
				if writes == 1 && failure == "durability unknown" {
					if err := prev(path, perm, v); err != nil {
						return err
					}
				}
				return errors.New("disk full")
			}
			results, err := f.e.ApplyBlockBatch([]BlockMember{m})
			if err != nil || len(results) != 1 || results[0].Effect != BlockFailed || !errors.Is(results[0].Err, ErrBlockBatchState) || f.sends != 0 {
				t.Fatalf("apply = %+v, %v, sends %d; want failed before the kernel", results, err, f.sends)
			}
			if f.e.IsSubnetBlocked(m.Net.String()) || len(f.e.BlockedSubnets()) != 0 {
				t.Fatal("a failed range is reported as a block")
			}
			if failure == "durability unknown" {
				if got := f.storedNets(t); len(got) != 1 || got[0].ActionID != m.Action || !got[0].Unverified {
					t.Fatalf("rows after the failed restore = %+v, want the range's unverified intent", got)
				}
			}
			if _, err := f.e.CheckBlockBatch([]BlockMember{m}); !errors.Is(err, ErrBlockBatchState) {
				t.Fatalf("check during the hold = %v, want ErrBlockBatchState", err)
			}
			writeFirewallStateJSON = prev
			if _, err := f.e.MarkBlockActionsUnverified(nil); err != nil {
				t.Fatal(err)
			}
			if got := f.storedNets(t); len(got) != 0 {
				t.Fatalf("rows after the release = %+v, want the failed range's row gone", got)
			}
			if got, err := f.e.CheckBlockBatch([]BlockMember{m}); err != nil || got[0] != "" {
				t.Fatalf("check after the release = %v, %v", got, err)
			}
		})
	}
}

// A ruleset reloaded during a range's batch gives the drops new handles:
// nothing is written or sent.
func TestPrefixRefusesRulesChangedDuringTheBatch(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	m := f.prefixMember("act_range", "198.51.100.0/24")
	f.onRuleDump = func(n int) {
		if n == 2 {
			for i, r := range f.rules {
				moved := *r
				moved.Handle += 100
				f.rules[i] = &moved
			}
		}
	}
	writes := f.countWrites(t)
	results, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if !errors.Is(err, ErrBlockRules) || results != nil || *writes != 0 || f.sends != 0 || len(f.storedNets(t)) != 0 {
		t.Fatalf("reloaded rules = %+v, %v, writes=%d sends=%d; want ErrBlockRules and nothing written", results, err, *writes, f.sends)
	}
}

// An address member a verified subnet row holds for the member's whole
// lifetime, while the subnet set holds the row's whole prefix, is refused
// as an existing effect naming that row: at the batch check, in the
// admission snapshot and at the apply, which writes and sends nothing. A
// row ending before the member, an expired row still in the kernel, an
// unverified row or a prefix the kernel does not hold leaves the member
// its own element.
func TestAddressCoveredBySubnetIsExistingEffect(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	owned := SubnetEntry{CIDR: "198.51.100.0/24", Reason: "lane general", BlockedAt: at, ExpiresAt: at.Add(time.Hour), ActionID: "act_0123456789abcdef0123456789abcdef"}
	operator := SubnetEntry{CIDR: "198.51.100.0/25", Reason: "operator", BlockedAt: at.Add(-time.Hour)}
	six := SubnetEntry{CIDR: "2001:db8:1::/64", Reason: "lane general", BlockedAt: at, ExpiresAt: at.Add(2 * time.Hour), ActionID: "act_fedcba9876543210fedcba9876543210"}
	short, expired, unverified := owned, owned, owned
	short.ExpiresAt = at.Add(30 * time.Minute)
	expired.ExpiresAt = at.Add(-time.Minute)
	unverified.Unverified = true
	for name, tc := range map[string]struct {
		row      SubnetEntry
		ip       string
		inKernel bool
		want     BlockCheck
	}{
		"range lasting the member": {owned, "198.51.100.20", true, BlockCheck{Refusal: BlockRefusedExisting, Existing: ExistingBlock{ID: owned.ActionID, ExpiresAt: owned.ExpiresAt}}},
		"permanent operator row":   {operator, "198.51.100.20", true, BlockCheck{Refusal: BlockRefusedExisting, Existing: ExistingBlock{ID: subnetEffectID(operator)}}},
		"IPv6 range":               {six, "2001:db8:1::20", true, BlockCheck{Refusal: BlockRefusedExisting, Existing: ExistingBlock{ID: six.ActionID, ExpiresAt: six.ExpiresAt}}},
		"range ending first":       {short, "198.51.100.20", true, BlockCheck{}},
		"expired range":            {expired, "198.51.100.20", true, BlockCheck{}},
		"unverified range":         {unverified, "198.51.100.20", true, BlockCheck{}},
		"not in the kernel":        {owned, "198.51.100.20", false, BlockCheck{}},
		"address outside":          {owned, "192.0.2.20", true, BlockCheck{}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{tc.row}})
			if tc.inKernel {
				f.nets = []netip.Prefix{netip.MustParsePrefix(tc.row.CIDR)}
			}
			m := f.member("act_address", tc.ip)
			checks, err := f.e.CheckBlockBatchEffects([]BlockMember{m})
			if err != nil || len(checks) != 1 || checks[0] != tc.want {
				t.Fatalf("CheckBlockBatchEffects = %+v, %v; want %+v", checks, err, tc.want)
			}
			adm, err := f.e.BlockAdmissionSnapshot([]BlockMember{m}, nil)
			if err != nil || len(adm.Answers) != 1 || adm.Answers[0].BlockCheck != tc.want {
				t.Fatalf("BlockAdmissionSnapshot = %+v, %v; want %+v", adm.Answers, err, tc.want)
			}
			if tc.want.Refusal == "" {
				return
			}
			writes := f.countWrites(t)
			results, err := f.e.ApplyBlockBatch([]BlockMember{m})
			if err != nil || len(results) != 1 || results[0].Effect != BlockFailed || results[0].Refusal != tc.want.Refusal || results[0].Existing != tc.want.Existing {
				t.Fatalf("ApplyBlockBatch = %+v, %v; want %+v", results, err, tc.want)
			}
			if *writes != 0 || f.sends != 0 {
				t.Fatalf("a covered address wrote %d times and sent %d batches", *writes, f.sends)
			}
		})
	}
}

func TestPrefixRequestJudgesTheNeededEnd(t *testing.T) {
	for _, tc := range []struct {
		short time.Duration
		want  BlockRefusal
	}{
		{0, BlockRefusedExisting},
		{blockRepeatSlack, BlockRefusedExisting},
		{blockRepeatSlack + time.Nanosecond, BlockRefusedPending},
	} {
		f := newSubnetFixture(t, FirewallState{})
		m := f.prefixMember("act_range", "198.51.100.0/25")
		m.Needed = m.ExpiresAt.Add(-20 * time.Minute)
		f = newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: m.Net.String(), ExpiresAt: m.Needed.Add(-tc.short)}}})
		f.nets = []netip.Prefix{m.Net}
		checks, err := f.e.CheckBlockBatchEffects([]BlockMember{m})
		if err != nil || len(checks) != 1 || checks[0].Refusal != tc.want {
			t.Errorf("row %v short = %+v, %v; want %q", tc.short, checks, err, tc.want)
		}
	}
}
