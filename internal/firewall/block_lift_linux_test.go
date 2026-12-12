//go:build linux

package firewall

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

const liftReason = "central lift: delisted"

// liftRow is a verified automatic legacy block.
func liftRow() BlockedEntry {
	at := time.Now().UTC()
	return BlockedEntry{IP: "203.0.113.90", Reason: "CSM central: listed", Source: SourceAutoResponse, BlockedAt: at, ExpiresAt: at.Add(time.Hour), Automatic: true}
}

// liftAudit reads every file audit line as action, source and reason.
func liftAudit(t *testing.T, e *Engine) [][3]string {
	t.Helper()
	file, err := os.Open(filepath.Join(e.statePath, "audit.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var out [][3]string
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		var row AuditEntry
		if err := json.Unmarshal(scan.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		out = append(out, [3]string{row.Action, row.Source, row.Reason})
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLiftBlockIfUnchangedRemovesRowAndElement(t *testing.T) {
	row := liftRow()
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	*captured = nil
	if err := e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatal(err)
	}
	if _, ok := blockedStateEntry(readRawFirewallState(t, e), row.IP); ok {
		t.Fatal("a lifted block is still in state")
	}
	if got := delSetElemCount(t, *captured, "blocked_ips"); got != 1 {
		t.Fatalf("kernel deletes = %d, want 1", got)
	}
}

func TestLiftBlockIfUnchangedRefusesChangedRow(t *testing.T) {
	for _, change := range []string{"reason", "expiry", "missing", "unverified"} {
		t.Run(change, func(t *testing.T) {
			row := liftRow()
			current := row
			switch change {
			case "reason":
				current.Reason = "operator block"
			case "expiry":
				current.ExpiresAt = current.ExpiresAt.Add(time.Minute)
			case "missing":
				current.IP = "203.0.113.91"
			case "unverified":
				current.Unverified = true
			}
			conn, captured := nftConnCapturingRules(t)
			e := newBlockedSetWireTestEngine(t, conn)
			e.expiryClock = func() time.Time { return row.BlockedAt }
			writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{current}})
			*captured = nil
			expected := row
			if change == "unverified" {
				expected = current
			}
			if err := e.LiftBlockIfUnchanged(expected, liftReason); !errors.Is(err, ErrBlockChanged) {
				t.Fatalf("lift = %v, want ErrBlockChanged", err)
			}
			if got, ok := blockedStateEntry(readRawFirewallState(t, e), current.IP); !ok || !SameBlockedEntry(got, current) {
				t.Fatalf("refused lift changed the row: %+v", got)
			}
			if len(*captured) != 0 {
				t.Fatalf("refused lift sent %d kernel messages", len(*captured))
			}
		})
	}
}

func TestLiftBlockIfUnchangedRunsNoReleaseHook(t *testing.T) {
	row := liftRow()
	conn, _ := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	var released []string
	e.SetOperatorReleaseHook(func(ip string, _ ReleaseKind) { released = append(released, ip) })
	if err := e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatal(err)
	}
	if len(released) != 0 {
		t.Fatalf("a lift released %v", released)
	}
}

func TestLiftBlockIfUnchangedRefusesAdmissionRow(t *testing.T) {
	row := liftRow()
	row.ActionID = "act_owner"
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	*captured = nil
	if err := e.LiftBlockIfUnchanged(row, liftReason); !errors.Is(err, ErrAdmissionOwnsBlock) {
		t.Fatalf("lift = %v, want ErrAdmissionOwnsBlock", err)
	}
	if got, ok := blockedStateEntry(readRawFirewallState(t, e), row.IP); !ok || !SameBlockedEntry(got, row) || len(*captured) != 0 {
		t.Fatalf("refused lift changed the block: %+v, kernel messages %d", got, len(*captured))
	}
}

func TestLiftBlockIfUnchangedRefusesDuringConfirm(t *testing.T) {
	row := liftRow()
	conn, captured := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	e.HoldBlockBatches(true)
	*captured = nil
	if err := e.LiftBlockIfUnchanged(row, liftReason); !errors.Is(err, ErrConfirmPending) {
		t.Fatalf("lift = %v, want ErrConfirmPending", err)
	}
	if _, ok := blockedStateEntry(readRawFirewallState(t, e), row.IP); !ok || len(*captured) != 0 {
		t.Fatalf("a held lift changed the block: kernel messages %d", len(*captured))
	}
	e.HoldBlockBatches(false)
	if err := e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatalf("lift after the window closed = %v", err)
	}
}

func TestLiftBlockIfUnchangedAuditsLift(t *testing.T) {
	sink := withActionSink(t)
	row := liftRow()
	conn, _ := nftConnCapturingRules(t)
	e := newBlockedSetWireTestEngine(t, conn)
	e.expiryClock = func() time.Time { return row.BlockedAt }
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{row}})
	if err := e.LiftBlockIfUnchanged(row, liftReason); err != nil {
		t.Fatal(err)
	}
	if len(sink.records) != 0 {
		t.Fatalf("lift wrote caller-owned action records: %+v", sink.records)
	}
	got := liftAudit(t, e)
	want := [3]string{"lift", SourceAutoResponse, liftReason}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("audit = %v, want one %v", got, want)
	}
}

// liftDeleted lists the addresses the captured messages delete from
// setName, sorted.
func liftDeleted(t *testing.T, msgs []netlink.Message, setName string) []string {
	t.Helper()
	const mask = 0x3fff
	delElem := netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELSETELEM)
	attrs := func(data []byte) []netlink.Attribute {
		out, err := netlink.UnmarshalAttributes(data)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	var out []string
	for _, m := range msgs {
		if m.Header.Type != delElem || len(m.Data) < 4 {
			continue
		}
		var set string
		var elems []byte
		for _, a := range attrs(m.Data[4:]) {
			switch a.Type & mask {
			case unix.NFTA_SET_ELEM_LIST_SET:
				set = strings.TrimSuffix(string(a.Data), "\x00")
			case unix.NFTA_SET_ELEM_LIST_ELEMENTS:
				elems = a.Data
			}
		}
		if set != setName {
			continue
		}
		for _, el := range attrs(elems) {
			for _, a := range attrs(el.Data) {
				if a.Type&mask != unix.NFTA_SET_ELEM_KEY {
					continue
				}
				for _, k := range attrs(a.Data) {
					if k.Type&mask == unix.NFTA_DATA_VALUE {
						out = append(out, net.IP(k.Data).String())
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// liftRows names the action of each stored row by its address.
func liftRows(t *testing.T, f *batchFixture) map[string]string {
	t.Helper()
	return storedBlockedActions(t, f.e.statePath)
}

// A lift removes each named block's own row, verified or not, and the
// element only it proved, in one state write and one kernel batch.
func TestLiftBlockActionsRemovesRowAndElement(t *testing.T) {
	hour := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.70", Reason: "central", ActionID: "act_a", ExpiresAt: hour},
		{IP: "203.0.113.71", Reason: "central", ActionID: "act_b", Unverified: true, ExpiresAt: hour},
		{IP: "2001:db8::70", Reason: "central", ActionID: "act_c", ExpiresAt: hour},
		{IP: "203.0.113.73", Reason: "central", ActionID: "act_d", ExpiresAt: hour},
		{IP: "203.0.113.73", Reason: "central", ActionID: "act_e", ExpiresAt: hour},
		{IP: "203.0.113.74", Reason: "operator"},
	}})
	for _, ip := range []string{"203.0.113.70", "203.0.113.71", "2001:db8::70", "203.0.113.73"} {
		f.live[ip] = hour.Sub(f.at)
	}
	f.live["203.0.113.74"] = 0
	writes := f.countWrites(t)
	lifted, err := f.e.LiftBlockActions([]BlockAction{
		{Action: "act_a", IP: "203.0.113.70"}, {Action: "act_b", IP: "203.0.113.71"},
		{Action: "act_c", IP: "2001:db8::70"}, {Action: "act_d", IP: "203.0.113.73"}, {Action: "act_e", IP: "203.0.113.73"},
	}, "")
	if err != nil || len(lifted) != 5 || slices.Contains(lifted, false) {
		t.Fatalf("lift = %v, %v; want every action lifted", lifted, err)
	}
	if *writes != 1 || f.sends != 1 {
		t.Fatalf("lift wrote state %d times in %d kernel batches; want one of each", *writes, f.sends)
	}
	if got := liftDeleted(t, f.sent, "blocked_ips"); !slices.Equal(got, []string{"203.0.113.70", "203.0.113.71", "203.0.113.73"}) {
		t.Fatalf("IPv4 deletes = %v", got)
	}
	if got := liftDeleted(t, f.sent, "blocked_ips6"); !slices.Equal(got, []string{"2001:db8::70"}) {
		t.Fatalf("IPv6 deletes = %v", got)
	}
	if got := liftRows(t, f); len(got) != 1 || got["203.0.113.74"] != "" {
		t.Fatalf("stored rows = %v, want only the operator block", got)
	}
	want := []string{"lift 2001:db8::70", "lift 203.0.113.70", "lift 203.0.113.71", "lift 203.0.113.73", "lift 203.0.113.73"}
	if got := f.audited(t); !slices.Equal(got, want) {
		t.Fatalf("audit = %v, want %v", got, want)
	}
}

// A lift repeated after it took effect, or naming a block that never
// stood, changes nothing and answers lifted.
func TestLiftBlockActionsIsIdempotent(t *testing.T) {
	hour := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.75", Reason: "central", ActionID: "act_a", ExpiresAt: hour},
	}})
	f.live["203.0.113.75"] = hour.Sub(f.at)
	f.onFlush = func() { delete(f.live, "203.0.113.75") }
	actions := []BlockAction{{Action: "act_a", IP: "203.0.113.75"}, {Action: "act_never", IP: "203.0.113.76"}}
	if lifted, err := f.e.LiftBlockActions(actions, ""); err != nil || !slices.Equal(lifted, []bool{true, true}) {
		t.Fatalf("first lift = %v, %v", lifted, err)
	}
	writes, sends, audited := f.countWrites(t), f.sends, f.audited(t)
	if lifted, err := f.e.LiftBlockActions(actions, ""); err != nil || !slices.Equal(lifted, []bool{true, true}) {
		t.Fatalf("repeated lift = %v, %v", lifted, err)
	}
	if *writes != 0 || f.sends != sends || !slices.Equal(f.audited(t), audited) {
		t.Fatalf("a repeated lift wrote %d times, sent %d batches, audit %v", *writes, f.sends-sends, f.audited(t))
	}
}

// An element another standing block wants stays; the lifted row still goes.
func TestLiftBlockActionsKeepsElementAnotherRowProves(t *testing.T) {
	hour := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.77", Reason: "operator"},
		{IP: "203.0.113.77", Reason: "central", ActionID: "act_a", ExpiresAt: hour},
	}})
	f.live["203.0.113.77"] = 0
	lifted, err := f.e.LiftBlockActions([]BlockAction{{Action: "act_a", IP: "203.0.113.77"}}, "")
	if err != nil || !slices.Equal(lifted, []bool{true}) {
		t.Fatalf("lift = %v, %v", lifted, err)
	}
	if f.sends != 0 {
		t.Fatalf("a lift under another block sent %d kernel batches", f.sends)
	}
	data, err := os.ReadFile(filepath.Join(f.e.statePath, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stored FirewallState
	if err = json.Unmarshal(data, &stored); err != nil || len(stored.Blocked) != 1 || stored.Blocked[0].ActionID != "" {
		t.Fatalf("stored rows = %+v, %v; want only the operator block", stored.Blocked, err)
	}
}

func TestLiftBlockActionsRunsNoReleaseHook(t *testing.T) {
	hour := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.78", Reason: "central", ActionID: "act_a", ExpiresAt: hour},
	}})
	f.live["203.0.113.78"] = hour.Sub(f.at)
	var released []string
	f.e.SetOperatorReleaseHook(func(ip string, _ ReleaseKind) { released = append(released, ip) })
	if lifted, err := f.e.LiftBlockActions([]BlockAction{{Action: "act_a", IP: "203.0.113.78"}}, ""); err != nil || !slices.Equal(lifted, []bool{true}) {
		t.Fatalf("lift = %v, %v", lifted, err)
	}
	if len(released) != 0 {
		t.Fatalf("a lift released %v", released)
	}
}

func TestLiftBlockActionsRefusesDuringConfirm(t *testing.T) {
	hour := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.79", Reason: "central", ActionID: "act_a", ExpiresAt: hour},
	}})
	f.live["203.0.113.79"] = hour.Sub(f.at)
	writes := f.countWrites(t)
	f.e.HoldBlockBatches(true)
	if lifted, err := f.e.LiftBlockActions([]BlockAction{{Action: "act_a", IP: "203.0.113.79"}}, ""); !errors.Is(err, ErrConfirmPending) || lifted != nil {
		t.Fatalf("held lift = %v, %v; want ErrConfirmPending", lifted, err)
	}
	if *writes != 0 || f.sends != 0 || liftRows(t, f)["203.0.113.79"] != "act_a" {
		t.Fatalf("a held lift changed the block: %d writes, %d batches", *writes, f.sends)
	}
	f.e.HoldBlockBatches(false)
	if _, err := f.e.LiftBlockActions(make([]BlockAction, MaxBlockBatchMembers+1), ""); err == nil {
		t.Fatal("an oversized lift was accepted")
	}
	if _, err := (&Engine{statePath: t.TempDir(), cfg: &FirewallConfig{}, lifecycle: &Lifecycle{}}).LiftBlockActions(nil, ""); !errors.Is(err, errDurableBlockRows) {
		t.Fatalf("durable lift = %v, want errDurableBlockRows", err)
	}
}

// A failed kernel batch answers nothing and leaves the address blocked: the
// rows stay gone, and the next lift deletes the element no row claims.
func TestLiftBlockActionsRetriesAFailedKernelBatch(t *testing.T) {
	hour := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.80", Reason: "central", ActionID: "act_a", ExpiresAt: hour},
	}})
	f.live["203.0.113.80"] = hour.Sub(f.at)
	f.reply = func(req []netlink.Message) ([]netlink.Message, error) { return nltest.Error(int(syscall.EINVAL), req) }
	actions := []BlockAction{{Action: "act_a", IP: "203.0.113.80"}}
	if lifted, err := f.e.LiftBlockActions(actions, ""); err == nil || lifted != nil {
		t.Fatalf("rejected lift = %v, %v; want an error", lifted, err)
	}
	if got := liftRows(t, f); len(got) != 0 {
		t.Fatalf("stored rows after a rejected lift = %v, want the row gone", got)
	}
	f.reply, f.sent = nil, nil
	if lifted, err := f.e.LiftBlockActions(actions, ""); err != nil || !slices.Equal(lifted, []bool{true}) {
		t.Fatalf("retried lift = %v, %v", lifted, err)
	}
	if got := liftDeleted(t, f.sent, "blocked_ips"); !slices.Equal(got, []string{"203.0.113.80"}) {
		t.Fatalf("retried deletes = %v", got)
	}
	if got := f.audited(t); !slices.Equal(got, []string{"lift 203.0.113.80"}) {
		t.Fatalf("audit = %v, want one lift", got)
	}
}

// Another action's unverified row keeps the element: it may be that
// action's write. An action with no ID is refused.
func TestLiftBlockActionsKeepsAnotherActionsElement(t *testing.T) {
	hour := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.82", Reason: "central", ActionID: "act_a", ExpiresAt: hour},
		{IP: "203.0.113.82", Reason: "local", ActionID: "act_b", Unverified: true, ExpiresAt: hour},
	}})
	f.live["203.0.113.82"] = hour.Sub(f.at)
	if lifted, err := f.e.LiftBlockActions([]BlockAction{{Action: "act_a", IP: "203.0.113.82"}}, ""); err != nil || !slices.Equal(lifted, []bool{true}) {
		t.Fatalf("lift = %v, %v", lifted, err)
	}
	if f.sends != 0 || liftRows(t, f)["203.0.113.82"] != "act_b" {
		t.Fatalf("lift touched another action's block: %d batches, rows %v", f.sends, liftRows(t, f))
	}
	if _, err := f.e.LiftBlockActions([]BlockAction{{IP: "203.0.113.82"}}, ""); err == nil {
		t.Fatal("a lift with no action was accepted")
	}
}

// An element too close to its own expiry to delete in one transaction is
// left to expire: the row goes and the action answers not yet lifted.
func TestLiftBlockActionsLeavesAnExpiringElement(t *testing.T) {
	soon := time.Date(2026, 3, 4, 5, 6, 8, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.81", Reason: "central", ActionID: "act_a", ExpiresAt: soon},
	}})
	f.live["203.0.113.81"] = soon.Sub(f.at)
	lifted, err := f.e.LiftBlockActions([]BlockAction{{Action: "act_a", IP: "203.0.113.81"}}, "")
	if err != nil || !slices.Equal(lifted, []bool{false}) {
		t.Fatalf("lift = %v, %v; want not yet lifted", lifted, err)
	}
	if f.sends != 0 {
		t.Fatalf("a lift deleted an expiring element in %d batches", f.sends)
	}
	if got := liftRows(t, f); len(got) != 0 {
		t.Fatalf("stored rows = %v, want the row gone", got)
	}
	delete(f.live, "203.0.113.81")
	if lifted, err = f.e.LiftBlockActions([]BlockAction{{Action: "act_a", IP: "203.0.113.81"}}, ""); err != nil || !slices.Equal(lifted, []bool{true}) {
		t.Fatalf("lift after expiry = %v, %v", lifted, err)
	}
}
