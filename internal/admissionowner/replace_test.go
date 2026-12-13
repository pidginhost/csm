package admissionowner

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// rangeOverMembers verifies address blocks of 198.51.100.1 and then
// 198.51.100.2, one turn each, and then the test range over both. It
// returns the members' rows, sooner expiry first, and the range's action.
// The range's turn removes nothing yet: retirement runs before a turn's
// batch.
func rangeOverMembers(t *testing.T, o *Owner, p *admission.Producer, f *ownerFixture, blocks *fakeBlocks) ([]firewall.BlockAction, string) {
	t.Helper()
	mono := heldMono(t, o)
	var members []firewall.BlockAction
	for _, addr := range []string{"198.51.100.1", "198.51.100.2"} {
		queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
		turn(t, o)
		_, applies := blocks.calls()
		m := applies[len(applies)-1][0]
		if m.IP != addr || attemptByID(t, o, m.Action).State != admission.StateVerified {
			t.Fatalf("member %+v, want a verified block of %s", m, addr)
		}
		members = append(members, firewall.BlockAction{Action: m.Action, IP: m.IP})
		mono.advance(batchEvery)
		f.host.advance(batchEvery)
	}
	queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	_, applies := blocks.calls()
	r := applies[len(applies)-1][0]
	if len(applies) != 3 || r.Net != testPrefix(t).Prefix() || attemptByID(t, o, r.Action).State != admission.StateVerified {
		t.Fatalf("applies %+v, want the range verified after its members", applies)
	}
	if lifts := blocks.liftCalls(); len(lifts) != 0 {
		t.Fatalf("lifts %+v before the turn after the range", lifts)
	}
	return members, r.Action
}

// A verified range releases the shorter address blocks inside it: their
// slots free in the ledger at once, and the next turn removes their rows
// in one firewall lift whose audit reason names the replacement. A check
// that still finds a member's row waits for that removal instead of
// linking new work to the released block. Nothing is removed twice.
func TestRangeReplacesShorterMembers(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	members, _ := rangeOverMembers(t, o, p, f, blocks)
	if st := ledgerStatus(t, o); st.Effects.General != 2 {
		t.Fatalf("effects = %+v, want only the range's two slots", st.Effects)
	}
	existing := firewall.BlockCheck{Refusal: firewall.BlockRefusedExisting, Existing: firewall.ExistingBlock{ID: members[0].Action}}
	if err := o.do(func() error {
		if got := o.checkLifted(existing); got.Refusal != firewall.BlockRefusedPending {
			t.Errorf("check naming a replaced row = %+v, want pending", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	lifts := blocks.liftCalls()
	if len(lifts) != 1 || !sameRows(lifts[0], members) {
		t.Fatalf("firewall lifts = %+v, want one of %+v", lifts, members)
	}
	if reasons := blocks.liftReasonsOf(); len(reasons) != 1 || !strings.Contains(reasons[0], "replaced") {
		t.Fatalf("lift reasons = %q, want the replacement named", reasons)
	}
	if st := o.Status(); st.Owner.RetirementError != "" {
		t.Fatalf("status = %+v, want no fault", st.Owner)
	}
	turn(t, o)
	if lifts := blocks.liftCalls(); len(lifts) != 1 {
		t.Fatalf("firewall lifts = %+v, want the rows removed once", lifts)
	}
}

// A crash after the range is verified and before its members' rows are
// removed loses nothing: the ledger already freed the slots, the reader
// lists both members at the next start, and that start removes them once.
func TestReplacedMembersSurviveCrash(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	members, _ := rangeOverMembers(t, o, p, f, blocks)
	o.halt(false)
	next := newFakeBlocks()
	o = f.start(executeOptions(f, next))
	var listed []store.HeldEffect
	if err := o.do(func() (err error) { listed, err = o.ledger.ReplacedBlocks(""); return err }); err != nil {
		t.Fatal(err)
	}
	rows := make([]firewall.BlockAction, len(listed))
	for i, h := range listed {
		rows[i] = blockAction(h.Action, h.Target)
	}
	if !sameRows(rows, members) {
		t.Fatalf("replaced blocks after the crash = %+v, want %+v", listed, members)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 2 {
		t.Fatalf("effects after the crash = %+v, want only the range's two slots", st.Effects)
	}
	turn(t, o)
	turn(t, o)
	if lifts := next.liftCalls(); len(lifts) != 1 || !sameRows(lifts[0], members) {
		t.Fatalf("firewall lifts after the restart = %+v, want one of %+v", lifts, members)
	}
}

// The range's applied row in the action log lists the address blocks it
// replaced; the members' own rows do not change.
func TestRangeAuditListsReleasedMembers(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	sink := &actionSink{}
	opts := executeOptions(f, blocks)
	opts.WriteAudit = sink.write
	o := f.start(opts)
	members, action := rangeOverMembers(t, o, p, f, blocks)
	if err := o.do(o.deliverAudit); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	applied := map[string]string{}
	for _, r := range sink.recs {
		if r.Result == "applied" {
			applied[r.ActionID] = r.Reason
		}
	}
	reason, found := applied[action]
	if !found || !strings.HasSuffix(reason, ", replaced ip:198.51.100.1 ip:198.51.100.2") {
		t.Fatalf("range row reason = %q, want both members listed in %+v", reason, sink.recs)
	}
	for _, m := range members {
		if r := applied[m.Action]; r == "" || strings.Contains(r, "replaced") {
			t.Fatalf("member %s row reason = %q, want its own unchanged reason", m.IP, r)
		}
	}
}

// sameRows reports whether got holds exactly the rows of want, in any order.
func sameRows(got, want []firewall.BlockAction) bool {
	count := map[firewall.BlockAction]int{}
	for _, r := range want {
		count[r]++
	}
	for _, r := range got {
		count[r]--
	}
	for _, n := range count {
		if n != 0 {
			return false
		}
	}
	return len(got) == len(want)
}

func TestRangeAuditPreservesLargeMemberList(t *testing.T) {
	row := admission.AuditRow{Kind: admission.KindBlockSubnet, Target: testPrefix(t), Lane: admission.LaneGeneral,
		State: admission.StateVerified, Disposition: admission.DispositionApplied, Transition: 4, At: shadowT0, ExpiresAt: shadowT0.Add(time.Hour)}
	row.Attempt.ID = admission.ActionID("act_" + strings.Repeat("a", 32))
	var want []string
	for i := range 256 {
		target := liftTarget(t, fmt.Sprintf("198.51.100.%d", i))
		row.Replaced = append(row.Replaced, target)
		want = append(want, target.Key())
	}
	path := actionlog.DefaultPath(t.TempDir())
	sink := actionlog.NewFileSink(func() string { return path }, nil)
	records := appendAuditRecords(nil, row)
	if err := sink.WriteDurableBatch(records); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	seen := map[uint64]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var rec actionlog.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Action != row.Kind.String() || rec.Result != actionlog.Applied || rec.ActionVersion != uint64(len(seen))<<32|uint64(row.Transition) {
			t.Fatalf("invalid admission step %+v", rec)
		}
		if seen[rec.ActionVersion] || rec.ActionID != string(row.Attempt.ID) || rec.Target != row.Target.Key() || !rec.Timestamp.Equal(row.At) {
			t.Fatalf("duplicate or misattributed record %+v", rec)
		}
		seen[rec.ActionVersion] = true
		_, list, ok := strings.Cut(rec.Reason, "replaced ")
		if !ok {
			t.Fatalf("missing members in %q", rec.Reason)
		}
		got = append(got, strings.Fields(list)...)
	}
	if !seen[uint64(row.Transition)] || !slices.Equal(got, want) {
		t.Fatalf("got %d addresses and versions %v, want the complete ordered list of %d", len(got), seen, len(want))
	}
}

type replacementSnapshot struct{ *fakeBlocks }

func (e replacementSnapshot) BlockAdmissionSnapshot(m []firewall.BlockMember, shadow []string) (firewall.BlockAdmission, error) {
	adm, err := e.fakeBlocks.BlockAdmissionSnapshot(m, shadow)
	_, batches := e.calls()
	adm.AdmissionIPs = make(map[string]string)
	for _, batch := range batches {
		for _, member := range batch {
			if member.IP != "" && len(adm.AdmissionIPs) < adm.Admission {
				adm.AdmissionIPs[member.IP] = member.Action
			}
		}
	}
	return adm, err
}

// An operator can remove the range and one of its members while the other
// lift is pending. The range still holds two ledger slots until observed
// gone. Neither slot accounts for the remaining address.
func TestPendingReplacementOccupiesItsOwnSlot(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := rangeEngine()
	blocks.limit = 10
	opts := executeOptions(f, blocks)
	opts.Blocks = func() BlockEngine { return replacementSnapshot{blocks} }
	o := f.start(opts)
	members, _ := rangeOverMembers(t, o, p, f, blocks)
	if set, _ := ownerSet(t, o); set == nil || set.General.Used != 2 || set.Unclaimed != 2 {
		t.Errorf("before cleanup = %+v, want range plus both pending addresses", set)
	}
	blocks.set(func(b *fakeBlocks) {
		b.admitted, b.temp = 1, 1
		b.liftHeld = map[string]bool{members[0].IP: true}
	})
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	if err := o.do(func() error { return o.runTurn(true) }); err != nil {
		t.Fatal(err)
	}
	if set, _ := ownerSet(t, o); set == nil || set.General.Used != 2 || set.Unclaimed != 1 || set.DrainSeconds != -1 {
		t.Fatalf("after partial removal = %+v, want one pending address beside the ledger holds", set)
	}
}

func TestRetryReplacementReadAfterCommit(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "198.51.100.1")
	turn(t, o)
	mono.advance(batchEvery)
	f.host.advance(batchEvery)
	queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	fault := errors.New("replacement read failed")
	reads := 0
	setOwnerHook(t, o, &readReplacedBlocks, func(l *store.AdmissionLedger, id admission.ActionID) ([]store.HeldEffect, error) {
		reads++
		if reads == 1 {
			return nil, fault
		}
		return l.ReplacedBlocks(id)
	})
	if err := o.do(o.turn); !errors.Is(err, fault) {
		t.Fatalf("range turn = %v", err)
	}
	_, applies := blocks.calls()
	if len(applies) != 2 || attemptByID(t, o, applies[1][0].Action).State != admission.StateVerified {
		t.Fatalf("uncommitted range: %+v", applies)
	}
	turn(t, o)
	turn(t, o)
	_, applies = blocks.calls()
	lifts := blocks.liftCalls()
	if reads != 2 || len(applies) != 2 || len(lifts) != 1 || len(lifts[0]) != 1 || lifts[0][0].Action != applies[0][0].Action {
		t.Fatalf("reads %d, applies %+v, lifts %+v", reads, applies, lifts)
	}
}

// A damaged effect record fails every replacement read the same way, so
// retrying cannot clear it. The range's outcome stands, later turns run
// and status names the failed read. The members keep their rows until
// they expire.
func TestCorruptReplacementReadDoesNotStallTurns(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "198.51.100.1")
	turn(t, o)
	mono.advance(batchEvery)
	f.host.advance(batchEvery)
	queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	reads := 0
	setOwnerHook(t, o, &readReplacedBlocks, func(*store.AdmissionLedger, admission.ActionID) ([]store.HeldEffect, error) {
		reads++
		return nil, fmt.Errorf("decoding an effect: %w", admission.ErrCorruptRecord)
	})
	if err := o.do(o.turn); err != nil {
		t.Fatalf("range turn = %v", err)
	}
	if st := o.Status().Owner; !strings.Contains(st.RetirementError, "reading the blocks range") || st.TurnError != "" {
		t.Errorf("published status after the range = %+v, want the read fault alone", st)
	}
	mono.advance(batchEvery)
	f.host.advance(batchEvery)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "203.0.113.9")
	for i := range 3 {
		if err := o.do(o.turn); err != nil {
			t.Fatalf("turn %d after the range = %v", i, err)
		}
	}
	_, applies := blocks.calls()
	if len(applies) != 3 || attemptByID(t, o, applies[1][0].Action).State != admission.StateVerified || applies[2][0].IP != "203.0.113.9" {
		t.Fatalf("applies %+v, want the range verified and the later address applied", applies)
	}
	var pending int
	if err := o.do(func() error { pending = len(o.finishes); return nil }); err != nil {
		t.Fatal(err)
	}
	if reads != 1 || pending != 0 || len(blocks.liftCalls()) != 0 {
		t.Fatalf("reads %d, pending finishes %d, lifts %+v; want one read, none pending, no member removed", reads, pending, blocks.liftCalls())
	}
	if st := o.status(); !strings.Contains(st.Owner.RetirementError, "reading the blocks range") {
		t.Fatalf("status = %+v, want the replaced read named", st.Owner)
	}
}
