package admissionowner

import (
	"strings"
	"testing"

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
