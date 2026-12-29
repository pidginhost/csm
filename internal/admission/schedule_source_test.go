package admission

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func sourceItem(id, source string, age time.Duration) ScheduleItem {
	it := schedItem(id, "s", ClassC3, SeverityHigh, age)
	it.Source = source
	return it
}

// The first pick leaves a single member of its source. Its younger sibling
// must win the second turn just as it would in a separate schedule.
func TestScheduleCountsRemainingSourceMembers(t *testing.T) {
	items := []ScheduleItem{
		sourceItem("first", "a", 3*time.Minute),
		sourceItem("middle", "b", 2*time.Minute),
		sourceItem("later", "b", time.Minute),
		sourceItem("last", "a", 0),
	}
	picks, _ := mustSchedule(t, items, ScheduleState{}, ScheduleLimits{General: 2, Members: 2})
	if got := picked(picks); !slices.Equal(got, []string{"first", "last"}) {
		t.Fatalf("batch = %v, want first then last", got)
	}
}

// A reserved pick can shrink a general source by taking a member directly
// or spending the last range share available to its peers.
func TestScheduleSourceSizeAfterReservedPick(t *testing.T) {
	for _, spendsRange := range []bool{false, true} {
		t.Run(fmt.Sprintf("range=%t", spendsRange), func(t *testing.T) {
			direct := sourceItem("direct", "a", time.Hour)
			direct.Direct = true
			items := []ScheduleItem{
				sourceItem("older", "b", 2*time.Minute),
				sourceItem("other", "b", time.Minute),
				sourceItem("lone", "a", 0),
			}
			if spendsRange {
				direct.Range = netip.MustParsePrefix("192.0.2.0/24")
				blocked := sourceItem("blocked", "a", time.Hour)
				blocked.Range = direct.Range
				items = append(items, blocked)
			}
			st := ScheduleState{}
			st.Rings[ringC3].Scopes = map[string]ScopeTurn{"s": {Severity: 5}}
			lim := ScheduleLimits{Reserved: 1, General: 1, Members: 2, Shares: NewRangeShares(32, 0, nil)}
			picks, _ := mustSchedule(t, append(items, direct), st, lim)
			if got := picked(picks); !slices.Equal(got, []string{"direct", "lone"}) {
				t.Fatalf("picks = %v, want direct then lone", got)
			}
		})
	}
}

// While a holds the next paid turn, a free member of s can borrow on
// every call. It must not leave only small-source turns for funded work.
func TestScheduleBorrowCannotStarveOlderSource(t *testing.T) {
	for _, lane := range []Lane{LaneGeneral, LaneDirect, LaneCorroborated} {
		for _, backlog := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/backlog=%t", lane, backlog), func(t *testing.T) {
				checkBorrowedSourceTurns(t, lane, backlog)
			})
		}
	}
}

func checkBorrowedSourceTurns(t *testing.T, lane Lane, backlog bool) {
	t.Helper()
	var items []ScheduleItem
	add := func(it ScheduleItem) {
		it.Direct, it.Corroborated = lane == LaneDirect, lane == LaneCorroborated
		items = append(items, it)
	}
	for i := range 5 {
		it := sourceItem(fmt.Sprintf("paid-%d", i), "paid", time.Hour)
		it.Scope = "a"
		add(it)
	}
	for i := range 8 {
		add(sourceItem(fmt.Sprintf("old-%d", i), "burst", time.Hour))
	}
	for i := range 4 {
		add(sourceItem(fmt.Sprintf("small-%d", i), "small", time.Minute))
	}
	var waitingFree CandidateID
	if backlog {
		first := sourceItem("first", "burst", 0)
		first.CeilingCost = 0
		add(first)
		waitingFree = first.ID
	}
	var st ScheduleState
	var funded []string
	for round := range 5 {
		free := sourceItem(fmt.Sprintf("free-%d", round), "burst", -time.Duration(round+1)*time.Second)
		free.CeilingCost = 0
		add(free)
		lim := ScheduleLimits{Members: 1}
		if round > 0 {
			lim.Members = 3
			if lane == LaneGeneral {
				lim.General = 2
			} else {
				lim.Reserved = 2
			}
		}
		picks, after := mustSchedule(t, items, st, lim)
		if !backlog {
			waitingFree = free.ID
		}
		if len(picks) != lim.Members || picks[len(picks)-1].ID != waitingFree || picks[0].Lane != lane {
			t.Fatalf("round %d: unexpected picks %v", round, picks)
		}
		waitingFree = free.ID
		if round > 0 {
			if got := string(picks[0].ID); got != fmt.Sprintf("paid-%d", round-1) {
				t.Fatalf("round %d: lost the saved turn: %v", round, picks)
			}
			funded = append(funded, string(picks[1].ID))
		}
		ids := picked(picks)
		items = slices.DeleteFunc(items, func(it ScheduleItem) bool { return slices.Contains(ids, string(it.ID)) })
		data, err := after.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		st, err = UnmarshalScheduleState(data)
		if err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"old-0", "small-0", "old-1", "small-1"}; !slices.Equal(funded, want) {
		t.Fatalf("funded turns = %v, want %v", funded, want)
	}
}

// A ceiling promise names a particular member even if its source grows
// while parked. Serving that promise advances past the saved size turn.
func TestScheduleParkedSourceKeepsItsTurn(t *testing.T) {
	items := []ScheduleItem{
		sourceItem("old", "burst", time.Hour),
		sourceItem("other", "burst", time.Minute),
		sourceItem("promised", "small", 0),
	}
	st := ScheduleState{}
	st.Rings[ringC3].Scopes = map[string]ScopeTurn{"s": {Severity: 5}}
	free := challengeItem("loan", "z", ClassC3)
	picks, st := mustSchedule(t, append(items, free), st, ScheduleLimits{Members: 1, GeneralBytes: 1})
	if !slices.Equal(picked(picks), []string{"loan"}) || st.GeneralHold == nil || st.GeneralHold.ID != "promised" {
		t.Fatalf("loan = %v, hold = %+v", picks, st.GeneralHold)
	}
	items = append(items, sourceItem("new-1", "small", 0), sourceItem("new-2", "small", 0), sourceItem("lone", "new", 0))
	picks, st = mustSchedule(t, items, st, wide)
	want := []string{"promised", "old", "other", "lone", "new-1", "new-2"}
	if got := picked(picks); !slices.Equal(got, want) {
		t.Fatalf("after refill = %v, want %v", got, want)
	}
	if _, ok := st.Rings[ringC3].Scopes["s"]; ok {
		t.Fatal("empty scope kept its turn")
	}
	picks, _ = mustSchedule(t, items, st, ScheduleLimits{General: 1, Members: 1})
	if !slices.Equal(picked(picks), []string{"old"}) {
		t.Fatalf("refilled scope started with %v, want the oldest member", picks)
	}
}

// A ceiling promise and an independent history promise can name the same
// scope. The parked candidate cannot compete for the borrower's history.
func TestScheduleParkedSourceDoesNotHoldBorrowedHistory(t *testing.T) {
	paid := sourceItem("paid", "paid", time.Minute)
	free := sourceItem("free", "other", 0)
	free.CeilingCost = 0
	lim := ScheduleLimits{Members: 1}
	picks, st := mustSchedule(t, []ScheduleItem{paid, free}, ScheduleState{}, lim)
	if !slices.Equal(picked(picks), []string{"free"}) || st.GeneralHold == nil || st.GeneralHold.ID != paid.ID {
		t.Fatalf("initial loan = %v, hold = %+v", picks, st.GeneralHold)
	}

	// Older work becomes ready on the second turn of this severity.
	first := sourceItem("first", "other", time.Hour)
	second := sourceItem("second", "other", time.Hour)
	first.CeilingCost, second.CeilingCost = 0, 0
	first.Bytes, second.Bytes = HistoryQuantum, HistoryQuantum
	items := []ScheduleItem{paid, first, second}
	picks, st = mustSchedule(t, items, st, lim)
	if len(picks) != 0 || st.Rings[ringC3].Held != paid.Scope || st.GeneralHold == nil {
		t.Fatalf("independent promises = %v, %+v", picks, st)
	}
	lim.GeneralBytes = HistoryQuantum
	picks, next := mustSchedule(t, items, st, lim)
	if !slices.Equal(picked(picks), []string{"first"}) || next.GeneralHold == nil || *next.GeneralHold != *st.GeneralHold {
		t.Errorf("history refill = %v, hold = %+v", picks, next.GeneralHold)
	}
	lim.General = 1
	picks, next = mustSchedule(t, []ScheduleItem{paid}, st, lim)
	if !slices.Equal(picked(picks), []string{"paid"}) || next.GeneralHold != nil {
		t.Errorf("after borrowers left = %v, hold = %+v", picks, next.GeneralHold)
	}
}

// Older paid work must not reduce the severity weights of work that
// borrows while the lane has no credit.
func TestScheduleBorrowKeepsSeverityWeights(t *testing.T) {
	parked := sourceItem("parked", "paid", time.Hour)
	parked.Scope = "a"
	items := []ScheduleItem{parked}
	for i := range 2 {
		older := sourceItem(fmt.Sprintf("older-%d", i), "paid", time.Hour)
		older.Tier.Severity = SeverityCritical
		items = append(items, older)
	}
	for _, sev := range []Severity{SeverityCritical, SeverityHigh, SeverityWarning} {
		for i := range 7 {
			free := sourceItem(fmt.Sprintf("%s-%d", sev, i), "free", 0)
			free.CeilingCost, free.Tier.Severity = 0, sev
			items = append(items, free)
		}
	}
	picks, _ := mustSchedule(t, items, ScheduleState{}, ScheduleLimits{Members: 7})
	want := []string{"critical-0", "critical-1", "critical-2", "critical-3", "high-0", "high-1", "warning-0"}
	if got := picked(picks); !slices.Equal(got, want) {
		t.Fatalf("borrowed turns = %v, want %v", got, want)
	}
	// A second borrower ends each pass in a different scope.
	withPeer := slices.Clone(items)
	var peerState ScheduleState
	for i, id := range want {
		peer := sourceItem(fmt.Sprintf("peer-%d", i), "other", 0)
		peer.Scope, peer.CeilingCost = "t", 0
		withPeer = append(withPeer, peer)
		picks, peerState = mustSchedule(t, withPeer, peerState, ScheduleLimits{Members: 2})
		if got := picked(picks); !slices.Equal(got, []string{id, string(peer.ID)}) {
			t.Fatalf("borrowed pair %d = %v, want %s and %s", i, got, id, peer.ID)
		}
		withPeer = slices.DeleteFunc(withPeer, func(it ScheduleItem) bool { return it.ID == picks[0].ID || it.ID == picks[1].ID })
	}
	var st ScheduleState
	var got []string
	for range len(want) {
		picks, st = mustSchedule(t, items, st, ScheduleLimits{Members: 1})
		if len(picks) != 1 {
			t.Fatalf("one borrowed turn = %v", picks)
		}
		got = append(got, string(picks[0].ID))
		items = slices.DeleteFunc(items, func(it ScheduleItem) bool { return it.ID == picks[0].ID })
	}
	if !slices.Equal(got, want) {
		t.Fatalf("single borrowed turns = %v, want %v", got, want)
	}
}

// A competing source can arrive after a loan. At the end of the loan the
// oldest source would still win a size tie, but not after the arrival.
func TestScheduleBorrowBeforeNewSmallSource(t *testing.T) {
	var items []ScheduleItem
	owed := sourceItem("owed", "paid", time.Hour)
	owed.Scope = "a"
	items = append(items, owed)
	for i := range 3 {
		items = append(items, sourceItem(fmt.Sprintf("old-%d", i), "burst", time.Hour))
	}
	for i := range 8 {
		it := sourceItem(fmt.Sprintf("free-%02d", i), "other", 0)
		if i < 3 {
			it.Source = "burst"
		}
		it.CeilingCost = 0
		items = append(items, it)
	}
	// The last borrower need not be the scope that lent its age turn.
	for i := range 2 {
		peer := sourceItem(fmt.Sprintf("peer-%d", i), "peer", 0)
		peer.Scope, peer.CeilingCost = "t", 0
		items = append(items, peer)
	}
	st := ScheduleState{}
	st.Rings[ringC3].Last = "s"
	picks, st := mustSchedule(t, items, st, ScheduleLimits{Members: 3})
	ids := picked(picks)
	if !slices.Equal(ids, []string{"peer-0", "free-00", "peer-1"}) || st.GeneralHold == nil || st.GeneralHold.ID != owed.ID {
		t.Fatalf("loan = %v, hold = %+v", picks, st.GeneralHold)
	}
	items = slices.DeleteFunc(items, func(it ScheduleItem) bool { return slices.Contains(ids, string(it.ID)) })
	items = append(items, sourceItem("new", "small", 0))
	// Withdrawing the parked member also ends the loan.
	picks, _ = mustSchedule(t, items[1:], st, ScheduleLimits{General: 1, Members: 1})
	if got := picked(picks); !slices.Equal(got, []string{"old-0"}) {
		t.Errorf("after withdrawal = %v, want the oldest waiting member", got)
	}
	picks, st = mustSchedule(t, items, st, ScheduleLimits{General: 2, Members: 2})
	if got := picked(picks); !slices.Equal(got, []string{"owed", "old-0"}) {
		t.Fatalf("funded turns = %v, want the parked member and the oldest waiting member", got)
	}
	if turn := st.Rings[ringC3].Scopes["s"]; turn != (ScopeTurn{Severity: 5}) {
		t.Fatalf("after the funded age turn = %+v, want a size turn without leftover credit", turn)
	}
}

// Repaying a loan cannot undo a size turn earned in a scope that did
// not borrow. It may have free members ready when the credit returns.
func TestScheduleRepaymentPreservesOtherSourceTurns(t *testing.T) {
	first := sourceItem("first", "paid", time.Hour)
	first.Scope = "a"
	loan := challengeItem("loan", "b", ClassC3)
	items := []ScheduleItem{
		first, loan,
		sourceItem("old", "burst", time.Hour),
		sourceItem("peer", "burst", time.Hour),
		sourceItem("small", "small", time.Minute),
	}
	st := ScheduleState{}
	st.Rings[ringC3].Scopes = map[string]ScopeTurn{"s": {Severity: 5}}
	picks, st := mustSchedule(t, items, st, ScheduleLimits{Members: 1, GeneralBytes: 1})
	if !slices.Equal(picked(picks), []string{"loan"}) || st.GeneralHold == nil || st.GeneralHold.ID != first.ID {
		t.Fatalf("loan = %v, hold = %+v", picks, st.GeneralHold)
	}
	items = slices.DeleteFunc(items, func(it ScheduleItem) bool { return it.ID == loan.ID })
	for i := range 2 {
		free := sourceItem(fmt.Sprintf("free-%d", i), fmt.Sprintf("free-%d", i), 0)
		free.CeilingCost = 0
		items = append(items, free)
	}
	picks, _ = mustSchedule(t, items, st, ScheduleLimits{General: 2, Members: 2})
	if got := picked(picks); !slices.Equal(got, []string{"first", "small"}) {
		t.Fatalf("funded turns = %v, want the parked member and the small source", got)
	}
}

// A second borrower may have no competition left. It cannot consume
// the paid credit from a previous loan without advancing the rotation.
func TestScheduleLastBorrowerKeepsEarnedAgeTurn(t *testing.T) {
	owed := sourceItem("owed", "paid", time.Hour)
	owed.Scope = "a"
	items := []ScheduleItem{
		owed,
		sourceItem("old", "burst", time.Hour),
		sourceItem("other", "burst", time.Hour),
		sourceItem("small", "small", time.Minute),
	}
	a, b := sourceItem("a", "a", 0), sourceItem("b", "b", 0)
	a.CeilingCost, b.CeilingCost = 0, 0
	picks, st := mustSchedule(t, append(items, a, b), ScheduleState{}, ScheduleLimits{Members: 2})
	if got := picked(picks); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("borrowers = %v", got)
	}
	picks, _ = mustSchedule(t, items, st, ScheduleLimits{General: 2, Members: 2})
	if got := picked(picks); !slices.Equal(got, []string{"owed", "old"}) {
		t.Fatalf("refill = %v, want the parked member and the oldest waiting member", got)
	}
}

// Earning several history quanta does not earn extra paid turns. In
// particular, the next ceiling refill must not repeat a served age slot.
func TestScheduleHistoryDoesNotRepeatAgeTurn(t *testing.T) {
	for _, path := range []string{"regular", "parked", "borrowed"} {
		t.Run(path, func(t *testing.T) {
			first := sourceItem("first", "burst", 2*time.Hour)
			first.Bytes = 3 * HistoryQuantum
			loan := challengeItem("loan", "z", ClassC3)
			paid := sourceItem("paid", "other", time.Hour)
			paid.Scope = "a"
			items := []ScheduleItem{
				sourceItem("old", "burst", time.Hour),
				sourceItem("other", "burst", time.Hour),
				sourceItem("small", "small", time.Minute),
			}
			lim := ScheduleLimits{Members: 1, GeneralBytes: uint64(first.Bytes)}
			var st ScheduleState
			if path == "parked" {
				picks, next := mustSchedule(t, append(items, first, loan), st, lim)
				if !slices.Equal(picked(picks), []string{"loan"}) || next.GeneralHold == nil || next.GeneralHold.ID != first.ID {
					t.Fatalf("park = %v, hold = %+v", picks, next.GeneralHold)
				}
				st = next
			}
			if path == "borrowed" {
				first.CeilingCost = 0
				items = append(items, paid)
			} else {
				lim.General = 1
			}
			picks, st := mustSchedule(t, append(items, first), st, lim)
			if !slices.Equal(picked(picks), []string{"first"}) {
				t.Fatalf("age turn = %v", picks)
			}
			if path != "borrowed" {
				lim.General = 0
				items = append(items, paid)
				picks, st = mustSchedule(t, append(items, loan), st, lim)
				if !slices.Equal(picked(picks), []string{"loan"}) {
					t.Fatalf("loan = %v", picks)
				}
			}
			picks, _ = mustSchedule(t, items, st, ScheduleLimits{General: 2, Members: 2})
			if got := picked(picks); !slices.Equal(got, []string{"paid", "small"}) {
				t.Fatalf("funded turns = %v, want the parked member and the small source", got)
			}
		})
	}
}

// A stream of singleton borrowers must not keep restoring a charged size
// turn ahead of an older free source.
func TestScheduleBorrowDoesNotReplaySizeTurn(t *testing.T) {
	first := sourceItem("first", "paid", time.Hour)
	first.Scope = "a"
	items := []ScheduleItem{first, sourceItem("paid", "paid", time.Minute)}
	for i := range 3 {
		it := sourceItem(fmt.Sprintf("old-%d", i), "burst", time.Hour)
		it.CeilingCost = 0
		items = append(items, it)
	}
	st := ScheduleState{}
	st.Rings[ringC3].Scopes = map[string]ScopeTurn{"s": {Severity: 5}}
	var got []string
	for i := range 2 {
		it := sourceItem(fmt.Sprintf("new-%d", i), "small", 0)
		it.CeilingCost = 0
		items = append(items, it)
		picks, next := mustSchedule(t, items, st, ScheduleLimits{Members: 1})
		if len(picks) != 1 {
			t.Fatalf("loan %d = %v", i, picks)
		}
		got = append(got, string(picks[0].ID))
		st = next
		items = slices.DeleteFunc(items, func(it ScheduleItem) bool { return it.ID == picks[0].ID })
	}
	if !slices.Equal(got, []string{"new-0", "old-0"}) {
		t.Fatalf("borrowers = %v, want the size turn followed by age", got)
	}
}
