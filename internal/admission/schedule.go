package admission

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// MaxMemberCost bounds one candidate's cost in block units: one member
// spans at most 64 set elements.
const MaxMemberCost = 64

// MaxBatchMembers bounds the candidates one schedule picks and the members
// of one execution batch.
const MaxBatchMembers = 64

const scheduleStateVersion = 1

// Lane is the service a pick draws on. Values are persisted: append, never
// renumber.
type Lane uint8

const (
	LaneGeneral Lane = iota + 1
	// LaneDirect is the reserved lane's turn for direct compromise evidence.
	LaneDirect
	// LaneCorroborated is the reserved lane's turn for independently
	// corroborated evidence.
	LaneCorroborated
	laneEnd
)

var laneNames = [...]string{"", "general", "direct", "corroborated"}

func (l Lane) Valid() bool { return l >= LaneGeneral && l < laneEnd }

func (l Lane) String() string {
	if l.Valid() {
		return laneNames[l]
	}
	return fmt.Sprintf("lane(%d)", uint8(l))
}

// Rings of the scheduler: one per general class and one per reserved
// sub-lane. Each rotates its scopes on its own.
const (
	ringC1 = iota
	ringC2
	ringC3
	ringDirect
	ringCorroborated
	ringCount
)

// patternSlots is the length of both 4:2:1 quantum patterns.
const patternSlots uint8 = 7

// classPattern is the repeating C3:C2:C1 quantum schedule of 4:2:1.
var classPattern = [patternSlots]Class{ClassC3, ClassC3, ClassC3, ClassC3, ClassC2, ClassC2, ClassC1}

// severityPattern is the Critical:High:Warning quantum schedule of 4:2:1
// inside a scope.
var severityPattern = [patternSlots]Severity{SeverityCritical, SeverityCritical, SeverityCritical, SeverityCritical, SeverityHigh, SeverityHigh, SeverityWarning}

// ScheduleItem is a queued candidate as the scheduler sees it.
type ScheduleItem struct {
	ID    CandidateID
	Scope string
	// Source groups work one detector and entry asked for. Size turns
	// count only charged members while any are eligible.
	Source       string
	Tier         Tier
	Direct       bool
	Corroborated bool
	Queued       time.Time
	// Cost is the fair-turn demand, 1 to MaxMemberCost.
	Cost uint32
	// CeilingCost is the actual block demand; zero still spends a fair turn.
	CeilingCost uint32
	// Range is set only for work that spends a source range share.
	Range netip.Prefix
	// Bytes is the history a reservation of it charges now, at most
	// MaxHistoryBytes.
	Bytes uint32
	// Recovery is the reserve room a reservation needs: the space an
	// unresolved outcome would need and its attempt's audit rows.
	Recovery uint32
	// Ready is false while a proven failure's retry wait lasts. A waiting
	// candidate is never picked, but its scope keeps its deficit.
	Ready bool
	// Slot readiness differs by lane; membership stays intact so blocked
	// work retains its earned scope turns. Zero values add no constraint.
	BlockedGeneral, BlockedReserved bool
}

func (it ScheduleItem) readyOn(reserved bool) bool {
	return it.Ready && ((!reserved && !it.BlockedGeneral) || (reserved && !it.BlockedReserved))
}

func (it *ScheduleItem) uncharged() bool {
	return it.CeilingCost == 0 && it.Bytes == 0
}

// Answer is an outside answer a queued candidate waits on, such as the
// panel's verdict on a block.
type Answer uint8

const (
	// AnswerPending: the question is outstanding. The candidate is never
	// picked or deferred, and its scope keeps its turns.
	AnswerPending Answer = iota + 1
	// AnswerAllow: the answer ends the candidate without a charge. A
	// schedule picks it as uncharged work, at no ceiling or history cost,
	// whatever the live budgets; it still takes a member and a fair turn.
	AnswerAllow
)

// ScheduleLimits bound one schedule.
type ScheduleLimits struct {
	// General and Reserved are the block units each lane may serve. The
	// ledger lowers them to what its ceiling can charge now.
	General  uint32
	Reserved uint32
	// Shares counts the retained charges before this pass.
	Shares RangeShares
	// Members bounds the picks, 1 to MaxBatchMembers.
	Members int
	// GeneralBytes and ReservedBytes are the history bytes each lane may
	// admit. The ledger sets them from its history budget, replacing any
	// value the caller passed.
	GeneralBytes, ReservedBytes uint64
	// RecoveryBytes is shared by both lanes and spent by each pick.
	RecoveryBytes uint64
	// Held names pending recovery waits last reported by the engine.
	// The ledger removes waits it supersedes on a successful schedule.
	// The caller owns this map exclusively for the duration of the call.
	Held map[CandidateID]bool
}

// Pick is one candidate chosen for service and the lane it draws on.
type Pick struct {
	ID    CandidateID
	Lane  Lane
	Cost  uint32
	Bytes uint32
	// Reserved is the reserved lane the candidate is eligible for, direct
	// or corroborated, whichever lane served it; zero for general-only work.
	Reserved Lane
	// Tier is the item's (class, severity), which decides what work it may
	// replace in a full set.
	Tier Tier
}

// ScopeTurn is a scope's persisted place in one ring.
type ScopeTurn struct {
	// Severity is the scope's position in the severity pattern.
	Severity uint8
	// Deficit counts block units earned toward the next member, including
	// credit for a lent age turn. It never exceeds MaxMemberCost.
	Deficit uint32
	// Bytes is the history the scope has earned toward its next member,
	// HistoryQuantum per turn while it is short; it never exceeds
	// MaxHistoryBytes.
	Bytes uint32
}

// Earning history can take several visits. Extra block units from those
// visits would look like an unpaid turn when a ceiling loan ends.
func (t *ScopeTurn) earn(it *ScheduleItem) {
	if t.Deficit < it.Cost {
		t.Deficit++
	}
	if t.Bytes < it.Bytes {
		t.Bytes = min(t.Bytes+HistoryQuantum, MaxHistoryBytes)
	}
}

// Ring is the persisted rotation of one ring: the scope served last and
// the turns of scopes that still have work in it.
type Ring struct {
	Last string
	// Held names the scope promised the next storage budget. Last alone
	// cannot preserve that promise when new scopes enter the rotation.
	Held   string
	Scopes map[string]ScopeTurn
}

// ScheduleState is the persisted scheduler position. The zero value is a
// fresh scheduler.
type ScheduleState struct {
	// ClassSlot is the general lane's position in the class pattern.
	ClassSlot uint8
	// NextCorroborated: the reserved lane serves corroboration next when
	// both of its turns have work.
	NextCorroborated          bool
	Rings                     [ringCount]Ring
	GeneralHold, ReservedHold *CeilingHold
}

func (s ScheduleState) clone() ScheduleState {
	out := s
	if s.GeneralHold != nil {
		h := *s.GeneralHold
		out.GeneralHold = &h
	}
	if s.ReservedHold != nil {
		h := *s.ReservedHold
		out.ReservedHold = &h
	}
	for i := range out.Rings {
		scopes := make(map[string]ScopeTurn, len(s.Rings[i].Scopes))
		for k, v := range s.Rings[i].Scopes {
			scopes[k] = v
		}
		out.Rings[i].Scopes = scopes
	}
	return out
}

func validateItems(items []ScheduleItem) error {
	seen := make(map[CandidateID]bool, len(items))
	for _, it := range items {
		switch {
		case seen[it.ID] || it.Scope == "":
			return refuse(ReasonInvalid, "schedule item is repeated or has no scope")
		case !it.Tier.Valid() || it.Cost == 0 || it.Cost > MaxMemberCost || it.CeilingCost > MaxMemberCost || it.Bytes > MaxHistoryBytes || it.Recovery > MaxRecoveryNeed:
			return refuse(ReasonInvalid, "schedule item has an invalid tier or cost")
		case it.Direct && it.Corroborated, (it.Direct || it.Corroborated) && it.Tier.Class != ClassC3:
			return refuse(ReasonInvalid, "schedule item has an impossible reserved turn")
		}
		seen[it.ID] = true
	}
	return nil
}

// before orders candidates of one severity: oldest first, then by ID.
func before(a, b *ScheduleItem) bool {
	if !a.Queued.Equal(b.Queued) {
		return a.Queued.Before(b.Queued)
	}
	return a.ID < b.ID
}

// Each source's members of a severity are ordered oldest first.
type readySources map[string][]*ScheduleItem

type scopeMembers [SeverityCritical + 1]readySources

type ringMembers map[string]*scopeMembers

func memberOf(r int, it *ScheduleItem) bool {
	switch r {
	case ringDirect:
		return it.Direct
	case ringCorroborated:
		return it.Corroborated
	}
	return int(it.Tier.Class)-1 == r
}

func buildRings(items []ScheduleItem) [ringCount]ringMembers {
	var rings [ringCount]ringMembers
	for r := range rings {
		rings[r] = ringMembers{}
	}
	for i := range items {
		it := &items[i]
		for r := range rings {
			if !memberOf(r, it) || !it.readyOn(r >= ringDirect) {
				continue
			}
			m := rings[r][it.Scope]
			if m == nil {
				m = &scopeMembers{}
				rings[r][it.Scope] = m
			}
			sources := m[it.Tier.Severity]
			if sources == nil {
				sources = readySources{}
				m[it.Tier.Severity] = sources
			}
			sources[it.Source] = append(sources[it.Source], it)
		}
	}
	for r := range rings {
		for _, m := range rings[r] {
			for _, sources := range m {
				for _, list := range sources {
					sort.Slice(list, func(i, j int) bool { return before(list[i], list[j]) })
				}
			}
		}
	}
	return rings
}

type scheduler struct {
	st     ScheduleState
	rings  [ringCount]ringMembers
	picked map[CandidateID]bool
	shares RangeShares
}

// Earlier picks can exhaust a range before its next head earns a turn.
// Check before promising the head any history or recovery budget.
func (s *scheduler) fitsRange(it *ScheduleItem, reserved bool) bool {
	lane := LaneGeneral
	if reserved {
		lane = LaneDirect
	}
	return s.shares.Fits(it.Range, lane)
}

// A parked member owns a separate turn. It cannot also compete for this
// lane's independent history promise, even in the same scope.
func (s *scheduler) available(it *ScheduleItem, reserved, borrowing bool) bool {
	hold := s.st.GeneralHold
	if reserved {
		hold = s.st.ReservedHold
	}
	return (hold == nil || it.ID != hold.ID) && (!borrowing || it.CeilingCost == 0) &&
		!s.picked[it.ID] && s.fitsRange(it, reserved)
}

// Count at the turn, since earlier picks on either lane can remove a
// member or exhaust the range share of other members of its source.
func (s *scheduler) first(sources readySources, slot uint8, reserved, borrowing bool) *ScheduleItem {
	available := func(it *ScheduleItem) bool { return s.available(it, reserved, borrowing) }
	if slot%2 == 0 {
		return firstOf(sources, false, available)
	}
	// Even a lone source can mix previews with charged work. Borrowing
	// excludes ceiling costs, but a borrower can still spend history.
	charged := func(it *ScheduleItem) bool { return !it.uncharged() && available(it) }
	if it := firstOf(sources, true, charged); it != nil {
		return it
	}
	return firstOf(sources, true, available)
}

func firstOf(sources readySources, bySize bool, eligible func(*ScheduleItem) bool) *ScheduleItem {
	var best *ScheduleItem
	fewest := 0
	for _, list := range sources {
		var oldest *ScheduleItem
		count := 0
		for _, it := range list {
			if !eligible(it) {
				continue
			}
			if oldest == nil {
				oldest = it
			}
			count++
			if !bySize || len(sources) == 1 || (best != nil && count > fewest) {
				break
			}
		}
		if oldest != nil && (best == nil || count < fewest || (count == fewest && before(oldest, best))) {
			best, fewest = oldest, count
		}
	}
	return best
}

// Borrowers need the cursor to rotate between severities or sources.
// Even one source needs it when size turns skip its older previews.
func (s *scheduler) competingBorrowers(m *scopeMembers, reserved bool) bool {
	var first *ScheduleItem
	for _, sources := range m {
		for _, list := range sources {
			for _, peer := range list {
				if !s.available(peer, reserved, true) {
					continue
				}
				if first == nil {
					first = peer
					continue
				}
				if first.Source != peer.Source || first.Tier.Severity != peer.Tier.Severity {
					return true
				}
				if peer.Tier.Severity != SeverityWarning && first.uncharged() != peer.uncharged() {
					return true
				}
			}
		}
	}
	return false
}

// head is the member a scope serves next in ring r: the first severity in
// the pattern from the scope's position that has a ready member, and its
// first member in that turn's order. slot is that severity's pattern
// position.
func (s *scheduler) head(r int, scope string, borrowing bool) (*ScheduleItem, uint8) {
	m := s.rings[r][scope]
	if m == nil {
		return nil, 0
	}
	start := s.st.Rings[r].Scopes[scope].Severity
	for k := uint8(0); k < patternSlots; k++ {
		slot := (start + k) % patternSlots
		if it := s.first(m[severityPattern[slot]], slot, r >= ringDirect, borrowing); it != nil {
			return it, slot
		}
	}
	return nil, 0
}

// serve takes one turn of ring r within budget and the history bytes left.
// It rotates the scopes that have a ready member, from the one after the
// last served. Each visit earns one block unit and HistoryQuantum bytes
// while short of the head's respective costs. The first scope whose
// deficit and earned bytes cover its head and whose head the budget covers
// is served. A head above the full budget can still earn bounded credit
// while other scopes run. A head that fits the full batch budget but not
// its remainder holds its turn for the next batch, and so does a head whose
// scope has earned its bytes when the bytes left cannot pay for it: lending
// that turn could leave it with too little budget on every call. The
// boolean reports this budget block; otherwise nil means no head fits.
func (s *scheduler) serve(r int, budget, fullBudget uint32, bytes, recovery uint64) (*ScheduleItem, bool) {
	ring := &s.st.Rings[r]
	borrowing := fullBudget == 0
	// Earning a deficit changes neither membership nor severity. Count
	// sources once per scope, even when a head needs several rotations.
	type head struct {
		it   *ScheduleItem
		slot uint8
	}
	var heads []head
	fits, held := false, false
	for scope := range s.rings[r] {
		if it, slot := s.head(r, scope, borrowing); it != nil {
			heads = append(heads, head{it, slot})
			fits = fits || it.CeilingCost <= fullBudget
			held = held || scope == ring.Held
		}
	}
	if !held {
		ring.Held = ""
	}
	if !fits {
		return nil, false
	}
	slices.SortFunc(heads, func(a, b head) int { return cmp.Compare(a.it.Scope, b.it.Scope) })
	start := sort.Search(len(heads), func(i int) bool { return heads[i].it.Scope > ring.Last })
	if held {
		start = sort.Search(len(heads), func(i int) bool { return heads[i].it.Scope >= ring.Held })
	}
	// A fitting head is served or held for a fresh budget within
	// MaxMemberCost rotations, since each visit earns a unit.
	for visit := 0; ; visit++ {
		h := heads[(start+visit)%len(heads)]
		it, scope := h.it, h.it.Scope
		if it.CeilingCost > budget && it.CeilingCost <= fullBudget {
			return it, true
		}
		turn := ring.Scopes[scope]
		turn.earn(it)
		earned := it.Cost <= turn.Deficit && it.Bytes <= turn.Bytes
		if earned && (uint64(it.Bytes) > bytes || uint64(it.Recovery) > recovery) {
			ring.Scopes[scope] = turn
			ring.Held = scope
			return nil, true
		}
		ring.Held = ""
		ring.Last = scope
		if earned && it.CeilingCost <= budget {
			turn.Deficit -= it.Cost
			turn.Bytes -= it.Bytes
			turn.Severity = (h.slot + 1) % patternSlots
			if borrowing {
				s.lend(r, scope, h.slot, &turn)
			}
			ring.Scopes[scope] = turn
			return it, false
		}
		ring.Scopes[scope] = turn
	}
}

// Schedule picks up to lim.Members candidates, reserved lane first. The
// reserved lane alternates its direct and corroborated turns while both
// have work; the general lane follows the C3:C2:C1 pattern, lending an
// empty class's turn to the next class with work. Inside a ring, verified
// scopes rotate, a scope serves Critical:High:Warning 4:2:1, and a severity
// serves its oldest candidate, or on every second turn the oldest of the
// source with the fewest waiting. These size turns prefer work that spends
// ceiling or history credit. No candidate is picked twice. The returned
// state keeps turns only for scopes that still have work in a ring.
func Schedule(items []ScheduleItem, st ScheduleState, lim ScheduleLimits) ([]Pick, ScheduleState, error) {
	if lim.Members < 1 || lim.Members > MaxBatchMembers {
		return nil, st, refuse(ReasonInvalid, "schedule member bound is out of range")
	}
	if err := validateItems(items); err != nil {
		return nil, st, err
	}
	if err := st.validate(); err != nil {
		return nil, st, err
	}
	own := append([]ScheduleItem(nil), items...)
	s := &scheduler{st: st.clone(), rings: buildRings(own), picked: map[CandidateID]bool{}, shares: lim.Shares.Clone()}
	var picks []Pick
	take := func(it *ScheduleItem, lane Lane) {
		lim.RecoveryBytes -= uint64(it.Recovery)
		s.picked[it.ID] = true
		if it.Range.IsValid() {
			s.shares.Take(it.Range, lane)
		}
		var eligible Lane
		switch {
		case it.Direct:
			eligible = LaneDirect
		case it.Corroborated:
			eligible = LaneCorroborated
		}
		picks = append(picks, Pick{ID: it.ID, Lane: lane, Cost: it.CeilingCost, Bytes: it.Bytes, Reserved: eligible, Tier: it.Tier})
	}
	for _, reserved := range []bool{true, false} {
		budget, bytes := lim.General, lim.GeneralBytes
		if reserved {
			budget, bytes = lim.Reserved, lim.ReservedBytes
		}
		fullBudget := budget
		for len(picks) < lim.Members {
			it, lane, blocked := s.lane(own, reserved, budget, fullBudget, bytes, lim.RecoveryBytes)
			if blocked || it == nil {
				break
			}
			budget -= it.CeilingCost
			bytes -= uint64(it.Bytes)
			take(it, lane)
		}
	}
	// The last pick can exhaust a range without another call to lane.
	// In particular, reserved picks can fill the batch before general
	// work gets a turn. Recheck both promises against the final spend.
	s.held(&s.st.GeneralHold, own)
	s.held(&s.st.ReservedHold, own)
	// A scope keeps its turn only while it has work left within its
	// share on that lane.
	var left [ringCount]map[string]bool
	for r := range left {
		left[r] = map[string]bool{}
	}
	for i := range own {
		for r := range left {
			if !s.picked[own[i].ID] && memberOf(r, &own[i]) && s.fitsRange(&own[i], r >= ringDirect) {
				left[r][own[i].Scope] = true
			}
		}
	}
	for r := range s.st.Rings {
		if !left[r][s.st.Rings[r].Held] {
			s.st.Rings[r].Held = ""
		}
		for scope, turn := range s.st.Rings[r].Scopes {
			if !left[r][scope] || turn == (ScopeTurn{}) {
				delete(s.st.Rings[r].Scopes, scope)
			}
		}
	}
	return picks, s.st, nil
}

type scopeTurnRecord struct {
	Scope    string `json:"scope"`
	Severity uint8  `json:"severity,omitempty"`
	Deficit  uint32 `json:"deficit,omitempty"`
	Bytes    uint32 `json:"bytes,omitempty"`
}

type ringRecord struct {
	Last   string            `json:"last,omitempty"`
	Held   string            `json:"held,omitempty"`
	Scopes []scopeTurnRecord `json:"scopes"`
}

type scheduleStateRecord struct {
	V                uint8        `json:"v"`
	ClassSlot        uint8        `json:"class_slot,omitempty"`
	NextCorroborated bool         `json:"next_corroborated,omitempty"`
	Rings            []ringRecord `json:"rings"`
	GeneralHold      *CeilingHold `json:"general_hold,omitempty"`
	ReservedHold     *CeilingHold `json:"reserved_hold,omitempty"`
}

func (s ScheduleState) record() (scheduleStateRecord, error) {
	bad := func(detail string) (scheduleStateRecord, error) {
		return scheduleStateRecord{}, refuse(ReasonInvalid, detail)
	}
	if s.ClassSlot >= patternSlots || !s.GeneralHold.valid(false) || !s.ReservedHold.valid(true) {
		return bad("schedule class position is out of range")
	}
	rec := scheduleStateRecord{V: scheduleStateVersion, ClassSlot: s.ClassSlot, NextCorroborated: s.NextCorroborated, Rings: make([]ringRecord, ringCount), GeneralHold: s.GeneralHold, ReservedHold: s.ReservedHold}
	for r, ring := range s.Rings {
		if !validCursor(ring.Last) || len(ring.Scopes) > QueueCapacity {
			return bad("schedule ring is malformed")
		}
		if ring.Held != "" && ring.Scopes[ring.Held].Deficit == 0 {
			return bad("held schedule scope has no earned turn")
		}
		rows := make([]scopeTurnRecord, 0, len(ring.Scopes))
		for scope, turn := range ring.Scopes {
			if !boundedToken(scope, 128) || turn.Severity >= patternSlots || turn.Deficit > MaxMemberCost || turn.Bytes > MaxHistoryBytes || turn == (ScopeTurn{}) {
				return bad("schedule scope turn is malformed")
			}
			rows = append(rows, scopeTurnRecord{Scope: scope, Severity: turn.Severity, Deficit: turn.Deficit, Bytes: turn.Bytes})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Scope < rows[j].Scope })
		rec.Rings[r] = ringRecord{Last: ring.Last, Held: ring.Held, Scopes: rows}
	}
	return rec, nil
}

func (s ScheduleState) validate() error {
	_, err := s.record()
	return err
}

func (s ScheduleState) MarshalBinary() ([]byte, error) {
	rec, err := s.record()
	if err != nil {
		return nil, err
	}
	return sealRecord(rec)
}

// UnmarshalScheduleState decodes a stored scheduler position.
func UnmarshalScheduleState(data []byte) (ScheduleState, error) {
	var rec scheduleStateRecord
	if err := openRecord(data, &rec); err != nil {
		return ScheduleState{}, err
	}
	if rec.V != scheduleStateVersion || len(rec.Rings) != ringCount {
		return ScheduleState{}, ErrCorruptRecord
	}
	s := ScheduleState{ClassSlot: rec.ClassSlot, NextCorroborated: rec.NextCorroborated, GeneralHold: rec.GeneralHold, ReservedHold: rec.ReservedHold}
	for r, ring := range rec.Rings {
		if ring.Scopes == nil {
			return ScheduleState{}, ErrCorruptRecord
		}
		s.Rings[r] = Ring{Last: ring.Last, Held: ring.Held, Scopes: make(map[string]ScopeTurn, len(ring.Scopes))}
		for i, row := range ring.Scopes {
			if i > 0 && ring.Scopes[i-1].Scope >= row.Scope {
				return ScheduleState{}, ErrCorruptRecord
			}
			s.Rings[r].Scopes[row.Scope] = ScopeTurn{Severity: row.Severity, Deficit: row.Deficit, Bytes: row.Bytes}
		}
	}
	if s.validate() != nil {
		return ScheduleState{}, ErrCorruptRecord
	}
	return s, nil
}
