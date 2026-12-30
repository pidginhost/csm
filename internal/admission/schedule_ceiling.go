package admission

import "sort"

// CeilingHold preserves the fair turn of a charged head while work with no
// ceiling demand borrows the lane. Each lane keeps at most one such head.
// Its credits are separate from Ring.Held, which promises history or recovery.
type CeilingHold struct {
	ID        CandidateID `json:"id"`
	Scope     string      `json:"scope"`
	Ring      uint8       `json:"ring"`
	Slot      uint8       `json:"slot"`
	ClassSlot uint8       `json:"class_slot"`
	Turn      ScopeTurn   `json:"turn"`
}

func (h *CeilingHold) valid(reserved bool) bool {
	if h == nil {
		return true
	}
	return boundedToken(string(h.ID), 128) && boundedToken(h.Scope, 128) && h.Ring < ringCount && (h.Ring >= ringDirect) == reserved && h.Slot < patternSlots && h.ClassSlot < patternSlots && h.Turn.Severity < patternSlots && h.Turn.Deficit <= MaxMemberCost && h.Turn.Bytes <= MaxHistoryBytes && (reserved || int(classPattern[h.ClassSlot])-1 == int(h.Ring))
}

func (s *scheduler) freeReady(items []ScheduleItem, reserved bool) bool {
	for _, it := range items {
		if it.readyOn(reserved) && it.CeilingCost == 0 && !s.picked[it.ID] && (!reserved || it.Direct || it.Corroborated) {
			return true
		}
	}
	return false
}

func (s *scheduler) held(h **CeilingHold, items []ScheduleItem) *ScheduleItem {
	if *h == nil {
		return nil
	}
	for i := range items {
		it := &items[i]
		if it.ID != (*h).ID || s.picked[it.ID] || !it.Ready || !memberOf(int((*h).Ring), it) || it.Scope != (*h).Scope || it.Tier.Severity != severityPattern[(*h).Slot] {
			continue
		}
		if !s.fitsRange(it, (*h).Ring >= ringDirect) {
			break
		}
		if !it.readyOn((*h).Ring >= ringDirect) {
			// A blocked lane cannot spend the saved turn, but a later
			// free slot must restore it ahead of new work.
			return nil
		}
		return it
	}
	s.resumePaid((*h).Ring >= ringDirect)
	*h = nil
	return nil
}

func (s *scheduler) classPosition(r int) uint8 {
	for k := uint8(0); k < patternSlots; k++ {
		slot := (s.st.ClassSlot + k) % patternSlots
		if int(classPattern[slot])-1 == r {
			return slot
		}
	}
	return s.st.ClassSlot
}

func (s *scheduler) park(h **CeilingHold, it *ScheduleItem, r int, slot uint8) {
	if *h != nil {
		return
	}
	ring := &s.st.Rings[r]
	// #nosec G115 -- r indexes the fixed scheduler rings.
	*h = &CeilingHold{ID: it.ID, Scope: it.Scope, Ring: uint8(r), Slot: slot, ClassSlot: s.classPosition(r), Turn: ring.Scopes[it.Scope]}
	delete(ring.Scopes, it.Scope)
	if ring.Held == it.Scope {
		ring.Held = ""
	}
}

// A sole group of borrowers can leave the paid turn in place. Competing
// groups need the cursor for their own rotation. In that case the paid
// head can still earn a unit toward the age turn it had to lend.
func (s *scheduler) lend(r int, scope string, slot uint8, turn *ScopeTurn) {
	head, _ := s.head(r, scope, false)
	if head.CeilingCost == 0 {
		return
	}
	m := s.rings[r][scope]
	if !s.competingBorrowers(m, r >= ringDirect) {
		turn.Severity = s.paidSlot(m, r >= ringDirect, s.st.Rings[r].Scopes[scope])
		return
	}
	if slot%2 == 0 {
		oldest := s.first(m[severityPattern[slot]], slot, r >= ringDirect, false)
		if oldest.CeilingCost != 0 && turn.Deficit < oldest.Cost {
			turn.Deficit++
		}
	}
}

// A loan can consume the age slot on every refill, leaving only size
// slots for paid work. Let a paid head use its earned credit on the age
// turn before a later arrival can take the size turn.
func (s *scheduler) paidSlot(m *scopeMembers, reserved bool, turn ScopeTurn) uint8 {
	if turn.Deficit > 0 && turn.Severity%2 == 1 {
		slot := turn.Severity - 1
		oldest := s.first(m[severityPattern[slot]], slot, reserved, false)
		if oldest != nil && oldest.CeilingCost != 0 {
			return slot
		}
	}
	return turn.Severity
}

func (s *scheduler) resumePaid(reserved bool) {
	for r := range s.rings {
		if (r >= ringDirect) != reserved {
			continue
		}
		ring := &s.st.Rings[r]
		for scope, turn := range ring.Scopes {
			if m := s.rings[r][scope]; m != nil && scope != ring.Held {
				turn.Severity = s.paidSlot(m, reserved, turn)
				ring.Scopes[scope] = turn
			}
		}
	}
}

// A history promise that also needs ceiling credit can only lend to
// uncharged peers. Return its ring, or -1 if there is no such promise.
func (s *scheduler) historyHeld(reserved bool) (held bool, chargedRing int) {
	chargedRing = -1
	first, last := ringC1, ringC3
	if reserved {
		first, last = ringDirect, ringCorroborated
	}
	for r := first; r <= last; r++ {
		if scope := s.st.Rings[r].Held; scope != "" {
			if it, _ := s.head(r, scope, false); it != nil {
				held = true
				if it.CeilingCost > 0 {
					chargedRing = r
				}
			} else {
				s.st.Rings[r].Held = ""
			}
		}
	}
	return held, chargedRing
}

// serveHeld spends the suspended head's own fair credits; borrowing never
// changes those credits or the independent history promise in the ring.
func (s *scheduler) serveHeld(h **CeilingHold, it *ScheduleItem, bytes, recovery uint64) (*ScheduleItem, bool) {
	hold := *h
	for hold.Turn.Deficit < it.Cost || hold.Turn.Bytes < it.Bytes {
		hold.Turn.earn(it)
	}
	if uint64(it.Bytes) > bytes || uint64(it.Recovery) > recovery {
		peer := s.lendSizeTurn(int(hold.Ring), hold.Scope, hold.Slot)
		return peer, peer == nil
	}
	s.resumePaid(hold.Ring >= ringDirect)
	ring := &s.st.Rings[hold.Ring]
	turn := ring.Scopes[it.Scope]
	turn.Deficit = min(turn.Deficit+hold.Turn.Deficit-it.Cost, MaxMemberCost)
	turn.Bytes = min(turn.Bytes+hold.Turn.Bytes-it.Bytes, MaxHistoryBytes)
	// The lane settles independent history promises before this turn.
	turn.Severity = (hold.Slot + 1) % patternSlots
	ring.Scopes[it.Scope] = turn
	ring.Last = it.Scope
	if hold.Ring >= ringDirect {
		s.st.NextCorroborated = hold.Ring == ringDirect
	} else {
		s.st.ClassSlot = (hold.ClassSlot + 1) % patternSlots
	}
	*h = nil
	return it, false
}

// A storage promise belongs to the scope's current head, even when
// the lane is serving only borrowers.
func (s *scheduler) storageWait(r int, borrowing bool) (*ScheduleItem, Lane, bool) {
	scope := s.st.Rings[r].Held
	_, slot := s.head(r, scope, borrowing)
	it := s.lendSizeTurn(r, scope, slot)
	if it == nil {
		return nil, 0, true
	}
	switch r {
	case ringDirect:
		return it, LaneDirect, false
	case ringCorroborated:
		return it, LaneCorroborated, false
	}
	return it, LaneGeneral, false
}

// A size turn can wait longer for storage than a preview can stay queued.
// Serve the oldest uncharged peer without spending the held turn, its
// credits or any of the storage it needs.
func (s *scheduler) lendSizeTurn(r int, scope string, slot uint8) *ScheduleItem {
	if slot%2 == 0 {
		return nil
	}
	sources := s.rings[r][scope][severityPattern[slot]]
	return firstOf(sources, false, func(it *ScheduleItem) bool {
		return it.uncharged() && it.Recovery == 0 && s.available(it, r >= ringDirect, true)
	})
}

// borrow serves only zero-demand work. It uses the same fair rotations and
// finite history, recovery and member bounds as ordinary work.
func (s *scheduler) borrow(reserved bool, bytes, recovery uint64) (*ScheduleItem, Lane, bool) {
	if _, r := s.historyHeld(reserved); r >= 0 {
		// Filtering to challenges cannot change the owner of earned bytes.
		return s.storageWait(r, false)
	}
	if reserved {
		order := []int{ringDirect, ringCorroborated}
		if s.st.NextCorroborated {
			order = []int{ringCorroborated, ringDirect}
		}
		for _, r := range order {
			it, blocked := s.serve(r, 0, 0, bytes, recovery)
			if blocked {
				s.st.NextCorroborated = r == ringCorroborated
				return s.storageWait(r, true)
			}
			if it != nil {
				s.st.NextCorroborated = r == ringDirect
				lane := LaneDirect
				if r == ringCorroborated {
					lane = LaneCorroborated
				}
				return it, lane, false
			}
		}
	} else {
		for k := uint8(0); k < patternSlots; k++ {
			slot := (s.st.ClassSlot + k) % patternSlots
			r := int(classPattern[slot]) - 1
			it, blocked := s.serve(r, 0, 0, bytes, recovery)
			if blocked {
				s.st.ClassSlot = slot
				return s.storageWait(r, true)
			}
			if it != nil {
				s.st.ClassSlot = (slot + 1) % patternSlots
				return it, LaneGeneral, false
			}
		}
	}
	return nil, 0, false
}

func (s *scheduler) lane(items []ScheduleItem, reserved bool, budget, fullBudget uint32, bytes, recovery uint64) (*ScheduleItem, Lane, bool) {
	h := &s.st.GeneralHold
	if reserved {
		h = &s.st.ReservedHold
	}
	owed := s.held(h, items)
	history, chargedRing := s.historyHeld(reserved)
	if owed != nil && owed.CeilingCost <= budget && !history {
		it, blocked := s.serveHeld(h, owed, bytes, recovery)
		lane := LaneGeneral
		if reserved {
			lane = LaneDirect
			if owed.Corroborated {
				lane = LaneCorroborated
			}
		}
		return it, lane, blocked
	}
	if budget == 0 && owed == nil && s.freeReady(items, reserved) {
		first, last := ringC1, ringC3
		if reserved {
			first, last = ringDirect, ringCorroborated
		}
		// A charged history head keeps its earned promise before borrowing.
		for r := first; r <= last; r++ {
			if it, slot := s.head(r, s.st.Rings[r].Held, false); it != nil && it.CeilingCost > 0 {
				s.park(h, it, r, slot)
				owed = it
				break
			}
		}
		if owed == nil {
			var order []int
			if reserved {
				order = []int{ringDirect, ringCorroborated}
				if s.st.NextCorroborated {
					order = []int{ringCorroborated, ringDirect}
				}
			} else {
				for k := uint8(0); k < patternSlots; k++ {
					order = append(order, int(classPattern[(s.st.ClassSlot+k)%patternSlots])-1)
				}
			}
			for _, r := range order {
				var scopes []string
				for scope := range s.rings[r] {
					scopes = append(scopes, scope)
				}
				sort.Strings(scopes)
				start := sort.SearchStrings(scopes, s.st.Rings[r].Last)
				if start < len(scopes) && scopes[start] == s.st.Rings[r].Last {
					start++
				}
				for visit := 0; visit < len(scopes); visit++ {
					scope := scopes[(start+visit)%len(scopes)]
					if it, slot := s.head(r, scope, false); it != nil && it.CeilingCost > 0 {
						s.park(h, it, r, slot)
						owed = it
						break
					}
				}
				if owed != nil {
					break
				}
			}
		}
	}
	// A ceiling promise stops other charged work taking its remainder.
	// A head above this call's entire budget does not stop affordable peers.
	if budget == 0 || (owed != nil && owed.CeilingCost <= fullBudget && chargedRing < 0) {
		return s.borrow(reserved, bytes, recovery)
	}
	var order []int
	if reserved {
		order = []int{ringDirect, ringCorroborated}
		if s.st.NextCorroborated {
			order = []int{ringCorroborated, ringDirect}
		}
	} else {
		for k := uint8(0); k < patternSlots; k++ {
			order = append(order, int(classPattern[(s.st.ClassSlot+k)%patternSlots])-1)
		}
	}
	for k, r := range order {
		it, blocked := s.serve(r, budget, fullBudget, bytes, recovery)
		if blocked {
			if reserved {
				s.st.NextCorroborated = r == ringCorroborated
			} else {
				s.st.ClassSlot = (s.st.ClassSlot + uint8(k)) % patternSlots
			}
			if it == nil {
				return s.storageWait(r, false)
			}
			if !s.freeReady(items, reserved) {
				return nil, 0, true
			}
			_, slot := s.head(r, it.Scope, false)
			s.park(h, it, r, slot)
			return s.borrow(reserved, bytes, recovery)
		}
		if it != nil {
			lane := LaneGeneral
			if reserved {
				lane = LaneDirect
				if r == ringCorroborated {
					lane = LaneCorroborated
				}
				s.st.NextCorroborated = r == ringDirect
			} else {
				s.st.ClassSlot = (s.st.ClassSlot + uint8(k) + 1) % patternSlots
			}
			return it, lane, false
		}
	}
	return s.borrow(reserved, bytes, recovery)
}
