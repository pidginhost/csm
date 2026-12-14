package admissionowner

import (
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
)

// forecastEntries bounds active blocks plus retained answers to removed
// blocks. Both belong to one forecast; this is never a real set limit.
const forecastEntries = firewall.MaxShadowBlocks

// resetReason says why a forecast session started.
type resetReason uint8

const (
	resetStartup resetReason = iota + 1
	resetModeChange
	// resetModelError: the previous session's model could not be metered.
	resetModelError
)

func (r resetReason) String() string {
	switch r {
	case resetStartup:
		return "startup"
	case resetModeChange:
		return "mode_change"
	case resetModelError:
		return "model_error"
	}
	return ""
}

// forecastError is why a forecast could not run or go on, a fixed code
// status shows.
type forecastError string

const (
	forecastEngineUnavailable forecastError = "engine_unavailable"
	forecastClockDegraded     forecastError = "clock_degraded"
	forecastLedgerUnavailable forecastError = "ledger_unavailable"
	forecastSnapshotMismatch  forecastError = "snapshot_mismatch"
	forecastSessionID         forecastError = "session_id_unavailable"
	forecastInvalidPolicy     forecastError = "invalid_policy"
	// forecastModelError: the session's model could not be metered, so the
	// session was dropped.
	forecastModelError forecastError = "model_error"
)

// newSessionID reads a random 128-bit forecast session ID.
func newSessionID(r io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// shadowEntry is one forecast block: its kind, absolute lease expiry, the
// partition of the set it occupies, its rank and its pick's scope, and
// the admission time and session elapsed time it was decided at, from
// which its rotation hold runs.
type shadowEntry struct {
	kind      admission.Kind
	expires   time.Time
	partition admission.Partition
	tier      admission.Tier
	action    admission.ActionID
	target    admission.Target
	scope     string
	applied   time.Time
	elapsed   time.Duration
}

// shadowRank is what ranks a forecast block as a victim: the
// pick's tier, the action of its next attempt and its address. A block
// without a valid tier is never a victim, and a pick without one replaces
// nothing.
type shadowRank struct {
	tier   admission.Tier
	action admission.ActionID
	target admission.Target
	// scope is the pick's fairness scope; fresh is set when its episode
	// may still rotate an equal-tier block.
	scope string
	fresh bool
}

// shadowChange is a capacity admission a forecast decided and has not
// installed: one charge and one entry under its key, and the lower-tier
// block it replaces or the equal-tier block it rotates out, zero for a
// free slot.
type shadowChange struct {
	key    string
	entry  shadowEntry
	charge admission.Charge
	next   admission.CeilingState
	victim admission.EvictionVictim
}

// shadow is one dry-run forecast session. It copies the real ceiling when
// the session starts and then lives apart from it: simulated admissions
// charge only the copy, and the copy is metered by the same committed
// clock deltas as the ledger, never copied again. Only the owner goroutine
// uses it. A restart or a new session starts over from the real state.
type shadow struct {
	// effects is the slots the ledger's records hold, read each turn.
	effects admission.EffectTally
	id      string
	since   time.Time
	reset   resetReason
	ceiling admission.CeilingState
	// charges are the retained real and simulated charges in the order they
	// leave the window, at most MaxCeiling.
	charges []admission.Charge
	// entries is the forecast blocks by target: an address, or a range by
	// its prefix, as the engine's snapshot names them.
	entries map[string]shadowEntry
	picks   [admission.PredictionSlots]uint64
	recent  minuteCounts
	// adm is the occupancy of the last admission snapshot, nil while none
	// could be read; its answers are dropped.
	adm *firewall.BlockAdmission
	// replaced is the imports the session replaced, by name, until their
	// lease expiry: the real set still holds and lists them.
	replaced map[admission.ActionID]time.Time
	// answered is the addresses whose forecast block the session replaced,
	// rotated out or released under a range, until that block's expiry:
	// their episode had its response, so no later generation rotates.
	answered map[string]time.Time
	// waiting is the scopes of the turn's block picks by the partitions
	// they may occupy, and cursors the session's remainder cursors: how
	// the turn shares the set.
	waiting map[admission.Partition][]string
	cursors admission.QueueCursors
	// threshold is the policy's netblock threshold, the floor of each
	// source range's share, read each turn.
	threshold int
}

// newShadow starts session id at wall time since from the real ceiling and
// its retained charges, in key order.
func newShadow(id string, since time.Time, reset resetReason, ceiling admission.CeilingState, charges []admission.Charge) (*shadow, error) {
	if raw, err := hex.DecodeString(id); err != nil || len(raw) != 16 || hex.EncodeToString(raw) != id {
		return nil, errors.New("forecast session ID is malformed")
	}
	if ceiling.Limit == 0 || ceiling.Validate() != nil || len(charges) > admission.MaxCeiling {
		return nil, errors.New("forecast needs a valid ceiling with a limit")
	}
	return &shadow{
		id: id, since: since.UTC(), reset: reset, ceiling: ceiling,
		charges: append([]admission.Charge(nil), charges...), entries: map[string]shadowEntry{},
		replaced: map[admission.ActionID]time.Time{}, answered: map[string]time.Time{},
	}, nil
}

// advance meters one committed clock reading as the ledger does: it credits
// the elapsed time and releases the charges that have left the window,
// oldest first. Release never refunds credit, and wall time alone earns or
// releases nothing.
func (s *shadow) advance(t admission.ClockTick) error {
	next, err := s.ceiling.Advance(t.Elapsed)
	if err != nil {
		return err
	}
	released := 0
	for _, c := range s.charges {
		if !c.Releasable(t.Now, next.Elapsed) {
			break
		}
		if next, err = next.Release(c.Lane, c.Cost); err != nil {
			return err
		}
		released++
	}
	s.ceiling, s.charges = next, s.charges[released:]
	return nil
}

// setLimit applies a new limit without refilling credit. Retained charges
// stay until they age out, even above a reduced limit.
func (s *shadow) setLimit(limit uint32) error {
	next, err := s.ceiling.SetLimit(limit)
	if err != nil {
		return err
	}
	s.ceiling = next
	return nil
}

// expire drops the forecast blocks, replaced imports and answered
// addresses whose lease has ended at lease, a reading of the engine's
// lease clock.
func (s *shadow) expire(lease time.Time) {
	for ip, e := range s.entries {
		if !lease.Before(e.expires) {
			delete(s.entries, ip)
		}
	}
	for name, expires := range s.replaced {
		if !lease.Before(expires) {
			delete(s.replaced, name)
		}
	}
	for ip, expires := range s.answered {
		if !lease.Before(expires) {
			delete(s.answered, ip)
		}
	}
}

// targets are the forecast targets, in order, for an admission snapshot
// to count the real blocks of.
func (s *shadow) targets() []string { return slices.Sorted(maps.Keys(s.entries)) }

// A shorter exact block holds the target pending. A shorter enclosing
// range leaves room for a separate row, as in the firewall's subnet check.
func (s *shadow) covering(m firewall.BlockMember) admission.Prediction {
	var pred admission.Prediction
	if e, ok := s.entries[targetKey(m)]; ok {
		if firewall.CoversExpiry(e.expires, m.ExpiresAt) {
			return admission.PredictExistingShadow
		}
		pred = admission.PredictPendingRecovery
	}
	if s.encloses(m) {
		return admission.PredictExistingShadow
	}
	return pred
}

// An enclosing range can answer a narrower range or an address inside it,
// even if its exact row is pending, as the firewall checks a range first.
func (s *shadow) encloses(m firewall.BlockMember) bool {
	net, covers := m.Net, firewall.CoversExpiry
	if !net.IsValid() {
		addr, err := netip.ParseAddr(m.IP)
		if err != nil {
			return false
		}
		// Both ends are durable intent, so an address gets no readback
		// slack, as in the firewall's range check for an address.
		net, covers = netip.PrefixFrom(addr, addr.BitLen()), func(held, wanted time.Time) bool { return held.IsZero() || !held.Before(wanted) }
	}
	for bits := net.Bits() - 1; bits >= 0; bits-- {
		parent := netip.PrefixFrom(net.Addr(), bits).Masked()
		if e, ok := s.entries[parent.String()]; ok && covers(e.expires, m.ExpiresAt) {
			return true
		}
	}
	return false
}

// occupancy is the modelled temporary set: the real timed occupants, with
// the slots the ledger's records hold in their partitions and admission
// rows beyond them unclaimed, as the live ledger reads the set; less the
// listed imports the session replaced; and in their own partitions the
// forecast blocks the real sets do not already hold as a timed or an
// untimed element. As in the ledger, every listed import counts even if
// the count is lower. adm is this turn's snapshot, taken after expire.
// Beside an engine that cannot prove its saved actions nothing is
// replaced, as in the ledger.
func (s *shadow) occupancy(adm firewall.BlockAdmission) admission.SetOccupancy {
	general, reserved := s.counted(adm)
	imported := max(adm.Imported, len(adm.Imports)) - s.replacedListed(adm)
	unknown := max(adm.Admission-s.effects.General-s.effects.Reserved, 0)
	return admission.SetOccupancy{Limit: adm.Limit, Unclaimed: adm.Unclaimed + unknown, General: imported + s.effects.General + general, Reserved: s.effects.Reserved + reserved, NoEviction: adm.Unproven}
}

// counted is the slots of each partition the forecast blocks the real
// sets do not already hold take: two for a range.
func (s *shadow) counted(adm firewall.BlockAdmission) (general, reserved int) {
	for key, e := range s.entries {
		switch {
		case adm.ShadowHeld[key]:
		case e.partition == admission.PartitionReserved:
			reserved += admission.SetCost(e.kind)
		default:
			general += admission.SetCost(e.kind)
		}
	}
	return general, reserved
}

// replacedListed is how many imports adm lists that the session replaced.
// A replaced import the list no longer names counts again in Imported, as
// the forecast cannot tell whether it went or is merely unlisted.
func (s *shadow) replacedListed(adm firewall.BlockAdmission) int {
	n := 0
	for _, imp := range adm.Imports {
		if _, ok := s.replaced[admission.ActionID(imp.ID)]; ok {
			n++
		}
	}
	return n
}

// limits is the modelled set's slot budget at admission time now, by the
// rule admission uses: its free slots and, once the general partition is
// full, the victims strictly higher work may replace: the ranked forecast
// blocks the real sets do not hold, and the listed imports not already
// replaced. Then the set is also shared among the scopes holding its
// forecast blocks and the turn's waiting scopes, from the session's
// cursors, so fresh work may rotate an equal-tier forecast block whose
// hold passed on the session's clocks; shared says so.
func (s *shadow) limits(adm firewall.BlockAdmission, now time.Time) (limits *admission.SlotLimits, shared bool) {
	var holding map[admission.Partition]map[string]int
	limits, _ = s.occupancy(adm).Limits(func() ([]admission.EvictionVictim, error) {
		var pool []admission.EvictionVictim
		holding = s.holding(adm)
		for key, e := range s.entries {
			// The firewall cannot evict a range from the temporary set.
			if !adm.ShadowHeld[key] && e.partition.Valid() && e.tier.Valid() && e.kind == admission.KindBlockIP {
				pool = append(pool, admission.EvictionVictim{Action: e.action, Target: e.target, Tier: e.tier, Partition: e.partition, ExpiresAt: e.expires,
					Scope: e.scope, Applied: e.applied, Rotatable: admission.RotationHoldPassed(e.applied, e.elapsed, now, s.ceiling.Elapsed)})
			}
		}
		for _, v := range importVictims(adm.Imports) {
			if _, gone := s.replaced[v.Action]; !gone {
				pool = append(pool, v)
			}
		}
		return pool, nil
	})
	if holding == nil {
		return limits, false
	}
	limits.Share(holding, s.waiting, s.cursors)
	return limits, true
}

// holding is the slots each scope's forecast blocks hold in each
// partition, those the real sets do not hold.
func (s *shadow) holding(adm firewall.BlockAdmission) map[admission.Partition]map[string]int {
	holding := map[admission.Partition]map[string]int{}
	for key, e := range s.entries {
		if adm.ShadowHeld[key] || !e.partition.Valid() || e.scope == "" {
			continue
		}
		if holding[e.partition] == nil {
			holding[e.partition] = map[string]int{}
		}
		holding[e.partition][e.scope] += admission.SetCost(e.kind)
	}
	return holding
}

// share begins a turn's shares: the scopes of its block picks wait for
// slots, and a turn that shares the set moves the session's remainder
// cursors once, before any pick, as a live schedule cycle does.
func (s *shadow) share(adm firewall.BlockAdmission, now time.Time, waiting map[admission.Partition][]string) {
	s.waiting = waiting
	if limits, shared := s.limits(adm, now); shared {
		s.cursors = limits.Advance()
	}
}

// demand is what a pick of kind ranked r on lanes asks of the set, as
// the ledger asks it: its set elements, two for a range; only one-unit
// block_ip work may replace another.
func demand(kind admission.Kind, lanes []admission.Lane, r shadowRank) admission.SlotDemand {
	cost := uint32(admission.SetCost(kind)) // #nosec G115 -- a block holds one or two set elements.
	return admission.SlotDemand{Tier: r.tier, Cost: cost, Evicts: kind == admission.KindBlockIP && kind.CeilingCost() == 1, Target: r.target,
		Reserved: slices.ContainsFunc(lanes, func(l admission.Lane) bool { return admission.PartitionOf(l) == admission.PartitionReserved }),
		Scope:    r.scope, Fresh: r.fresh}
}

// waitFor is why a pick of kind ranked r on lanes waits for the set at
// admission time now, zero when a lane has room: free slots in a
// partition it may occupy, two for a range, or for block_ip a strictly
// lower-tier block it may replace or an equal-tier block it may rotate
// out. It waits as equal_tier_wait while a lane's partition holds an
// equal-tier block rotation does not give it yet, else as set_full. A
// zero limit is the finite automatic capacity.
func (s *shadow) waitFor(adm firewall.BlockAdmission, kind admission.Kind, lanes []admission.Lane, r shadowRank, now time.Time) admission.Prediction {
	limits, _ := s.limits(adm, now)
	d := demand(kind, lanes, r)
	equal := false
	for _, lane := range lanes {
		if _, ok := limits.Room(lane, d); ok {
			return 0
		}
		equal = equal || limits.EqualTier(lane, d)
	}
	if equal {
		return admission.PredictEqualTierWait
	}
	return admission.PredictSetFull
}

// limited counts retained answers too: forgetting one before expiry
// would grant a returning address another rotation privilege.
func (s *shadow) limited() bool { return len(s.entries)+len(s.answered) >= forecastEntries }

// admit decides a ready pick of kind for target key lasting until
// expires, ranked r, at admission time now, against this turn's snapshot:
// a full set first, then the modelling bound, then the ceiling and the
// pick's source range share on each of lanes in order that has room, the
// selected lane first. Room is a free slot of the lane's partition or,
// with none, the first strictly lower-tier block in eviction order, which
// the block replaces in that block's partition, or else the equal-tier
// block rotation takes in the lane's partition. A range needs two free slots of one partition and
// replaces nothing. A block on a free slot occupies the partition of the
// lane it is charged on. Only a capacity admission returns a change;
// nothing is installed until commit. Kinds outside the block model take
// no capacity.
func (s *shadow) admit(key string, kind admission.Kind, expires time.Time, lanes []admission.Lane, now time.Time, adm firewall.BlockAdmission, r shadowRank) (admission.Prediction, *shadowChange, error) {
	if !executesKind(kind) {
		return admission.PredictNotModelled, nil, nil
	}
	if wait := s.waitFor(adm, kind, lanes, r, now); wait != 0 {
		return wait, nil, nil
	}
	if s.limited() {
		return admission.PredictForecastLimited, nil, nil
	}
	limits, _ := s.limits(adm, now)
	d := demand(kind, lanes, r)
	cost := kind.CeilingCost()
	rng, counted := admission.ShareRange(kind, r.target)
	shares := admission.NewRangeShares(s.ceiling.Limit, s.threshold, s.charges)
	overShare := false
	for _, lane := range lanes {
		victim, ok := limits.Room(lane, d)
		if !ok {
			continue
		}
		next, err := s.ceiling.Charge(lane, cost)
		if reason, refused := admission.ReasonOf(err); refused && reason == admission.ReasonCeiling {
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		if counted && !shares.Fits(rng, lane) {
			overShare = true
			continue
		}
		pred, partition := admission.PredictCapacityAdmit, admission.PartitionOf(lane)
		switch {
		case victim == (admission.EvictionVictim{}):
		case victim.Tier == r.tier:
			pred, partition = admission.PredictCapacityRotate, victim.Partition
		default:
			pred, partition = admission.PredictCapacityEvict, victim.Partition
		}
		return pred, &shadowChange{
			key: key, entry: shadowEntry{kind: kind, expires: expires, partition: partition, tier: r.tier, action: r.action, target: r.target,
				scope: r.scope, applied: now, elapsed: s.ceiling.Elapsed}, next: next,
			charge: admission.Charge{At: now, Lane: lane, Cost: cost, Elapsed: s.ceiling.Elapsed, Range: rng}, victim: victim,
		}, nil
	}
	if overShare {
		return admission.PredictRangeShare, nil, nil
	}
	return admission.PredictCeiling, nil, nil
}

// commit installs a decision whose ending committed, and counts it at the
// process's monotonic time mono.
func (s *shadow) commit(p admission.Prediction, change *shadowChange, mono time.Time) {
	if change != nil {
		s.ceiling = change.next
		// Imported legacy spend can be dated at the end of the current
		// hour. Keep earlier predictions ahead of it for window release.
		at := sort.Search(len(s.charges), func(i int) bool { return s.charges[i].At.After(change.charge.At) })
		s.charges = slices.Insert(s.charges, at, change.charge)
		// A replaced or rotated forecast block leaves the model, and its
		// address is answered until that block's expiry; a replaced import
		// stays in the real set, so the session remembers it.
		switch v := change.victim; {
		case v == (admission.EvictionVictim{}):
		case admission.ImportedVictim(v.Action):
			s.replaced[v.Action] = v.ExpiresAt
		default:
			addr, _ := v.Target.Addr()
			s.leave(addr.String(), v.ExpiresAt)
		}
		// A range releases the forecast address blocks inside it that end no
		// later, as a verified range releases ledger members: it holds each
		// address for the rest of that block's lifetime.
		// shortcut: the ledger's own address blocks inside keep their slots
		// (a release needs a ledger read; the error leans toward a full set),
		// and a forecast range keeps its slots until expiry where live work
		// lifts it once a collateral list covers it, upgrade if a forecast
		// after live work reads set_full beside a range.
		if r := change.entry; r.kind == admission.KindBlockSubnet {
			for key, e := range s.entries {
				if e.kind == admission.KindBlockIP && !e.expires.After(r.expires) && r.target.Covers(e.target) {
					s.leave(key, e.expires)
				}
			}
		}
		s.entries[change.key] = change.entry
	}
	if s.picks[p] != ^uint64(0) {
		s.picks[p]++
	}
	s.recent.add(mono, p)
}

// leave drops forecast block key before its expiry; its address stays
// answered until then, so no later generation rotates.
func (s *shadow) leave(key string, expires time.Time) {
	if expires.After(s.answered[key]) {
		s.answered[key] = expires
	}
	delete(s.entries, key)
}

// minuteCounts keeps sixty one-minute buckets of predictions on the
// process's monotonic clock, aligned to the first count, so a wall-clock
// change cannot age them.
type minuteCounts struct {
	base    time.Time
	buckets [60]minuteBucket
}

type minuteBucket struct {
	set    bool
	minute int64
	counts [admission.PredictionSlots]uint64
}

func (m *minuteCounts) minute(mono time.Time) int64 {
	return int64(max(mono.Sub(m.base), 0) / time.Minute)
}

func (m *minuteCounts) add(mono time.Time, p admission.Prediction) {
	if m.base.IsZero() {
		m.base = mono
	}
	minute := m.minute(mono)
	b := &m.buckets[minute%int64(len(m.buckets))]
	if !b.set || b.minute != minute {
		*b = minuteBucket{set: true, minute: minute}
	}
	if b.counts[p] != ^uint64(0) {
		b.counts[p]++
	}
}

// total sums the sixty minutes up to and including mono's.
func (m *minuteCounts) total(mono time.Time) [admission.PredictionSlots]uint64 {
	var out [admission.PredictionSlots]uint64
	if m.base.IsZero() {
		return out
	}
	now := m.minute(mono)
	for _, b := range m.buckets {
		if !b.set || b.minute > now || b.minute <= now-int64(len(m.buckets)) {
			continue
		}
		for p, n := range b.counts {
			out[p] += min(n, ^uint64(0)-out[p])
		}
	}
	return out
}
