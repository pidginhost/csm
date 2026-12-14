package admission

import (
	"bytes"
	"encoding/binary"
	"maps"
	"math"
	"net/netip"
	"time"
)

// MaxCeiling bounds the hourly ceiling the ledger accepts. Every charge
// retained in the window is one stored record, so it also bounds them.
const MaxCeiling = 20000

// CeilingWindow is the rolling window the ceiling counts charges over.
const CeilingWindow = time.Hour

// CeilingLanes splits the hourly ceiling L into the general allowance
// G = L-R and the reserved allowance R = ceil(L/5), which only direct
// compromise and independently corroborated work may spend. For
// L=1 only the reserved lane exists.
func CeilingLanes(limit uint32) (general, reserved uint32) {
	reserved = limit / 5
	if limit%5 != 0 {
		reserved++
	}
	return limit - reserved, reserved
}

// BucketCap is the most credit a lane of size units per hour may save: ten
// minutes of its rate, and at least one unit so a small lane can run. An
// empty lane never runs.
func BucketCap(size uint32) uint32 {
	if size == 0 {
		return 0
	}
	return max(1, size/6)
}

// CeilingCost is what one attempt of kind k charges the ceiling. Each new
// address, prefix, promotion or service tuple costs one unit. Challenge
// work has its own bound and is never charged: it cannot
// create a block.
func (k Kind) CeilingCost() uint32 {
	if k == KindChallenge {
		return 0
	}
	return 1
}

// SetCost is the set elements one block of kind k holds. A range is an
// interval, stored as two elements, yet charges the ceiling one unit.
func SetCost(k Kind) int {
	if k == KindBlockSubnet {
		return 2
	}
	return int(k.CeilingCost())
}

const ceilingStateVersion = 1

// unitTicks is one unit of credit. A lane of S units per hour gains S ticks
// per nanosecond of elapsed time, so credit accrues exactly, without
// rounding, and an hour earns S units.
const unitTicks = uint64(time.Hour)

// Meter is one of the ceiling's two allowances.
type Meter struct {
	// Credit is the saved pacing credit in ticks.
	Credit uint64
	// Used is the units charged inside the rolling window.
	Used uint32
}

// Units is the whole units of saved credit.
func (m Meter) Units() uint32 { return uint32(min(m.Credit/unitTicks, MaxCeiling)) }

// CeilingState is the ledger's record of the emergency ceiling:
// the effective limit, each lane's token bucket and its usage inside the
// rolling window. The zero value is an upgraded ledger's first state.
type CeilingState struct {
	// Limit is the effective hourly ceiling L; zero until the engine sets
	// one, and nothing is charged before it does.
	Limit uint32
	// Fill makes the first limit fill each bucket to its cap. A new ledger
	// starts with it; an upgraded one starts without credit, since its
	// recent spend is unknown.
	Fill bool
	// Elapsed is the admission time elapsed within boots since metering
	// began. Downtime between boots is never credited.
	Elapsed time.Duration
	// General and Reserved are the two allowances. The direct and
	// corroborated lanes share the reserved one.
	General, Reserved Meter
}

type allowance struct {
	m    *Meter
	size uint32
}

// allowances pairs each meter with its lane size under the current limit.
func (s *CeilingState) allowances() [2]allowance {
	g, r := CeilingLanes(s.Limit)
	return [2]allowance{{&s.General, g}, {&s.Reserved, r}}
}

// meter is the allowance lane l spends: the direct and corroborated lanes
// share the reserved one.
func (s *CeilingState) meter(l Lane) allowance {
	if l == LaneGeneral {
		return s.allowances()[0]
	}
	return s.allowances()[1]
}

func room(size, used uint32) uint32 {
	if used >= size {
		return 0
	}
	return size - used
}

// Budget is the units lane l can charge now: its saved credit, bounded by
// what its own allowance and the whole ceiling leave in the window.
func (s CeilingState) Budget(l Lane) uint32 {
	if !l.Valid() {
		return 0
	}
	a := s.meter(l)
	return min(a.m.Units(), room(a.size, a.m.Used), room(s.Limit, s.General.Used+s.Reserved.Used))
}

// SetLimit applies a new effective limit. The first limit of a new ledger
// fills each bucket to its cap, less the units its lane already spent in
// the window: the legacy spend imported with it. Every later limit clips
// saved credit to the new caps and never tops it up, so no restart or
// reload manufactures credit. Charges keep their lanes: a lane whose
// retained usage exceeds a reduced allowance waits for them to age out.
func (s CeilingState) SetLimit(limit uint32) (CeilingState, error) {
	if limit == 0 || limit > MaxCeiling {
		return s, refuse(ReasonInvalid, "ceiling is out of range")
	}
	s.Limit = limit
	for _, a := range s.allowances() {
		full := uint64(BucketCap(a.size)) * unitTicks
		switch {
		case s.Fill:
			a.m.Credit = full - min(full, uint64(a.m.Used)*unitTicks)
		case a.m.Credit > full:
			a.m.Credit = full
		}
	}
	s.Fill = false
	return s, nil
}

// LegacySpend is what the legacy hourly counter recorded before a new
// ledger takes its first limit.
type LegacySpend struct {
	// Units were spent no later than At, the end of the legacy hour that
	// counted them.
	Units uint32
	At    time.Time
	// Unknown is set when the legacy counter could not be read and
	// validated. A failed import is not an empty ledger: the first limit
	// then grants no credit, as missing pacing history starts at zero.
	Unknown bool
}

// Import takes the first limit together with the legacy spend before it.
// The units become charges dated at At, on the general lane up to its size
// and the rest on the reserved allowance, at most MaxCeiling in all: a
// count past every ceiling leaves no budget either way. The first fill is
// reduced by each lane's charges. A ledger that already has a limit
// imports nothing; a restart cannot import the same hour twice.
func (s CeilingState) Import(limit uint32, spend LegacySpend) (CeilingState, []Charge, error) {
	if s.Limit != 0 {
		return s, nil, ErrTransitionConflict
	}
	next := s
	var charges []Charge
	switch {
	case spend.Unknown:
		next.Fill = false
	case spend.Units > 0:
		if at, ok := unixNano(spend.At); !ok || at <= 0 {
			return s, nil, refuse(ReasonInvalid, "legacy spend names no hour")
		}
		units := min(spend.Units, MaxCeiling)
		g, _ := CeilingLanes(limit)
		general := min(units, g)
		// The reserved allowance is spent through either of its turns; a
		// charge's lane only selects the allowance.
		var seq uint32
		for _, part := range []struct {
			lane  Lane
			units uint32
		}{{LaneGeneral, general}, {LaneDirect, units - general}} {
			for part.units > 0 {
				cost := min(part.units, MaxMemberCost)
				seq++
				charges = append(charges, Charge{At: spend.At, Action: LegacyActionID(spend.At, seq), Lane: part.lane, Cost: cost, Elapsed: s.Elapsed})
				part.units -= cost
			}
		}
		next.General.Used += general
		next.Reserved.Used += units - general
	}
	next, err := next.SetLimit(limit)
	if err != nil {
		return s, nil, err
	}
	return next, charges, nil
}

// Advance credits elapsed admission time: it accumulates Elapsed and
// refills each running lane at its hourly rate, up to its cap. Exhausting
// the elapsed representation refuses the whole update, preserving charge ages.
func (s CeilingState) Advance(elapsed time.Duration) (CeilingState, error) {
	if elapsed <= 0 {
		return s, nil
	}
	if elapsed > time.Duration(1<<63-1)-s.Elapsed {
		return s, refuse(ReasonEngineUnavailable, "ceiling elapsed time is exhausted")
	}
	s.Elapsed += elapsed
	e := uint64(elapsed)
	for _, a := range s.allowances() {
		full := uint64(BucketCap(a.size)) * unitTicks
		if a.m.Credit >= full {
			continue
		}
		rate := uint64(a.size)
		// Compare elapsed time with the time left to fill before
		// multiplying, so a long gap saturates instead of overflowing.
		if need := full - a.m.Credit; e >= (need+rate-1)/rate {
			a.m.Credit = full
		} else {
			a.m.Credit += rate * e
		}
	}
	return s, nil
}

// Charge spends cost units of lane l's budget. A refusal changes nothing.
func (s CeilingState) Charge(l Lane, cost uint32) (CeilingState, error) {
	switch {
	case !l.Valid() || cost == 0 || cost > MaxMemberCost:
		return s, refuse(ReasonInvalid, "charge has no lane or an invalid cost")
	case s.Limit == 0:
		return s, refuse(ReasonEngineUnavailable, "ceiling is not set")
	case cost > s.Budget(l):
		return s, refuse(ReasonCeiling, "lane has no ceiling budget for the charge")
	}
	a := s.meter(l)
	a.m.Credit -= uint64(cost) * unitTicks
	a.m.Used += cost
	return s, nil
}

// Release returns a charge's units to the window once it has aged out. It
// never refunds credit.
func (s CeilingState) Release(l Lane, cost uint32) (CeilingState, error) {
	if !l.Valid() {
		return s, ErrCorruptRecord
	}
	a := s.meter(l)
	if a.m.Used < cost {
		return s, ErrCorruptRecord
	}
	a.m.Used -= cost
	return s, nil
}

// Uncharge removes a charge a model does not count: its units leave the
// window and its credit returns to its lane, never past the bucket's cap.
// A forecast seeds itself without preview charges this way; the committed
// ceiling never uncharges.
func (s CeilingState) Uncharge(l Lane, cost uint32) (CeilingState, error) {
	next, err := s.Release(l, cost)
	if err != nil {
		return s, err
	}
	a := next.meter(l)
	full := uint64(BucketCap(a.size)) * unitTicks
	a.m.Credit = min(full, a.m.Credit+uint64(cost)*unitTicks)
	return next, nil
}

type ceilingStateRecord struct {
	V              uint8  `json:"v"`
	Limit          uint32 `json:"limit,omitempty"`
	Fill           bool   `json:"fill,omitempty"`
	Elapsed        int64  `json:"elapsed,omitempty"`
	GeneralCredit  uint64 `json:"general_credit,omitempty"`
	GeneralUsed    uint32 `json:"general_used,omitempty"`
	ReservedCredit uint64 `json:"reserved_credit,omitempty"`
	ReservedUsed   uint32 `json:"reserved_used,omitempty"`
}

func (s CeilingState) record() (ceilingStateRecord, error) {
	bad := func(detail string) (ceilingStateRecord, error) {
		return ceilingStateRecord{}, refuse(ReasonInvalid, detail)
	}
	g, r := CeilingLanes(s.Limit)
	switch {
	case s.Limit > MaxCeiling:
		return bad("ceiling is out of range")
	case s.Fill && s.Limit != 0:
		return bad("a set ceiling cannot still be waiting to fill")
	case s.Elapsed < 0:
		return bad("ceiling elapsed time is negative")
	case s.General.Credit > uint64(BucketCap(g))*unitTicks, s.Reserved.Credit > uint64(BucketCap(r))*unitTicks:
		return bad("ceiling credit exceeds its cap")
	case uint64(s.General.Used)+uint64(s.Reserved.Used) > MaxCeiling:
		return bad("ceiling usage exceeds any ceiling")
	}
	return ceilingStateRecord{
		V: ceilingStateVersion, Limit: s.Limit, Fill: s.Fill, Elapsed: int64(s.Elapsed),
		GeneralCredit: s.General.Credit, GeneralUsed: s.General.Used,
		ReservedCredit: s.Reserved.Credit, ReservedUsed: s.Reserved.Used,
	}, nil
}

// Validate checks the state's invariants.
func (s CeilingState) Validate() error {
	_, err := s.record()
	return err
}

func (s CeilingState) MarshalBinary() ([]byte, error) {
	rec, err := s.record()
	if err != nil {
		return nil, err
	}
	return sealRecord(rec)
}

// UnmarshalCeilingState decodes a stored ceiling state and checks its
// invariants.
func UnmarshalCeilingState(data []byte) (CeilingState, error) {
	var rec ceilingStateRecord
	if err := openRecord(data, &rec); err != nil {
		return CeilingState{}, err
	}
	s := CeilingState{
		Limit: rec.Limit, Fill: rec.Fill, Elapsed: time.Duration(rec.Elapsed),
		General:  Meter{Credit: rec.GeneralCredit, Used: rec.GeneralUsed},
		Reserved: Meter{Credit: rec.ReservedCredit, Used: rec.ReservedUsed},
	}
	if again, err := s.record(); rec.V != ceilingStateVersion || err != nil || again != rec {
		return CeilingState{}, ErrCorruptRecord
	}
	return s, nil
}

const chargeVersion = 1

// chargeKeyLen is the length of a charge key: its time, then its action.
const chargeKeyLen = 8 + len("act_") + 32

// Charge is one spend of the ceiling, kept while it counts in the rolling
// window. At is the admission time of the reservation that spent
// it, and Elapsed the ceiling's elapsed time then.
type Charge struct {
	At      time.Time
	Action  ActionID
	Lane    Lane
	Cost    uint32
	Elapsed time.Duration
	// Range is the source range of a single-address block an executing
	// reservation charged; invalid for every other charge.
	Range netip.Prefix
}

// Releasable reports whether the charge has left the window at admission
// time now, with elapsed time metered: a full window of wall time and of
// elapsed time must both have passed, so neither a forward clock step nor
// downtime ends it early. A charge dated in the future counts until its own
// time plus the window.
func (c Charge) Releasable(now time.Time, elapsed time.Duration) bool {
	return !now.Before(c.At.Add(CeilingWindow)) && elapsed-c.Elapsed >= CeilingWindow
}

type chargeRecord struct {
	V       uint8  `json:"v"`
	Lane    Lane   `json:"lane"`
	Cost    uint32 `json:"cost"`
	Elapsed int64  `json:"elapsed,omitempty"`
	Range   string `json:"range,omitempty"`
}

func (c Charge) record() ([]byte, chargeRecord, error) {
	bad := func(detail string) ([]byte, chargeRecord, error) {
		return nil, chargeRecord{}, refuse(ReasonInvalid, detail)
	}
	at, ok := unixNano(c.At)
	switch {
	case !ok || at < 0:
		return bad("charge has no time after the epoch")
	case !c.Lane.Valid() || c.Cost == 0 || c.Cost > MaxMemberCost:
		return bad("charge has no lane or an invalid cost")
	case c.Elapsed < 0:
		return bad("charge elapsed time is negative")
	case c.Range != (netip.Prefix{}) && SourceRange(c.Range.Addr()) != c.Range:
		return bad("charge range is not a source range")
	}
	if _, err := ParseActionID(string(c.Action)); err != nil {
		return bad("charge names no action")
	}
	rec := chargeRecord{V: chargeVersion, Lane: c.Lane, Cost: c.Cost, Elapsed: int64(c.Elapsed)}
	if c.Range.IsValid() {
		rec.Range = c.Range.String()
	}
	// Big-endian nanoseconds sort by time, so a walk in key order meets the
	// oldest charges first.
	key := binary.BigEndian.AppendUint64(make([]byte, 0, chargeKeyLen), uint64(at))
	return append(key, c.Action...), rec, nil
}

// Validate checks the charge's invariants.
func (c Charge) Validate() error {
	_, _, err := c.record()
	return err
}

// Key is the charge's storage key.
func (c Charge) Key() ([]byte, error) {
	key, _, err := c.record()
	return key, err
}

func (c Charge) MarshalBinary() ([]byte, error) {
	_, rec, err := c.record()
	if err != nil {
		return nil, err
	}
	return sealRecord(rec)
}

// UnmarshalCharge decodes a stored charge from its key and value and checks
// its invariants.
func UnmarshalCharge(key, data []byte) (Charge, error) {
	var rec chargeRecord
	if err := openRecord(data, &rec); err != nil {
		return Charge{}, err
	}
	if len(key) != chargeKeyLen || rec.V != chargeVersion {
		return Charge{}, ErrCorruptRecord
	}
	at := binary.BigEndian.Uint64(key[:8])
	if at > 1<<63-1 {
		return Charge{}, ErrCorruptRecord
	}
	c := Charge{At: fromNano(int64(at)), Action: ActionID(key[8:]), Lane: rec.Lane, Cost: rec.Cost, Elapsed: time.Duration(rec.Elapsed)}
	if rec.Range != "" {
		p, err := netip.ParsePrefix(rec.Range)
		if err != nil {
			return Charge{}, ErrCorruptRecord
		}
		c.Range = p
	}
	again, againRec, err := c.record()
	if err != nil || !bytes.Equal(again, key) || againRec != rec {
		return Charge{}, ErrCorruptRecord
	}
	return c, nil
}

// UntilBudget is how much longer lane l must wait before it can charge one
// unit, given the retained charges in key order: until its credit reaches a
// unit and enough charges have left the window to make room in its
// allowance and in the whole ceiling. Charges leave in key order, so one
// waits for every charge before it. Zero means now; false means never under
// the current limit. A wall deadline is measured on the admission clock and
// an elapsed one on elapsed time; the owner's timer treats both as elapsed.
func (s CeilingState) UntilBudget(l Lane, charges []Charge, now time.Time) (time.Duration, bool) {
	if !l.Valid() {
		return 0, false
	}
	a := s.meter(l)
	if a.size == 0 {
		return 0, false
	}
	var wait time.Duration
	if a.m.Credit < unitTicks {
		short, rate := int64(unitTicks)-int64(a.m.Credit), int64(a.size)
		wait = time.Duration((short + rate - 1) / rate)
	}
	// Units to release before the lane's allowance and the whole ceiling
	// each have room for one more.
	var laneNeed, totalNeed uint32
	if a.m.Used >= a.size {
		laneNeed = a.m.Used - a.size + 1
	}
	if total := s.General.Used + s.Reserved.Used; total >= s.Limit {
		totalNeed = total - s.Limit + 1
	}
	for _, c := range charges {
		if laneNeed == 0 && totalNeed == 0 {
			break
		}
		wait = max(wait, c.At.Add(CeilingWindow).Sub(now), c.Elapsed+CeilingWindow-s.Elapsed)
		totalNeed -= min(totalNeed, c.Cost)
		if (c.Lane == LaneGeneral) == (l == LaneGeneral) {
			laneNeed -= min(laneNeed, c.Cost)
		}
	}
	return wait, true
}

// RangeShare is the most units one source range may spend on
// single-address blocks within the window of a ceiling of limit units: a
// thirty-second of it, rounded up, and at least threshold, the netblock
// threshold, so a range can still earn its netblock.
func RangeShare(limit, threshold int) int {
	return max((limit+31)/32, threshold)
}

// RangeQueueCap is how many live single-address blocks of one source range
// may hold queue positions: a share on each lane for every window queued
// work may wait, the most the range can be served before its work ages out.
func RangeQueueCap(limit, threshold int) int {
	const shares = 2 * int(QueueAgeLimit/CeilingWindow)
	share := RangeShare(limit, threshold)
	// The configured netblock threshold has no upper bound.
	if share > math.MaxInt/shares {
		return math.MaxInt
	}
	return shares * share
}

// ShareRange is the source range a block of kind k on target t spends the
// share of: an address or service block's /24 or /64. A range, a promotion
// and a challenge spend none.
func ShareRange(k Kind, t Target) (netip.Prefix, bool) {
	if k != KindBlockIP && k != KindBlockService {
		return netip.Prefix{}, false
	}
	addr, ok := t.Addr()
	if !ok {
		return netip.Prefix{}, false
	}
	return SourceRange(addr), true
}

type rangeUse struct{ all, reserved int }

// RangeShares is what each source range has spent of its share within the
// window, counted from the charges that name a range.
type RangeShares struct {
	share int
	used  map[netip.Prefix]rangeUse
}

// NewRangeShares counts the retained charges against the share of a
// ceiling of limit units and the netblock threshold.
func NewRangeShares(limit uint32, threshold int, charges []Charge) RangeShares {
	s := RangeShares{share: RangeShare(int(limit), threshold), used: map[netip.Prefix]rangeUse{}}
	for _, c := range charges {
		if c.Range.IsValid() {
			s.Take(c.Range, c.Lane)
		}
	}
	return s
}

// Fits reports whether range p may spend one more unit on lane l.
// Work without a source range spends no share.
// Reserved-lane work counts only the range's reserved-lane spend, so cheap
// general evidence never delays the block of its own direct compromise;
// general work counts all of it.
func (s RangeShares) Fits(p netip.Prefix, l Lane) bool {
	if !p.IsValid() {
		return true
	}
	u := s.used[p]
	if l == LaneGeneral {
		return u.all < s.share
	}
	return u.reserved < s.share
}

// Take counts one unit range p spends on lane l.
func (s *RangeShares) Take(p netip.Prefix, l Lane) {
	u := s.used[p]
	u.all++
	if l != LaneGeneral {
		u.reserved++
	}
	s.used[p] = u
}

// Clone is a copy that counts on its own.
func (s RangeShares) Clone() RangeShares {
	s.used = maps.Clone(s.used)
	return s
}

// Until is how much longer range p waits for room on lane l, given the
// retained charges in key order, as UntilBudget waits for the ceiling:
// until enough of its counted charges have left the window, each waiting
// for every charge before it. false means no release makes room.
func (s RangeShares) Until(p netip.Prefix, l Lane, charges []Charge, now time.Time, elapsed time.Duration) (time.Duration, bool) {
	u := s.used[p]
	need := u.reserved - s.share + 1
	if l == LaneGeneral {
		need = u.all - s.share + 1
	}
	var wait time.Duration
	for _, c := range charges {
		if need <= 0 {
			break
		}
		wait = max(wait, c.At.Add(CeilingWindow).Sub(now), c.Elapsed+CeilingWindow-elapsed)
		if c.Range == p && (l == LaneGeneral || c.Lane != LaneGeneral) {
			need--
		}
	}
	return wait, need <= 0
}
