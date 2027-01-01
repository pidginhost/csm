package admissionowner

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
)

var shadowT0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

// freshCeiling is a new ledger's ceiling after its first limit.
func freshCeiling(t *testing.T, limit uint32) admission.CeilingState {
	t.Helper()
	c, err := admission.CeilingState{Fill: true}.SetLimit(limit)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testShadow(t *testing.T, ceiling admission.CeilingState, charges []admission.Charge) *shadow {
	t.Helper()
	s, err := newShadow(strings.Repeat("ab", 16), shadowT0, resetStartup, ceiling, charges)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// wait is waitFor for block_ip work, the kind the address tests ask about.
func (s *shadow) wait(adm firewall.BlockAdmission, lanes []admission.Lane, r shadowRank, now time.Time) admission.Prediction {
	return s.waitFor(adm, admission.KindBlockIP, lanes, r, now)
}

var (
	generalOnly  = []admission.Lane{admission.LaneGeneral}
	directGen    = []admission.Lane{admission.LaneGeneral, admission.LaneDirect}
	room         = firewall.BlockAdmission{}
	shadowExpiry = shadowT0.Add(time.Hour)
)

// admitNow decides and commits one pick, returning its prediction.
func admitNow(t *testing.T, s *shadow, ip string, lanes []admission.Lane, now time.Time, adm firewall.BlockAdmission) admission.Prediction {
	t.Helper()
	p, change, err := s.admit(ip, admission.KindBlockIP, now.Add(time.Hour), lanes, now, adm, shadowRank{})
	if err != nil {
		t.Fatal(err)
	}
	s.commit(p, change, now)
	return p
}

func tickBy(s *shadow, now time.Time, elapsed time.Duration) error {
	return s.advance(admission.ClockTick{Now: now, Elapsed: elapsed})
}

// The shadow starts from the real ceiling, spent credit and retained
// charges included: a forecast after live work is not a fresh ceiling.
func TestShadowStartsFromTheRealCeiling(t *testing.T) {
	real := freshCeiling(t, 10)
	real, err := real.Charge(admission.LaneGeneral, 1)
	if err != nil {
		t.Fatal(err)
	}
	charges := []admission.Charge{{At: shadowT0.Add(-time.Minute), Lane: admission.LaneGeneral, Cost: 1}}
	s := testShadow(t, real, charges)
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictCeiling {
		t.Fatalf("spent real credit = %s, want ceiling", p)
	}
	// G=8 refills a unit every 7.5 minutes of running time.
	if err = tickBy(s, shadowT0.Add(7*time.Minute+30*time.Second), 7*time.Minute+30*time.Second); err != nil {
		t.Fatal(err)
	}
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0.Add(7*time.Minute+30*time.Second), room); p != admission.PredictCapacityAdmit {
		t.Fatalf("after refill = %s", p)
	}
	if real.General.Used != 1 || s.ceiling.General.Used != 2 || len(s.charges) != 2 {
		t.Fatalf("real %+v, shadow %+v, %d charges", real.General, s.ceiling.General, len(s.charges))
	}
	for _, bad := range []struct {
		ceiling admission.CeilingState
		charges []admission.Charge
	}{
		{admission.CeilingState{}, nil},
		{real, make([]admission.Charge, admission.MaxCeiling+1)},
	} {
		if _, err := newShadow(strings.Repeat("ab", 16), shadowT0, resetStartup, bad.ceiling, bad.charges); err == nil {
			t.Fatalf("seeded from %+v and %d charges", bad.ceiling, len(bad.charges))
		}
	}
}

// With L=5 (G=4, R=1) fresh pacing admits one general pick at once, not
// four. Fifteen minutes of running time earn each next one: picks at 0,
// 15, 30 and 45 minutes exhaust G, and another at 45 waits for the
// ceiling. Reserved-eligible work then draws on R, which general-only work
// never borrows.
func TestShadowPacesTheCeiling(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 5), nil)
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictCapacityAdmit {
		t.Fatalf("first = %s", p)
	}
	if p := admitNow(t, s, "203.0.113.2", generalOnly, shadowT0, room); p != admission.PredictCeiling {
		t.Fatalf("second at once = %s, want ceiling", p)
	}
	at := shadowT0
	for i := 2; i <= 4; i++ {
		at = at.Add(15 * time.Minute)
		if err := tickBy(s, at, 15*time.Minute); err != nil {
			t.Fatal(err)
		}
		if p := admitNow(t, s, fmt.Sprintf("203.0.113.%d", i), generalOnly, at, room); p != admission.PredictCapacityAdmit {
			t.Fatalf("pick at %v = %s", at.Sub(shadowT0), p)
		}
	}
	if p := admitNow(t, s, "203.0.113.9", generalOnly, at, room); p != admission.PredictCeiling {
		t.Fatalf("fifth general pick = %s, want ceiling", p)
	}
	if p := admitNow(t, s, "203.0.113.10", directGen, at, room); p != admission.PredictCapacityAdmit {
		t.Fatalf("eligible pick = %s", p)
	}
	if last := s.charges[len(s.charges)-1]; last.Lane != admission.LaneDirect || s.ceiling.Reserved.Used != 1 || s.ceiling.General.Used != 4 {
		t.Fatalf("charged %+v; general %+v reserved %+v", last, s.ceiling.General, s.ceiling.Reserved)
	}
}

// With L=1 only the reserved lane exists.
func TestShadowReservedOnlyCeiling(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 1), nil)
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictCeiling {
		t.Fatalf("general-only = %s", p)
	}
	reserved := []admission.Lane{admission.LaneCorroborated, admission.LaneGeneral}
	if p := admitNow(t, s, "203.0.113.2", reserved, shadowT0, room); p != admission.PredictCapacityAdmit || s.charges[0].Lane != admission.LaneCorroborated {
		t.Fatalf("corroborated = %s, charges %+v", p, s.charges)
	}
}

// Eight unclaimed real blocks of 11 leave three automatic slots: one
// reserved, two general. Two general picks fit, whatever their address
// families, and the third finds its partition full while the reserve
// stays free. A full set refuses before the ceiling is tried.
func TestShadowFillsTheTemporarySet(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 2000), nil)
	adm := firewall.BlockAdmission{Temporary: 8, Unclaimed: 8, Limit: 11}
	for i, ip := range []string{"203.0.113.1", "2001:db8::1"} {
		if p := admitNow(t, s, ip, generalOnly, shadowT0, adm); p != admission.PredictCapacityAdmit {
			t.Fatalf("pick %d = %s", i, p)
		}
	}
	used := s.ceiling
	if p := admitNow(t, s, "203.0.113.3", generalOnly, shadowT0, adm); p != admission.PredictSetFull {
		t.Fatalf("third = %s, want set_full", p)
	}
	if s.ceiling != used || s.wait(adm, generalOnly, shadowRank{}, shadowT0) == 0 || s.wait(adm, directGen, shadowRank{}, shadowT0) != 0 || len(s.entries) != 2 {
		t.Fatal("a full set charged the ceiling or took an entry, or the reserve filled")
	}
	// A real block of a shadow address counts once: as real occupancy.
	if s.wait(firewall.BlockAdmission{Temporary: 9, Unclaimed: 9, Limit: 12, ShadowHeld: map[string]bool{"203.0.113.1": true}}, generalOnly, shadowRank{}, shadowT0) != 0 {
		t.Fatal("an address held by a real and a shadow block counted twice")
	}
	// A real permanent block of a shadow address takes no temporary slot.
	if s.wait(firewall.BlockAdmission{Temporary: 8, Unclaimed: 8, Limit: 11, ShadowHeld: map[string]bool{"2001:db8::1": true}}, generalOnly, shadowRank{}, shadowT0) != 0 {
		t.Fatal("permanent coverage counted as temporary demand")
	}
}

// The reserve is ceil(20%) of the automatic slots, and only work eligible
// for a reserved lane takes it. Of five slots general work
// takes four; eligible work then fits once more on its reserved lane and
// occupies the reserved partition. Eligible work served on its reserved
// lane uses its general turn once the reserve is full.
func TestShadowKeepsTheReserve(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 2000), nil)
	adm := firewall.BlockAdmission{Limit: 5}
	for i := 1; i <= 4; i++ {
		if p := admitNow(t, s, fmt.Sprintf("203.0.113.%d", i), generalOnly, shadowT0, adm); p != admission.PredictCapacityAdmit {
			t.Fatalf("general pick %d = %s", i, p)
		}
	}
	if p := admitNow(t, s, "203.0.113.5", generalOnly, shadowT0, adm); p != admission.PredictSetFull {
		t.Fatalf("fifth general pick = %s, want set_full", p)
	}
	if p := admitNow(t, s, "203.0.113.6", directGen, shadowT0, adm); p != admission.PredictCapacityAdmit ||
		s.entries["203.0.113.6"].partition != admission.PartitionReserved || s.charges[len(s.charges)-1].Lane != admission.LaneDirect {
		t.Fatalf("eligible pick = %s, entry %+v, charges %+v", p, s.entries["203.0.113.6"], s.charges)
	}
	if p := admitNow(t, s, "203.0.113.7", directGen, shadowT0, adm); p != admission.PredictSetFull {
		t.Fatalf("eligible pick on a full set = %s, want set_full", p)
	}
	if s.entries["203.0.113.1"].partition != admission.PartitionGeneral {
		t.Fatalf("general entry = %+v", s.entries["203.0.113.1"])
	}
	s = testShadow(t, freshCeiling(t, 2000), nil)
	reservedFirst := []admission.Lane{admission.LaneDirect, admission.LaneGeneral}
	if p := admitNow(t, s, "203.0.113.8", reservedFirst, shadowT0, adm); p != admission.PredictCapacityAdmit || s.entries["203.0.113.8"].partition != admission.PartitionReserved {
		t.Fatalf("reserved pick = %s, entry %+v", p, s.entries["203.0.113.8"])
	}
	if p := admitNow(t, s, "203.0.113.9", reservedFirst, shadowT0, adm); p != admission.PredictCapacityAdmit ||
		s.entries["203.0.113.9"].partition != admission.PartitionGeneral || s.charges[len(s.charges)-1].Lane != admission.LaneGeneral {
		t.Fatalf("reserved pick on a full reserve = %s, entry %+v, charges %+v", p, s.entries["203.0.113.9"], s.charges)
	}
}

// Real automatic blocks, legacy imports and admission's own, occupy the
// general partition; unclaimed entries shrink the set; an unlimited set is
// the finite automatic capacity.
func TestShadowCountsRealAutomaticOccupants(t *testing.T) {
	for _, tc := range []struct {
		name    string
		adm     firewall.BlockAdmission
		effects admission.EffectTally
	}{
		{"imports fill general", firewall.BlockAdmission{Limit: 10, Imported: 8}, admission.EffectTally{}},
		{"admission blocks their records hold fill general", firewall.BlockAdmission{Limit: 10, Admission: 8}, admission.EffectTally{General: 8}},
		{"imports and admission blocks fill general", firewall.BlockAdmission{Limit: 10, Imported: 5, Admission: 3}, admission.EffectTally{General: 3}},
		{"unclaimed entries leave only the reserve", firewall.BlockAdmission{Unclaimed: admission.TemporaryCapacity - 1}, admission.EffectTally{}},
	} {
		s := testShadow(t, freshCeiling(t, 2000), nil)
		s.effects = tc.effects
		if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, tc.adm); p != admission.PredictSetFull {
			t.Fatalf("%s: general pick = %s, want set_full", tc.name, p)
		}
		if p := admitNow(t, s, "203.0.113.2", directGen, shadowT0, tc.adm); p != admission.PredictCapacityAdmit {
			t.Fatalf("%s: eligible pick = %s", tc.name, p)
		}
	}
}

// A shadow block that covers a repeat's lifetime answers it, within the
// readback slack the engine's own covering check allows; a shorter one
// holds the address. A repeat never renews or extends the entry.
func TestShadowCoversRepeats(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 2000), nil)
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictCapacityAdmit {
		t.Fatalf("first = %s", p)
	}
	entry := s.entries["203.0.113.1"]
	for _, tc := range []struct {
		expires time.Time
		want    admission.Prediction
	}{
		{shadowExpiry, admission.PredictExistingShadow},
		{shadowExpiry.Add(-time.Minute), admission.PredictExistingShadow},
		{shadowExpiry.Add(time.Nanosecond), admission.PredictExistingShadow},
		{shadowExpiry.Add(time.Second), admission.PredictExistingShadow},
		{shadowExpiry.Add(time.Second + time.Nanosecond), admission.PredictPendingRecovery},
	} {
		if got := s.covering(firewall.BlockMember{IP: "203.0.113.1", ExpiresAt: tc.expires}); got != tc.want {
			t.Errorf("expiry %v = %s, want %s", tc.expires.Sub(shadowExpiry), got, tc.want)
		}
		// The engine judges a real block of the same expiry the same way.
		if real := firewall.CoversExpiry(entry.expires, tc.expires); real != (tc.want == admission.PredictExistingShadow) {
			t.Errorf("expiry %v: the engine covers %v, the forecast predicts %s", tc.expires.Sub(shadowExpiry), real, tc.want)
		}
	}
	if got := s.covering(firewall.BlockMember{IP: "203.0.113.2", ExpiresAt: shadowExpiry}); got != 0 {
		t.Fatalf("an unmodelled address = %s", got)
	}
	if s.entries["203.0.113.1"] != entry {
		t.Fatal("a repeat changed the entry")
	}
}

// A lease ends at its expiry exactly, on the engine's lease clock; a
// charge leaves the window only after a full hour of admission and of
// running time. A wall-clock jump alone earns nothing and releases
// nothing, release refunds no credit, and a reduced limit keeps old
// charges until they age out.
func TestShadowClocks(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 10), nil)
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictCapacityAdmit {
		t.Fatalf("admit = %s", p)
	}
	s.expire(shadowExpiry.Add(-time.Nanosecond))
	if len(s.entries) != 1 {
		t.Fatal("expired before its lease")
	}
	s.expire(shadowExpiry)
	if len(s.entries) != 0 {
		t.Fatal("kept at its expiry")
	}
	credit := s.ceiling.General.Credit
	if err := tickBy(s, shadowT0.Add(3*time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	if len(s.charges) != 1 || s.ceiling.General.Credit != credit {
		t.Fatal("a wall jump released a charge or earned credit")
	}
	if err := tickBy(s, shadowT0.Add(3*time.Hour), time.Hour-time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	if len(s.charges) != 1 || s.ceiling.General.Used != 1 {
		t.Fatal("released before a full hour of running time")
	}
	if err := s.setLimit(5); err != nil {
		t.Fatal(err)
	}
	if len(s.charges) != 1 || s.ceiling.General.Used != 1 {
		t.Fatal("a reduced limit dropped a retained charge")
	}
	want, err := s.ceiling.Advance(time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	if err = tickBy(s, shadowT0.Add(3*time.Hour), time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	if len(s.charges) != 0 || s.ceiling.General.Used != 0 || s.ceiling.General.Credit != want.General.Credit {
		t.Fatalf("release: %d charges, %+v; want credit %d, no refund", len(s.charges), s.ceiling.General, want.General.Credit)
	}
}

// The forecast models at most 20000 active blocks. With a set larger than
// that the next unique address is forecast-limited, not set-full, and
// consumes nothing; an expiry frees a slot. An unlimited set is the finite
// automatic capacity, so it fills first.
func TestShadowForecastBound(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 2000), nil)
	for i := range forecastEntries {
		s.entries[fmt.Sprintf("2001:db8::%x", i+1)] = shadowEntry{kind: admission.KindBlockIP, expires: shadowExpiry}
	}
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictSetFull {
		t.Fatalf("unlimited set at the bound = %s, want set_full", p)
	}
	for _, limit := range []int{2 * firewall.MaxShadowBlocks} {
		s := testShadow(t, freshCeiling(t, 2000), nil)
		for i := range forecastEntries {
			s.entries[fmt.Sprintf("2001:db8::%x", i+1)] = shadowEntry{kind: admission.KindBlockIP, expires: shadowExpiry.Add(time.Duration(i))}
		}
		adm := firewall.BlockAdmission{Limit: limit}
		used := s.ceiling
		if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, adm); p != admission.PredictForecastLimited {
			t.Fatalf("limit %d: next unique = %s", limit, p)
		}
		if s.ceiling != used || len(s.entries) != forecastEntries || !s.limited() {
			t.Fatal("a limited forecast consumed something")
		}
		s.expire(shadowExpiry)
		if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, adm); p != admission.PredictCapacityAdmit {
			t.Fatalf("limit %d: after an expiry = %s", limit, p)
		}
	}
}

// A decision changes nothing until it is committed: an ending that failed
// to commit leaves no charge or entry, and a later decision sees only
// committed ones.
func TestShadowDecisionsAreSpeculative(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 5), nil)
	p, change, err := s.admit("203.0.113.1", admission.KindBlockIP, shadowExpiry, generalOnly, shadowT0, room, shadowRank{})
	if err != nil || p != admission.PredictCapacityAdmit || change == nil {
		t.Fatalf("decision = %s %+v %v", p, change, err)
	}
	again, _, err := s.admit("203.0.113.2", admission.KindBlockIP, shadowExpiry, generalOnly, shadowT0, room, shadowRank{})
	if err != nil || again != admission.PredictCapacityAdmit || len(s.entries) != 0 || len(s.charges) != 0 || s.picks[admission.PredictCapacityAdmit] != 0 {
		t.Fatalf("an uncommitted decision changed the shadow: %s %v", again, err)
	}
	s.commit(p, change, shadowT0)
	if after, _, _ := s.admit("203.0.113.2", admission.KindBlockIP, shadowExpiry, generalOnly, shadowT0, room, shadowRank{}); after != admission.PredictCeiling {
		t.Fatalf("after the commit = %s", after)
	}
	s.commit(admission.PredictSetFull, nil, shadowT0)
	if s.picks[admission.PredictCapacityAdmit] != 1 || s.picks[admission.PredictSetFull] != 1 || len(s.entries) != 1 {
		t.Fatalf("counters %v, %d entries", s.picks, len(s.entries))
	}
}

// Session counters saturate; the recent totals keep sixty minutes of the
// process's monotonic time and forget older minutes.
func TestShadowCountsPredictions(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 5), nil)
	mono := time.Unix(0, 0)
	s.commit(admission.PredictCeiling, nil, mono)
	s.commit(admission.PredictCeiling, nil, mono.Add(59*time.Minute))
	if got := s.recent.total(mono.Add(59 * time.Minute)); got[admission.PredictCeiling] != 2 {
		t.Fatalf("last hour = %v", got)
	}
	if got := s.recent.total(mono.Add(60 * time.Minute)); got[admission.PredictCeiling] != 1 {
		t.Fatalf("an hour later = %v", got)
	}
	if got := s.recent.total(mono.Add(200 * time.Minute)); got[admission.PredictCeiling] != 0 {
		t.Fatalf("much later = %v", got)
	}
	s.picks[admission.PredictSetFull] = ^uint64(0)
	s.commit(admission.PredictSetFull, nil, mono)
	if s.picks[admission.PredictSetFull] != ^uint64(0) || s.picks[admission.PredictCeiling] != 2 {
		t.Fatalf("counters = %v", s.picks)
	}
}

// A session ID is 128 random bits in hex; a failed read names none.
func TestShadowSessionID(t *testing.T) {
	id, err := newSessionID(bytes.NewReader(bytes.Repeat([]byte{0xab}, 16)))
	if err != nil || id != strings.Repeat("ab", 16) {
		t.Fatalf("id = %q, %v", id, err)
	}
	if id, err = newSessionID(bytes.NewReader([]byte{1, 2})); err == nil || id != "" {
		t.Fatalf("short read = %q, %v", id, err)
	}
	if _, err = newShadow("short", shadowT0, resetStartup, freshCeiling(t, 5), nil); err == nil {
		t.Fatal("a malformed session ID was accepted")
	}
}

// When several limits are exhausted the full set wins, then the modelling
// bound, then the ceiling.
func TestShadowLimitPrecedence(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 5), nil)
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictCapacityAdmit {
		t.Fatalf("spending the credit = %s", p)
	}
	for i := len(s.entries); i < forecastEntries; i++ {
		s.entries[fmt.Sprintf("2001:db8::%x", i+1)] = shadowEntry{kind: admission.KindBlockIP, expires: shadowExpiry}
	}
	if p := admitNow(t, s, "203.0.113.2", generalOnly, shadowT0, firewall.BlockAdmission{Limit: forecastEntries}); p != admission.PredictSetFull {
		t.Fatalf("full, limited and spent = %s, want set_full", p)
	}
	if p := admitNow(t, s, "203.0.113.2", generalOnly, shadowT0, firewall.BlockAdmission{Limit: 2 * forecastEntries}); p != admission.PredictForecastLimited {
		t.Fatalf("limited and spent = %s, want forecast_limited", p)
	}
}

// A simulated charge ages out by its own admission and running time, as a
// real one does.
func TestShadowSimulatedChargesAge(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 10), nil)
	at := shadowT0.Add(30 * time.Minute)
	if err := tickBy(s, at, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	if p := admitNow(t, s, "203.0.113.1", generalOnly, at, room); p != admission.PredictCapacityAdmit {
		t.Fatalf("admit = %s", p)
	}
	if err := tickBy(s, at.Add(59*time.Minute), 59*time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(s.charges) != 1 {
		t.Fatal("a simulated charge left the window early")
	}
	if err := tickBy(s, at.Add(time.Hour), time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(s.charges) != 0 || s.ceiling.General.Used != 0 {
		t.Fatalf("a simulated charge outlived its window: %+v", s.charges)
	}
}

// A minute's bucket is reused for the same minute an hour later only after
// it is emptied.
func TestShadowReusesMinuteBuckets(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 5), nil)
	mono := time.Unix(0, 0)
	s.commit(admission.PredictCeiling, nil, mono)
	s.commit(admission.PredictCeiling, nil, mono.Add(time.Hour))
	if got := s.recent.total(mono.Add(time.Hour)); got[admission.PredictCeiling] != 1 {
		t.Fatalf("last hour = %v", got)
	}
}

// Neither wall time nor running time alone ends a simulated charge: both
// must pass a full window from the charge's own reading.
func TestShadowSimulatedChargesNeedBothClocks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wall    time.Duration
		elapsed time.Duration
	}{
		{"wall only", 3 * time.Hour, 59 * time.Minute},
		{"running time only", 59 * time.Minute, 3 * time.Hour},
	} {
		s := testShadow(t, freshCeiling(t, 10), nil)
		at := shadowT0.Add(30 * time.Minute)
		if err := tickBy(s, at, 30*time.Minute); err != nil {
			t.Fatal(err)
		}
		if p := admitNow(t, s, "203.0.113.1", generalOnly, at, room); p != admission.PredictCapacityAdmit {
			t.Fatalf("admit = %s", p)
		}
		if err := tickBy(s, at.Add(tc.wall), tc.elapsed); err != nil {
			t.Fatal(err)
		}
		if len(s.charges) != 1 {
			t.Fatalf("%s released a simulated charge", tc.name)
		}
	}
}

// A legacy hour can end after the session starts. Its future-dated charge
// must not hold an earlier simulated charge past its own window.
func TestShadowOrdersChargesBeforeFutureLegacySpend(t *testing.T) {
	ceiling, charges, err := (admission.CeilingState{Fill: true}).Import(100, admission.LegacySpend{
		Units: 1, At: shadowT0.Add(20 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := testShadow(t, ceiling, charges)
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictCapacityAdmit {
		t.Fatalf("first prediction = %s", p)
	}
	if err = tickBy(s, shadowT0.Add(time.Hour), time.Hour); err != nil {
		t.Fatal(err)
	}
	if s.ceiling.General.Used != 1 || !reflect.DeepEqual(s.charges, charges) {
		t.Fatalf("after the simulated window: used %d, charges %+v; want only the imported charge", s.ceiling.General.Used, s.charges)
	}
	if err = tickBy(s, shadowT0.Add(80*time.Minute), 20*time.Minute); err != nil {
		t.Fatal(err)
	}
	if s.ceiling.General.Used != 0 || len(s.charges) != 0 {
		t.Fatalf("after both windows: used %d, charges %+v", s.ceiling.General.Used, s.charges)
	}
}

// Kinds outside the block model never claim admission or take capacity,
// even when a modelled limit would otherwise refuse the pick.
func TestShadowDoesNotModelOtherKinds(t *testing.T) {
	for _, kind := range []admission.Kind{admission.KindPromote, admission.KindBlockService, admission.KindChallenge} {
		t.Run(kind.String(), func(t *testing.T) {
			for _, adm := range []firewall.BlockAdmission{room, {Temporary: 1, Limit: 1}} {
				s := testShadow(t, freshCeiling(t, 10), nil)
				before := s.ceiling
				p, change, err := s.admit("203.0.113.1", kind, shadowExpiry, generalOnly, shadowT0, adm, shadowRank{})
				if err != nil || p != admission.PredictNotModelled || change != nil {
					t.Fatalf("prediction = %s, change %+v, error %v", p, change, err)
				}
				s.commit(p, change, shadowT0)
				if s.ceiling != before || len(s.entries) != 0 || len(s.charges) != 0 || s.picks[admission.PredictNotModelled] != 1 {
					t.Fatal("an unmodelled kind changed forecast capacity or counted the wrong outcome")
				}
			}
		})
	}
}

func TestShadowCapacityAndCeilingUseTheSameLane(t *testing.T) {
	for _, reserved := range []admission.Lane{admission.LaneDirect, admission.LaneCorroborated} {
		for _, first := range []bool{false, true} {
			for _, full := range []bool{false, true} {
				s := testShadow(t, freshCeiling(t, 5), nil)
				var err error
				s.ceiling, err = s.ceiling.Charge(reserved, 1)
				if err != nil {
					t.Fatal(err)
				}
				lanes := []admission.Lane{admission.LaneGeneral, reserved}
				if first {
					lanes[0], lanes[1] = lanes[1], lanes[0]
				}
				adm := firewall.BlockAdmission{Limit: 5, Imported: 4}
				if full {
					s.entries["203.0.113.90"] = shadowEntry{kind: admission.KindBlockIP, expires: shadowExpiry, partition: admission.PartitionReserved}
				}
				before := s.ceiling
				pred, change, err := s.admit("203.0.113.91", admission.KindBlockIP, shadowExpiry, lanes, shadowT0, adm, shadowRank{})
				want := admission.PredictCeiling
				if full {
					want = admission.PredictSetFull
				}
				if err != nil || pred != want || change != nil || s.ceiling != before {
					t.Fatalf("reserved=%s first=%t full=%t: %s %+v %v", reserved, first, full, pred, change, err)
				}
			}
		}
	}
}

func TestShadowOverlapUsesRealOwnership(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		adm                     firewall.BlockAdmission
		general, reserved, only int
	}{
		{"unclaimed", firewall.BlockAdmission{Temporary: 1, Unclaimed: 1}, 0, 0, 0},
		{"import", firewall.BlockAdmission{Temporary: 1, Imported: 1}, 1, 0, 0},
		{"admission", firewall.BlockAdmission{Temporary: 1, Admission: 1}, 1, 0, 0}, // its record holds a general slot
		{"permanent", firewall.BlockAdmission{}, 0, 0, 0},
		{"unrelated held key", firewall.BlockAdmission{Temporary: 1, Unclaimed: 1}, 0, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testShadow(t, freshCeiling(t, 2000), nil)
			s.entries["2001:db8::90"] = shadowEntry{kind: admission.KindBlockIP, expires: shadowExpiry, partition: admission.PartitionReserved}
			s.effects = admission.EffectTally{General: tc.adm.Admission}
			tc.adm.Limit = 10
			key := "2001:db8::90"
			if tc.name == "unrelated held key" {
				key = "2001:db8::91"
			}
			tc.adm.ShadowHeld = map[string]bool{key: true}
			s.adm = &tc.adm
			got := s.occupancyStatus()
			slots := s.occupancy(tc.adm).Slots()
			if got.ShadowOnly != tc.only || got.Predicted != got.Actual+tc.only || got.General.Used != tc.general || got.Reserved.Used != tc.reserved || got.General.Free != slots.FreeGeneral || got.Reserved.Free != slots.FreeReserved {
				t.Fatalf("overlap: %+v", got)
			}
		})
	}
}

// A forecast block answers a request as a real one would: by the end the
// request needs, not by a later expiry it could be given.
func TestShadowCoversTheNeededEnd(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 2000), nil)
	if p := admitNow(t, s, "203.0.113.1", generalOnly, shadowT0, room); p != admission.PredictCapacityAdmit {
		t.Fatalf("first = %s", p)
	}
	for needed, want := range map[time.Time]admission.Prediction{
		shadowExpiry:                       admission.PredictExistingShadow,
		shadowExpiry.Add(5 * time.Second):  admission.PredictExistingShadow,
		shadowExpiry.Add(10 * time.Minute): admission.PredictPendingRecovery,
	} {
		m := firewall.BlockMember{IP: "203.0.113.1", ExpiresAt: shadowExpiry.Add(time.Hour), Needed: needed}
		if got := s.covering(m); got != want {
			t.Errorf("needed %v after the block = %s, want %s", needed.Sub(shadowExpiry), got, want)
		}
	}
}
