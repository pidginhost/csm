package admission

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var testRange = netip.MustParsePrefix("2001:db8:1::/64")

func rangeItem(key string, tier Tier, eligible bool, age time.Duration) QueueItem {
	it := queueItem(key, "scope-a", tier, eligible, age)
	it.Range, it.Partition = testRange, PartitionGeneral
	if eligible {
		it.Partition = PartitionReserved
	}
	return it
}

// A range at its limit gives up work the reserved lane cannot serve before
// any it can, even of a lower tier; then its lowest tier, newest item. It
// never gives up a fixed position.
func TestRangeShareCapVictimOrder(t *testing.T) {
	v := NewQueueView(QueueCursors{})
	low := rangeItem("eligible-low", Tier{ClassC1, SeverityWarning}, true, time.Hour)
	high := rangeItem("ineligible-high", c2h, false, time.Hour)
	fixed := rangeItem("fixed", c1w, false, 0)
	fixed.Fixed = true
	for _, it := range []QueueItem{low, high, fixed} {
		if err := v.Add(it); err != nil {
			t.Fatal(err)
		}
	}
	x := rangeItem("arrival", c3c, true, -time.Minute)
	if got, ok := v.RangeVictim(x); !ok || got.Key != high.Key {
		t.Fatalf("victim = %+v %v, want the ineligible item", got, ok)
	}
	v.Remove(high.Key)
	if got, ok := v.RangeVictim(x); !ok || got.Key != low.Key {
		t.Fatalf("victim = %+v %v, want the eligible item", got, ok)
	}
	// Equal tier and eligibility: the newer arrival never displaces.
	if _, ok := v.RangeVictim(rangeItem("equal", low.Tier, true, -time.Minute)); ok {
		t.Fatal("an equal newer arrival displaced the range's own work")
	}
	v.Remove(low.Key)
	if got, ok := v.RangeVictim(x); ok {
		t.Fatalf("victim = %+v, want none: the fixed item stays", got)
	}
}

// When the arrival is still refused once its range's victim left, the
// victim takes its position back: only the cursors move.
func TestRangeShareCapRefusedAdmitRestoresVictim(t *testing.T) {
	v := NewQueueView(QueueCursors{})
	victim := rangeItem("victim", c1w, false, time.Hour)
	victim.Partition = PartitionReserved // a position the arrival cannot use
	if err := v.Add(victim); err != nil {
		t.Fatal(err)
	}
	for i := range PartitionGeneral.Capacity() {
		if err := v.Add(QueueItem{Key: fmt.Sprintf("g%04d", i), Scope: "scope-a", Partition: PartitionGeneral, Tier: c2h, Queued: t0}); err != nil {
			t.Fatal(err)
		}
	}
	x := rangeItem("arrival", c2h, false, -time.Minute)
	if _, ok := v.RangeVictim(x); !ok {
		t.Fatal("fixture: the victim does not go before the arrival")
	}
	if p, ok := v.AdmitWithin(x, 1); ok {
		t.Fatalf("admitted %+v into a full general partition", p)
	}
	if _, ok := v.Item(victim.Key); !ok || v.RangeCount(testRange) != 1 || v.Count(PartitionReserved) != 1 || v.Len() != PartitionGeneral.Capacity()+1 {
		t.Fatalf("victim lost its position: count %d, reserved %d, len %d", v.RangeCount(testRange), v.Count(PartitionReserved), v.Len())
	}
	if got, ok := v.RangeVictim(x); !ok || got.Key != victim.Key {
		t.Fatalf("victim = %+v %v after the refusal, want it back first", got, ok)
	}
}
