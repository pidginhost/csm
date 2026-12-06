package admission

import (
	"bytes"
	"math"
	"reflect"
	"testing"
	"time"
)

func TestLongRecordRule(t *testing.T) {
	p := LongPolicy{Enabled: true, Count: 3, Interval: 24 * time.Hour}
	var r LongRecord
	for i := range 2 {
		r = r.Strike(t0.Add(time.Duration(i)*time.Hour), p, time.Time{})
	}
	if r.Due(t0.Add(2*time.Hour), p) {
		t.Fatal("due after two strikes of three")
	}
	r = r.Strike(t0.Add(2*time.Hour), p, time.Time{})
	if !r.Due(t0.Add(3*time.Hour), p) || r.Due(t0.Add(25*time.Hour), p) {
		t.Fatalf("record %+v: want due inside the window only", r)
	}
	if off := (LongPolicy{Count: 3, Interval: 24 * time.Hour}); r.Due(t0.Add(3*time.Hour), off) {
		t.Fatal("due with the rule off")
	}
	end := t0.Add(LongLifetime)
	r = r.Strike(t0.Add(3*time.Hour), p, end)
	if !r.Due(end.Add(LongRenewal-time.Hour), p) || r.Due(end.Add(LongRenewal), p) {
		t.Fatalf("record %+v: want renewal for the 30 days after the long block", r)
	}
	if r.Due(end.Add(-time.Nanosecond), p) || !r.Due(end, p) {
		t.Fatal("renewal should start when the previous long block ends")
	}
	if r.Expired(end.Add(LongRenewal-time.Nanosecond), p) {
		t.Fatal("record expired before the end of its renewal")
	}
	if !r.Expired(end.Add(LongRenewal), p) {
		t.Fatal("record outlived its renewal")
	}
	data, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := UnmarshalLongRecord(data); err != nil || back != r {
		t.Fatalf("round trip = %+v, %v", back, err)
	}
	for name, bad := range map[string]longRecordRecord{
		"negative strikes":         {V: longRecordVersion, Strikes: -1},
		"long end without strikes": {V: longRecordVersion, LongEnd: t0.UnixNano()},
		"strikes without a window": {V: longRecordVersion, Strikes: 1},
		"window without strikes":   {V: longRecordVersion, WindowStart: t0.UnixNano()},
		"unknown version":          {V: longRecordVersion + 1, WindowStart: t0.UnixNano(), Strikes: 1},
	} {
		data, err := sealRecord(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := UnmarshalLongRecord(data); err != ErrCorruptRecord {
			t.Errorf("%s decoded: %v", name, err)
		}
	}
	if _, err := (LongRecord{Strikes: -1}).MarshalBinary(); err == nil {
		t.Fatal("a negative strike count encoded")
	}
}

func TestLongRecordStrikeAtMaximumCount(t *testing.T) {
	p := LongPolicy{Enabled: true, Count: math.MaxInt, Interval: time.Hour}
	r := LongRecord{WindowStart: t0, Strikes: math.MaxInt}
	end := t0.Add(LongLifetime)
	got := r.Strike(t0, p, end)
	if got != (LongRecord{WindowStart: t0, Strikes: math.MaxInt, LongEnd: end}) {
		t.Fatalf("strike at maximum count = %+v", got)
	}
}

// A window that passed starts over; a strike after the window and its
// renewal leaves the record expired only once both have passed.
func TestLongRecordWindowRestartsAndExpires(t *testing.T) {
	p := LongPolicy{Enabled: true, Count: 2, Interval: time.Hour}
	r := LongRecord{}.Strike(t0, p, time.Time{})
	r = r.Strike(t0.Add(time.Hour), p, time.Time{})
	if r.WindowStart != t0.Add(time.Hour) || r.Strikes != 1 {
		t.Fatalf("record %+v: want a new window at the boundary", r)
	}
	if r.Expired(t0.Add(2*time.Hour-time.Nanosecond), p) || !r.Expired(t0.Add(2*time.Hour), p) {
		t.Fatalf("record %+v: want expiry at the window's end without a long block", r)
	}
	if (LongRecord{WindowStart: t0, Strikes: 5}).Due(t0, LongPolicy{Enabled: true, Interval: time.Hour}) {
		t.Fatal("due with no strike count")
	}
}

func TestLongBlockCapIsAQuarterOfAutomaticCapacity(t *testing.T) {
	if LongBlockCap(500) != 125 || LongBlockCap(0) != TemporaryCapacity/4 {
		t.Fatalf("caps = %d, %d", LongBlockCap(500), LongBlockCap(0))
	}
}

func TestEffectTallyCountsLongRecords(t *testing.T) {
	tally, err := EffectTally{}.AddRecord(EffectRecord{Partition: PartitionGeneral, Long: true}, 1)
	if err != nil || tally != (EffectTally{General: 1, Long: 1}) {
		t.Fatalf("tally = %+v, %v", tally, err)
	}
	data, err := tally.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := UnmarshalEffectTally(data); err != nil || back != tally {
		t.Fatalf("long tally round trip = %+v, %v", back, err)
	}
	plain, _ := EffectTally{General: 1}.MarshalBinary()
	if back, err := UnmarshalEffectTally(plain); err != nil || back.Long != 0 {
		t.Fatalf("a tally without long blocks decoded as %+v, %v", back, err)
	}
	if bytes.Contains(plain, []byte(`"long"`)) {
		t.Fatal("a tally without long blocks gained a long field")
	}
	if back, err := tally.AddRecord(EffectRecord{Partition: PartitionGeneral, Long: true}, -1); err != nil || back != (EffectTally{}) {
		t.Fatalf("removing the long record = %+v, %v", back, err)
	}
	if back, err := tally.AddRecord(EffectRecord{Partition: PartitionReserved, Long: true}, -1); err == nil || back != tally {
		t.Fatalf("underflow = %+v, %v", back, err)
	}
	for _, bad := range []EffectTally{{General: 1, Long: -1}, {General: 1, Reserved: 1, Long: 3}} {
		if _, err := bad.MarshalBinary(); err == nil {
			t.Errorf("tally %+v encoded", bad)
		}
		data, err := sealRecord(effectTallyRecord{V: effectTallyVersion, General: bad.General, Reserved: bad.Reserved, Long: bad.Long})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := UnmarshalEffectTally(data); err != ErrCorruptRecord {
			t.Errorf("tally %+v decoded: %v", bad, err)
		}
	}
}

func TestEffectTallyRejectsInconsistentLongCounts(t *testing.T) {
	record := EffectRecord{Partition: PartitionGeneral}
	occupancy := SetOccupancy{Limit: 10, General: 1}
	for _, tally := range []EffectTally{{Long: -1}, {Reserved: 1, Long: 2}} {
		if got, err := tally.Add(PartitionGeneral, 1); err != ErrCorruptRecord || got != tally {
			t.Errorf("%+v.Add = %+v, %v", tally, got, err)
		}
		if got, err := tally.AddRecord(record, 1); err != ErrCorruptRecord || got != tally {
			t.Errorf("%+v.AddRecord = %+v, %v", tally, got, err)
		}
		if got, err := tally.Occupy(occupancy); err != ErrCorruptRecord || got != occupancy {
			t.Errorf("%+v.Occupy = %+v, %v", tally, got, err)
		}
	}
	tally := EffectTally{General: 1, Long: 1}
	if got, err := tally.Add(PartitionGeneral, -1); err != ErrCorruptRecord || got != tally {
		t.Errorf("removing a plain block from %+v = %+v, %v", tally, got, err)
	}
	record.Long = true
	tally = EffectTally{Reserved: math.MaxInt, Long: math.MaxInt}
	if got, err := tally.AddRecord(record, 1); err != ErrCorruptRecord || got != tally {
		t.Errorf("long count overflow = %+v, %v", got, err)
	}
}

func TestEffectRecordCarriesLong(t *testing.T) {
	plain := testEffect(t, 1)
	data, err := plain.MarshalBinary()
	if err != nil || bytes.Contains(data, []byte(`"long"`)) {
		t.Fatalf("a record without a long block encoded %s, %v", data, err)
	}
	long := plain
	long.Long = true
	key, err := long.Key()
	if err != nil {
		t.Fatal(err)
	}
	if data, err = long.MarshalBinary(); err != nil {
		t.Fatal(err)
	}
	if back, err := UnmarshalEffectRecord(key, data); err != nil || !reflect.DeepEqual(back, long) {
		t.Fatalf("round trip = %+v, %v", back, err)
	}
}

// Only a block that was reserved can be long; a candidate without the flag
// keeps its existing encoding.
func TestCandidateLong(t *testing.T) {
	plain := queuedCandidate(t)
	data, err := plain.MarshalBinary()
	if err != nil || bytes.Contains(data, []byte(`"long"`)) {
		t.Fatalf("a candidate without a long block encoded %s, %v", data, err)
	}
	long := plain
	long.State, long.Attempts, long.ExpiresAt, long.Transitions, long.Long = StateReserved, 1, t0.Add(LongLifetime), 2, true
	if data, err = long.MarshalBinary(); err != nil {
		t.Fatal(err)
	}
	if back, decodeErr := UnmarshalCandidate(data); decodeErr != nil || !reflect.DeepEqual(back, long) {
		t.Fatalf("round trip = %+v, %v", back, decodeErr)
	}
	queued := plain
	queued.Long = true
	rec, err := plain.record()
	if err != nil {
		t.Fatal(err)
	}
	rec.Long = true
	assertCandidateRefused(t, queued, rec)
	challenge := long
	challenge.Key.Kind, challenge.Scope.Effect = KindChallenge, EffectChallenge
	challenge.Long = false
	if rec, err = challenge.record(); err != nil {
		t.Fatal(err)
	}
	challenge.Long, rec.Long = true, true
	assertCandidateRefused(t, challenge, rec)
}
