package admission

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestSourceRange(t *testing.T) {
	for addr, want := range map[string]string{
		"203.0.113.77":           "203.0.113.0/24",
		"::ffff:198.51.100.9":    "198.51.100.0/24",
		"2001:db8:1:2:3:4:5:6":   "2001:db8:1:2::/64",
		"2001:db8::1":            "2001:db8::/64",
		"2001:db8:ffff:ffff::99": "2001:db8:ffff:ffff::/64",
	} {
		if got := SourceRange(netip.MustParseAddr(addr)); got != netip.MustParsePrefix(want) {
			t.Errorf("SourceRange(%s) = %s, want %s", addr, got, want)
		}
	}
}

func member(addr string, at time.Time) NetblockMember {
	return NetblockMember{Addr: netip.MustParseAddr(addr), Verified: at}
}

// addAll adds each address at at, as the ledger reads now.
func addAll(t *testing.T, r NetblockRecord, at, now time.Time, p NetblockPolicy, addrs ...string) NetblockRecord {
	t.Helper()
	for _, addr := range addrs {
		var added bool
		if r, added = r.Add(netip.MustParseAddr(addr), at, now, p); !added {
			t.Fatalf("adding %s at %v refused", addr, at)
		}
	}
	return r
}

// A write drops members older than the history admission keeps; a read
// counts only those inside the window, so a shorter window after a reload
// counts fewer and a longer one counts them again.
func TestNetblockIndexPrunesToWindow(t *testing.T) {
	p := NetblockPolicy{Enabled: true, Threshold: 3, Window: 24 * time.Hour}
	r := addAll(t, NetblockRecord{}, t0, t0, p, "203.0.113.1")
	r = addAll(t, r, t0.Add(20*time.Hour), t0.Add(20*time.Hour), p, "203.0.113.2")
	if n := r.Count(t0.Add(24*time.Hour-time.Nanosecond), p); n != 2 {
		t.Fatalf("count inside the window = %d, want 2", n)
	}
	if n := r.Count(t0.Add(24*time.Hour), p); n != 1 {
		t.Fatalf("count once the first left the window = %d, want 1", n)
	}
	week := p
	week.Window = HistoryRetention
	if n := r.Count(t0.Add(24*time.Hour), week); n != 2 {
		t.Fatalf("count under a longer window = %d, want 2", n)
	}
	late := t0.Add(HistoryRetention)
	r = addAll(t, r, late, late, p, "203.0.113.3")
	want := []NetblockMember{member("203.0.113.3", late), member("203.0.113.2", t0.Add(20*time.Hour))}
	if !sameMembers(r.Members, want) {
		t.Fatalf("members after a write past the history = %+v, want %+v", r.Members, want)
	}
	if _, added := r.Add(netip.MustParseAddr("203.0.113.4"), t0, late, p); added {
		t.Fatal("a block older than the history was added")
	}
	if r.Expired(late.Add(20*time.Hour)) || !r.Expired(late.Add(HistoryRetention)) {
		t.Fatalf("record %+v: want it expired once its newest member left the history", r)
	}
}

// Members are distinct addresses at their latest verification, newest
// first, capped at the threshold or 16, whichever is more.
func TestNetblockIndexBounded(t *testing.T) {
	for _, threshold := range []int{3, 20} {
		t.Run(fmt.Sprint(threshold), func(t *testing.T) {
			p := NetblockPolicy{Enabled: true, Threshold: threshold, Window: HistoryRetention}
			limit := max(threshold, 16)
			var r NetblockRecord
			for i := range limit + 5 {
				at := t0.Add(time.Duration(i) * time.Minute)
				r = addAll(t, r, at, at, p, fmt.Sprintf("203.0.113.%d", i+1))
			}
			if len(r.Members) != limit {
				t.Fatalf("%d members, want %d", len(r.Members), limit)
			}
			newest := t0.Add(time.Duration(limit+4) * time.Minute)
			if first, last := r.Members[0], r.Members[limit-1]; first != member(fmt.Sprintf("203.0.113.%d", limit+5), newest) ||
				last != member("203.0.113.6", t0.Add(5*time.Minute)) {
				t.Fatalf("kept %+v .. %+v, want the newest %d", first, last, limit)
			}
			again := newest.Add(time.Minute)
			r = addAll(t, r, again, again, p, "203.0.113.6")
			if len(r.Members) != limit || r.Members[0] != member("203.0.113.6", again) || r.Members[limit-1].Addr == r.Members[0].Addr {
				t.Fatalf("a repeated address: %d members, first %+v, last %+v", len(r.Members), r.Members[0], r.Members[limit-1])
			}
			r = addAll(t, r, t0.Add(time.Minute), again, p, "203.0.113.6")
			if r.Members[0] != member("203.0.113.6", again) {
				t.Fatalf("an older verification replaced a newer one: %+v", r.Members[0])
			}
		})
	}
}

// A range verified on the source range answers every member before it:
// they never count again, and no block verified at or before it joins.
func TestNetblockRecordCountsAfterTheLatestRange(t *testing.T) {
	p := NetblockPolicy{Enabled: true, Threshold: 3, Window: HistoryRetention}
	r := addAll(t, NetblockRecord{}, t0, t0, p, "203.0.113.1", "203.0.113.2")
	r = r.Answer(t0.Add(time.Hour))
	if n := r.Count(t0.Add(time.Hour), p); n != 0 || len(r.Members) != 0 {
		t.Fatalf("after the range: count %d, members %+v; want none", n, r.Members)
	}
	if _, added := r.Add(netip.MustParseAddr("203.0.113.3"), t0.Add(time.Hour), t0.Add(2*time.Hour), p); added {
		t.Fatal("a block verified with the range was added")
	}
	r = addAll(t, r, t0.Add(2*time.Hour), t0.Add(2*time.Hour), p, "203.0.113.1")
	if n := r.Count(t0.Add(2*time.Hour), p); n != 1 {
		t.Fatalf("count after the range = %d, want 1", n)
	}
	if earlier := r.Answer(t0); !earlier.Answered.Equal(t0.Add(time.Hour)) || len(earlier.Members) != 1 {
		t.Fatalf("an earlier range moved the mark: %+v", earlier)
	}
	if r.Expired(t0.Add(time.Hour).Add(HistoryRetention)) {
		t.Fatal("record expired with a member inside the history")
	}
	if !(NetblockRecord{Answered: t0}).Expired(t0.Add(HistoryRetention)) || (NetblockRecord{Answered: t0}).Expired(t0.Add(HistoryRetention-time.Nanosecond)) {
		t.Fatal("a mark-only record should expire with the history")
	}
}

func TestNetblockRecordCodec(t *testing.T) {
	r := NetblockRecord{Answered: t0, Members: []NetblockMember{
		member("2001:db8::1", t0.Add(time.Hour)), member("2001:db8::2", t0.Add(time.Hour)), member("2001:db8::3", t0.Add(time.Minute)),
	}}
	data, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	back, err := UnmarshalNetblockRecord(data)
	if err != nil || !back.Answered.Equal(r.Answered) || !sameMembers(back.Members, r.Members) {
		t.Fatalf("round trip = %+v, %v", back, err)
	}
	at := t0.UnixNano()
	for name, bad := range map[string]netblockRecordRecord{
		"unknown version":       {V: netblockRecordVersion + 1},
		"wrong prefix size":     {V: netblockRecordVersion, Prefix: "203.0.113.0/25", Answered: at},
		"wrong prefix":          {V: netblockRecordVersion, Members: []netblockMemberRecord{{Addr: "192.0.2.1", Verified: at}}},
		"unparsed address":      {V: netblockRecordVersion, Members: []netblockMemberRecord{{Addr: "not-an-address", Verified: at}}},
		"uncanonical address":   {V: netblockRecordVersion, Prefix: "2001:db8::/64", Members: []netblockMemberRecord{{Addr: "2001:DB8::1", Verified: at}}},
		"mapped address":        {V: netblockRecordVersion, Members: []netblockMemberRecord{{Addr: "::ffff:203.0.113.1", Verified: at}}},
		"no verification":       {V: netblockRecordVersion, Members: []netblockMemberRecord{{Addr: "203.0.113.1"}}},
		"repeated address":      {V: netblockRecordVersion, Members: []netblockMemberRecord{{Addr: "203.0.113.1", Verified: at + 1}, {Addr: "203.0.113.1", Verified: at}}},
		"oldest first":          {V: netblockRecordVersion, Members: []netblockMemberRecord{{Addr: "203.0.113.1", Verified: at}, {Addr: "203.0.113.2", Verified: at + 1}}},
		"tie out of order":      {V: netblockRecordVersion, Members: []netblockMemberRecord{{Addr: "203.0.113.2", Verified: at}, {Addr: "203.0.113.1", Verified: at}}},
		"member at the range":   {V: netblockRecordVersion, Answered: at, Members: []netblockMemberRecord{{Addr: "203.0.113.1", Verified: at}}},
		"negative range mark":   {V: netblockRecordVersion, Answered: -1},
		"negative verification": {V: netblockRecordVersion, Members: []netblockMemberRecord{{Addr: "203.0.113.1", Verified: -1}}},
	} {
		if bad.Prefix == "" {
			bad.Prefix = "203.0.113.0/24"
		}
		data, err := sealRecord(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := UnmarshalNetblockRecord(data); err != ErrCorruptRecord {
			t.Errorf("%s decoded: %v", name, err)
		}
	}
	if _, err := (NetblockRecord{Answered: t0, Members: []NetblockMember{member("203.0.113.1", t0)}}).MarshalBinary(); err == nil {
		t.Fatal("a member answered by the range encoded")
	}
}

func sameMembers(got, want []NetblockMember) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i].Addr != want[i].Addr || !got[i].Verified.Equal(want[i].Verified) {
			return false
		}
	}
	return true
}

func TestNetblockRecordRejectsMixedPrefixes(t *testing.T) {
	r := NetblockRecord{Members: []NetblockMember{
		member("2001:db8:1::1", t0), member("2001:db8:2::1", t0),
	}}
	if _, err := r.MarshalBinary(); err == nil {
		t.Fatal("encoded members from different source prefixes")
	}
}

// A threshold larger than the entire ledger history must not let one
// IPv6 prefix grow without a record bound.
func TestNetblockLargeThreshold(t *testing.T) {
	const limit = HistoryBytes / (maxAttemptChainBytes + MaxHistoryEntryBytes)
	p := NetblockPolicy{Enabled: true, Threshold: limit + 1, Window: HistoryRetention}
	r := NetblockRecord{Members: make([]NetblockMember, limit)}
	addr := netip.MustParseAddr("2001:db8:ffff:ffff:ffff:ffff:fff0:1111")
	for i := range r.Members {
		r.Members[i] = NetblockMember{Addr: addr, Verified: t0}
		addr = addr.Next()
	}
	at := t0.Add(time.Minute)
	next, added := r.Add(addr, at, at, p)
	if !added || len(next.Members) != limit || next.Members[0].Addr != addr || next.Members[limit-1] != r.Members[limit-2] {
		t.Fatalf("newest member added = %v, retained %d members, want %d", added, len(next.Members), limit)
	}
	r.Members = append(r.Members, NetblockMember{Addr: addr, Verified: t0})
	if _, err := r.MarshalBinary(); err == nil {
		t.Fatal("encoded more members than the history can hold")
	}
}
