package centralproto

import (
	"bytes"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// bigSnapshot returns a signed snapshot body of about size bytes whose
// entries carry distinct documentation addresses.
func bigSnapshot(tb testing.TB, size int) []byte {
	tb.Helper()
	var p bytes.Buffer
	p.WriteString(`{"format":2,"min_reader":1,"version":7,"issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-03T00:00:00Z","entries":[`)
	base := netip.MustParseAddr("2001:db8::").As16()
	// base64 grows the payload by a third.
	for n := 0; p.Len() < size*3/4; n++ {
		a := base
		a[12], a[13], a[14], a[15] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
		if n > 0 {
			p.WriteByte(',')
		}
		p.WriteString(`{"key":"` + netip.AddrFrom16(a).String() + `","score":` + strconv.Itoa(n%101) +
			`,"classes":["spam","bruteforce"],"last_seen":"2026-01-01T00:00:00Z"}`)
	}
	p.WriteString(`]}`)
	return listSigned(p.Bytes(), TypeSnapshot)
}

func BenchmarkOpenListSnapshot64MiB(b *testing.B) {
	raw := bigSnapshot(b, MaxListBytes-1<<20)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := OpenList(raw, listTypes, testTrust(), testNow); err != nil {
			b.Fatal(err)
		}
	}
}

// Reading a list costs a small multiple of its body, so a full list stays
// within a node's memory budget.
func TestOpenListAllocationBudget(t *testing.T) {
	l := openWithinAllocationBudget(t, bigSnapshot(t, 8<<20))
	if len(l.Entries) == 0 {
		t.Fatal("snapshot has no entries")
	}
}

func openWithinAllocationBudget(t *testing.T, raw []byte) *List {
	t.Helper()
	trust := testTrust()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	l, _, err := OpenList(raw, listTypes, trust, testNow)
	runtime.ReadMemStats(&after)
	if err != nil || l == nil {
		t.Fatalf("OpenList: %v", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 4*uint64(len(raw)) {
		t.Fatalf("OpenList allocated %d bytes for a %d byte body (%.1fx), budget 4x", grew, len(raw), float64(grew)/float64(len(raw)))
	}
	return l
}

func TestEntryCountHintStopsAtImpossibleEntry(t *testing.T) {
	const entry = `{"key":"x","requires":[""]}`
	for _, junk := range []string{"0", "null", "[]", "{}"} {
		raw := []byte("[" + entry + strings.Repeat(","+junk, 128) + "]")
		if got := entryCountHint(raw); got != 1 {
			t.Errorf("map hint for one entry followed by %s items = %d, want 1", junk, got)
		}
	}
}

func TestOpenListRepeatedClassAllocationBudget(t *testing.T) {
	const count = 1 << 16
	classes := slices.Repeat([]string{"spam", "bruteforce"}, count/2)
	raw := listSigned(snapshotPayload(7, entry("192.0.2.1", classes...)), TypeSnapshot)
	l := openWithinAllocationBudget(t, raw)
	if !slices.Equal(l.Entries["192.0.2.1"].Classes, classes) {
		t.Fatal("repeated classes changed")
	}
}

func TestOpenListEscapedPayloadAllocationBudget(t *testing.T) {
	p := snapshotPayload(7)
	p["extra"] = strings.Repeat("x", 1<<20)
	raw := listSigned(p, TypeSnapshot)
	// A JSON object payload starts with 'e' in base64url.
	escaped := bytes.Replace(raw, []byte(`"payload":"e`), []byte(`"payload":"\u0065`), 1)
	if len(escaped) == len(raw) {
		t.Fatal("fixture has no escaped payload")
	}
	if l := openWithinAllocationBudget(t, escaped); l.Version != 7 {
		t.Fatalf("escaped payload version = %d, want 7", l.Version)
	}
}
