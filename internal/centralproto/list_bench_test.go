package centralproto

import (
	"bytes"
	"net/netip"
	"runtime"
	"strconv"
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
	raw := bigSnapshot(t, 8<<20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	l, _, err := OpenList(raw, listTypes, testTrust(), testNow)
	runtime.ReadMemStats(&after)
	if err != nil || len(l.Entries) == 0 {
		t.Fatalf("OpenList: %v", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 4*uint64(len(raw)) {
		t.Fatalf("OpenList allocated %d bytes for a %d byte body (%.1fx), budget 4x", grew, len(raw), float64(grew)/float64(len(raw)))
	}
}
