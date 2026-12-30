//go:build linux && nftkernel

package firewall

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/google/nftables"
)

func TestKernelCountryRefreshOverSocketLimit(t *testing.T) {
	e, dir := kernelCountryEngine(t, 3)
	// Exercise the path after EMSGSIZE independently of the host's buffers.
	refresh := func() {
		t.Helper()
		fills, files, err := e.readCountryLists()
		if err != nil {
			t.Fatal(err)
		}
		if err := e.refreshCountryDeltaLocked(fills, files); err != nil {
			t.Fatal(err)
		}
	}
	writeCountryRanges(t, dir, "AA", severalBatches)
	refresh()
	assertCountryRanges(t, e, severalBatches)

	writeRefreshList(t, e, "AA.cidr", "192.0.2.0/25\n")
	writeRefreshList(t, e, "AA.cidr6", "2001:db8::/64\n")
	before, err := e.rulesetGeneration()
	if err != nil {
		t.Fatal(err)
	}
	refresh()
	if after, err := e.rulesetGeneration(); err != nil || after != before+1 {
		t.Fatalf("replacement took %d transactions: %v", after-before, err)
	}

	writeRefreshList(t, e, "AA.cidr", "192.0.2.0/24\n")
	writeRefreshList(t, e, "AA.cidr6", "2001:db8::/65\n")
	refresh()
	for i, set := range []string{"country_blocked", "country_blocked6"} {
		s, err := e.conn.GetSetByName(e.table, set)
		if err != nil {
			t.Fatal(err)
		}
		elems, err := e.conn.GetSetElements(s)
		if err != nil {
			t.Fatal(err)
		}
		want := prefixRange(netip.MustParsePrefix([]string{"192.0.2.0/24", "2001:db8::/65"}[i]))
		if got := intervalRanges(elems); !slices.Equal(got, []addrRange{want}) {
			t.Errorf("%s holds %v, want %v", set, got, want)
		}
	}
}

func TestKernelCountryDeltaClearsAdjacentRanges(t *testing.T) {
	e, _ := kernelCountryEngine(t, 0)
	// A restored set can have separate intervals on either side of one key.
	var adjacent []addrRange
	for _, cidr := range []string{"192.0.2.0/25", "192.0.2.128/25"} {
		adjacent = append(adjacent, prefixRange(netip.MustParsePrefix(cidr)))
	}
	if err := e.sendCountryBatchLocked(adjacent, false); err != nil {
		t.Fatal(err)
	}
	before, err := e.rulesetGeneration()
	if err != nil {
		t.Fatal(err)
	}
	same := countryFill{set: e.setCountry, prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	if err = e.refreshCountryDeltaLocked([]countryFill{same}, nil); err != nil {
		t.Fatal(err)
	}
	if after, genErr := e.rulesetGeneration(); genErr != nil || after != before {
		t.Fatalf("unchanged adjacent ranges took %d transactions: %v", after-before, genErr)
	}
	writeRefreshList(t, e, "AA.cidr6", "2001:db8::/64\n")
	fills, files, err := e.readCountryLists()
	if err != nil {
		t.Fatal(err)
	}
	if err = e.refreshCountryDeltaLocked(fills, files); err != nil {
		t.Fatal(err)
	}
	got, err := e.conn.GetSetElements(e.setCountry)
	if err != nil || len(got) != 0 {
		t.Fatalf("IPv4 retained %d boundaries: %v", len(got), err)
	}
	got, err = e.conn.GetSetElements(e.setCountry6)
	want := prefixRange(netip.MustParsePrefix("2001:db8::/64"))
	if err != nil || !slices.Equal(intervalRanges(got), []addrRange{want}) {
		t.Fatalf("IPv6 holds %v: %v", intervalRanges(got), err)
	}
}

func TestKernelCountryDeltaOpenEnds(t *testing.T) {
	e, _ := kernelCountryEngine(t, 0)
	for _, bits := range []int{1, 0, 2} {
		var fills []countryFill
		var want []addrRange
		for i, set := range []*nftables.Set{e.setCountry, e.setCountry6} {
			last := prefixRange(netip.MustParsePrefix([]string{"192.0.2.0/0", "2001:db8::/0"}[i])).hi
			p := netip.PrefixFrom(last, last.BitLen()-bits).Masked()
			fills = append(fills, countryFill{set: set, prefixes: []netip.Prefix{p}})
			want = append(want, prefixRange(p))
		}
		if err := e.refreshCountryDeltaLocked(fills, nil); err != nil {
			t.Fatal(err)
		}
		for i, f := range fills {
			got, err := e.conn.GetSetElements(f.set)
			if err != nil || len(got) != 1 || !slices.Equal(intervalRanges(got), want[i:i+1]) {
				t.Fatalf("%s holds %v, want %v: %v", f.set.Name, intervalRanges(got), want[i], err)
			}
		}
	}
}
