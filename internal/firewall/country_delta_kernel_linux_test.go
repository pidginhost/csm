//go:build linux && nftkernel

package firewall

import (
	"net/netip"
	"slices"
	"testing"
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
	before, err := e.actionGeneration()
	if err != nil {
		t.Fatal(err)
	}
	refresh()
	if after, err := e.actionGeneration(); err != nil || after != before+1 {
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
