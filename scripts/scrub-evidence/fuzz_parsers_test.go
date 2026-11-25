package main

import (
	"bytes"
	"net/netip"
	"testing"
)

func FuzzScrub(f *testing.F) {
	for _, seed := range []string{
		"Failed password for root from 192.0.2.10 port 22",
		"dial [2001:db8::1]:443",
		"from ::ffff:192.0.2.10 accepted",
		"host 203-0-113-9.example.net",
		"2026-11-25T12:39:41Z a1:b2:198.51.100.7",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		once := scrub(in)
		if twice := scrub(once); !bytes.Equal(once, twice) {
			t.Fatalf("scrub is not stable: %q -> %q -> %q", in, once, twice)
		}
	})
}

// Exercise the classification and text parser together, including compressed,
// expanded and mapped forms. Only documentation addresses are stored as seeds.
func FuzzScrubAddress(f *testing.F) {
	for _, seed := range []string{"192.0.2.10", "2001:db8::1"} {
		f.Add(netip.MustParseAddr(seed).AsSlice())
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		a, ok := netip.AddrFromSlice(raw)
		if !ok {
			return
		}
		// The classifier has its own tests; this target checks that every
		// spelling of an address is found and replaced by its verdict.
		exempt := !public(a)
		for _, token := range []string{a.String(), a.StringExpanded()} {
			want := placeholder
			if exempt {
				want = token
			}
			if got := string(scrub([]byte(token))); got != want {
				t.Fatalf("scrubbed address = %q, want %q", got, want)
			}
		}
	})
}
