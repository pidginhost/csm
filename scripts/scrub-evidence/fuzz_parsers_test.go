package main

import (
	"bytes"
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
