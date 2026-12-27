package checks

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Every list was given to exim -bt, on a router that skips syntax errors.
// "outside" says whether it sends mail to an address that is not on h.example.
// The forwarder inventory runs the same file.
func TestForwardReadersAgreeWithExim(t *testing.T) {
	data, err := os.ReadFile("testdata/forward_addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var lists []struct {
		List    string
		Outside bool
	}
	if err := json.Unmarshal(data, &lists); err != nil || len(lists) == 0 {
		t.Fatalf("%d lists, err = %v", len(lists), err)
	}
	local := map[string]bool{"h.example": true}
	for _, tc := range lists {
		entries, err := ParseValiasEntries(strings.NewReader("bob@h.example: "+tc.List+"\n"), "h.example")
		if err != nil {
			t.Fatal(err)
		}
		outside := false
		for _, e := range entries {
			outside = outside || IsPipeForwarder(e.Dest) || IsExternalDest(e.Dest, local)
		}
		if outside != tc.Outside {
			t.Errorf("alias %s: outside = %v, want %v", tc.List, outside, tc.Outside)
		}
		rules, err := parseEximFilterFile(tc.List + "\n")
		if err != nil {
			t.Fatal(err)
		}
		outside = false
		for _, f := range scoreFilterRules(rules, filterMailbox{localPart: "bob", domain: "h.example", home: "/home/bob"}, local, nil) {
			outside = outside || f.kind != "blackhole"
		}
		if outside != tc.Outside {
			t.Errorf("forward list %s: outside = %v, want %v", tc.List, outside, tc.Outside)
		}
	}
}
