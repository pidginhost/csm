package phptaint

import (
	"errors"
	"math/rand"
	"strings"
	"testing"
)

func containsRemoteScheme(text string) bool {
	lower := strings.ToLower(text)
	for _, scheme := range remoteSchemes {
		if strings.Contains(lower, scheme) {
			return true
		}
	}
	return false
}

func composeTexts(t *testing.T, table *relationTable, parts ...string) int32 {
	t.Helper()
	out := relIdentity
	for _, part := range parts {
		id, err := table.literal([]byte(part))
		if err != nil {
			t.Fatal(err)
		}
		if out, err = table.compose(out, id); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestSchemeMatcherAgreesWithContains(t *testing.T) {
	table := newRelationTable()
	check := func(parts ...string) {
		t.Helper()
		got := table.remote(composeTexts(t, table, parts...))
		if want := containsRemoteScheme(strings.Join(parts, "")); got != want {
			t.Fatalf("%q: remote = %t, want %t", parts, got, want)
		}
	}
	for _, scheme := range remoteSchemes {
		for _, text := range []string{scheme, strings.ToUpper(scheme), "x" + scheme + "y", "/a/" + scheme, "hhttp" + scheme, scheme[:len(scheme)-1]} {
			for i := 0; i <= len(text); i++ {
				check(text[:i], text[i:])
				for j := i; j <= len(text); j++ {
					check(text[:i], text[i:j], text[j:])
				}
			}
		}
	}
	rng := rand.New(rand.NewSource(1)) // #nosec G404 -- repeatable test input
	const alphabet = "htpsf:/dainuHT"
	for range 20000 {
		parts := make([]string, 1+rng.Intn(4))
		for i := range parts {
			piece := make([]byte, rng.Intn(9))
			for j := range piece {
				piece[j] = alphabet[rng.Intn(len(alphabet))]
			}
			if rng.Intn(3) == 0 {
				scheme := remoteSchemes[rng.Intn(len(remoteSchemes))]
				cut := rng.Intn(len(scheme) + 1)
				piece = append(piece, scheme[cut:]...)
			}
			parts[i] = string(piece)
		}
		check(parts...)
	}
}

func TestUnknownTextSeparatesFragments(t *testing.T) {
	table := newRelationTable()
	http, rest, whole := composeTexts(t, table, "http"), composeTexts(t, table, "://x"), composeTexts(t, table, "http://")
	join := func(ids ...int32) int32 {
		out := relIdentity
		for _, id := range ids {
			var err error
			if out, err = table.compose(out, id); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	if table.remote(join(http, relUnknown, rest)) {
		t.Error("a scheme matched across unknown text")
	}
	if !table.remote(join(relUnknown, whole, relUnknown)) {
		t.Error("unknown text around a scheme hid it")
	}
	either, err := table.union(relUnknown, relIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if !table.remote(join(http, either, rest)) {
		t.Error("the empty alternative between two fragments was lost")
	}
	if join(relNone, whole) != relNone || join(whole, relNone) != relNone {
		t.Error("text joined to a value that does not exist yet must not exist")
	}
}

func TestStartsThen(t *testing.T) {
	for _, test := range []struct{ first, next, want starts }{
		{startsEmpty, startsEmpty, startsEmpty},
		{startsEmpty, startsRequest, startsRequest},
		{startsEmpty, startsOther, startsOther},
		{startsRequest, startsOther, startsRequest},
		{startsOther, startsRequest, startsOther},
		{startsEmpty | startsOther, startsRequest, startsRequest | startsOther},
		{0, startsRequest, 0},
		{startsRequest, 0, 0},
	} {
		if got := test.first.then(test.next); got != test.want {
			t.Errorf("%b then %b = %b, want %b", test.first, test.next, got, test.want)
		}
	}
}

func TestRelationTableIsBounded(t *testing.T) {
	table := newRelationTable()
	table.limit = len(table.relations) + 1
	if _, err := table.literal([]byte("h")); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := table.literal([]byte("h")); err != nil {
		t.Fatalf("a known relation must not count again: %v", err)
	}
	if _, err := table.literal([]byte("ht")); !errors.Is(err, errLocalityState) {
		t.Fatalf("past the limit: err = %v", err)
	}
}
