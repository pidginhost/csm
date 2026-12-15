package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// FuzzParseAssertions holds the assertions parser to its closed form: any
// input is accepted or refused with errAssertions, and an accepted file
// re-encodes to a document the strict parser reads back unchanged.
func FuzzParseAssertions(f *testing.F) {
	valid := oneAssertion(`"run":0`)
	for _, seed := range []string{valid, emptyAssertions(), omitAssertionField("limit"),
		strings.Replace(valid, "{", `{"format_version":1,`, 1), valid + " {}", oneAssertion(`"slot":3`),
		oneAssertion(`"key":{"level":1,"key":"k-0000000000000003","parent":"k-0000000000000001"}`),
		strings.Replace(oneAssertion(`"metric":"headroom_peak_rss_bytes"`), `"units"`, `"budget":1e9,"units"`, 1)} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		a, err := parseAssertions(raw)
		if err != nil {
			if !errors.Is(err, errAssertions) {
				t.Fatalf("refusal %v is not errAssertions", err)
			}
			return
		}
		again, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		b, err := parseAssertions(again)
		if err != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("re-encoded file: %v, %+v != %+v", err, b, a)
		}
	})
}
