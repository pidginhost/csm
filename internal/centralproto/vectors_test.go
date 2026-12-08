package centralproto

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

// vectorEntry is one item of a vector's expect.entries.
type vectorEntry struct {
	Key      string   `json:"key"`
	Acted    bool     `json:"acted"`
	Classes  []string `json:"classes"`
	Score    *int64   `json:"score,omitempty"`
	LastSeen *string  `json:"last_seen,omitempty"`
}

type vectorExpect struct {
	Result  string        `json:"result"`
	Error   *string       `json:"error"`
	Acting  bool          `json:"acting"`
	Entries []vectorEntry `json:"entries"`
}

// readerVector keeps discovery, base and input as the exact text of the
// vector file: they are never decoded and encoded again.
type readerVector struct {
	Name        string `json:"name"`
	ReaderLevel int64  `json:"reader_level"`
	Now         string `json:"now"`
	Roots       struct {
		Primary  string `json:"primary"`
		Recovery string `json:"recovery"`
	} `json:"roots"`
	Discovery json.RawMessage `json:"discovery"`
	Base      json.RawMessage `json:"base"`
	Input     json.RawMessage `json:"input"`
	InputType string          `json:"input_type"`
	Expect    vectorExpect    `json:"expect"`
}

func isNull(raw json.RawMessage) bool { return len(raw) == 0 || string(raw) == "null" }

var vectorsDir = filepath.Join(docsSrc, "protocol", "vectors")

func loadReaderVectors(t testing.TB) []readerVector {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(vectorsDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out []readerVector
	for _, p := range paths {
		if base := filepath.Base(p); base == "envelope-v2.json" || base == "envelope-v2-list.json" {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var v readerVector
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if v.Name+".json" != filepath.Base(p) {
			t.Fatalf("%s: name %q", p, v.Name)
		}
		out = append(out, v)
	}
	return out
}

func errorCategory(err error) string {
	for _, c := range []error{ErrMalformed, ErrWrongType, ErrUntrusted, ErrVersionGap} {
		if errors.Is(err, c) {
			return c.Error()
		}
	}
	return "uncategorised: " + err.Error()
}

// vectorSetup trusts the roots and opens the held discovery document and
// base list. Both always open.
func vectorSetup(t testing.TB, v readerVector) (Trust, *Discovery, *List, time.Time) {
	t.Helper()
	now, err := time.Parse(timeLayout, v.Now)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := ParseRoots(v.Roots.Primary, v.Roots.Recovery)
	if err != nil {
		t.Fatal(err)
	}
	trust := Trust{Roots: roots, RevokedRoots: map[string]bool{}, RevokedKeys: map[string]bool{}}
	var disc *Discovery
	if !isNull(v.Discovery) {
		d, revoked, err := OpenDiscovery(v.Discovery, trust)
		if err != nil {
			t.Fatalf("held discovery: %v", err)
		}
		for _, id := range revoked {
			trust.RevokedRoots[id] = true
		}
		for _, id := range d.RevokedKeys {
			trust.RevokedKeys[id] = true
		}
		disc = d
	}
	var base *List
	if v.InputType == TypeDiff {
		l, _, err := OpenList(v.Base, []string{TypeSnapshot}, trust, now)
		if err != nil {
			t.Fatalf("base: %v", err)
		}
		base = l
	}
	return trust, disc, base, now
}

func runReaderVector(t *testing.T, v readerVector) vectorExpect {
	trust, disc, base, now := vectorSetup(t, v)
	got := vectorExpect{Result: "accept", Entries: []vectorEntry{}}
	refuse := func(err error) vectorExpect {
		c := errorCategory(err)
		return vectorExpect{Result: "refuse", Error: &c, Entries: []vectorEntry{}}
	}
	switch v.InputType {
	case TypeDiscovery:
		d, _, err := OpenDiscovery(v.Input, trust)
		if err != nil {
			return refuse(err)
		}
		got.Acting = d.Acting(now)
	case TypeSnapshot, TypeDiff:
		l, d, err := OpenList(v.Input, []string{v.InputType}, trust, now)
		if err != nil {
			return refuse(err)
		}
		if d != nil {
			if l, err = base.Apply(d); err != nil {
				return refuse(err)
			}
		}
		got.Acting = l.Acting(now) && (disc == nil || disc.Acting(now))
		keys := make([]string, 0, len(l.Entries))
		for k := range l.Entries {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			e := l.Entries[k]
			ve := vectorEntry{Key: k, Acted: e.Acted(), Classes: []string{}}
			if e.Acted() {
				score, seen := e.Score, e.LastSeen.Format(timeLayout)
				ve.Classes = append(ve.Classes, e.Classes...)
				ve.Score, ve.LastSeen = &score, &seen
			}
			got.Entries = append(got.Entries, ve)
		}
	default:
		t.Fatalf("input_type %q", v.InputType)
	}
	return got
}

func TestReaderVectors(t *testing.T) {
	vectors := loadReaderVectors(t)
	if len(vectors) != 34 {
		t.Fatalf("got %d reader vectors, want 34", len(vectors))
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			if v.ReaderLevel != ReaderLevel {
				t.Fatalf("reader_level %d", v.ReaderLevel)
			}
			want := v.Expect
			if want.Entries == nil {
				want.Entries = []vectorEntry{}
			}
			for i := range want.Entries {
				if want.Entries[i].Classes == nil {
					want.Entries[i].Classes = []string{}
				}
			}
			got := runReaderVector(t, v)
			if !reflect.DeepEqual(got, want) {
				gotJSON, _ := json.Marshal(got)
				wantJSON, _ := json.Marshal(want)
				t.Fatalf("got  %s\nwant %s", gotJSON, wantJSON)
			}
		})
	}
}
