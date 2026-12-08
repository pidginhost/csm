package centralproto

import (
	"encoding/json"
	"maps"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	cpt "github.com/pidginhost/csm/internal/centralproto/centralprototest"
)

func FuzzCheckIJSON(f *testing.F) {
	for _, seed := range []string{
		`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `{"a":"\ud800"}`, `{"\udc00":1}`,
		`{"a":"\ud83d\ude00"}`, strings.Repeat("[", 33) + strings.Repeat("]", 33), `{} {}`, `[1,2`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if checkIJSON(raw) == nil && !json.Valid(raw) {
			t.Fatalf("accepted invalid JSON %q", raw)
		}
	})
}

// fuzzSeeds returns every vector's input, discovery and base, with the
// vectors' roots and a now inside their validity.
func fuzzSeeds(f *testing.F) (Trust, time.Time, [][]byte) {
	vectors := loadReaderVectors(f)
	trust, _, _, now := vectorSetup(f, vectors[0])
	trust.RevokedRoots, trust.RevokedKeys = nil, nil
	var seeds [][]byte
	for _, v := range vectors {
		for _, raw := range []json.RawMessage{v.Input, v.Discovery, v.Base} {
			if !isNull(raw) {
				seeds = append(seeds, raw)
			}
		}
	}
	return trust, now, seeds
}

func checkFuzzEntries(t *testing.T, entries []Entry) {
	for _, e := range entries {
		if e.Opaque {
			continue
		}
		if ip := net.ParseIP(e.Key); ip == nil || ip.String() != e.Key {
			t.Fatalf("accepted non-canonical key %q", e.Key)
		}
		if e.Score < 0 || e.Score > 100 {
			t.Fatalf("accepted score %d", e.Score)
		}
		for _, c := range e.Classes {
			if !knownClasses[c] {
				t.Fatalf("kept unknown class %q", c)
			}
		}
	}
}

func FuzzOpenList(f *testing.F) {
	trust, now, seeds := fuzzSeeds(f)
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		l, d, err := OpenList(raw, []string{TypeDiff, TypeSnapshot}, trust, now)
		switch {
		case err != nil:
			if l != nil || d != nil {
				t.Fatal("result with an error")
			}
		case l != nil && d == nil:
			checkFuzzEntries(t, slices.Collect(maps.Values(l.Entries)))
			held, merr := json.Marshal(l)
			if merr != nil {
				t.Fatal(merr)
			}
			if _, ok := RestoreList(held); !ok {
				t.Fatal("an accepted list does not restore from the store")
			}
		case d != nil && l == nil:
			checkFuzzEntries(t, slices.Concat(d.Added, d.Changed))
		default:
			t.Fatalf("list %v and diff %v without an error", l, d)
		}
	})
}

func FuzzOpenDiscovery(f *testing.F) {
	trust, _, seeds := fuzzSeeds(f)
	for _, s := range seeds {
		f.Add(s)
	}
	rootA := KeyID(trust.Roots.Primary)
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, revoked, _ := OpenDiscovery(raw, trust)
		if len(revoked) > 1 || (len(revoked) == 1 && revoked[0] != rootA) {
			t.Fatalf("revoked %v", revoked)
		}
	})
}

func FuzzOpenCert(f *testing.F) {
	trust, now, seeds := fuzzSeeds(f)
	for _, s := range seeds {
		f.Add(s)
	}
	f.Add([]byte(cpt.Cert(cpt.Key("root-a"), pubOf("sig-1"), now.Add(-time.Hour), now.Add(time.Hour))))
	f.Add([]byte(cpt.Cert(cpt.Key("root-b"), pubOf("sig-2"), now, now)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if c, ok := openCert(raw, trust, now); ok && c.keyID != KeyID(c.pub) {
			t.Fatalf("accepted cert id %s for key %x", c.keyID, c.pub)
		}
	})
}
