package centralproto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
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
			checkRestores(t, l)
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

func FuzzSignedSnapshot(f *testing.F) { fuzzSignedList(f, TypeSnapshot) }

func FuzzSignedDiff(f *testing.F) { fuzzSignedList(f, TypeDiff) }

// fuzzSignedList signs each fuzzed payload as typ under a trusted cert, so
// the payload readers and Apply see inputs a broken signature would hide.
func fuzzSignedList(f *testing.F, typ string) {
	opaque := map[string]any{"key": "203.0.113.0/24", "requires": []string{"future"}}
	base, _, err := OpenList(listSigned(snapshotPayload(7, entry("192.0.2.1", "spam"), entry("2001:db8::1", "bruteforce"), opaque), TypeSnapshot),
		listTypes, testTrust(), testNow)
	if err != nil {
		f.Fatal(err)
	}
	baseJSON, err := json.Marshal(base)
	if err != nil {
		f.Fatal(err)
	}
	for _, p := range fuzzPayloads(f) {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		l, d, err := OpenList(listSigned(payload, typ), listTypes, testTrust(), testNow)
		switch {
		case err != nil:
			if l != nil || d != nil {
				t.Fatal("result with an error")
			}
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("signed payload refused as %v, want malformed", err)
			}
		case typ == TypeSnapshot && l != nil && d == nil:
			checkFuzzEntries(t, slices.Collect(maps.Values(l.Entries)))
			checkRestores(t, l)
		case typ == TypeDiff && d != nil && l == nil:
			checkFuzzDiff(t, base, baseJSON, d)
		default:
			t.Fatalf("list %v and diff %v for a %s", l, d, typ)
		}
	})
}

func checkRestores(t *testing.T, l *List) {
	t.Helper()
	meta, err := l.StoredMeta()
	if err != nil {
		t.Fatal(err)
	}
	entries := make(map[string][]byte, len(l.Entries))
	for k, e := range l.Entries {
		if entries[StoredEntryKey(k)], err = StoredEntry(e); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := RestoreList(meta, entries); !ok {
		t.Fatal("an accepted list does not restore from the store")
	}
}

// checkFuzzDiff checks an accepted diff and the list it gives on base, and
// that applying it leaves base as it was.
func checkFuzzDiff(t *testing.T, base *List, baseJSON []byte, d *Diff) {
	t.Helper()
	checkFuzzEntries(t, slices.Concat(d.Added, d.Changed))
	if d.To <= d.From {
		t.Fatalf("accepted diff from %d to %d", d.From, d.To)
	}
	keys := map[string]bool{}
	for _, k := range slices.Concat(entryKeys(d.Added), entryKeys(d.Changed), d.Removed) {
		if keys[k] {
			t.Fatalf("accepted diff names %q twice", k)
		}
		keys[k] = true
	}
	next, err := base.Apply(d)
	if after, merr := json.Marshal(base); merr != nil || !bytes.Equal(after, baseJSON) {
		t.Fatal("Apply changed the list it was applied to")
	}
	if err != nil {
		if next != nil || (!errors.Is(err, ErrVersionGap) && !errors.Is(err, ErrMalformed)) {
			t.Fatalf("Apply = %v, %v", next, err)
		}
		return
	}
	if next.Version != d.To || len(next.Files) != len(base.Files)+1 {
		t.Fatalf("applied list at %d with %d files", next.Version, len(next.Files))
	}
	for _, k := range d.Removed {
		if _, held := next.Entries[k]; held {
			t.Fatalf("removed key %q still held", k)
		}
	}
	for _, e := range slices.Concat(d.Added, d.Changed) {
		if _, held := next.Entries[e.Key]; !held {
			t.Fatalf("key %q missing after Apply", e.Key)
		}
	}
	checkFuzzEntries(t, slices.Collect(maps.Values(next.Entries)))
	checkRestores(t, next)
}

func entryKeys(entries []Entry) []string {
	keys := make([]string, len(entries))
	for i, e := range entries {
		keys[i] = e.Key
	}
	return keys
}

// fuzzPayloads returns list payloads shaped for the fuzz base and the
// payload of every vector file.
func fuzzPayloads(f *testing.F) [][]byte {
	opaque := map[string]any{"key": "198.51.100.0/24", "requires": []string{"future"}}
	out := [][]byte{
		mustMarshal(f, snapshotPayload(7, entry("192.0.2.1", "spam"), entry("2001:db8::2", "zzz", "bruteforce"), opaque)),
		mustMarshal(f, diffPayload(7, 8, []any{entry("192.0.2.9", "spam"), opaque}, []any{entry("192.0.2.1", "bruteforce")}, []string{"2001:db8::1"})),
		mustMarshal(f, diffPayload(7, 8, nil, nil, []string{"203.0.113.0/24"})),
	}
	_, _, files := fuzzSeeds(f)
	for _, raw := range files {
		var file struct {
			Payload string `json:"payload"`
		}
		if json.Unmarshal(raw, &file) != nil {
			continue
		}
		if p, err := base64.RawURLEncoding.DecodeString(file.Payload); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func mustMarshal(f *testing.F, v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		f.Fatal(err)
	}
	return raw
}
