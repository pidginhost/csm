package reporting

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func FuzzSetSignature(f *testing.F) {
	f.Add("ed25519=" + strings.Repeat("0a", ed25519.SignatureSize))
	f.Add("ed25519=0A0")
	f.Add("ed25519=")
	f.Add("sha256=0a")
	f.Add("ed25519")
	f.Add("")
	f.Fuzz(func(t *testing.T, header string) {
		sig, err := parseSetSignature(header)
		if err != nil {
			if sig != nil {
				t.Fatalf("signature %x with error %v", sig, err)
			}
			return
		}
		if again := "ed25519=" + hex.EncodeToString(sig); !strings.EqualFold(again, header) {
			t.Fatalf("%q read as %q", header, again)
		}
	})
}

func FuzzScoredSetPayload(f *testing.F) {
	entry := func(ip string) ScoredEntry {
		return ScoredEntry{IP: ip, Score: 80, Classes: []Class{ClassBruteforce, ClassSpam}, LastSeen: time.Unix(1777409000, 0)}
	}
	snapshot, ok := MarshalScoredSnapshot(ScoredSnapshot{Version: 3, Entries: []ScoredEntry{entry("192.0.2.1"), entry("2001:db8::1")}})
	if !ok {
		f.Fatal("snapshot seed")
	}
	diff, ok := MarshalScoredDiff(ScoredDiff{FromVersion: 3, ToVersion: 4, Added: []ScoredEntry{entry("192.0.2.2")}, Removed: []string{"192.0.2.1"}})
	if !ok {
		f.Fatal("diff seed")
	}
	f.Add(snapshot)
	f.Add(diff)
	f.Add(snapshot[:len(snapshot)-2])
	f.Add(append(bytes.Clone(snapshot), "{}"...))
	f.Add(bytes.Replace(snapshot, []byte(`"score":80`), []byte(`"score":101`), 1))
	f.Add([]byte(`{"version":3,"entries":[],"note":1}`))
	f.Add([]byte(`null`))
	f.Add([]byte{})
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	f.Fuzz(func(t *testing.T, payload []byte) {
		twice := append(bytes.Clone(payload), "{}"...)
		if set, err := OpenSnapshot(t.Context(), twice, ed25519.Sign(key, twice), public); err == nil {
			t.Fatalf("a second value after %q was ignored: %+v", payload, set)
		}

		sig := ed25519.Sign(key, payload)
		set, err := OpenSnapshot(t.Context(), payload, sig, public)
		if err != nil {
			if set.Version != 0 || set.Entries != nil {
				t.Fatalf("refused snapshot left %+v", set)
			}
		} else {
			if !json.Valid(payload) {
				t.Fatalf("decoded invalid JSON %q", payload)
			}
			// The node must hold exactly what was signed.
			if again, ok := MarshalScoredSnapshot(set); !ok || !bytes.Equal(again, payload) {
				t.Fatalf("%s came back as %s", payload, again)
			}
			lookup := NewSet(set)
			for _, e := range set.Entries {
				if got, ok := lookup.Lookup(e.IP); !ok || got.Score != e.Score || e.Score < 0 || e.Score > 100 {
					t.Fatalf("entry %+v looked up as %+v", e, got)
				}
			}
		}
		if d, err := OpenDiff(t.Context(), payload, sig, public); err == nil {
			if again, ok := MarshalScoredDiff(d.diff); !ok || !bytes.Equal(again, payload) {
				t.Fatalf("%s came back as %s", payload, again)
			}
		} else if d.verified {
			t.Fatal("refused diff is marked verified")
		}
	})
}
