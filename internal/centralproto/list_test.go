package centralproto

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	cpt "github.com/pidginhost/csm/internal/centralproto/centralprototest"
)

var (
	listIssued = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	listTypes  = []string{TypeDiff, TypeSnapshot}
)

func entry(key string, classes ...string) map[string]any {
	e := map[string]any{"key": key, "score": 80, "last_seen": listIssued.Format(cpt.TimeLayout)}
	if classes != nil {
		e["classes"] = classes
	}
	return e
}

func snapshotPayload(version int, entries ...any) map[string]any {
	if entries == nil {
		entries = []any{}
	}
	return map[string]any{
		"format": 2, "min_reader": 1, "version": version,
		"issued_at":  listIssued.Format(cpt.TimeLayout),
		"expires_at": listIssued.Add(48 * time.Hour).Format(cpt.TimeLayout),
		"entries":    entries,
	}
}

func diffPayload(from, to int, added, changed []any, removed []string) map[string]any {
	if added == nil {
		added = []any{}
	}
	if changed == nil {
		changed = []any{}
	}
	if removed == nil {
		removed = []string{}
	}
	return map[string]any{
		"format": 2, "min_reader": 1, "from_version": from, "to_version": to,
		"issued_at":  listIssued.Add(time.Hour).Format(cpt.TimeLayout),
		"expires_at": listIssued.Add(49 * time.Hour).Format(cpt.TimeLayout),
		"added":      added, "changed": changed, "removed": removed,
	}
}

func listSigned(payload any, typ string) []byte {
	cert := json.RawMessage(cpt.Cert(cpt.Key("root-a"), pubOf("sig-1"), certFrom, certTo))
	return cpt.File(payload, cpt.Sig{Key: cpt.Key("sig-1"), Typ: typ, Header: map[string]any{"csm_cert": cert}})
}

func openSnapshot(t *testing.T, payload any) *List {
	t.Helper()
	l, d, err := OpenList(listSigned(payload, TypeSnapshot), listTypes, testTrust(), testNow)
	if err != nil || d != nil || l == nil {
		t.Fatalf("OpenList = %v, %v, %v", l, d, err)
	}
	return l
}

// A list that names web_attack is acted on for it. A class this reader does
// not know is dropped, and the rest of the list stays in use.
func TestOpenListWebAttackAndUnknownClass(t *testing.T) {
	l := openSnapshot(t, snapshotPayload(7,
		entry("192.0.2.1", "web_attack"),
		entry("192.0.2.2", "web_attack", "future_class", "spam"),
		entry("192.0.2.3", "future_class"),
	))
	want := map[string][]string{
		"192.0.2.1": {"web_attack"},
		"192.0.2.2": {"web_attack", "spam"},
		"192.0.2.3": nil,
	}
	check := func(name string, l *List) {
		t.Helper()
		if len(l.Entries) != len(want) {
			t.Fatalf("%s: %d entries, want %d", name, len(l.Entries), len(want))
		}
		for key, classes := range want {
			e, held := l.Entries[key]
			if !held || e.Opaque || !slices.Equal(e.Classes, classes) || e.Acted() != (len(classes) > 0) {
				t.Errorf("%s: %s = %+v, held %v, want classes %q", name, key, e, held, classes)
			}
		}
	}
	check("opened", l)

	meta, err := l.StoredMeta()
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string][]byte{}
	for key, e := range l.Entries {
		if stored[StoredEntryKey(key)], err = StoredEntry(e); err != nil {
			t.Fatal(err)
		}
	}
	restored, ok := RestoreList(meta, stored)
	if !ok {
		t.Fatal("stored list not restored")
	}
	check("restored", restored)
}

func TestOpenListEntries(t *testing.T) {
	nullClasses := entry("192.0.2.3")
	nullClasses["classes"] = nil
	opaque := map[string]any{"key": "203.0.113.0/24", "score": "high", "requires": []string{"future"}}
	l := openSnapshot(t, snapshotPayload(7,
		entry("192.0.2.1", "spam", "zzz", "bruteforce"),
		entry("192.0.2.2", "zzz"),
		nullClasses,
		entry("2001:db8::1", "php_relay"),
		map[string]any{"key": "192.0.2.4", "score": 0, "last_seen": listIssued.Format(cpt.TimeLayout), "requires": []string{}},
		opaque,
	))
	if l.Version != 7 || l.MinReader != 1 || !l.IssuedAt.Equal(listIssued) || len(l.Entries) != 6 ||
		!slices.Equal(l.Files, []Provenance{{SigningKeyID: idOf("sig-1"), RootKeyID: idOf("root-a")}}) {
		t.Fatalf("list = %+v", l)
	}
	if e := l.Entries["192.0.2.1"]; !slices.Equal(e.Classes, []string{"spam", "bruteforce"}) || e.Score != 80 || !e.LastSeen.Equal(listIssued) || !e.Acted() {
		t.Errorf("known classes: %+v", e)
	}
	for _, key := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		if e := l.Entries[key]; e.Acted() || e.Opaque {
			t.Errorf("%s: %+v, want kept and not acted on", key, e)
		}
	}
	if e := l.Entries["203.0.113.0/24"]; !e.Opaque || e.Acted() || e.Key != "203.0.113.0/24" {
		t.Errorf("opaque: %+v", e)
	}

	refuse := map[string]any{
		"requires null":        map[string]any{"key": "192.0.2.9", "requires": nil},
		"requires string":      map[string]any{"key": "192.0.2.9", "requires": "x"},
		"requires [1]":         map[string]any{"key": "192.0.2.9", "requires": []any{1}},
		"score 101":            map[string]any{"key": "192.0.2.9", "score": 101, "last_seen": listIssued.Format(cpt.TimeLayout)},
		"score missing":        map[string]any{"key": "192.0.2.9", "last_seen": listIssued.Format(cpt.TimeLayout)},
		"last_seen bad":        map[string]any{"key": "192.0.2.9", "score": 1, "last_seen": "yesterday"},
		"classes string":       map[string]any{"key": "192.0.2.9", "score": 1, "last_seen": listIssued.Format(cpt.TimeLayout), "classes": "spam"},
		"classes [1]":          map[string]any{"key": "192.0.2.9", "score": 1, "last_seen": listIssued.Format(cpt.TimeLayout), "classes": []any{1}},
		"leading zero":         entry("203.0.113.005"),
		"mapped v6":            entry("::ffff:203.0.113.5"),
		"uppercase v6":         entry("2001:DB8::1"),
		"dotted v6":            entry("2001:db8::192.0.2.1"),
		"cidr not opaque":      entry("203.0.113.0/24"),
		"empty key":            entry(""),
		"opaque empty key":     map[string]any{"key": "", "requires": []string{"future"}},
		"key number":           map[string]any{"key": 1, "requires": []string{"future"}},
		"entry not an object":  "192.0.2.9",
		"opaque key not found": map[string]any{"requires": []string{"future"}},
	}
	for name, e := range refuse {
		_, _, err := OpenList(listSigned(snapshotPayload(7, e), TypeSnapshot), listTypes, testTrust(), testNow)
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want malformed", name, err)
		}
	}
	dupes := map[string][]any{
		"duplicate key":        {entry("192.0.2.1"), entry("192.0.2.1")},
		"duplicate opaque key": {opaque, opaque},
	}
	for name, entries := range dupes {
		_, _, err := OpenList(listSigned(snapshotPayload(7, entries...), TypeSnapshot), listTypes, testTrust(), testNow)
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want malformed", name, err)
		}
	}
	payloadEdits := map[string]func(p map[string]any){
		"format 3":        func(p map[string]any) { p["format"] = 3 },
		"entries missing": func(p map[string]any) { delete(p, "entries") },
		"entries null":    func(p map[string]any) { p["entries"] = nil },
		"min_reader 0":    func(p map[string]any) { p["min_reader"] = 0 },
		"version missing": func(p map[string]any) { delete(p, "version") },
		"expires_at bad":  func(p map[string]any) { p["expires_at"] = "later" },
	}
	for name, edit := range payloadEdits {
		p := snapshotPayload(7)
		edit(p)
		_, _, err := OpenList(listSigned(p, TypeSnapshot), listTypes, testTrust(), testNow)
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want malformed", name, err)
		}
	}
}

func TestOpenListEscapedMembers(t *testing.T) {
	const prefix = `{"format":2,"min_reader":1,"version":7,"issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-03T00:00:00Z","\u0065ntries":[`
	const item = `{"\u006bey":"192.0.2.1","score":0,"last_seen":"2026-01-01T00:00:00Z","cl\u0061sses":`
	payload := func(classes string) []byte { return []byte(prefix + item + classes + `}]}`) }
	l := openSnapshot(t, payload(`[ "unknown\"name", "sp\u0061m", "backslash\\", "bruteforce" ]`))
	if got := l.Entries["192.0.2.1"].Classes; !slices.Equal(got, []string{"spam", "bruteforce"}) {
		t.Errorf("decoded classes = %q", got)
	}
	for _, invalid := range []string{`["spam",["bruteforce"]]`, `null,"classes":[]`} {
		_, _, err := OpenList(listSigned(payload(invalid), TypeSnapshot), listTypes, testTrust(), testNow)
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("classes %s: got %v, want malformed", invalid, err)
		}
	}
}

func TestOpenListDiffRules(t *testing.T) {
	ok := diffPayload(7, 8, []any{entry("192.0.2.5", "spam")}, []any{entry("192.0.2.1")}, []string{"192.0.2.2"})
	l, d, err := OpenList(listSigned(ok, TypeDiff), listTypes, testTrust(), testNow)
	if err != nil || l != nil || d == nil || d.From != 7 || d.To != 8 || len(d.Added) != 1 || len(d.Changed) != 1 ||
		!slices.Equal(d.Removed, []string{"192.0.2.2"}) || d.File.SigningKeyID != idOf("sig-1") {
		t.Fatalf("diff = %+v, %v", d, err)
	}
	refuse := map[string]map[string]any{
		"to == from":         diffPayload(7, 7, nil, nil, nil),
		"to below from":      diffPayload(7, 6, nil, nil, nil),
		"added and removed":  diffPayload(7, 8, []any{entry("192.0.2.5")}, nil, []string{"192.0.2.5"}),
		"added and changed":  diffPayload(7, 8, []any{entry("192.0.2.5")}, []any{entry("192.0.2.5")}, nil),
		"changed twice":      diffPayload(7, 8, nil, []any{entry("192.0.2.5"), entry("192.0.2.5")}, nil),
		"removed twice":      diffPayload(7, 8, nil, nil, []string{"192.0.2.5", "192.0.2.5"}),
		"removed empty":      diffPayload(7, 8, nil, nil, []string{""}),
		"added bad entry":    diffPayload(7, 8, []any{entry("2001:DB8::1")}, nil, nil),
		"removed not string": func() map[string]any { p := diffPayload(7, 8, nil, nil, nil); p["removed"] = []any{1}; return p }(),
		"added missing":      func() map[string]any { p := diffPayload(7, 8, nil, nil, nil); delete(p, "added"); return p }(),
	}
	for name, p := range refuse {
		if _, _, err := OpenList(listSigned(p, TypeDiff), listTypes, testTrust(), testNow); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want malformed", name, err)
		}
	}
}

func TestApplyDiff(t *testing.T) {
	opaque := map[string]any{"key": "203.0.113.0/24", "requires": []string{"future"}}
	base := openSnapshot(t, snapshotPayload(7, entry("192.0.2.1", "spam"), entry("192.0.2.2", "spam"), opaque))
	_, d, err := OpenList(listSigned(diffPayload(7, 8, []any{entry("192.0.2.5", "bruteforce")}, []any{entry("192.0.2.1", "php_relay")}, []string{"203.0.113.0/24"}), TypeDiff), listTypes, testTrust(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	next, err := base.Apply(d)
	if err != nil {
		t.Fatal(err)
	}
	if next.Version != 8 || !next.IssuedAt.Equal(d.IssuedAt) || !next.ExpiresAt.Equal(d.ExpiresAt) || len(next.Entries) != 3 ||
		len(next.Files) != 2 || !slices.Equal(next.Entries["192.0.2.1"].Classes, []string{"php_relay"}) {
		t.Fatalf("applied = %+v", next)
	}
	if _, held := next.Entries["203.0.113.0/24"]; held {
		t.Error("opaque entry not removed")
	}
	if _, held := next.Entries["192.0.2.5"]; !held {
		t.Error("added entry missing")
	}

	gap := *d
	gap.From, gap.To = 8, 9
	if _, err := base.Apply(&gap); !errors.Is(err, ErrVersionGap) {
		t.Errorf("from 8 on version 7: err = %v, want version_gap", err)
	}
	unheld := &Diff{From: 7, To: 8, MinReader: 1, Changed: []Entry{{Key: "198.51.100.1"}}}
	if _, err := base.Apply(unheld); !errors.Is(err, ErrMalformed) {
		t.Errorf("change unheld: err = %v, want malformed", err)
	}
	if _, err := base.Apply(&Diff{From: 7, To: 8, MinReader: 1, Removed: []string{"198.51.100.1"}}); !errors.Is(err, ErrMalformed) {
		t.Errorf("remove unheld: err = %v, want malformed", err)
	}
	held := &Diff{From: 7, To: 8, MinReader: 1, Added: []Entry{{Key: "192.0.2.2"}}}
	if _, err := base.Apply(held); !errors.Is(err, ErrMalformed) {
		t.Errorf("add held: err = %v, want malformed", err)
	}
	if base.Version != 7 || len(base.Entries) != 3 || len(base.Files) != 1 || !slices.Equal(base.Entries["192.0.2.1"].Classes, []string{"spam"}) {
		t.Fatalf("base changed: %+v", base)
	}
	if _, held := base.Entries["192.0.2.5"]; held {
		t.Fatal("base gained the added entry")
	}
}

func TestListActing(t *testing.T) {
	l := &List{ExpiresAt: listIssued.Add(48 * time.Hour), MinReader: 1}
	if l.Acting(l.ExpiresAt) || !l.Acting(l.ExpiresAt.Add(-time.Second)) {
		t.Error("expiry bound wrong")
	}
	l.MinReader = 2
	if l.Acting(listIssued) {
		t.Error("acting with min_reader 2")
	}
}

func TestOpenListSignatureBeforePayload(t *testing.T) {
	cert := json.RawMessage(cpt.Cert(cpt.Key("root-a"), pubOf("sig-1"), certFrom, certTo))
	broken := []byte(`{"format":2,`)
	failing := cpt.File(broken, cpt.Sig{Key: cpt.Key("sig-1"), Typ: TypeSnapshot, Header: map[string]any{"csm_cert": cert}, Signature: make([]byte, 64)})
	if _, _, err := OpenList(failing, listTypes, testTrust(), testNow); !errors.Is(err, ErrUntrusted) {
		t.Errorf("failing signature: err = %v, want untrusted", err)
	}
	if _, _, err := OpenList(listSigned(broken, TypeSnapshot), listTypes, testTrust(), testNow); !errors.Is(err, ErrMalformed) {
		t.Errorf("valid signature: err = %v, want malformed", err)
	}
	if _, _, err := OpenList(listSigned(snapshotPayload(1), TypeDiscovery), listTypes, testTrust(), testNow); !errors.Is(err, ErrWrongType) {
		t.Errorf("discovery-typed: err = %v, want wrong_type", err)
	}
	if _, _, err := OpenList(listSigned(snapshotPayload(1), TypeSnapshot), []string{TypeDiff}, testTrust(), testNow); !errors.Is(err, ErrWrongType) {
		t.Errorf("snapshot where only a diff is expected: err = %v, want wrong_type", err)
	}
}

func TestOpenListTypePreferenceAndBrokenCertificate(t *testing.T) {
	cert := cpt.Cert(cpt.Key("root-a"), pubOf("sig-1"), certFrom, certTo)
	sig := func(typ string, c json.RawMessage) cpt.Sig {
		return cpt.Sig{Key: cpt.Key("sig-1"), Typ: typ, Header: map[string]any{"csm_cert": c}}
	}
	p := diffPayload(4, 5, nil, nil, nil)
	p["entries"], p["version"] = []any{}, 5
	raw := cpt.File(p, sig(TypeSnapshot, cert), sig(TypeDiff, cert))
	l, d, err := OpenList(raw, []string{TypeSnapshot, TypeDiff}, testTrust(), testNow)
	if err != nil || l != nil || d == nil || d.To != 5 {
		t.Errorf("both types verified: got snapshot %t, diff %t, err %v", l != nil, d != nil, err)
	}

	bad := sig(TypeDiff, json.RawMessage(`{"payload":"","payload":""}`))
	for _, pair := range [][]cpt.Sig{{bad, sig(TypeSnapshot, cert)}, {sig(TypeSnapshot, cert), bad}} {
		l, d, err := OpenList(cpt.File(p, pair...), listTypes, testTrust(), testNow)
		if err != nil || l == nil || l.Version != 5 || d != nil {
			t.Errorf("broken certificate: got snapshot %t, diff %t, err %v", l != nil, d != nil, err)
		}
	}
}

func TestAppliedListOwnsClasses(t *testing.T) {
	base := openSnapshot(t, snapshotPayload(1, entry("192.0.2.1", "spam"), entry("192.0.2.2", "spam")))
	p := diffPayload(1, 2, []any{entry("192.0.2.3", "spam")}, []any{entry("192.0.2.2", "spam")}, nil)
	_, d, err := OpenList(listSigned(p, TypeDiff), listTypes, testTrust(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	next, err := base.Apply(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		e := next.Entries[key]
		if !slices.Equal(e.Classes, []string{"spam"}) {
			t.Fatalf("applied classes for %s: %v", key, e.Classes)
		}
		e.Classes[0] = "bruteforce"
	}
	for _, e := range []Entry{base.Entries["192.0.2.1"], d.Added[0], d.Changed[0]} {
		if !slices.Equal(e.Classes, []string{"spam"}) {
			t.Errorf("result shares classes for %s", e.Key)
		}
	}
}

func TestInvalidEntryStopsArrayDecoding(t *testing.T) {
	allocations := func(n int) float64 {
		p := object{"version": json.RawMessage("1"), "entries": json.RawMessage("[null" + strings.Repeat(",null", n) + "]")}
		return testing.AllocsPerRun(3, func() {
			if _, err := readSnapshot(p); !errors.Is(err, ErrMalformed) {
				t.Fatalf("invalid first entry: %v", err)
			}
		})
	}
	small, large := allocations(0), allocations(1024)
	if large > small+10 {
		t.Errorf("decoding the first invalid entry took %.0f extra allocations for the rest of the array", large-small)
	}
}

func TestRefusalDoesNotEchoOpaqueKey(t *testing.T) {
	key := "future\nentry"
	opaque := map[string]any{"key": key, "requires": []string{"future"}}
	_, _, err := OpenList(listSigned(snapshotPayload(1, opaque, opaque), TypeSnapshot), listTypes, testTrust(), testNow)
	if !errors.Is(err, ErrMalformed) || strings.Contains(err.Error(), key) {
		t.Fatalf("duplicate opaque key returned %q", err)
	}
}
