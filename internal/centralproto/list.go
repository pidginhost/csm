package centralproto

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"slices"
	"time"
)

// MaxListBytes is the largest list body a reader reads, after decompression.
const MaxListBytes = 64 << 20

// knownClasses are the classes a level 1 reader knows. It knows no requires
// features, so any non-empty requires makes an entry opaque.
var knownClasses = map[string]bool{
	"bruteforce":          true,
	"php_relay":           true,
	"credential_stuffing": true,
	"bad_asn_egress":      true,
	"spam":                true,
}

// Entry is one list entry. An opaque entry carries Key only.
type Entry struct {
	Key      string
	Opaque   bool
	Score    int64
	Classes  []string
	LastSeen time.Time
}

// Acted reports whether a reader may act on the entry: it is readable and
// has at least one known class.
func (e Entry) Acted() bool { return !e.Opaque && len(e.Classes) > 0 }

// List is an accepted snapshot, possibly with diffs applied.
type List struct {
	Version, MinReader  int64
	IssuedAt, ExpiresAt time.Time
	Entries             map[string]Entry
	// Files names the keys each file of the list was accepted through: the
	// snapshot first, then every diff applied since.
	Files []Provenance
}

// Acting reports whether a reader may act on the list at now.
func (l *List) Acting(now time.Time) bool {
	return now.Before(l.ExpiresAt) && l.MinReader <= ReaderLevel
}

// Diff is an accepted diff, not yet applied.
type Diff struct {
	From, To, MinReader int64
	IssuedAt, ExpiresAt time.Time
	Added, Changed      []Entry
	Removed             []string
	File                Provenance
}

// OpenList reads a list response as one of types, in preference order. On
// success exactly one of the list and the diff is set. The signature is
// checked before the payload is read.
func OpenList(raw []byte, types []string, t Trust, now time.Time) (*List, *Diff, error) {
	if len(raw) > MaxListBytes {
		return nil, nil, malformed("list over the size cap")
	}
	f, err := parseFile(raw)
	if err != nil {
		return nil, nil, err
	}
	typ, prov, err := f.selectType(types, func(s jwsSig, typ string) (Provenance, bool) {
		return verifyListSig(s, typ, t, now)
	})
	if err != nil {
		return nil, nil, err
	}
	p, err := decodeObject(f.payload)
	if err != nil {
		return nil, nil, err
	}
	if _, err = p.integer("format", 2, 2); err != nil {
		return nil, nil, err
	}
	minReader, err := p.integer("min_reader", 1, maxInteger)
	if err != nil {
		return nil, nil, err
	}
	issuedAt, err := p.time("issued_at")
	if err != nil {
		return nil, nil, err
	}
	expiresAt, err := p.time("expires_at")
	if err != nil {
		return nil, nil, err
	}
	switch typ {
	case TypeSnapshot:
		l, err := readSnapshot(p)
		if err != nil {
			return nil, nil, err
		}
		l.MinReader, l.IssuedAt, l.ExpiresAt, l.Files = minReader, issuedAt, expiresAt, []Provenance{prov}
		return l, nil, nil
	case TypeDiff:
		d, err := readDiff(p)
		if err != nil {
			return nil, nil, err
		}
		d.MinReader, d.IssuedAt, d.ExpiresAt, d.File = minReader, issuedAt, expiresAt, prov
		return nil, d, nil
	}
	return nil, nil, fmt.Errorf("%w: %s is not a list type", ErrWrongType, typ)
}

func readSnapshot(p object) (*List, error) {
	version, err := p.integer("version", 0, maxInteger)
	if err != nil {
		return nil, err
	}
	entries, err := readEntries(p, "entries")
	if err != nil {
		return nil, err
	}
	l := &List{Version: version, Entries: make(map[string]Entry, len(entries))}
	for _, e := range entries {
		if _, dup := l.Entries[e.Key]; dup {
			return nil, malformed("key repeated: " + e.Key)
		}
		l.Entries[e.Key] = e
	}
	return l, nil
}

func readDiff(p object) (*Diff, error) {
	d := &Diff{}
	var err error
	if d.From, err = p.integer("from_version", 0, maxInteger); err != nil {
		return nil, err
	}
	if d.To, err = p.integer("to_version", 0, maxInteger); err != nil {
		return nil, err
	}
	if d.To <= d.From {
		return nil, malformed("to_version is not above from_version")
	}
	if d.Added, err = readEntries(p, "added"); err != nil {
		return nil, err
	}
	if d.Changed, err = readEntries(p, "changed"); err != nil {
		return nil, err
	}
	removed, err := p.array("removed")
	if err != nil {
		return nil, err
	}
	for _, item := range removed {
		var key string
		if item[0] != '"' || json.Unmarshal(item, &key) != nil || key == "" {
			return nil, malformed("removed item is not a non-empty string")
		}
		d.Removed = append(d.Removed, key)
	}
	seen := map[string]bool{}
	keys := slices.Clone(d.Removed)
	for _, e := range slices.Concat(d.Added, d.Changed) {
		keys = append(keys, e.Key)
	}
	for _, k := range keys {
		if seen[k] {
			return nil, malformed("key repeated: " + k)
		}
		seen[k] = true
	}
	return d, nil
}

func readEntries(p object, name string) ([]Entry, error) {
	items, err := p.array(name)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(items))
	for _, item := range items {
		e, err := readEntry(item)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// readEntry applies the spec's entry rules 1 to 4.
func readEntry(raw json.RawMessage) (Entry, error) {
	if raw[0] != '{' {
		return Entry{}, malformed("entry is not an object")
	}
	o, err := decodeObject(raw)
	if err != nil {
		return Entry{}, err
	}
	key, err := o.str("key")
	if err != nil || key == "" {
		return Entry{}, malformed("entry key is not a non-empty string")
	}
	if req, present := o["requires"]; present {
		features, ferr := stringArray(req)
		if ferr != nil {
			return Entry{}, malformed("requires is not an array of strings")
		}
		if len(features) > 0 {
			return Entry{Key: key, Opaque: true}, nil
		}
	}
	if ip := net.ParseIP(key); ip == nil || ip.String() != key {
		return Entry{}, malformed("key is not canonical IP text: " + key)
	}
	e := Entry{Key: key}
	if e.Score, err = o.integer("score", 0, 100); err != nil {
		return Entry{}, err
	}
	if e.LastSeen, err = o.time("last_seen"); err != nil {
		return Entry{}, err
	}
	if o.has("classes") {
		classes, cerr := stringArray(o["classes"])
		if cerr != nil {
			return Entry{}, malformed("classes is not an array of strings")
		}
		for _, c := range classes {
			if knownClasses[c] {
				e.Classes = append(e.Classes, c)
			}
		}
	}
	return e, nil
}

// stringArray reads a JSON array of strings; null is not an array.
func stringArray(raw json.RawMessage) ([]string, error) {
	var items []json.RawMessage
	if raw[0] != '[' || json.Unmarshal(raw, &items) != nil {
		return nil, malformed("not an array")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		var s string
		if item[0] != '"' || json.Unmarshal(item, &s) != nil {
			return nil, malformed("array item is not a string")
		}
		out = append(out, s)
	}
	return out, nil
}

// Apply returns the list d gives when applied to l. l is never changed.
func (l *List) Apply(d *Diff) (*List, error) {
	if d.From != l.Version {
		return nil, fmt.Errorf("%w: diff from version %d, list at %d", ErrVersionGap, d.From, l.Version)
	}
	for _, k := range d.Removed {
		if _, held := l.Entries[k]; !held {
			return nil, malformed("removed key not held: " + k)
		}
	}
	for _, e := range d.Changed {
		if _, held := l.Entries[e.Key]; !held {
			return nil, malformed("changed key not held: " + e.Key)
		}
	}
	for _, e := range d.Added {
		if _, held := l.Entries[e.Key]; held {
			return nil, malformed("added key already held: " + e.Key)
		}
	}
	entries := make(map[string]Entry, len(l.Entries)+len(d.Added))
	maps.Copy(entries, l.Entries)
	for _, k := range d.Removed {
		delete(entries, k)
	}
	for _, e := range slices.Concat(d.Changed, d.Added) {
		entries[e.Key] = e
	}
	return &List{
		Version: d.To, MinReader: d.MinReader, IssuedAt: d.IssuedAt, ExpiresAt: d.ExpiresAt,
		Entries: entries,
		Files:   append(slices.Clone(l.Files), d.File),
	}, nil
}
