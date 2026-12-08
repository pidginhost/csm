package centralproto

import (
	"encoding/json"
	"fmt"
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

// OpenList reads a list response as one of types, preferring a diff. On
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
	var expected []string
	for _, typ := range []string{TypeDiff, TypeSnapshot} {
		if slices.Contains(types, typ) {
			expected = append(expected, typ)
		}
	}
	typ, prov, err := f.selectType(expected, func(s jwsSig, typ string) (Provenance, bool) {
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
	if typ == TypeDiff {
		d, diffErr := readDiff(p)
		if diffErr != nil {
			return nil, nil, diffErr
		}
		d.MinReader, d.IssuedAt, d.ExpiresAt, d.File = minReader, issuedAt, expiresAt, prov
		return nil, d, nil
	}
	l, err := readSnapshot(p)
	if err != nil {
		return nil, nil, err
	}
	l.MinReader, l.IssuedAt, l.ExpiresAt, l.Files = minReader, issuedAt, expiresAt, []Provenance{prov}
	return l, nil, nil
}

func readSnapshot(p object) (*List, error) {
	version, err := p.integer("version", 0, maxInteger)
	if err != nil {
		return nil, err
	}
	l := &List{Version: version, Entries: make(map[string]Entry)}
	err = readEntries(p, "entries", func(e Entry) error {
		if _, dup := l.Entries[e.Key]; dup {
			return malformed("key repeated in snapshot")
		}
		l.Entries[e.Key] = e
		return nil
	})
	if err != nil {
		return nil, err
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
	seen := map[string]bool{}
	addKey := func(k string) error {
		if seen[k] {
			return malformed("key repeated in diff")
		}
		seen[k] = true
		return nil
	}
	group := func(name string, dst *[]Entry) error {
		return readEntries(p, name, func(e Entry) error {
			if keyErr := addKey(e.Key); keyErr != nil {
				return keyErr
			}
			*dst = append(*dst, e)
			return nil
		})
	}
	if err = group("added", &d.Added); err != nil {
		return nil, err
	}
	if err = group("changed", &d.Changed); err != nil {
		return nil, err
	}
	err = p.eachString("removed", func(k string) error {
		if k == "" {
			return malformed("removed key is empty")
		}
		if keyErr := addKey(k); keyErr != nil {
			return keyErr
		}
		d.Removed = append(d.Removed, k)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return d, nil
}

func readEntries(p object, name string, visit func(Entry) error) error {
	return p.eachItem(name, func(item json.RawMessage) error {
		e, err := readEntry(item)
		if err != nil {
			return err
		}
		return visit(e)
	})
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
	if _, present := o["requires"]; present {
		opaque := false
		err = o.eachString("requires", func(string) error {
			opaque = true
			return nil
		})
		if err != nil {
			return Entry{}, err
		}
		if opaque {
			return Entry{Key: key, Opaque: true}, nil
		}
	}
	if ip := net.ParseIP(key); ip == nil || ip.String() != key {
		return Entry{}, malformed("key is not canonical IP text")
	}
	e := Entry{Key: key}
	if e.Score, err = o.integer("score", 0, 100); err != nil {
		return Entry{}, err
	}
	if e.LastSeen, err = o.time("last_seen"); err != nil {
		return Entry{}, err
	}
	if o.has("classes") {
		err = o.eachString("classes", func(c string) error {
			if knownClasses[c] {
				e.Classes = append(e.Classes, c)
			}
			return nil
		})
		if err != nil {
			return Entry{}, err
		}
	}
	return e, nil
}

// Apply returns the list d gives when applied to l. l is never changed.
func (l *List) Apply(d *Diff) (*List, error) {
	if d.From != l.Version {
		return nil, fmt.Errorf("%w: diff from version %d, list at %d", ErrVersionGap, d.From, l.Version)
	}
	for _, k := range d.Removed {
		if _, held := l.Entries[k]; !held {
			return nil, malformed("removed key not held")
		}
	}
	for _, e := range d.Changed {
		if _, held := l.Entries[e.Key]; !held {
			return nil, malformed("changed key not held")
		}
	}
	for _, e := range d.Added {
		if _, held := l.Entries[e.Key]; held {
			return nil, malformed("added key already held")
		}
	}
	entries := make(map[string]Entry, len(l.Entries)+len(d.Added))
	for k, e := range l.Entries {
		e.Classes = slices.Clone(e.Classes)
		entries[k] = e
	}
	for _, k := range d.Removed {
		delete(entries, k)
	}
	for _, group := range [][]Entry{d.Changed, d.Added} {
		for _, e := range group {
			e.Classes = slices.Clone(e.Classes)
			entries[e.Key] = e
		}
	}
	return &List{
		Version: d.To, MinReader: d.MinReader, IssuedAt: d.IssuedAt, ExpiresAt: d.ExpiresAt,
		Entries: entries,
		Files:   append(slices.Clone(l.Files), d.File),
	}, nil
}
