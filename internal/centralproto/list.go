package centralproto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"
)

// MaxListBytes is the largest list body a reader reads, after decompression.
const MaxListBytes = 64 << 20

// classNames are the classes a level 1 reader knows. It knows no requires
// features, so any non-empty requires makes an entry opaque.
var classNames = [...]string{"bruteforce", "php_relay", "credential_stuffing", "bad_asn_egress", "spam", "web_attack"}

var knownClasses = func() map[string]bool {
	m := make(map[string]bool, len(classNames))
	for _, c := range classNames {
		m[c] = true
	}
	return m
}()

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

type storedListMeta struct {
	List
	EntryCount int
}

// StoredEntryKey keeps IP addresses literal. Opaque keys can exceed a
// database key's size limit. Their digest is longer than any literal key,
// and the stored entry retains the full key for later diffs.
func StoredEntryKey(key string) string {
	if len(key) < sha256.Size*2 {
		return key
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// StoredMeta encodes l without its entries, which a node stores one by one
// with StoredEntry so that a diff rewrites only what it changed.
func (l *List) StoredMeta() ([]byte, error) {
	meta := storedListMeta{List: *l, EntryCount: len(l.Entries)}
	meta.Entries = nil
	return json.Marshal(&meta)
}

// StoredEntry encodes one entry as RestoreList reads it.
func StoredEntry(e Entry) ([]byte, error) { return json.Marshal(e) }

// RestoreList reads the node's decoded list from its local store: meta from
// StoredMeta and the StoredEntry values indexed by StoredEntryKey. The caller must
// recheck the file provenance against its current trust before use.
func RestoreList(meta []byte, entries map[string][]byte) (*List, bool) {
	stored := storedListMeta{EntryCount: -1}
	l := &stored.List
	if err := json.Unmarshal(meta, &stored); err != nil || stored.EntryCount != len(entries) ||
		len(l.Files) == 0 || l.Entries != nil ||
		l.MinReader < 1 || l.MinReader > maxInteger || l.Version < 0 || l.Version > maxInteger {
		return nil, false
	}
	l.Entries = make(map[string]Entry, len(entries))
	for storedKey, raw := range entries {
		var e Entry
		if json.Unmarshal(raw, &e) != nil || e.Key == "" || StoredEntryKey(e.Key) != storedKey {
			return nil, false
		}
		l.Entries[e.Key] = e
		if e.Opaque {
			if e.Score != 0 || len(e.Classes) != 0 || !e.LastSeen.IsZero() {
				return nil, false
			}
			continue
		}
		if ip := net.ParseIP(e.Key); ip == nil || ip.String() != e.Key || e.Score < 0 || e.Score > 100 {
			return nil, false
		}
		for _, class := range e.Classes {
			if !knownClasses[class] {
				return nil, false
			}
		}
	}
	return l, true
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

// ErrMalformedDiff identifies a verified diff whose payload is malformed.
// The node can request a snapshot without retrying unrelated bad responses.
var ErrMalformedDiff = errors.New("invalid diff payload")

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
	l, d, err := readListPayload(f.payload, typ, prov)
	if err != nil && typ == TypeDiff {
		err = fmt.Errorf("%w: %w", ErrMalformedDiff, err)
	}
	return l, d, err
}

func readListPayload(payload []byte, typ string, prov Provenance) (*List, *Diff, error) {
	p, err := decodeObject(payload)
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
	entries, _ := p.get("entries")
	l := &List{Version: version, Entries: make(map[string]Entry, entryCountHint(entries))}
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

// readEntries visits the entries of the array name. The payload already
// passed checkIJSON, so one decoder walks every entry and each member stays
// a slice of the payload: no entry costs a decoder or a map.
func readEntries(p object, name string, visit func(Entry) error) error {
	raw, ok := p.get(name)
	if !ok || raw[0] != '[' {
		return malformed(name + " is not an array")
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	if _, err := dec.ReadToken(); err != nil {
		return malformed("invalid " + name)
	}
	for dec.PeekKind() != ']' {
		if dec.PeekKind() != '{' {
			return malformed("entry is not an object")
		}
		m, err := readEntryMembers(raw, dec)
		if err != nil {
			return err
		}
		e, err := m.entry()
		if err != nil {
			return err
		}
		if err = visit(e); err != nil {
			return err
		}
	}
	return nil
}

// entryCountHint sizes a snapshot's map once, since growing it costs several
// times the body. Stop at the first item too small to be an entry, so the
// rest of an invalid array cannot inflate the map.
func entryCountHint(raw json.RawMessage) int {
	const shortestEntry = len(`{"key":"x","requires":[""]}`)
	if !present(raw) || raw[0] != '[' {
		return 0
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	if _, err := dec.ReadToken(); err != nil {
		return 0
	}
	n := 0
	for dec.PeekKind() == '{' {
		item, err := dec.ReadValue()
		if err != nil || len(item) < shortestEntry {
			break
		}
		n++
	}
	return n
}

// entryMembers are the raw values of the members a level 1 reader reads.
type entryMembers struct {
	key, requires, score, lastSeen, classes json.RawMessage
	hasRequires                             bool
}

func readEntryMembers(raw []byte, dec *jsontext.Decoder) (entryMembers, error) {
	var m entryMembers
	if _, err := dec.ReadToken(); err != nil {
		return m, malformed("invalid entry")
	}
	for dec.PeekKind() != '}' {
		name, err := dec.ReadValue()
		if err != nil {
			return m, malformed("invalid entry")
		}
		dst := m.member(name)
		v, err := fieldValue(raw, dec)
		if err != nil {
			return m, err
		}
		if dst != nil {
			*dst = v
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return m, malformed("invalid entry")
	}
	return m, nil
}

// member returns where the value of the member called name goes, or nil.
func (m *entryMembers) member(name jsontext.Value) *json.RawMessage {
	text, err := strText("entry member name", json.RawMessage(name))
	if err != nil {
		return nil
	}
	switch string(text) {
	case "key":
		return &m.key
	case "requires":
		m.hasRequires = true
		return &m.requires
	case "score":
		return &m.score
	case "last_seen":
		return &m.lastSeen
	case "classes":
		return &m.classes
	}
	return nil
}

// entry applies the spec's entry rules 1 to 4.
func (m entryMembers) entry() (Entry, error) {
	key, err := strValue("key", m.key)
	if err != nil || key == "" {
		return Entry{}, malformed("entry key is not a non-empty string")
	}
	if m.hasRequires {
		opaque := false
		if err = eachRawString("requires", m.requires, func(json.RawMessage) { opaque = true }); err != nil {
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
	if e.Score, err = integerValue("score", m.score, 0, 100); err != nil {
		return Entry{}, err
	}
	if e.LastSeen, err = timeValue("last_seen", m.lastSeen); err != nil {
		return Entry{}, err
	}
	if present(m.classes) {
		e.Classes, err = readClasses(m.classes)
		if err != nil {
			return Entry{}, err
		}
	}
	return e, nil
}

func readClasses(raw json.RawMessage) ([]string, error) {
	// Producers normally send each known class at most once. Readers must
	// also retain repeats, in order, even when they fill a much larger array.
	fill := func(dst []string) (int, error) {
		n := 0
		err := eachRawString("classes", raw, func(item json.RawMessage) {
			if c, ok := knownClass(item); ok {
				if n < len(dst) {
					dst[n] = c
				}
				n++
			}
		})
		return n, err
	}
	var first [len(classNames)]string
	n, err := fill(first[:])
	if err != nil || n == 0 {
		return nil, err
	}
	if n <= len(first) {
		return slices.Clone(first[:n]), nil
	}
	classes := make([]string, n)
	_, err = fill(classes)
	return classes, err
}

// knownClass returns the shared name of a known class given as a raw JSON
// string, so entries do not each hold a copy.
func knownClass(item json.RawMessage) (string, bool) {
	text, err := strText("class", item)
	if err != nil {
		return "", false
	}
	for _, c := range classNames {
		if string(text) == c {
			return c, true
		}
	}
	return "", false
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
