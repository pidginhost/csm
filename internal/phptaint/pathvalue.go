package phptaint

import (
	"errors"
	"math/bits"
)

// A fetch path is judged by two independent facts about every text it can
// hold: whether that text contains a remote scheme, and what it starts with.
// Both only grow as more possible values are found, and both have few states,
// so repeated appends need no unrolling and the solver always terminates.

// maxLocalityRelations bounds the distinct relations one file can create.
// Real files need a few dozen.
const maxLocalityRelations = 1 << 14

// errLocalityState and errLocalityDepth are analyzer limits: the file was not
// fully examined, which is reported as such.
var (
	errLocalityState = errors.New("locality-state-limit")
	errLocalityDepth = errors.New("locality-depth-limit")
)

// maxSchemeStates bounds the matcher. The transition table is built once from
// remoteSchemes and panics at startup if a new scheme no longer fits.
const maxSchemeStates = 40

// schemeMatcher is one automaton that recognizes every remote scheme in one
// pass. State 0 means no partial match; schemeFound is final.
var schemeMatcher, schemeFound = buildSchemeMatcher(remoteSchemes)

func buildSchemeMatcher(schemes []string) (*[maxSchemeStates][256]uint8, uint8) {
	prefixes := []string{""}
	index := map[string]uint8{"": 0}
	for _, scheme := range schemes {
		for i := 1; i < len(scheme); i++ {
			if _, ok := index[scheme[:i]]; !ok {
				index[scheme[:i]] = uint8(len(prefixes)) // #nosec G115 -- checked against maxSchemeStates below
				prefixes = append(prefixes, scheme[:i])
			}
		}
	}
	if len(prefixes) >= maxSchemeStates {
		panic("phptaint: maxSchemeStates is too small for remoteSchemes")
	}
	found := uint8(len(prefixes)) // #nosec G115 -- bounded by the check above
	whole := make(map[string]bool, len(schemes))
	for _, scheme := range schemes {
		whole[scheme] = true
	}
	var next [maxSchemeStates][256]uint8
	for state, prefix := range prefixes {
		for c := range 256 {
			b := byte(c)
			if 'A' <= b && b <= 'Z' {
				b += 'a' - 'A'
			}
			// The longest suffix that is still a partial match, or a match.
			for text := prefix + string([]byte{b}); text != ""; text = text[1:] {
				if whole[text] {
					next[state][c] = found
					break
				}
				if to, ok := index[text]; ok {
					next[state][c] = to
					break
				}
			}
		}
	}
	for c := range 256 {
		next[found][c] = found
	}
	return &next, found
}

// relation says, for each matcher state before a text, which states can
// follow it. A value with several possible texts unites their relations.
type relation [maxSchemeStates]uint64

// Fixed relation ids. relNone is a value not computed yet, relIdentity the
// empty text, relUnknown any text, and relRemote a text with a remote scheme.
const (
	relNone int32 = iota
	relIdentity
	relUnknown
	relRemote
)

// relationTable interns relations, so a value is one number, and remembers
// how pairs combine.
type relationTable struct {
	relations []relation
	index     map[relation]int32
	composed  map[[2]int32]int32
	united    map[[2]int32]int32
	limit     int
	grow      func() bool
}

func newRelationTable() *relationTable {
	t := &relationTable{
		index:    map[relation]int32{},
		composed: map[[2]int32]int32{},
		united:   map[[2]int32]int32{},
		limit:    maxLocalityRelations,
	}
	var identity, unknown, remote relation
	for state := range identity {
		identity[state] = 1 << state
		unknown[state] = 1 // a partial match does not survive unknown text
		remote[state] = 1 << schemeFound
	}
	unknown[schemeFound] = 1 << schemeFound
	for _, r := range []relation{{}, identity, unknown, remote} {
		t.index[r] = int32(len(t.relations)) // #nosec G115 -- four entries
		t.relations = append(t.relations, r)
	}
	return t
}

func (t *relationTable) intern(r relation) (int32, error) {
	// One alternative with a scheme decides every text built from this value,
	// whatever surrounds it, so the other alternatives no longer matter.
	if r[0]&(1<<schemeFound) != 0 {
		return relRemote, nil
	}
	if id, ok := t.index[r]; ok {
		return id, nil
	}
	if len(t.relations) >= t.limit || t.grow != nil && !t.grow() {
		return relNone, errLocalityState
	}
	id := int32(len(t.relations)) // #nosec G115 -- bounded by limit
	t.index[r] = id
	t.relations = append(t.relations, r)
	return id, nil
}

// literal is the relation of one known text. A scheme can only straddle the
// start of the text within its first bytes: after that, every start state has
// fallen in step with the run from state 0, whose result it shares.
func (t *relationTable) literal(text []byte) (int32, error) {
	head := make([]uint8, 0, 16)
	state := uint8(0)
	for i, c := range text {
		state = schemeMatcher[state][c]
		if i < cap(head) {
			head = append(head, state)
		}
		if state == schemeFound {
			return relRemote, nil
		}
	}
	var r relation
	for start := range r {
		at := uint8(start) // #nosec G115 -- below maxSchemeStates
		for i, c := range text {
			at = schemeMatcher[at][c]
			if at == schemeFound {
				break
			}
			if i < len(head) && at == head[i] {
				at = state
				break
			}
		}
		r[start] = 1 << at
	}
	return t.intern(r)
}

// compose is the text a followed by the text b.
func (t *relationTable) compose(a, b int32) (int32, error) {
	switch {
	case a == relNone || b == relNone:
		return relNone, nil
	case a == relIdentity:
		return b, nil
	case b == relIdentity:
		return a, nil
	case a == relRemote || b == relRemote:
		return relRemote, nil
	}
	key := [2]int32{a, b}
	if id, ok := t.composed[key]; ok {
		return id, nil
	}
	var r relation
	second := &t.relations[b]
	for start, ends := range t.relations[a] {
		for ; ends != 0; ends &= ends - 1 {
			r[start] |= second[bits.TrailingZeros64(ends)]
		}
	}
	id, err := t.intern(r)
	if err == nil && (t.grow == nil || t.grow()) {
		t.composed[key] = id
	}
	return id, err
}

// union is a value that can be either a or b.
func (t *relationTable) union(a, b int32) (int32, error) {
	switch {
	case a == b || b == relNone:
		return a, nil
	case a == relNone:
		return b, nil
	case a == relRemote || b == relRemote:
		return relRemote, nil
	}
	key := [2]int32{min(a, b), max(a, b)}
	if id, ok := t.united[key]; ok {
		return id, nil
	}
	r := t.relations[a]
	for state, ends := range t.relations[b] {
		r[state] |= ends
	}
	id, err := t.intern(r)
	if err == nil && (t.grow == nil || t.grow()) {
		t.united[key] = id
	}
	return id, err
}

func (t *relationTable) remote(id int32) bool { return id == relRemote }

// starts is the set of ways a value's text can begin. A requester picks the
// target only when their text comes first: a request value behind a fixed
// directory or an unknown prefix does not make the path remote.
type starts uint8

const (
	startsEmpty starts = 1 << iota
	startsRequest
	startsOther
	// startsParam is no way to begin but travels with the others: the value
	// depends on a parameter, so a caller can make it something else.
	startsParam
	// Neither are these: some exact text of the value is not recorded, because
	// of a limit or because the text grows in a loop.
	startsCut
	startsGrown

	startsKept = startsParam | startsCut | startsGrown
)

// then is how the text s followed by the text next can begin.
func (s starts) then(next starts) starts {
	if s == 0 || next == 0 {
		return 0
	}
	out := s&^startsEmpty | next&startsKept
	if s&startsEmpty != 0 {
		out |= next
	}
	return out
}
