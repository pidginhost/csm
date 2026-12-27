package jstaint

import (
	"maps"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unsafe"

	"github.com/tdewolff/parse/v2/js"
)

// allocID identifies one abstract allocation instance: a deterministic source
// site plus a recency class. The two classes per site are the current instance
// and a summary of older instances, so the analyzer never invents an unbounded
// runtime-object identity.
type allocID struct {
	site    int
	summary bool
}

type allocSet map[allocID]bool

// value is an abstract value at a program point: scalar taint carried directly
// plus the set of allocation instances the value may reference. Network sinks
// consume only the scalar part, because a URL, body, or header must be a string;
// an object reaches a sink only after a modeled serializer turns its reachable
// field taint into scalar taint.
type value struct {
	scalar taintSet
	allocs allocSet
	// allocOnly is true only when every represented runtime alternative is an
	// allocation. A branch that may instead produce an untracked clean primitive
	// clears it, preventing an object spread or cycle check from acting definite.
	allocOnly bool
	// scheme is the URL scheme this value definitely carries when used as a
	// destination, independent of taint. It gates whether a tainted URL is a
	// network sink.
	scheme schemeState
	// known is what is definite about this value as a name.
	known nameState
	// fns and host are the functions and browser objects the value may be.
	fns  funcSet
	host hostKind
}

// size is the number of entries a merge or copy of v visits.
func (v value) size() int {
	n := len(v.scalar) + len(v.allocs) + min(len(v.fns), maxCallTargets)
	for _, chain := range v.scalar {
		n += len(chain) / 16
	}
	return n
}

// object is the abstract contents of one allocation: statically named fields, an
// array-element field, and a wildcard field for writes whose key is not
// statically known.
type object struct {
	fields   map[string]value
	must     map[string]bool
	elem     value
	wild     value
	wildReq  value
	elemMay  bool
	wildMay  bool
	elemMust bool
	wildMust bool
	array    bool
	// Receiver provenance for network-sink method calls. kind names the platform
	// object this allocation represents; a generic object is never a sink.
	kind objectKind
	// XMLHttpRequest path state: whether an open has been seen on this path, and
	// the taint remembered from that open's URL and any setRequestHeader values.
	xhrOpened bool
	xhrURL    taintSet
	xhrHeader taintSet
	xhrScheme schemeState
	// WebSocket path state: possibly open once a later callback can observe it,
	// definitely closed only when closed on every merged path.
	wsMaybeOpen bool
	wsClosed    bool
	// wildPending is set when a property may lack the value written under an
	// unknown key.
	wildPending bool
	// all caches the union of the properties, which reads with an unknown key
	// need. Every write keeps it right or clears it.
	all *value
	// first and last are the lowest and the highest number of the instances that
	// this may be, see analysis.number. They are zero for an object that has only
	// one name. objectEqual ignores them.
	first, last int
	// owner is the writer token of the single state allowed to mutate this
	// object in place. Zero means frozen: every state must copy before writing.
	// clone() leaves it zero; installers set it. It is bookkeeping, not
	// semantic state, so objectEqual and mergeObject ignore it.
	owner uint64
}

func (o *object) size() int {
	n := len(o.fields) + o.elem.size() + o.wild.size() + o.wildReq.size()
	for _, v := range o.fields {
		n += v.size()
	}
	return n
}

func (o *object) clone() *object {
	n := &object{
		elem:        o.elem,
		wild:        o.wild,
		wildReq:     o.wildReq,
		elemMay:     o.elemMay,
		wildMay:     o.wildMay,
		elemMust:    o.elemMust,
		wildMust:    o.wildMust,
		array:       o.array,
		kind:        o.kind,
		xhrOpened:   o.xhrOpened,
		xhrURL:      o.xhrURL,
		xhrHeader:   o.xhrHeader,
		xhrScheme:   o.xhrScheme,
		wsMaybeOpen: o.wsMaybeOpen,
		wsClosed:    o.wsClosed,
		wildPending: o.wildPending,
		all:         o.all,
		first:       o.first,
		last:        o.last,
	}
	if len(o.fields) != 0 {
		n.fields = make(map[string]value, len(o.fields))
		for k, v := range o.fields {
			n.fields[k] = v
		}
	}
	if len(o.must) != 0 {
		n.must = make(map[string]bool, len(o.must))
		for k := range o.must {
			n.must[k] = true
		}
	}
	return n
}

// stateMutSeq issues globally unique writer tokens. Uniqueness across
// goroutines is all that matters; the values never reach output.
var stateMutSeq atomic.Uint64

func nextMut() uint64 { return stateMutSeq.Add(1) }

// state is the flow-sensitive abstract store at a program point: per-variable
// values and the heap of allocation contents.
// Branch forks clone it; merges union it; loop fixed points compare it.
//
// Clones share the variables and the heap as immutable trees, so clone is O(1)
// instead of a deep heap copy at every branch fork. The per-object owner token
// marks objects this state may mutate in place. Every write must go through
// setEnv/delEnv or mutObject/installObject/shareObject/dropObject; a direct
// write to a shared object corrupts its siblings.
type state struct {
	env  pmap[*value]
	heap pmap[*object]
	// holders lists by allocation the variables and objects that may refer to it,
	// so promotion need not search the whole heap. A listed holder may have lost
	// its reference since. The first slots are not listed, see searchedSlots.
	holders pmap[holderSet]
	// promoted lists by site the current instances that became older ones. See
	// alignInstances.
	promoted pmap[*instances]
	// mut is this state's writer token. An object is mutable in place only
	// when o.owner == s.mut. Cloning and merging hand the heap to a second
	// state, so every side takes a fresh token and thereby abandons in-place
	// rights on every previously owned object.
	mut       uint64
	continues bool
	// work counts the entries this analysis has copied, merged or walked.
	// Every state of one analysis shares it, and the variable numbers.
	work *int
	vars *varNumbers
}

// varNumbers numbers variables for the environment tree. reads, when set, gets
// the key of every entry that is read from a state.
type varNumbers struct {
	ids    map[*js.Var]uint32
	list   []*js.Var
	reads  map[entryKey]struct{}
	unions map[[2]unsafe.Pointer]allocUnion
	sets   map[uint64][]allocSet
	// slots are the variables for held values, of which holding are in use.
	// heldSites counts by allocation site the references that they hold.
	slots     []uint32
	holding   int
	heldSites map[int]int
	// refs and copies count what maxKept bounds.
	refs, copies int
}

func (x *varNumbers) full() bool { return max(x.refs, x.copies) > maxKept }

// keep counts what v brings into memory and returns it with the shared copy of its
// set of references.
func (x *varNumbers) keep(v value) value {
	v.allocs = x.intern(v.allocs)
	x.copies += value{scalar: v.scalar}.size()
	return v
}

// joinAllocs is mergeAllocs for the merges of states, which meet the same pairs
// of sets over and over.
func (x *varNumbers) joinAllocs(a, b allocSet, work *int) allocSet {
	if len(a) == 0 || len(b) == 0 || sameMap(a, b) {
		return mergeAllocs(a, b)
	}
	key := [2]unsafe.Pointer{reflect.ValueOf(a).UnsafePointer(), reflect.ValueOf(b).UnsafePointer()}
	known, ok := x.unions[key]
	if !ok {
		*work += len(a) + len(b)
		// The sets stay with the result, so their addresses are not used again.
		known = allocUnion{a, b, x.intern(mergeAllocs(a, b))}
		x.unions[key] = known
	}
	return known.out
}

type allocUnion struct{ a, b, out allocSet }

// intern returns the one copy of a set that is used for all equal ones.
func (x *varNumbers) intern(s allocSet) allocSet {
	if len(s) == 0 {
		return s
	}
	var hash uint64
	for id := range s {
		h := uint64(heapKey(id)) * 0x9e3779b97f4a7c15
		hash += h ^ h>>29
	}
	for _, known := range x.sets[hash] {
		if allocsEqual(known, s) {
			return known
		}
	}
	x.sets[hash] = append(x.sets[hash], s)
	x.refs += len(s)
	return s
}

// entryKey names an entry of one of a state's trees.
type entryKey struct {
	tree entryTree
	key  uint32
}

type entryTree uint8

const (
	envTree entryTree = iota
	heapTree
	holderTree
)

func (x *varNumbers) read(tree entryTree, key uint32) {
	if x.reads != nil {
		x.reads[entryKey{tree, key}] = struct{}{}
	}
}

func newVarNumbers() *varNumbers {
	return &varNumbers{ids: map[*js.Var]uint32{}, unions: map[[2]unsafe.Pointer]allocUnion{}, sets: map[uint64][]allocSet{}, heldSites: map[int]int{}}
}

func (x *varNumbers) id(cv *js.Var) uint32 {
	id, ok := x.ids[cv]
	if !ok {
		id = uint32(len(x.list)) // #nosec G115 -- bounded by the AST node limit
		x.ids[cv] = id
		x.list = append(x.list, cv)
	}
	return id
}

// holderSet is a set of holderKeys; only the presence of an entry matters.
type holderSet = pmap[*byte]

var held = new(byte)

// A variable and an object are holders under the number they have in their tree.
func varHolder(varID uint32) uint32  { return varID << 1 }
func objectHolder(id allocID) uint32 { return heapKey(id)<<1 | 1 }

// note records that holder now has the references in v.
func (s *state) note(holder uint32, v value) {
	for ref := range v.allocs {
		key := heapKey(ref)
		in, _ := s.holders.get(key)
		if _, known := in.get(holder); !known {
			*s.work++
			if len(v.allocs) > 1 {
				// It takes more than an entry of a set. Values with one object add
				// no more than the code that makes them.
				s.vars.refs += 3
			}
			s.holders = s.holders.set(key, in.set(holder, held))
		}
	}
}

// heapKey numbers an allocation for the heap tree. Rest bindings have negative
// sites.
func heapKey(id allocID) uint32 {
	site, key := id.site, uint32(0)
	if site < 0 {
		site, key = -site, 2
	}
	if id.summary {
		key |= 1
	}
	return key | uint32(site)<<2 // #nosec G115 -- bounded by the AST node limit
}

func heapID(key uint32) allocID {
	site := int(key >> 2)
	if key&2 != 0 {
		site = -site
	}
	return allocID{site: site, summary: key&1 != 0}
}

func newState() *state { return emptyState(new(int), newVarNumbers()) }

func emptyState(work *int, vars *varNumbers) *state {
	*work += stateCost
	return &state{mut: nextMut(), continues: true, work: work, vars: vars}
}

// stateCost is the work of making a state, which is larger than most of the
// entries that are copied or merged.
const stateCost = 3

func (s *state) clone() *state {
	*s.work += stateCost
	s.mut = nextMut()
	return &state{
		env: s.env, heap: s.heap, holders: s.holders, promoted: s.promoted,
		mut:       nextMut(),
		continues: s.continues,
		work:      s.work,
		vars:      s.vars,
	}
}

// replaceWith overwrites s with the contents of src, keeping a stable *state
// identity across a may-execute merge. It adopts src's storage and writer
// token, so src must be a temporary that is never used again.
func (s *state) replaceWith(src *state) { *s = *src }

func (s *state) getEnv(cv *js.Var) value {
	v, _ := s.lookupEnv(cv)
	return v
}

func (s *state) lookupEnv(cv *js.Var) (value, bool) {
	id := s.vars.id(cv)
	s.vars.read(envTree, id)
	v, ok := s.env.get(id)
	if !ok {
		return value{}, false
	}
	return *v, true
}

func (s *state) setEnv(cv *js.Var, v value) {
	*s.work++
	v = s.vars.keep(v)
	id := s.vars.id(cv)
	s.note(varHolder(id), v)
	s.env = s.env.set(id, &v)
}

func (s *state) delEnv(cv *js.Var) {
	if _, ok := s.lookupEnv(cv); ok {
		*s.work++
		s.env = s.env.del(s.vars.ids[cv])
	}
}

// object returns the contents of an allocation for reading, or nil.
func (s *state) object(id allocID) *object {
	key := heapKey(id)
	s.vars.read(heapTree, key)
	o, _ := s.heap.get(key)
	return o
}

// mutObject returns the object at id with in-place write rights for s, copying
// it first when any other state may still reach it. A caller that stores a value
// with references in it must note them.
func (s *state) mutObject(id allocID) *object {
	// A small map takes as much memory as one with eight properties.
	return s.ownObject(id, 8)
}

// ownObject is mutObject for a copy that counts as at least that many properties.
func (s *state) ownObject(id allocID, least int) *object {
	o := s.object(id)
	if o == nil {
		return nil
	}
	if o.owner != s.mut {
		*s.work += 1 + len(o.fields)
		s.vars.copies += max(len(o.fields), least) + len(o.elem.scalar) + len(o.wild.scalar)
		o = o.clone()
		o.owner = s.mut
		s.heap = s.heap.set(heapKey(id), o)
	}
	return o
}

// noteObject records every reference the object at id holds.
func (s *state) noteObject(id allocID, o *object) {
	holder := objectHolder(id)
	*s.work += o.size()
	for _, v := range o.fields {
		s.note(holder, v)
	}
	s.note(holder, o.elem)
	s.note(holder, o.wild)
	s.note(holder, o.wildReq)
}

// installObject publishes an object s built or merged exclusively for itself,
// granting in-place write rights.
func (s *state) installObject(id allocID, o *object) {
	o.owner = s.mut
	*s.work++
	s.vars.copies += len(o.fields)
	s.noteObject(id, o)
	s.heap = s.heap.set(heapKey(id), o)
}

// shareObject publishes an object owned elsewhere without copying. Freezing
// the owner makes every later writer, including s, copy first.
func (s *state) shareObject(id allocID, o *object) {
	o.owner = 0
	*s.work++
	s.noteObject(id, o)
	s.heap = s.heap.set(heapKey(id), o)
}

func (s *state) dropObject(id allocID) {
	*s.work++
	s.heap = s.heap.del(heapKey(id))
}

// mergeAllocs unions two sets. It returns one of them when that holds the other,
// so values that keep meeting stay cheap to compare.
func mergeAllocs(a, b allocSet) allocSet {
	switch {
	case len(b) == 0 || sameMap(a, b):
		return a
	case len(a) == 0:
		return b
	case coversAllocs(a, b):
		return a
	case coversAllocs(b, a):
		return b
	}
	out := make(allocSet, len(a)+len(b))
	maps.Copy(out, a)
	maps.Copy(out, b)
	return out
}

func coversAllocs(a, b allocSet) bool {
	for id := range b {
		if !a[id] {
			return false
		}
	}
	return true
}

func sameMap[M ~map[K]V, K comparable, V any](a, b M) bool {
	return len(a) == len(b) && reflect.ValueOf(a).UnsafePointer() == reflect.ValueOf(b).UnsafePointer()
}

// mergeCost is the number of entries a merge of the values looks at.
func mergeCost(a, b value) int {
	n := 1
	if !sameMap(a.scalar, b.scalar) {
		n += len(a.scalar) + len(b.scalar)
		for _, ts := range []taintSet{a.scalar, b.scalar} {
			for _, chain := range ts {
				n += len(chain) / 16
			}
		}
	}
	if !sameMap(a.allocs, b.allocs) {
		n += len(a.allocs) + len(b.allocs)
	}
	if !a.fns.large() && !b.fns.large() {
		n += len(a.fns) + len(b.fns)
	}
	return n
}

func mergeValue(a, b value) value {
	return value{
		scalar:    mergeTaint(a.scalar, b.scalar),
		allocs:    mergeAllocs(a.allocs, b.allocs),
		allocOnly: a.allocOnly && b.allocOnly,
		scheme:    mergeScheme(a.scheme, b.scheme),
		known:     mergeKnown(a.known, b.known),
		fns:       mergeFuncs(a.fns, b.fns),
		host:      a.host | b.host,
	}
}

// joinValue is mergeValue for the merges of states.
func joinValue(a, b value, vars *varNumbers, work *int) value {
	x, y := a, b
	x.allocs, y.allocs = nil, nil
	*work += mergeCost(x, y)
	out := mergeValue(x, y)
	out.allocs = vars.joinAllocs(a.allocs, b.allocs, work)
	return out
}

// valueUnion owns its maps. Folding many inputs with mergeValue would
// copy all previous entries again for every field or argument.
type valueUnion struct {
	value
	have bool
}

func (u *valueUnion) add(v value) {
	if !u.have {
		u.allocOnly, u.scheme, u.known, u.have = v.allocOnly, v.scheme, v.known, true
	} else {
		u.allocOnly = u.allocOnly && v.allocOnly
		u.scheme = mergeScheme(u.scheme, v.scheme)
		u.known = mergeKnown(u.known, v.known)
	}
	if len(v.allocs) != 0 {
		if u.allocs == nil {
			u.allocs = make(allocSet, len(v.allocs))
		}
		maps.Copy(u.allocs, v.allocs)
	}
	u.scalar.include(v.scalar)
	u.fns = mergeFuncs(u.fns, v.fns)
	u.host |= v.host
}

// widenAbsentValue adds an untracked non-allocation alternative to v. A value
// missing on one path cannot retain a definite allocation or URL scheme.
func widenAbsentValue(v value) value {
	v.allocOnly = false
	v.scheme, v.known = schemeState{}, nameState{}
	return v
}

func mergePresentValue(current value, present bool, next value) value {
	if !present {
		return next
	}
	return mergeValue(current, next)
}

func mergeObject(a, b *object, vars *varNumbers, work *int) *object {
	join := func(x, y value) value { return joinValue(x, y, vars, work) }
	joinPresent := func(x value, present bool, y value) value {
		if !present {
			return y
		}
		return join(x, y)
	}
	*work += len(a.fields) + len(b.fields)
	n := &object{
		elemMay:  a.elemMay || b.elemMay,
		wildMay:  a.wildMay || b.wildMay,
		elemMust: a.elemMust && b.elemMust,
		wildMust: a.wildMust && b.wildMust,
		array:    a.array,
		// The two operands are the same allocation site, so kind agrees; a fresh
		// generic instance from one path defers to the provenance of the other.
		kind:        mergeKind(a.kind, b.kind),
		xhrOpened:   a.xhrOpened || b.xhrOpened,
		xhrURL:      mergeTaint(a.xhrURL, b.xhrURL),
		xhrHeader:   mergeTaint(a.xhrHeader, b.xhrHeader),
		xhrScheme:   mergeXHRScheme(a, b),
		wsMaybeOpen: a.wsMaybeOpen || b.wsMaybeOpen,
		wsClosed:    a.wsClosed && b.wsClosed,
		wildPending: a.wildPending || b.wildPending,
		first:       min(a.first, b.first),
		last:        max(a.last, b.last),
	}
	if a.elemMay {
		n.elem = a.elem
	}
	if b.elemMay {
		n.elem = joinPresent(n.elem, a.elemMay, b.elem)
	}
	if a.wildMay {
		n.wild = a.wild
	}
	if b.wildMay {
		n.wild = joinPresent(n.wild, a.wildMay, b.wild)
	}
	if n.wildMust {
		n.wildReq = join(a.wildReq, b.wildReq)
	}
	if a.all != nil && b.all != nil {
		all := join(*a.all, *b.all)
		n.all = &all
	}
	n.fields = make(map[string]value, len(a.fields)+len(b.fields))
	for k, v := range a.fields {
		if bv, ok := b.fields[k]; ok {
			n.fields[k] = join(v, bv)
		} else if b.wildMay {
			n.fields[k] = join(v, b.wild)
		} else {
			n.fields[k] = v
		}
	}
	for k, v := range b.fields {
		if _, ok := n.fields[k]; !ok {
			if a.wildMay {
				n.fields[k] = join(a.wild, v)
			} else {
				n.fields[k] = v
			}
		}
	}
	for k := range a.must {
		if b.must[k] {
			if n.must == nil {
				n.must = map[string]bool{}
			}
			n.must[k] = true
		}
	}
	return n
}

// mergeXHRScheme joins only paths with an active request. A path where open has
// not run cannot contribute a destination scheme because send cannot issue a
// network request there.
func mergeXHRScheme(a, b *object) schemeState {
	switch {
	case !a.xhrOpened:
		return b.xhrScheme
	case !b.xhrOpened:
		return a.xhrScheme
	default:
		return mergeScheme(a.xhrScheme, b.xhrScheme)
	}
}

// instances lists the earlier current instances of a site, the last one first.
type instances struct {
	born, count int
	older       *instances
}

func (x *instances) len() int {
	if x == nil {
		return 0
	}
	return x.count
}

// alignInstances gives an object that both states know the same name in both. A
// path on which a site ran again calls the instance from before an older one, so
// the other path has to call it that too. Otherwise it would become one object
// with the new one. An instance that only one path made stays the current one, and
// so does one that the other path replaced everywhere.
func alignInstances(a, b *state) {
	states := [2]*state{a, b}
	var older [2][]int
	// more is the longer list of a site, and count what the state of side has.
	behind := func(side int, key uint32, more *instances, count int) (*instances, bool) {
		if cur := states[side].object(heapID(key)); cur != nil {
			*a.work += more.count - count
			next := more
			for next.count > count+1 {
				next = next.older
			}
			if next.born == cur.last && !sameUsers(states[side], states[1-side], heapID(key).site) {
				older[side] = append(older[side], heapID(key).site)
			}
		}
		return more, true
	}
	lists := pmerge[*instances]{
		work:  a.work,
		onlyA: func(key uint32, x *instances) (*instances, bool) { return behind(1, key, x, 0) },
		onlyB: func(key uint32, y *instances) (*instances, bool) { return behind(0, key, y, 0) },
		both: func(key uint32, x, y *instances) (*instances, bool) {
			if x.count < y.count {
				return behind(0, key, y, x.count)
			} else if y.count < x.count {
				return behind(1, key, x, y.count)
			}
			return x, true
		},
	}
	promoted := lists.merge(a.promoted, b.promoted)
	for side, s := range states {
		for _, site := range older[side] {
			s.promoteCurrent(site)
		}
		s.promoted = promoted
	}
}

// sameUsers reports whether the same variables and objects refer to the current
// instance of the site in both states, and nothing in the state ahead refers to an
// older one. One name then does for both instances, and a write to it is certain.
func sameUsers(behind, ahead *state, site int) bool {
	id := allocID{site: site}
	return behind.vars.heldSites[site] == 0 && len(ahead.users(allocID{site: site, summary: true}, 1)) == 0 &&
		slices.Equal(behind.users(id, math.MaxInt), ahead.users(id, math.MaxInt))
}

// users returns the holders that refer to the object now, but not more than limit.
func (s *state) users(id allocID, limit int) []uint32 {
	var out []uint32
	refers := func(v value) bool { return v.allocs[id] }
	in, _ := s.holders.get(heapKey(id))
	in.each(func(holder uint32, _ *byte) {
		if len(out) == limit {
			return
		}
		*s.work++
		used := false
		if holder&1 == 0 {
			v, ok := s.env.get(holder >> 1)
			used = ok && refers(*v)
		} else if o, ok := s.heap.get(holder >> 1); ok {
			*s.work += len(o.fields)
			used = refers(o.elem) || refers(o.wild) || refers(o.wildReq) || anyValue(o.fields, refers)
		}
		if used {
			out = append(out, holder)
		}
	})
	return out
}

// mergeResults is mergeState for two paths that each end with a value. The merge
// can rename the objects of the value, so it waits in its state.
func mergeResults(a *state, av value, b *state, bv value) (*state, value) {
	if a.promoted != b.promoted && a.continues && b.continues && len(av.allocs)+len(bv.allocs) != 0 {
		a, b = a.clone(), b.clone()
		ah, bh := a.hold(av), b.hold(bv)
		alignInstances(a, b)
		bv, av = b.release(bh), a.release(ah)
	}
	return mergeState(a, b), mergeValue(av, bv)
}

// neutral returns a value that changes nothing when it is merged with v.
func (v value) neutral() value {
	return value{allocOnly: v.allocOnly, scheme: v.scheme, known: v.known}
}

func mergeState(a, b *state) *state {
	if !a.continues && b.continues {
		return b.clone()
	}
	if a.continues && !b.continues {
		return a.clone()
	}
	if a.promoted != b.promoted {
		a, b = a.clone(), b.clone()
		alignInstances(a, b)
	}
	// The result shares the objects of both sides, so neither may write to them
	// in place any more.
	a.mut, b.mut = nextMut(), nextMut()
	n := &state{mut: nextMut(), continues: a.continues || b.continues, promoted: a.promoted, work: a.work, vars: a.vars}
	widen := func(_ uint32, v *value) (*value, bool) { return widenStored(v) }
	env := pmerge[*value]{onlyA: widen, onlyB: widen, work: n.work, both: func(_ uint32, av, bv *value) (*value, bool) {
		return mergeStored(av, bv, n.vars, n.work)
	}}
	n.env = env.merge(a.env, b.env)
	// Objects present on one side only are shared into the merged state; only
	// genuinely diverged objects are merged into a fresh object the result owns.
	heap := pmerge[*object]{work: n.work, both: func(_ uint32, ao, bo *object) (*object, bool) {
		m := mergeObject(ao, bo, n.vars, n.work)
		switch {
		case m.same(ao):
			return ao, true
		case m.same(bo):
			return bo, true
		}
		m.owner = n.mut
		return m, true
	}}
	n.heap = heap.merge(a.heap, b.heap)
	n.holders = mergeHolders(a.holders, b.holders, n.work)
	return n
}

func mergeHolders(a, b pmap[holderSet], work *int) pmap[holderSet] {
	sets := pmerge[*byte]{work: work, both: func(_ uint32, v, _ *byte) (*byte, bool) { return v, true }}
	all := pmerge[holderSet]{work: work, both: func(_ uint32, x, y holderSet) (holderSet, bool) {
		return sets.merge(x, y), true
	}}
	return all.merge(a, b)
}

// widenStored and mergeStored keep the stored value when it does not change, so
// that later merges still see it as shared.
func widenStored(v *value) (*value, bool) {
	if v.allocOnly || v.scheme.set || v.known != (nameState{}) {
		wide := widenAbsentValue(*v)
		v = &wide
	}
	return v, storable(*v)
}

func mergeStored(a, b *value, vars *varNumbers, work *int) (*value, bool) {
	merged := joinValue(*a, *b, vars, work)
	switch {
	case valueEqual(merged, *a):
		return a, storable(*a)
	case valueEqual(merged, *b):
		return b, storable(*b)
	}
	return &merged, storable(merged)
}

func allocsEqual(a, b allocSet) bool {
	if len(a) != len(b) {
		return false
	}
	if sameMap(a, b) {
		return true
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func valueEqual(a, b value) bool {
	return a.allocOnly == b.allocOnly && a.scheme == b.scheme && a.known == b.known && a.host == b.host && sameFuncs(a.fns, b.fns) &&
		taintEqual(a.scalar, b.scalar) && allocsEqual(a.allocs, b.allocs)
}

func objectEqual(a, b *object) bool {
	if a.array != b.array || a.elemMay != b.elemMay || a.wildMay != b.wildMay ||
		a.elemMust != b.elemMust || a.wildMust != b.wildMust ||
		a.kind != b.kind || a.xhrOpened != b.xhrOpened ||
		a.wsMaybeOpen != b.wsMaybeOpen || a.wsClosed != b.wsClosed ||
		a.xhrScheme != b.xhrScheme ||
		!taintEqual(a.xhrURL, b.xhrURL) || !taintEqual(a.xhrHeader, b.xhrHeader) ||
		len(a.must) != len(b.must) || !valueEqual(a.elem, b.elem) ||
		!valueEqual(a.wildReq, b.wildReq) ||
		!valueEqual(a.wild, b.wild) || len(a.fields) != len(b.fields) {
		return false
	}
	for k := range a.must {
		if !b.must[k] {
			return false
		}
	}
	for k, va := range a.fields {
		vb, ok := b.fields[k]
		if !ok || !valueEqual(va, vb) {
			return false
		}
	}
	return true
}

// same reports whether a and b are equal and may be the same instances.
func (a *object) same(b *object) bool {
	return a.first == b.first && a.last == b.last && objectEqual(a, b)
}

func stateEqual(a, b *state) bool {
	if a.continues != b.continues {
		return false
	}
	sameValue := func(va, vb *value) bool { return va == vb || valueEqual(*va, *vb) }
	sameObject := func(oa, ob *object) bool { return oa == ob || oa.same(ob) }
	return pmapEqual(a.env, b.env, sameValue, a.work) && pmapEqual(a.heap, b.heap, sameObject, a.work)
}

// fieldKind selects which slot of an object a member access reaches.
type fieldKind uint8

const (
	fieldNamed fieldKind = iota
	fieldElem
	fieldWild
)

type fieldKey struct {
	kind fieldKind
	name string
}

// fieldKeyOf classifies a member-access key expression. A static string or
// identifier names a field, a numeric literal index is an array element, and an
// unresolved computed key is the wildcard.
func fieldKeyOf(key js.IExpr) fieldKey {
	key = ungroupExpr(key)
	if name, ok := staticStringOrIdent(key); ok {
		return fieldKeyOfName(name)
	}
	if name, ok := numericPropertyNameOf(key); ok {
		return fieldKeyOfName(name)
	}
	return fieldKey{kind: fieldWild}
}

func fieldKeyOfName(name string) fieldKey {
	if isArrayIndexName(name) {
		return fieldKey{kind: fieldElem, name: name}
	}
	return fieldKey{kind: fieldNamed, name: name}
}

func numericPropertyNameOf(expr js.IExpr) (string, bool) {
	negative := false
	for {
		u, ok := ungroupExpr(expr).(*js.UnaryExpr)
		if !ok || (u.Op != js.PosToken && u.Op != js.NegToken) {
			break
		}
		if u.Op == js.NegToken {
			negative = !negative
		}
		expr = u.X
	}
	lit, ok := ungroupExpr(expr).(*js.LiteralExpr)
	if !ok || (lit.TokenType != js.IntegerToken && lit.TokenType != js.DecimalToken) {
		return "", false
	}
	name := numericPropertyName(lit)
	if name == "" {
		return "", false
	}
	if negative && name != "0" {
		name = "-" + name
	}
	return name, true
}

func numericPropertyName(lit *js.LiteralExpr) string {
	raw := strings.ReplaceAll(string(lit.Data), "_", "")
	if strings.HasSuffix(raw, "n") {
		integer := new(big.Int)
		if _, ok := integer.SetString(strings.TrimSuffix(raw, "n"), 0); ok {
			return integer.String()
		}
		return ""
	}
	if lit.TokenType == js.IntegerToken {
		if n, err := strconv.ParseUint(raw, 0, 64); err == nil {
			return jsNumberPropertyName(float64(n))
		}
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsInf(n, 0) || math.IsNaN(n) {
		return ""
	}
	return jsNumberPropertyName(n)
}

func jsNumberPropertyName(n float64) string {
	if n == 0 {
		return "0"
	}
	abs := math.Abs(n)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	s := strconv.FormatFloat(n, 'e', -1, 64)
	parts := strings.SplitN(s, "e", 2)
	exponent, err := strconv.Atoi(parts[1])
	if err != nil {
		return ""
	}
	return parts[0] + "e" + fmtSignedExponent(exponent)
}

func fmtSignedExponent(exponent int) string {
	if exponent >= 0 {
		return "+" + strconv.Itoa(exponent)
	}
	return strconv.Itoa(exponent)
}

// isArrayIndexName reports whether a string is a canonical JavaScript array
// index. Bracket access coerces both 0 and "0" to the same property key.
func isArrayIndexName(name string) bool {
	if name == "" || (len(name) > 1 && name[0] == '0') {
		return false
	}
	for i := range name {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(name, 10, 32)
	return err == nil && n < 1<<32-1
}

// union returns what a read with an unknown key can give.
func (o *object) union(vars *varNumbers, work *int) value {
	if o.all == nil {
		*work += o.size()
		all, _ := getField(o, fieldKey{kind: fieldWild})
		all = vars.keep(all)
		o.all = &all
	}
	return *o.all
}

// getField reads one field of an object. A static named read and a wildcard read
// both consume the wildcard, because a wildcard write may have set any property.
func getField(o *object, key fieldKey) (value, bool) {
	switch key.kind {
	case fieldNamed:
		if v, ok := o.fields[key.name]; ok {
			return v, o.must[key.name]
		}
		if o.wildMay {
			return o.wild, false
		}
		return value{}, false
	case fieldElem:
		if key.name != "" {
			if v, ok := o.fields[key.name]; ok {
				return v, o.must[key.name]
			}
		}
		var out value
		have := false
		if o.elemMay {
			out, have = mergePresentValue(out, have, o.elem), true
		}
		if o.wildMay {
			out = mergePresentValue(out, have, o.wild)
		}
		return out, false
	default:
		if o.all != nil {
			return *o.all, false
		}
		var out valueUnion
		if o.elemMay {
			out.add(o.elem)
		}
		if o.wildMay {
			out.add(o.wild)
		}
		for name, fv := range o.fields {
			if name != protoField {
				out.add(fv)
			}
		}
		return out.value, false
	}
}

// widenUnion adds a value written to a property to the cached union.
func (o *object) widenUnion(v value) {
	if o.all != nil {
		all := mergeValue(*o.all, v)
		o.all = &all
	}
}

func (o *object) setNamed(name string, v value, strong bool) {
	switch old, ok := o.fields[name]; {
	case name == protoField:
	case strong && ok && (old.size() != 0 || old.host != 0):
		o.all = nil
	case strong || ok:
		o.widenUnion(v)
	default:
		o.widenUnion(mergeValue(o.wild, v))
	}
	if o.fields == nil {
		o.fields = map[string]value{}
	}
	if strong {
		o.fields[name] = v
		o.wildPending = o.wildPending || o.wildMay
		// A preceding wildcard write may have selected this exact property, so it
		// is no longer certain that an unresolved field remains after overwrite.
		o.wildMust = false
		o.wildReq = value{}
		if o.must == nil {
			o.must = map[string]bool{}
		}
		o.must[name] = true
	} else {
		if o.wildMust {
			// The weak write may select the required unresolved property. Preserve
			// both its old value and the overwrite as runtime alternatives.
			o.wildReq = mergeValue(o.wildReq, v)
		}
		old, ok := o.fields[name]
		if !ok {
			old = o.wild
		}
		o.fields[name] = mergeValue(old, v)
	}
}

func (o *object) deleteNamed(name string) {
	o.all = nil
	// The required unresolved property may be the deleted name. Other unresolved
	// properties remain possible, but none remains certain after this delete.
	o.wildMust = false
	o.wildReq = value{}
	if o.wildMay {
		// Keep a clean tombstone so the deleted property does not expose an older
		// unresolved write. A later wildcard write folds into the tombstone again.
		if o.fields == nil {
			o.fields = map[string]value{}
		}
		o.fields[name] = value{}
		o.wildPending = true
	} else {
		delete(o.fields, name)
	}
	delete(o.must, name)
}

func (o *object) weakElem(v value, definite bool) {
	o.widenUnion(v)
	o.elem, o.elemMay = mergePresentValue(o.elem, o.elemMay, v), true
	if definite {
		o.elemMust = true
	}
}

// writeWild applies a write whose key is unresolved. Existing named fields must
// absorb it because the key may select any of them; a later strong named write
// can then replace that field without clearing the wildcard for other names.
func (a *analysis) writeWild(o *object, v value, definite bool) {
	wild := mergePresentValue(o.wild, o.wildMay, v)
	absorbed := o.wildMay && !o.wildPending && valueEqual(wild, o.wild)
	a.budget.work += o.wild.size() + v.size()
	if definite {
		o.wildMust = true
		o.wildReq = v
	} else if o.wildMust {
		o.wildReq = mergeValue(o.wildReq, v)
	}
	if absorbed {
		return
	}
	a.budget.work += o.size() + len(o.fields)*v.size()
	if !a.alive() {
		return
	}
	o.widenUnion(v)
	o.wild, o.wildMay = wild, true
	// A property that was overwritten since still lacks the earlier values.
	o.wildPending = o.wildPending && !valueEqual(wild, v)
	for k, fv := range o.fields {
		if a.vars.full() {
			return
		}
		o.fields[k] = a.vars.keep(joinValue(fv, v, a.vars, &a.budget.work))
	}
}
