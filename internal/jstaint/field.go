package jstaint

import (
	"maps"
	"reflect"
	"slices"
	"strconv"
	"unsafe"

	"github.com/tdewolff/parse/v2/js"
)

// allocate installs a fresh instance at site and returns a value referencing it.
// Inside a loop the instance is summarized, because the site can produce many
// runtime objects; otherwise it is the current singleton for this control-flow
// path. A prior current instance at the same site is promoted to the summary
// class first, so a re-allocation cannot clear taint on an earlier instance that
// was aliased or published.
func (a *analysis) allocate(st *state, site int, inLoop bool) value {
	st.promoteCurrent(site)
	return a.installLiteral(st, site, inLoop, &object{})
}

// installLiteral publishes a fully evaluated object or array literal at its
// allocation site. Building it separately preserves construction semantics
// before loop instances are merged into a summary.
func (a *analysis) installLiteral(st *state, site int, inLoop bool, fresh *object) value {
	id := allocID{site: site, summary: inLoop}
	fresh.first = a.number(origin{within: a.within, alloc: site})
	fresh.last = fresh.first
	if inLoop {
		if old := st.object(id); old != nil {
			fresh = mergeObject(old, fresh, st.vars, st.work)
		}
	}
	st.installObject(id, fresh)
	a.fact()
	return value{allocs: st.vars.intern(allocSet{id: true}), allocOnly: true}
}

// promoteCurrent moves any current instance at site into the summary class and
// rewrites every reference to it. This is how two recency classes model an
// unbounded number of runtime objects: the escaped or aliased earlier object
// survives in the summary while a fresh current instance takes its place.
func (s *state) promoteCurrent(site int) {
	from := allocID{site: site, summary: false}
	cur := s.object(from)
	if cur == nil {
		return
	}
	s.rename(from, allocID{site: site, summary: true})
	key := heapKey(from)
	older, _ := s.promoted.get(key)
	s.promoted = s.promoted.set(key, &instances{born: cur.last, count: older.len() + 1, older: older})
}

// rename moves the object at from to another name, or into the object that has
// that name. One that nothing refers to is gone.
func (s *state) rename(from, to allocID) {
	if s.vars.full() {
		// Each one can copy every set again.
		return
	}
	if rewriteAlloc(s, from, to) {
		// The object can refer to itself.
		s.addObject(to, s.object(from))
	}
	s.dropObject(from)
}

// addObject publishes o under a name that others may have too.
func (s *state) addObject(id allocID, o *object) {
	if ex := s.object(id); ex != nil {
		s.installObject(id, mergeObject(ex, o, s.vars, s.work))
	} else {
		s.shareObject(id, o)
	}
}

// rewriteAlloc reports whether anything referred to from.
func rewriteAlloc(st *state, from, to allocID) bool {
	used := rewriteRefs(st, from, func(refs allocSet) (allocSet, bool) {
		if !refs[from] {
			return refs, false
		}
		return st.vars.intern(replaceAlloc(refs, from, to)), true
	})
	if !used {
		st.holders = st.holders.del(heapKey(from))
		return false
	}
	// What referred to one now refers to the other.
	old, _ := st.holders.get(heapKey(from))
	in, _ := st.holders.get(heapKey(to))
	sets := pmerge[*byte]{work: st.work, both: func(_ uint32, v, _ *byte) (*byte, bool) { return v, true }}
	st.holders = st.holders.set(heapKey(to), sets.merge(in, old)).del(heapKey(from))
	return true
}

// rewriteRefs applies rewrite to every set of references that may contain id.
// Many values share one set, which is rewritten once. It reports whether any was
// changed.
func rewriteRefs(st *state, id allocID, rewrite func(allocSet) (allocSet, bool)) bool {
	used := false
	type outcome struct {
		// The old set stays here, so its address is not used again.
		old, refs allocSet
		changed   bool
	}
	known := map[unsafe.Pointer]outcome{}
	apply := func(v *value) bool {
		if len(v.allocs) == 0 {
			return false
		}
		key := reflect.ValueOf(v.allocs).UnsafePointer()
		out, ok := known[key]
		if !ok {
			*st.work += len(v.allocs)
			out.old = v.allocs
			out.refs, out.changed = rewrite(v.allocs)
			known[key] = out
		}
		v.allocs = out.refs
		return out.changed
	}
	if st.vars.heldSites[id.site] != 0 {
		searched := st.vars.slots[:min(st.vars.holding, searchedSlots)]
		*st.work += len(searched)
		for _, slot := range searched {
			if waiting, ok := st.env.get(slot); ok {
				if v := *waiting; apply(&v) {
					used = true
					st.env = st.env.set(slot, &v)
				}
			}
		}
	}
	st.vars.read(holderTree, heapKey(id))
	in, _ := st.holders.get(heapKey(id))
	in.each(func(holder uint32, _ *byte) {
		*st.work++
		key := holder >> 1
		if holder&1 == 0 {
			st.vars.read(envTree, key)
			if stored, ok := st.env.get(key); ok {
				if v := *stored; apply(&v) {
					used = true
					st.env = st.env.set(key, &v)
				}
			}
			return
		}
		st.vars.read(heapTree, key)
		o, ok := st.heap.get(key)
		if !ok {
			return
		}
		if !slices.ContainsFunc([]value{o.proto, o.elem, o.wild, o.wildReq}, func(v value) bool { return apply(&v) }) &&
			!anyValue(o.fields, st.work, func(v value) bool { return apply(&v) }) {
			return
		}
		used = true
		o = st.mutObject(heapID(key))
		if o.all != nil {
			all := *o.all
			apply(&all)
			o.all = &all
		}
		o.fields.change(st.vars, st.work, func(v value) value {
			apply(&v)
			return v
		})
		apply(&o.proto)
		apply(&o.elem)
		apply(&o.wild)
		apply(&o.wildReq)
	})
	return used
}

func anyValue(fields fieldMap, work *int, match func(value) bool) bool {
	for _, f := range fields.all {
		*work++
		if match(f.value) {
			return true
		}
	}
	return false
}

func replaceAlloc(s allocSet, from, to allocID) allocSet {
	out := maps.Clone(s)
	delete(out, from)
	out[to] = true
	return out
}

// writeField taints one field on the receiver's allocations. A clean write is a
// strong update (it can clear taint) only when the receiver is exactly one
// current instance; a summary field or a receiver with several possible
// allocations is weak-updated, so it cannot lose taint an aliased path still
// carries. Statically known array indexes are distinct fields; unresolved array
// elements and wildcard writes stay weak because they can represent many keys.
func (a *analysis) writeField(st *state, recv value, key fieldKey, rhs value) {
	a.writeProperty(st, recv, key, rhs, false)
}

func (a *analysis) writeProperty(st *state, recv value, key fieldKey, rhs value, null bool) {
	ids := recv.allocs
	if len(ids) == 0 && len(rhs.scalar) != 0 {
		a.keyLost = true
	}
	if a.tooMany(recv.fns) && a.keysOrSends(rhs, st) {
		a.unfollowed = true
	}
	strong := recv.allocOnly && len(ids) == 1 && soleCurrent(recv.allocs)
	if strong {
		a.beforeFieldWrite(st, ids, key, rhs)
	}
	for id := range ids {
		o := st.mutObject(id)
		if o == nil {
			o = &object{}
			st.installObject(id, o)
		}
		if o.kind == kindText {
			o.weakElem(value{scalar: a.text(st, rhs)}, false)
			continue
		}
		st.note(objectHolder(id), rhs)
		switch {
		case key.name == protoField:
			own := o.fields.get(protoField)
			if own != nil && own.must {
				// A data property shadows the inherited prototype setter.
				o.setNamed(st, key.name, rhs, strong)
				break
			}
			proto := value{allocs: rhs.allocs}
			if !strong || own != nil || !rhs.allocOnly && !null {
				// The setter ignores primitive values other than null.
				proto = joinValue(o.proto, proto, st.vars, st.work)
			}
			o.proto = proto
			if own != nil || len(rhs.scalar) != 0 {
				// An object without a prototype keeps it as an ordinary property.
				o.setNamed(st, key.name, rhs, false)
			}
		case key.kind == fieldNamed || key.name != "":
			o.setNamed(st, key.name, rhs, strong && !id.summary)
		case key.kind == fieldElem:
			o.updateIndexes(st, rhs, false)
			o.weakElem(rhs, strong && !id.summary)
		default:
			a.writeWild(o, rhs, strong && !id.summary)
			if !a.alive() {
				return
			}
		}
	}
	a.fact()
}

// A write to an unknown index can also overwrite any known index.
func (o *object) updateIndexes(st *state, v value, strong bool) {
	for name := range o.fields.all {
		*st.work++
		if isArrayIndexName(name) {
			o.setNamed(st, name, v, strong)
		}
	}
}

// Only the last element can be gone. A position below one that surely
// exists retains both its identity and its known text.
func (o *object) popIndexes(st *state) {
	// A push can put the last element in the set of unknown indexes.
	o.elemMust = false
	o.elem.known = nameState{}
	var last uint64
	for name, f := range o.fields.all {
		*st.work++
		if f.must && isArrayIndexName(name) {
			n, _ := strconv.ParseUint(name, 10, 32)
			last = max(last, n)
		}
	}
	for name, f := range o.fields.all {
		*st.work++
		if !isArrayIndexName(name) {
			continue
		}
		n, _ := strconv.ParseUint(name, 10, 32)
		if f.must && n < last {
			continue
		}
		v := f.value
		v.known = nameState{}
		o.fields.set(st.vars, name, v, false)
	}
	o.all = nil
}

// beforeFieldWrite is beforeWrite for a property of the objects.
func (a *analysis) beforeFieldWrite(st *state, ids map[allocID]bool, key fieldKey, next value) {
	if len(a.broken) == 0 || key.name == "" {
		return
	}
	for id := range ids {
		if o, _ := st.heap.get(heapKey(id)); o != nil {
			a.beforeWrite(st, place{id: id, name: key.name}, o.fields.value(key.name), next)
		}
	}
}

// deleteField removes one statically known field when the receiver is a lone
// current instance. A delete through a summary or ambiguous receiver is a weak
// update, so it cannot prove that every represented runtime field disappeared.
func (a *analysis) deleteField(st *state, recv value, key fieldKey) {
	ids := recv.allocs
	if !recv.allocOnly || len(ids) != 1 || !soleCurrent(recv.allocs) {
		return
	}
	a.beforeFieldWrite(st, ids, key, value{})
	for id := range ids {
		o := st.mutObject(id)
		if o == nil {
			return
		}
		switch key.kind {
		case fieldNamed:
			o.deleteNamed(st.vars, key.name)
		case fieldElem:
			if key.name == "" {
				return
			}
			o.deleteNamed(st.vars, key.name)
		default:
			return
		}
		a.fact()
	}
}

func soleCurrent(s allocSet) bool {
	for ref := range s {
		if ref.summary {
			return false
		}
	}
	return len(s) != 0
}

// readField reads one field across every allocation the receiver may reference.
func (a *analysis) readField(st *state, recv value, key fieldKey) value {
	var out, parents valueUnion
	definiteAlloc := recv.allocOnly && len(recv.allocs) != 0
	definiteField := definiteAlloc
	for ref := range recv.allocs {
		o := st.object(ref)
		if o == nil {
			definiteAlloc = false
			definiteField = false
			continue
		}
		if key.kind == fieldWild {
			*st.work += o.union(st.vars, st.work).size()
		}
		fv, definite := getField(o, key)
		if o.kind == kindText {
			// Part of the content, or a view of the object such as searchParams.
			fv, definite = value{scalar: o.elem.scalar, allocs: allocSet{ref: true}}, false
		}
		if !definite && key.kind == fieldNamed && len(o.proto.allocs) != 0 {
			parents.add(o.proto)
		}
		if len(recv.allocs) == 1 {
			out.value, out.have = fv, true
		} else {
			out.add(fv)
		}
		if !definite || !fv.allocOnly {
			definiteAlloc = false
		}
		if !definite {
			definiteField = false
		}
	}
	result := out.finish()
	if v, ok := a.inherited(st, parents.finish(), key); ok {
		result = mergePresentValue(result, out.have, v)
	}
	result.allocOnly = definiteAlloc
	if !definiteField {
		result.scheme, result.known = schemeState{}, nameState{}
	}
	return result
}

func fieldDefinitelyPresent(st *state, recv value, key fieldKey) bool {
	if !recv.allocOnly || len(recv.allocs) == 0 {
		return false
	}
	for ref := range recv.allocs {
		o := st.object(ref)
		if o == nil {
			return false
		}
		if _, definite := getField(o, key); !definite {
			return false
		}
	}
	return true
}

// serializeStringify returns the scalar taint JSON.stringify(v) would carry.
// Reachable field taint is folded in by an iterative graph walk. An
// allocation whose reachable graph contains a cycle contributes no value, because
// the runtime throws before producing output; a union that also holds an acyclic
// alternative keeps the acyclic taint. The walk is iterative because a heap graph
// built through assignments can be far deeper than the AST, and a recursive walk
// could overflow the Go stack, a fatal error recover cannot intercept.
func (a *analysis) serializeStringify(st *state, v value) taintSet {
	var out taintSet
	out.include(v.scalar)
	for ref := range v.allocs {
		if ts, cyclic := a.walkStringify(st, ref); !cyclic {
			out.include(ts)
		}
	}
	return out
}

// skipGetters notes that a conversion of the whole object does not run its
// getters, so their result is unknown.
func (a *analysis) skipGetters(st *state, o *object) {
	a.skipAccessors(st, o.union(st.vars, st.work).getters)
}

func (a *analysis) skipAccessors(st *state, getters funcSet) {
	*st.work += len(getters)
	a.lostGetter = a.lostGetter || len(getters) != 0
	a.unfollowed = a.unfollowed || slices.ContainsFunc(getters, func(fn *funcInfo) bool { return fn.relevant })
}

// Converting an object can call user code, including a method inherited
// from its class. Like a skipped getter this can return a key. The default
// conversion is still followed: the method may be absent on some path, or
// return the same fields.
func (a *analysis) noteConversion(st *state, o *object, name string) {
	var method value
	own := o.fields.get(name)
	if own != nil {
		method = own.value
	}
	if (own == nil || !own.must) && len(o.proto.allocs) != 0 {
		parent, _ := a.inherited(st, o.proto, fieldKeyOfName(name))
		method = mergeValue(method, parent)
	}
	if len(method.fns) == 0 && len(method.getters) == 0 {
		return
	}
	if !a.eventBound {
		if a.root >= 0 {
			a.reach.roots[a.root].converts = true
		}
		// Before an event exists, only a method that itself handles
		// keys or sends data matters. Other listeners are common.
		*st.work += len(method.fns) + len(method.getters)
		matters := func(fn *funcInfo) bool { return fn.relevant }
		a.unfollowed = a.unfollowed || slices.ContainsFunc(method.fns, matters) || slices.ContainsFunc(method.getters, matters)
		return
	}
	// A conversion can use its receiver, prototype and closed-over
	// variables. A key read elsewhere in the bundle need not reach it.
	a.unfollowed = a.unfollowed || a.relevantValues(st, []value{o.union(st.vars, st.work), o.proto}, true)
}

type stringifySlot struct {
	value      value
	optional   bool
	collection bool
}

func stringifyValues(o *object) []stringifySlot {
	var values []stringifySlot
	for name, f := range o.fields.all {
		if !o.array || isArrayIndexName(name) {
			values = append(values, stringifySlot{value: f.value, optional: !f.must})
		}
	}
	if o.elemMay {
		values = append(values, stringifySlot{
			value: o.elem, optional: !o.elemMust, collection: true,
		})
	}
	if o.wildMay {
		values = append(values, stringifySlot{value: o.wild, optional: true})
	}
	if o.wildMust && !o.array {
		values = append(values, stringifySlot{value: o.wildReq})
	}
	return values
}

func arrayNeighbors(o *object, addScalar func(taintSet)) []allocID {
	if !o.array {
		return nil
	}
	var nbrs []allocID
	collect := func(v value) {
		addScalar(v.scalar)
		for aid := range v.allocs {
			nbrs = append(nbrs, aid)
		}
	}
	for name, f := range o.fields.all {
		if isArrayIndexName(name) {
			collect(f.value)
		}
	}
	if o.elemMay {
		collect(o.elem)
	}
	if o.wildMay {
		collect(o.wild)
	}
	return nbrs
}

func (a *analysis) walkStringify(st *state, root allocID) (taintSet, bool) {
	// Preserve each field's allocation set as one group: its members are runtime
	// alternatives, while separate fields and collected array elements must all
	// serialize. Starting with leaf allocations and satisfying dependent groups
	// computes the acyclic choices without mistaking a diamond for a cycle.
	nodes := map[allocID][]stringifySlot{}
	stack := []allocID{root}
	for len(stack) > 0 {
		if !a.alive() {
			return nil, false
		}
		ref := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, ok := nodes[ref]; ok {
			continue
		}
		var values []stringifySlot
		if o := st.object(ref); o != nil {
			*st.work += o.size()
			a.noteConversion(st, o, "toJSON")
			a.skipGetters(st, o)
			values = stringifyValues(o)
		}
		nodes[ref] = values
		for _, slot := range values {
			for aid := range slot.value.allocs {
				if _, seen := nodes[aid]; !seen {
					stack = append(stack, aid)
				}
			}
		}
	}

	type dependencyGroup struct {
		owner     allocID
		satisfied bool
	}
	var groups []dependencyGroup
	pending := make(map[allocID]int, len(nodes))
	reverse := map[allocID][]int{}
	for ref, values := range nodes {
		for _, slot := range values {
			fv := slot.value
			if slot.optional {
				continue
			}
			if len(fv.allocs) == 0 || (!slot.collection && (!fv.allocOnly || len(fv.scalar) != 0)) {
				continue
			}
			if slot.collection {
				for aid := range fv.allocs {
					group := len(groups)
					groups = append(groups, dependencyGroup{owner: ref})
					pending[ref]++
					reverse[aid] = append(reverse[aid], group)
				}
				continue
			}
			group := len(groups)
			groups = append(groups, dependencyGroup{owner: ref})
			pending[ref]++
			for aid := range fv.allocs {
				reverse[aid] = append(reverse[aid], group)
			}
		}
	}

	serializable := make(map[allocID]bool, len(nodes))
	queue := make([]allocID, 0, len(nodes))
	for ref := range nodes {
		if pending[ref] == 0 {
			queue = append(queue, ref)
		}
	}
	for len(queue) > 0 {
		if !a.alive() {
			return nil, false
		}
		ref := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if serializable[ref] {
			continue
		}
		serializable[ref] = true
		for _, group := range reverse[ref] {
			if groups[group].satisfied {
				continue
			}
			groups[group].satisfied = true
			owner := groups[group].owner
			pending[owner]--
			if pending[owner] == 0 {
				queue = append(queue, owner)
			}
		}
	}
	if !serializable[root] {
		return nil, true
	}

	var out taintSet
	done := map[allocID]bool{}
	stack = append(stack, root)
	for len(stack) > 0 {
		if !a.alive() {
			return out, false
		}
		ref := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if done[ref] || !serializable[ref] {
			continue
		}
		done[ref] = true
		for _, slot := range nodes[ref] {
			fv := slot.value
			out.include(fv.scalar)
			for aid := range fv.allocs {
				if serializable[aid] && !done[aid] {
					stack = append(stack, aid)
				}
			}
		}
	}
	return out, false
}

// serializeArray returns the scalar taint an array or form object carries as text.
// A self-referential element contributes no taint when revisited, but other
// tainted elements still propagate and the walk always terminates. It is
// iterative for the same stack-safety reason as serializeStringify.
func (a *analysis) serializeArray(st *state, v value, explicitJoin bool) taintSet {
	var out taintSet
	done := map[allocID]bool{}
	stack := make([]allocID, 0, len(v.allocs))
	elements := func(o *object) {
		*st.work += o.size()
		a.skipGetters(st, o)
		for _, aid := range arrayNeighbors(o, out.include) {
			if !done[aid] {
				stack = append(stack, aid)
			}
		}
	}
	for ref := range v.allocs {
		if explicitJoin {
			if !a.alive() {
				return out
			}
			// join converts only the elements. The receiver can also
			// appear as an element and use a custom method there.
			elements(st.object(ref))
		} else {
			stack = append(stack, ref)
		}
	}
	for len(stack) > 0 {
		if !a.alive() {
			return out
		}
		ref := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if done[ref] {
			continue
		}
		done[ref] = true
		o := st.object(ref)
		if o == nil {
			continue
		}
		a.noteConversion(st, o, "toString")
		if o.kind == kindText {
			out.include(o.elem.scalar)
			continue
		}
		if o.kind == kindError {
			out.include(o.fields.value("message").scalar)
			continue
		}
		if o.array {
			elements(o)
		}
	}
	return out
}

// numberAllocSites assigns a deterministic site id to every object, array, new
// expression, and call of a method that makes one in source order. The ids drive the
// two-class recency model.
// With async functions in the file, any call can make a promise.
func numberAllocSites(ast *js.AST, async bool) map[js.INode]int {
	n := &siteNumberer{sites: map[js.INode]int{}, async: async}
	js.Walk(n, ast)
	return n.sites
}

type siteNumberer struct {
	async bool
	sites map[js.INode]int
	next  int
}

func (n *siteNumberer) Exit(js.INode) {}

func (n *siteNumberer) Enter(node js.INode) js.IVisitor {
	if walkComputedClassName(n, node) {
		return n
	}
	switch e := node.(type) {
	case *js.ObjectExpr, *js.ArrayExpr, *js.NewExpr:
		n.sites[node] = n.next
		n.next++
	case *js.CallExpr:
		callee, _ := ungroupExpr(e.X).(*js.Var)
		if prop, _, ok := memberAccess(e.X); n.async || callee != nil || ok && allocatingMethod(prop) {
			n.sites[node] = n.next
			n.next++
		}
	}
	return n
}
