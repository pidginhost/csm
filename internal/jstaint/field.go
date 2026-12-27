package jstaint

import (
	"reflect"
	"slices"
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
	a.promoteCurrent(st, site)
	return a.installLiteral(st, site, inLoop, &object{})
}

// installLiteral publishes a fully evaluated object or array literal at its
// allocation site. Building it separately preserves construction semantics
// before loop instances are merged into a summary.
func (a *analysis) installLiteral(st *state, site int, inLoop bool, fresh *object) value {
	id := allocID{site: site, summary: inLoop}
	if inLoop {
		if old := st.object(id); old != nil {
			fresh = mergeObject(old, fresh, st.vars, st.work)
		}
	}
	st.installObject(id, fresh)
	a.fact()
	return value{allocs: st.vars.intern(allocSet{{id: id}: true}), allocOnly: true}
}

// promoteCurrent moves any current instance at site into the summary class and
// rewrites every reference to it. This is how two recency classes model an
// unbounded number of runtime objects: the escaped or aliased earlier object
// survives in the summary while a fresh current instance takes its place.
func (a *analysis) promoteCurrent(st *state, site int) {
	from := allocID{site: site, summary: false}
	cur := st.object(from)
	if cur == nil {
		return
	}
	to := allocID{site: site, summary: true}
	if ex := st.object(to); ex != nil {
		st.installObject(to, mergeObject(ex, cur, st.vars, st.work))
	} else {
		st.shareObject(to, cur)
	}
	st.dropObject(from)
	rewriteAlloc(st, from, to)
}

func rewriteAlloc(st *state, from, to allocID) {
	rewriteRefs(st, from, func(refs allocSet) (allocSet, bool) {
		if !hasAllocID(refs, from) {
			return refs, false
		}
		return st.vars.intern(replaceAlloc(refs, from, to)), true
	})
	// What referred to one now refers to the other.
	old, _ := st.holders.get(heapKey(from))
	in, _ := st.holders.get(heapKey(to))
	sets := pmerge[*byte]{work: st.work, both: func(_ uint32, v, _ *byte) (*byte, bool) { return v, true }}
	st.holders = st.holders.set(heapKey(to), sets.merge(in, old)).del(heapKey(from))
}

// rewriteRefs applies rewrite to every set of references that may contain id.
// Many values share one set, which is rewritten once.
func rewriteRefs(st *state, id allocID, rewrite func(allocSet) (allocSet, bool)) {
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
		*st.work += len(o.fields)
		if !slices.ContainsFunc([]value{o.elem, o.wild, o.wildReq}, func(v value) bool { return apply(&v) }) &&
			!anyValue(o.fields, func(v value) bool { return apply(&v) }) {
			return
		}
		o = st.mutObject(heapID(key))
		if o.all != nil {
			all := *o.all
			apply(&all)
			o.all = &all
		}
		for name, v := range o.fields {
			if apply(&v) {
				o.fields[name] = v
			}
		}
		apply(&o.elem)
		apply(&o.wild)
		apply(&o.wildReq)
	})
}

func anyValue(fields map[string]value, match func(value) bool) bool {
	for _, v := range fields {
		if match(v) {
			return true
		}
	}
	return false
}

func replaceAlloc(s allocSet, from, to allocID) allocSet {
	out := make(allocSet, len(s))
	for ref := range s {
		if ref.id == from {
			ref.id = to
			out[ref] = true
		} else {
			out[ref] = true
		}
	}
	return out
}

func valueCarriesDepthZero(st *state, v value) bool {
	if taintCarriesDepthZero(v.scalar) {
		return true
	}
	seen := map[allocRef]bool{}
	stack := make([]allocRef, 0, len(v.allocs))
	for ref := range v.allocs {
		stack = append(stack, ref)
	}
	push := func(parent allocRef, child value) bool {
		child = applyRefDepth(child, parent)
		for fact := range child.scalar {
			if fact.callDepth == 0 {
				return true
			}
		}
		for ref := range child.allocs {
			if !seen[ref] {
				stack = append(stack, ref)
			}
		}
		return false
	}
	for len(stack) > 0 {
		ref := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[ref] {
			continue
		}
		seen[ref] = true
		o := st.object(ref.id)
		if o == nil {
			continue
		}
		*st.work += o.size()
		for _, field := range o.fields {
			if push(ref, field) {
				return true
			}
		}
		if push(ref, o.elem) || push(ref, o.wild) || push(ref, o.wildReq) {
			return true
		}
	}
	return false
}

func taintCarriesDepth(ts taintSet, depth int) bool {
	for fact := range ts {
		if int(fact.callDepth) == depth {
			return true
		}
	}
	return false
}

func taintCarriesDepthZero(ts taintSet) bool {
	return taintCarriesDepth(ts, 0)
}

// renewRefs resets the references to the objects v was stored in when v carries a
// fact of the current invocation.
func (a *analysis) renewRefs(st *state, refs allocSet, ids map[allocID]bool, v value) {
	if a.keyRead && a.callDepth == 0 && allocsConstrained(refs) && valueCarriesDepthZero(st, v) {
		resetAllocRefDepth(st, ids)
	}
}

// resetAllocRefDepth records that an allocation now carries a fact created in
// the current invocation. Existing field facts retain their own depth, but
// aliases must no longer impose an older return-path barrier on the new write.
func resetAllocRefDepth(st *state, ids map[allocID]bool) {
	for id := range ids {
		rewriteRefs(st, id, func(refs allocSet) (allocSet, bool) {
			constrained := false
			for ref := range refs {
				constrained = constrained || ref.id == id && ref != allocRef{id: id}
			}
			if !constrained {
				return refs, false
			}
			out := make(allocSet, len(refs))
			for ref := range refs {
				if ref.id == id {
					ref = allocRef{id: id}
				}
				out[ref] = true
			}
			return st.vars.intern(out), true
		})
	}
}

func hasAllocID(s allocSet, id allocID) bool {
	for ref := range s {
		if ref.id == id {
			return true
		}
	}
	return false
}

func allocsConstrained(s allocSet) bool {
	for ref := range s {
		if ref.minDepth != 0 || ref.advance != 0 {
			return true
		}
	}
	return false
}

// writeField taints one field on the receiver's allocations. A clean write is a
// strong update (it can clear taint) only when the receiver is exactly one
// current instance; a summary field or a receiver with several possible
// allocations is weak-updated, so it cannot lose taint an aliased path still
// carries. Statically known array indexes are distinct fields; unresolved array
// elements and wildcard writes stay weak because they can represent many keys.
func (a *analysis) writeField(st *state, recv value, key fieldKey, rhs value) {
	ids := uniqueAllocIDs(recv.allocs)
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
		switch key.kind {
		case fieldNamed:
			o.setNamed(key.name, rhs, strong && !id.summary)
		case fieldElem:
			if key.name != "" {
				o.setNamed(key.name, rhs, strong && !id.summary)
			} else {
				o.weakElem(rhs, strong && !id.summary)
			}
		default:
			a.writeWild(o, rhs, strong && !id.summary)
			if !a.alive() {
				return
			}
		}
	}
	a.renewRefs(st, recv.allocs, ids, rhs)
	a.fact()
}

// beforeFieldWrite is beforeWrite for a property of the objects.
func (a *analysis) beforeFieldWrite(st *state, ids map[allocID]bool, key fieldKey, next value) {
	if len(a.broken) == 0 || key.name == "" {
		return
	}
	for id := range ids {
		if o, _ := st.heap.get(heapKey(id)); o != nil {
			a.beforeWrite(st, place{id: id, name: key.name}, o.fields[key.name], next)
		}
	}
}

// deleteField removes one statically known field when the receiver is a lone
// current instance. A delete through a summary or ambiguous receiver is a weak
// update, so it cannot prove that every represented runtime field disappeared.
func (a *analysis) deleteField(st *state, recv value, key fieldKey) {
	ids := uniqueAllocIDs(recv.allocs)
	if len(ids) != 1 || !soleCurrent(recv.allocs) {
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
			o.deleteNamed(key.name)
		case fieldElem:
			if key.name == "" {
				return
			}
			o.deleteNamed(key.name)
		default:
			return
		}
		a.fact()
	}
}

func soleCurrent(s allocSet) bool {
	for ref := range s {
		if ref.id.summary {
			return false
		}
	}
	return len(s) != 0
}

func uniqueAllocIDs(s allocSet) map[allocID]bool {
	ids := make(map[allocID]bool, len(s))
	for ref := range s {
		ids[ref.id] = true
	}
	return ids
}

// readField reads one field across every allocation the receiver may reference.
func (a *analysis) readField(st *state, recv value, key fieldKey) value {
	var out value
	var parents valueUnion
	have := false
	definiteAlloc := recv.allocOnly && len(recv.allocs) != 0
	definiteField := definiteAlloc
	for ref := range recv.allocs {
		o := st.object(ref.id)
		if o == nil {
			definiteAlloc = false
			definiteField = false
			continue
		}
		if key.kind == fieldWild {
			*st.work += o.union(st.work).size()
		}
		fv, definite := getField(o, key)
		if o.kind == kindText {
			// Part of the content, or a view of the object such as searchParams.
			fv, definite = value{scalar: o.elem.scalar, allocs: allocSet{{id: ref.id}: true}}, false
		}
		fv = applyRefDepth(fv, ref)
		if !definite && key.kind == fieldNamed && len(o.fields[protoField].allocs) != 0 {
			parents.add(applyRefDepth(o.fields[protoField], ref))
		}
		out, have = mergePresentValue(out, have, fv), true
		if !definite || !fv.allocOnly {
			definiteAlloc = false
		}
		if !definite {
			definiteField = false
		}
	}
	if v, ok := a.inherited(st, parents.value, key); ok {
		out, have = mergePresentValue(out, have, v), true
	}
	if !have {
		return value{}
	}
	out.allocOnly = definiteAlloc
	if !definiteField {
		out.scheme, out.known = schemeState{}, nameState{}
	}
	return out
}

func fieldDefinitelyPresent(st *state, recv value, key fieldKey) bool {
	if !recv.allocOnly || len(recv.allocs) == 0 {
		return false
	}
	seen := map[allocID]bool{}
	for ref := range recv.allocs {
		if seen[ref.id] {
			continue
		}
		seen[ref.id] = true
		o := st.object(ref.id)
		if o == nil {
			return false
		}
		if _, definite := getField(o, key); !definite {
			return false
		}
	}
	return len(seen) != 0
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

type stringifySlot struct {
	value      value
	optional   bool
	collection bool
}

func stringifyValues(o *object, ref allocRef) []stringifySlot {
	values := make([]stringifySlot, 0, len(o.fields)+3)
	for name, fv := range o.fields {
		if name != protoField && (!o.array || isArrayIndexName(name)) {
			values = append(values, stringifySlot{value: applyRefDepth(fv, ref), optional: !o.must[name]})
		}
	}
	if o.elemMay {
		values = append(values, stringifySlot{
			value: applyRefDepth(o.elem, ref), optional: !o.elemMust, collection: true,
		})
	}
	if o.wildMay {
		values = append(values, stringifySlot{value: applyRefDepth(o.wild, ref), optional: true})
	}
	if o.wildMust && !o.array {
		values = append(values, stringifySlot{value: applyRefDepth(o.wildReq, ref)})
	}
	return values
}

func arrayNeighbors(o *object, ref allocRef, addScalar func(taintSet)) []allocRef {
	if !o.array {
		return nil
	}
	var nbrs []allocRef
	collect := func(v value) {
		v = applyRefDepth(v, ref)
		addScalar(v.scalar)
		for aid := range v.allocs {
			nbrs = append(nbrs, aid)
		}
	}
	for name, fv := range o.fields {
		if isArrayIndexName(name) {
			collect(fv)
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

func (a *analysis) walkStringify(st *state, root allocRef) (taintSet, bool) {
	// Preserve each field's allocation set as one group: its members are runtime
	// alternatives, while separate fields and collected array elements must all
	// serialize. Starting with leaf allocations and satisfying dependent groups
	// computes the acyclic choices without mistaking a diamond for a cycle.
	nodes := map[allocRef][]stringifySlot{}
	stack := []allocRef{root}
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
		if o := st.object(ref.id); o != nil {
			*st.work += o.size()
			values = stringifyValues(o, ref)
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
		owner     allocRef
		satisfied bool
	}
	var groups []dependencyGroup
	pending := make(map[allocRef]int, len(nodes))
	reverse := map[allocRef][]int{}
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

	serializable := make(map[allocRef]bool, len(nodes))
	queue := make([]allocRef, 0, len(nodes))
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
	done := map[allocRef]bool{}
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
func (a *analysis) serializeArray(st *state, v value) taintSet {
	var out taintSet
	done := map[allocRef]bool{}
	stack := make([]allocRef, 0, len(v.allocs))
	for ref := range v.allocs {
		stack = append(stack, ref)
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
		o := st.object(ref.id)
		if o != nil && o.kind == kindText {
			out.include(applyTaintDepth(o.elem.scalar, ref.minDepth, ref.advance))
			continue
		}
		if o != nil && o.kind == kindError {
			out.include(applyTaintDepth(o.fields["message"].scalar, ref.minDepth, ref.advance))
			continue
		}
		if o == nil || !o.array {
			continue
		}
		*st.work += o.size()
		for _, aid := range arrayNeighbors(o, ref, out.include) {
			if !done[aid] {
				stack = append(stack, aid)
			}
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
