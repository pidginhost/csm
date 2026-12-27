package jstaint

import (
	"reflect"
	"strconv"
	"unsafe"

	"github.com/tdewolff/parse/v2/js"
)

// sharedState projects a state onto its shared portion: the file-scope and
// captured variables plus the heap reachable from them. This is the may-state that callbacks publish
// to and consume from one another.
func (a *analysis) sharedState(src *state) *state {
	out := a.newState()
	var roots []value
	src.env.each(func(id uint32, v *value) {
		*out.work++
		if cv := src.vars.list[id]; a.isShared(cv) {
			out.setEnv(cv, *v)
			roots = append(roots, *v)
		}
	})
	copyReachableHeap(src, out, roots)
	return out
}

// publishShared merges a callback's exit shared writes into the global may-state
// and returns the updated may-state.
func (a *analysis) publishShared(global, src *state) *state {
	out := global.clone()
	var changed []value
	widen := func(id uint32, v *value) (*value, bool) {
		if !a.isShared(src.vars.list[id]) {
			return nil, false
		}
		return widenStored(v)
	}
	env := pmerge[*value]{work: out.work, onlyA: widen, onlyB: func(id uint32, v *value) (*value, bool) {
		if a.isShared(src.vars.list[id]) {
			changed = append(changed, *v)
		}
		return widen(id, v)
	}, both: func(_ uint32, av, bv *value) (*value, bool) {
		changed = append(changed, *bv)
		return mergeStored(av, bv, out.vars, out.work)
	}}
	out.env = env.merge(out.env, src.env)
	out.holders = mergeHolders(out.holders, src.holders, out.work)
	written := func(_ uint32, f *field) (*field, bool) {
		changed = append(changed, f.value)
		return f, true
	}
	fields := pmerge[*field]{work: out.work, onlyB: written, both: func(id uint32, _, f *field) (*field, bool) {
		return written(id, f)
	}}
	heap := pmerge[*object]{work: out.work, onlyB: func(uint32, *object) (*object, bool) {
		return nil, false
	}, both: func(_ uint32, ao, bo *object) (*object, bool) {
		m := mergeObject(ao, bo, out.vars, out.work)
		if objectEqual(m, ao, out.work) {
			return ao, true
		}
		fields.merge(ao.fields.tree, bo.fields.tree)
		changed = append(changed, bo.proto, bo.elem, bo.wild, bo.wildReq)
		m.owner = 0
		return m, true
	}}
	out.heap = heap.merge(out.heap, src.heap)
	// What nothing changed refers to is published already.
	for _, id := range reachableAllocs(src, changed, global.heap) {
		if o := src.object(id); o != nil {
			out.shareObject(id, o)
		}
	}
	return out
}

func (a *analysis) isShared(cv *js.Var) bool {
	return a.sharedVars[cv] || cv.Decl == js.NoDecl && cv != a.eventVar
}

// copyReachableHeap copies into dst every heap object reachable from the given
// values in src.
func copyReachableHeap(src, dst *state, roots []value) {
	for _, id := range reachableAllocs(src, roots, pmap[*object]{}) {
		if o := src.object(id); o != nil {
			dst.shareObject(id, o)
		}
	}
}

// reachableAllocs returns every allocation reachable from roots through the heap.
// It does not enter the known ones.
func reachableAllocs(st *state, roots []value, known pmap[*object]) []allocID {
	seen := map[allocID]bool{}
	var order []allocID
	var stack []allocID
	// Many values share one set.
	pushed := map[unsafe.Pointer]bool{}
	push := func(v value) {
		set := reflect.ValueOf(v.allocs).UnsafePointer()
		if pushed[set] {
			return
		}
		pushed[set] = true
		*st.work += len(v.allocs)
		for id := range v.allocs {
			if seen[id] {
				continue
			}
			seen[id] = true
			if _, skip := known.get(heapKey(id)); !skip {
				order = append(order, id)
				stack = append(stack, id)
			}
		}
	}
	for _, v := range roots {
		push(v)
	}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		o := st.object(id)
		if o == nil {
			continue
		}
		*st.work += o.size()
		for _, f := range o.fields.all {
			push(f.value)
		}
		push(o.proto)
		push(o.elem)
		push(o.wild)
		push(o.wildReq)
	}
	return order
}

func (a *analysis) mergeExitStates(exits []flowExit) *state {
	if len(exits) == 0 {
		return a.newState()
	}
	out := exits[0].state.clone()
	for i := 1; i < len(exits) && a.alive(); i++ {
		out = mergeState(out, exits[i].state)
	}
	return out
}

func (a *analysis) removeFunctionLocals(fn *funcInfo, st *state) {
	for cv := range a.functionLocals(fn) {
		if !a.isShared(cv) {
			st.delEnv(cv)
		}
	}
}

// clearFunctionLocals starts an invocation with its own bindings. A captured
// variable stays in the state after a call, but a later call does not see it.
func (a *analysis) clearFunctionLocals(fn *funcInfo, st *state) {
	for cv := range a.functionLocals(fn) {
		st.delEnv(cv)
	}
}

// promoteSites moves the current instance of every allocation the function makes
// into the summary class.
func (a *analysis) promoteSites(fn *funcInfo, st *state) {
	if fn.body == nil || a.inProgress[fn] {
		return
	}
	sites, ok := a.siteCache[fn.body]
	if !ok {
		c := &bodySites{all: a.sites}
		for _, stmt := range fn.body.List {
			js.Walk(c, stmt)
		}
		sites = c.own
		a.siteCache[fn.body] = sites
	}
	a.budget.work += len(sites)
	for _, site := range sites {
		st.promoteCurrent(site)
	}
}

// bodySites collects the allocation sites that run with a function body.
type bodySites struct {
	all map[js.INode]int
	own []int
}

func (c *bodySites) Exit(js.INode) {}

func (c *bodySites) Enter(n js.INode) js.IVisitor {
	if isFunctionNode(n) {
		return nil
	}
	switch n.(type) {
	case *js.ObjectExpr, *js.ArrayExpr, *js.NewExpr, *js.CallExpr:
		if site, ok := c.all[n]; ok {
			c.own = append(c.own, site)
		}
	}
	walkComputedClassName(c, n)
	return c
}

func (a *analysis) functionLocals(fn *funcInfo) map[*js.Var]bool {
	locals, ok := a.localCache[fn.body]
	if !ok {
		locals = collectFunctionLocals(fn.body)
		a.localCache[fn.body] = locals
	}
	// Every caller visits all of them.
	a.budget.work += len(locals)
	return locals
}

// bindParams applies positional, destructured, defaulted, and rest bindings as
// strong invocation-local updates. Rest arguments use a bounded synthetic array
// allocation so only explicit serialization turns their fields into a scalar.
func (a *analysis) bindParams(params js.Params, args []value, st *state) {
	// A pattern can run code that renames the objects in later arguments.
	// Hold the arguments once and keep their slots live until all bindings finish.
	var pending []heldValue
	for i := range params.List {
		if !a.alive() {
			break
		}
		p := &params.List[i]
		var arg value
		if i < len(args) {
			arg = args[i]
			if pending != nil {
				arg = st.now(pending[i])
			} else if _, plain := p.Binding.(*js.Var); !plain && i+1 < len(args) {
				pending = st.holdAll(args)
			}
		} else if p.Default != nil {
			arg = a.evalExpr(p.Default, st)
		}
		if v, plain := p.Binding.(*js.Var); plain {
			a.bindVar(st, canonicalVar(v), arg)
		} else {
			a.bindParamPattern(p.Binding, arg, st)
		}
	}
	if pending != nil {
		args = st.releaseAll(pending)
	}
	if params.Rest != nil && a.alive() {
		a.bindRestParam(params.Rest, args[min(len(params.List), len(args)):], st)
	}
}

func (a *analysis) bindParamPattern(binding js.IBinding, arg value, st *state) {
	// A nested default explores both the supplied and defaulted bindings.
	a.budget.work++
	if !a.alive() {
		return
	}
	switch b := binding.(type) {
	case *js.Var:
		a.bindVar(st, canonicalVar(b), arg)
	case *js.BindingArray:
		h := st.hold(arg)
		for i := range b.List {
			be := &b.List[i]
			if be.Binding == nil {
				continue
			}
			arg = st.now(h)
			key := fieldKey{kind: fieldElem, name: strconv.Itoa(i)}
			a.bindParamElement(be, a.readField(st, arg, key), fieldDefinitelyPresent(st, arg, key), st)
		}
		arg = st.release(h)
		if b.Rest != nil {
			a.bindArrayRestParam(b.Rest, arg, len(b.List), st)
		}
	case *js.BindingObject:
		h := st.hold(arg)
		excluded := make(map[string]bool, len(b.List))
		for i := range b.List {
			item := &b.List[i]
			key := a.bindingObjectKey(item, st)
			arg = st.now(h)
			if key.kind != fieldWild {
				excluded[key.name] = true
			}
			a.bindParamElement(
				&item.Value,
				a.readMember(st, item, arg, key),
				fieldDefinitelyPresent(st, arg, key),
				st,
			)
		}
		arg = st.release(h)
		if b.Rest != nil {
			a.bindObjectRestParam(b.Rest, arg, excluded, st)
		}
	}
}

func (a *analysis) bindingObjectKey(item *js.BindingObjectItem, st *state) fieldKey {
	if item.Key != nil {
		if item.Key.Computed != nil {
			a.evalExpr(item.Key.Computed, st)
			return fieldKeyOf(ungroupExpr(item.Key.Computed))
		}
		return fieldKeyOf(&item.Key.Literal)
	}
	if v, ok := item.Value.Binding.(*js.Var); ok {
		return fieldKey{kind: fieldNamed, name: string(v.Name())}
	}
	return fieldKey{kind: fieldWild}
}

func (a *analysis) bindParamElement(be *js.BindingElement, arg value, present bool, st *state) {
	if be.Binding == nil {
		return
	}
	if be.Default == nil || present {
		a.bindParamPattern(be.Binding, arg, st)
		return
	}
	defaultSt := st.clone()
	a.bindParamPattern(be.Binding, a.evalExpr(be.Default, defaultSt), defaultSt)
	argSt := st.clone()
	a.bindParamPattern(be.Binding, arg, argSt)
	st.replaceWith(mergeState(defaultSt, argSt))
}

func (a *analysis) bindRestParam(binding js.IBinding, args []value, st *state) {
	args = a.promoteRest(restBinding{binding, true}, args, st)
	fresh := &object{array: true}
	for i := range args {
		fresh.setNamed(st, strconv.Itoa(i), args[i], true)
		a.fact()
	}
	a.bindRestObject(binding, fresh, st)
}

func (a *analysis) bindArrayRestParam(binding js.IBinding, arg value, start int, st *state) {
	arg = a.promoteRest(restBinding{binding, true}, []value{arg}, st)[0]
	fresh := &object{array: true}
	if len(arg.scalar) != 0 {
		fresh.weakElem(value{scalar: arg.scalar}, false)
	}
	ustart := uint64(start) // #nosec G115 -- start is a parameter index, always non-negative
	for ref := range arg.allocs {
		o := st.object(ref)
		if o == nil || !o.array {
			continue
		}
		for name, field := range o.fields.all {
			if !isArrayIndexName(name) {
				continue
			}
			index, err := strconv.ParseUint(name, 10, 32)
			if err != nil || index < ustart {
				continue
			}
			fresh.setNamed(st, strconv.FormatUint(index-ustart, 10), field.value, false)
		}
		if o.elemMay {
			fresh.weakElem(o.elem, false)
		}
		if o.wildMay {
			fresh.weakElem(o.wild, false)
		}
	}
	a.bindRestObject(binding, fresh, st)
}

func (a *analysis) bindObjectRestParam(binding js.IBinding, arg value, excluded map[string]bool, st *state) {
	arg = a.promoteRest(restBinding{binding, false}, []value{arg}, st)[0]
	fresh := &object{}
	if len(arg.scalar) != 0 {
		a.writeWild(fresh, value{scalar: arg.scalar}, false)
	}
	for ref := range arg.allocs {
		o := st.object(ref)
		if o == nil {
			continue
		}
		for name, field := range o.fields.all {
			if excluded[name] {
				continue
			}
			v := field.value
			a.skipAccessors(st, v.getters)
			v.getters = nil
			fresh.setNamed(st, name, v, false)
		}
		if o.elemMay {
			fresh.weakElem(o.elem, false)
		}
		if o.wildMay {
			v := o.wild
			a.skipAccessors(st, v.getters)
			v.getters = nil
			a.writeWild(fresh, v, false)
		}
	}
	a.bindRestObject(binding, fresh, st)
}

// restBinding is what gets the rest of a list or of an object. One variable can
// get both, and these are different objects.
type restBinding struct {
	js.IBinding
	array bool
}

// promoteRest makes room for the object that the binding is about to make, and
// returns the values it is made from. They may hold the one it made before.
func (a *analysis) promoteRest(binding restBinding, from []value, st *state) []value {
	site, ok := a.restSites[binding]
	if !ok {
		return from
	}
	h := st.holdAll(from)
	st.promoteCurrent(site)
	return st.releaseAll(h)
}

func (a *analysis) bindRestObject(binding js.IBinding, fresh *object, st *state) {
	site, ok := a.restSites[restBinding{binding, fresh.array}]
	if !ok {
		a.evalBindingPattern(binding, st)
		return
	}
	rest := a.installLiteral(st, site, a.loopDepth > 0, fresh)
	a.bindParamPattern(binding, rest, st)
}

func numberRestSites(ast *js.AST) map[restBinding]int {
	n := &restSiteNumberer{sites: map[restBinding]int{}, next: -1}
	js.Walk(n, ast)
	return n.sites
}

type restSiteNumberer struct {
	sites map[restBinding]int
	next  int
}

func (n *restSiteNumberer) Exit(js.INode) {}

func (n *restSiteNumberer) Enter(node js.INode) js.IVisitor {
	switch binding := node.(type) {
	case *js.Params:
		n.number(restBinding{binding.Rest, true})
	case *js.BindingArray:
		n.number(restBinding{binding.Rest, true})
	case *js.BindingObject:
		if binding.Rest != nil {
			n.number(restBinding{binding.Rest, false})
		}
	}
	return n
}

func (n *restSiteNumberer) number(binding restBinding) {
	if binding.IBinding == nil {
		return
	}
	if _, exists := n.sites[binding]; exists {
		return
	}
	n.sites[binding] = n.next
	n.next--
}
