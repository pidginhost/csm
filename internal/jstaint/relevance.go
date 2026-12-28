package jstaint

import (
	"slices"

	"github.com/tdewolff/parse/v2/js"
)

// Large scripts call most of their functions with values that have nothing to do
// with keys, from more places than can be followed. A function is relevant when
// its own code, or that of a function it names, can read a key, handle a key
// event or send data. The limits on repeated work do not apply to those.

// relevantProp reports whether a property of this name takes part in reading or
// sending keys.
func relevantProp(name string) bool {
	return sendingName(name) || isKeyboardProp([]byte(name)) || isDOMHandlerProp(name) || isReactHandlerProp(name)
}

// sendingName reports whether this names a part of the browser that sends data.
func sendingName(name string) bool {
	switch name {
	case "fetch", "sendBeacon", "XMLHttpRequest", "WebSocket", "Image":
		return true
	default:
		return false
	}
}

// relevanceCollector notes which functions are relevant by their own code and
// what each of them names.
type relevanceCollector struct {
	t *funcTable
	// open are the functions around the current node.
	open []*funcInfo
	// vars and outer tell which functions become relevant with a variable and
	// with a function inside them.
	vars  map[*js.Var][]*funcInfo
	outer map[*funcInfo]*funcInfo
}

func (t *funcTable) markRelevant(ast *js.AST) {
	c := &relevanceCollector{t: t, vars: map[*js.Var][]*funcInfo{}, outer: map[*funcInfo]*funcInfo{}}
	js.Walk(c, ast)
	inVars := map[*funcInfo][]*js.Var{}
	for cv, fns := range t.vars {
		for _, fn := range fns {
			inVars[fn] = append(inVars[fn], cv)
		}
	}
	var queue []*funcInfo
	mark := func(fns ...*funcInfo) {
		for _, fn := range fns {
			if fn != nil && !fn.queued {
				fn.queued = true
				queue = append(queue, fn)
			}
		}
	}
	for _, fn := range t.nodes {
		if fn.relevant {
			mark(fn)
		}
	}
	for len(queue) != 0 {
		fn := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		fn.relevant = true
		mark(c.outer[fn])
		for _, cv := range inVars[fn] {
			mark(c.vars[cv]...)
			delete(c.vars, cv)
		}
	}
}

func (c *relevanceCollector) Enter(n js.INode) js.IVisitor {
	if walkComputedClassName(c, n) {
		return c
	}
	if fn := c.function(n); fn != nil {
		if len(c.open) != 0 {
			c.outer[fn] = c.open[len(c.open)-1]
		}
		c.open = append(c.open, fn)
		return c
	}
	if len(c.open) == 0 {
		return c
	}
	fn := c.open[len(c.open)-1]
	switch e := n.(type) {
	case *js.LiteralExpr:
		if e.TokenType == js.ThisToken && fn.this == nil {
			fn.capturedThis = c.t.this[e]
		}
	case *js.Var:
		cv := canonicalVar(e)
		c.vars[cv] = append(c.vars[cv], fn)
		fn.sends = fn.sends || sendingName(string(cv.Name()))
		fn.relevant = fn.relevant || fn.sends
	case *js.DotExpr, *js.IndexExpr:
		if name, _, ok := memberAccess(n.(js.IExpr)); ok {
			c.name(fn, name)
		}
	case *js.Property:
		if name, ok := propertyName(e.Name); ok {
			c.name(fn, name)
		}
	case *js.BindingObject:
		for i := range e.List {
			if name, ok := propertyName(e.List[i].Key); ok {
				c.name(fn, name)
			} else if v, ok := e.List[i].Value.Binding.(*js.Var); ok {
				c.name(fn, string(v.Name()))
			}
		}
	}
	return c
}

// function returns the function that n is.
func (c *relevanceCollector) function(n js.INode) *funcInfo {
	if _, class := n.(*js.ClassDecl); class || isFunctionNode(n) {
		return c.t.nodes[n]
	}
	return nil
}

func (c *relevanceCollector) name(fn *funcInfo, name string) {
	fn.relevant = fn.relevant || relevantProp(name)
	fn.sends = fn.sends || sendingName(name)
	fn.reads = fn.reads || isKeyboardProp([]byte(name))
	fn.installs = fn.installs || name == "addEventListener" || isDOMHandlerProp(name)
	if fn.reads || fn.installs {
		for i := len(c.open) - 1; i >= 0 && !c.open[i].handlesKeys; i-- {
			c.open[i].handlesKeys = true
		}
	}
}

func (c *relevanceCollector) Exit(n js.INode) {
	if c.function(n) != nil {
		c.open = c.open[:len(c.open)-1]
	}
}

// passing is one function or browser object handed over by a call.
type passing struct {
	step callStep
	fn   *funcInfo
	id   allocID
	// anyName is set for a call that stands for all names it is given.
	anyName bool
	// oversized marks the first setup with more objects than we can inspect.
	oversized bool
}

// passesNew reports whether a call hands over something relevant, itself or in an
// object, that it did not hand over before.
func (a *analysis) passesNew(step callStep, inv invocation, st *state) bool {
	found := false
	note := func(p passing) {
		if !a.passed[p] {
			a.passed[p], found = true, true
		}
	}
	noteFuncs := func(fns funcSet) {
		a.budget.work += len(fns)
		for _, fn := range fns {
			if fn.relevant {
				note(passing{step: step, fn: fn})
			}
		}
	}
	for _, v := range append([]value{inv.this}, inv.args...) {
		noteFuncs(v.fns)
		for ref := range v.allocs {
			o := st.object(ref)
			if o == nil {
				continue
			}
			if o.sends() {
				note(passing{step: step, id: ref})
			}
			noteFuncs(o.union(a.vars, &a.budget.work).fns)
		}
	}
	return found
}

// relevant reports whether o holds something that takes part in reading or
// sending keys.
func (a *analysis) relevant(o *object, st *state) bool {
	v := o.union(a.vars, &a.budget.work)
	return slices.ContainsFunc(v.fns, func(fn *funcInfo) bool { return fn.relevant }) || a.keysOrSends(v, st)
}

// maxHeldObjects bounds the objects relevantValue looks through.
const maxHeldObjects = 64

// relevantValue follows explicit objects and receivers. A closure also keeps
// its free variables. Inspect their values, without treating every function
// in a shared library as a call made by the closure.
func (a *analysis) relevantValue(v value, st *state) bool {
	return a.relevantValues(st, []value{v}, false)
}

// An implicit conversion has no call site for the analyzer to follow.
// Its result can come from a helper's own closure, including a method
// on a captured object. Follow those bindings within the call limits.
// Only a key can end up in that result, so code that merely sends data
// does not matter there.
func (a *analysis) relevantValues(st *state, roots []value, followHelpers bool) bool {
	// Many objects can share the same methods and closure environment.
	checked := map[*funcInfo]bool{}
	bindings := map[*js.Var]bool{}
	var next []value
	capture := func(v value) bool {
		if !followHelpers {
			return a.relevantCapture(st, v)
		}
		if v.hot() {
			return true
		}
		if len(v.fns)+len(v.getters)+len(v.allocs) != 0 {
			if len(next) == maxHeldObjects {
				return true
			}
			next = append(next, v)
		}
		return false
	}
	relevant := func(fn *funcInfo) bool {
		if followHelpers && fn.handlesKeys || !followHelpers && fn.relevant {
			return true
		}
		if checked[fn] {
			return false
		}
		checked[fn] = true
		// Static methods and properties assigned to functions live on
		// the function object, outside its lexical environment.
		for _, ref := range []allocID{a.funcObject(fn), a.prototype(fn)} {
			o := st.object(ref)
			if o == nil {
				continue
			}
			if followHelpers {
				if capture(o.union(st.vars, st.work)) || capture(o.proto) {
					return true
				}
			} else if a.relevant(o, st) || a.capturedData(st, o.union(st.vars, st.work)) {
				return true
			}
		}
		return a.relevantBindings(fn, st, bindings, capture)
	}
	inspect := func(v value) bool {
		if v.hot() || !followHelpers && a.keysOrSends(v, st) {
			return true
		}
		a.budget.work += len(v.getters)
		for _, fn := range v.getters {
			if !fn.classGetter || relevant(fn) {
				return true
			}
		}
		return slices.ContainsFunc(v.fns, relevant)
	}
	for depth := 0; len(roots) != 0; depth++ {
		if depth > maxKeyNesting {
			return true
		}
		found, complete := a.heldData(st, roots, inspect)
		if found || !complete {
			return true
		}
		roots, next = next, nil
	}
	return false
}

func (a *analysis) relevantBindings(fn *funcInfo, st *state, bindings map[*js.Var]bool, capture func(value) bool) bool {
	if fn.body != nil {
		a.budget.work += len(fn.body.Undeclared)
		for _, cv := range fn.body.Undeclared {
			if !a.alive() {
				return true
			}
			cv = canonicalVar(cv)
			if bindings[cv] {
				continue
			}
			bindings[cv] = true
			if capture(a.varValue(cv, st)) {
				return true
			}
		}
	}
	return false
}

func (a *analysis) relevantCapture(st *state, v value) bool {
	a.budget.work += len(v.fns)
	if a.capturedData(st, v) || a.carriesData(st, v) || slices.ContainsFunc(v.fns, func(f *funcInfo) bool { return f.relevant }) {
		return true
	}
	for id := range v.allocs {
		if o := st.object(id); o != nil && a.relevant(o, st) {
			return true
		}
	}
	return false
}

func (a *analysis) relevantCall(inv invocation, st *state) bool {
	return a.relevantValue(inv.this, st) || slices.ContainsFunc(inv.args, func(v value) bool {
		return a.relevantValue(v, st)
	})
}

// keysOrSends reports whether v is a key, its event or something that sends data.
func (a *analysis) keysOrSends(v value, st *state) bool {
	if v.hot() || v.host&hostSends != 0 {
		return true
	}
	a.budget.work += len(v.allocs)
	for ref := range v.allocs {
		if held := st.object(ref); held != nil && held.sends() {
			return true
		}
	}
	return false
}

// tooManyCalled decides what happens to a call that can be too many functions
// and handles no key. It returns the ones to follow: those that install a key
// handler, when the call hands over a function that reads keys.
func (a *analysis) tooManyCalled(fns funcSet, inv invocation, st *state) funcSet {
	readers := false
	for _, v := range append([]value{inv.this}, inv.args...) {
		a.lostSetup = a.lostSetup || a.keysOrSends(v, st)
		a.budget.work += len(v.fns)
		readers = readers || slices.ContainsFunc(v.fns, func(fn *funcInfo) bool { return fn.reads })
	}
	if !readers {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(fns), func(fn *funcInfo) bool { return !fn.installs })
}

// sends reports whether o is a browser object that can send data.
func (o *object) sends() bool {
	switch o.kind {
	case kindXHR, kindWebSocket, kindResource, kindText:
		return true
	default:
		return false
	}
}

// carriesData reports a concrete key or sender. A possible getter result
// or a function which only mentions a keyboard property is not one.
func (a *analysis) carriesData(st *state, v value) bool {
	if v.hot() || v.host&hostSends != 0 {
		return true
	}
	a.budget.work += len(v.fns)
	for _, fn := range v.fns {
		if fn.sends || !a.alive() {
			return true
		}
		if fn.body != nil {
			a.budget.work += len(fn.body.Undeclared)
			for _, cv := range fn.body.Undeclared {
				if held := st.getEnv(canonicalVar(cv)); held.hot() || held.host&hostSends != 0 {
					return true
				}
			}
		}
	}
	return false
}

// capturedData follows data in a closure's environment. Methods of a
// captured library do not all run just because one is called.
func (a *analysis) capturedData(st *state, v value) bool {
	if len(v.allocs) == 0 {
		return v.hot() || v.host&hostSends != 0
	}
	found, complete := a.heldData(st, []value{v}, func(v value) bool {
		return v.hot() || v.host&hostSends != 0
	})
	return found || !complete
}

// unsupportedValues records a transfer that cannot be replayed, such as a
// partially applied call or the result of a promise combinator.
func (a *analysis) unsupportedValues(st *state, values []value) {
	if a.unfollowed {
		return
	}
	found, complete := a.heldData(st, values, func(v value) bool {
		a.lostSetup = a.lostSetup || a.keysOrSends(v, st)
		return a.carriesData(st, v)
	})
	a.unfollowed = found || !complete
}

// passesData finds keys and senders below the immediate properties
// passesNew inspected. Count the first oversized setup even when the
// normal allowance for repeated calls already covers it.
func (a *analysis) passesData(step callStep, inv invocation, st *state) bool {
	found, complete := a.heldData(st, append([]value{inv.this}, inv.args...), func(v value) bool { return a.carriesData(st, v) })
	if complete {
		return found
	}
	p := passing{step: step, oversized: true}
	fresh := !a.passed[p]
	a.passed[p] = true
	return fresh
}

// transfersData checks an entry in a collection. As for calls
// with too many targets, an unresolved setup matters if a key is lost.
func (a *analysis) transfersData(st *state, values []value) bool {
	found, complete := a.heldData(st, values, func(v value) bool {
		return a.carriesData(st, v) || a.keysOrSends(v, st)
	})
	a.lostSetup = a.lostSetup || !complete
	return found
}

// heldData reports whether any reachable value matches and whether the
// answer is known within the object budget.
func (a *analysis) heldData(st *state, roots []value, match func(value) bool) (bool, bool) {
	seen := map[allocID]bool{}
	receivers := map[*js.Var]bool{}
	next := slices.Clone(roots)
	for len(next) != 0 {
		v := next[len(next)-1]
		next = next[:len(next)-1]
		a.budget.work += len(v.fns) + len(v.allocs)
		if !a.alive() {
			return false, false
		}
		if match(v) {
			return true, true
		}
		for _, fn := range v.fns {
			if cv := fn.capturedThis; cv != nil && !receivers[cv] {
				receivers[cv] = true
				next = append(next, st.getEnv(cv))
			}
		}
		for ref := range v.allocs {
			o := st.object(ref)
			if o == nil || seen[ref] {
				continue
			}
			seen[ref] = true
			if len(seen) > maxHeldObjects {
				return false, false
			}
			if o.kind == kindCollection {
				next = append(next, o.elem)
			}
			next = append(next, o.proto, o.union(st.vars, st.work))
		}
	}
	return false, true
}
