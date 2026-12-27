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
	case *js.Var:
		cv := canonicalVar(e)
		c.vars[cv] = append(c.vars[cv], fn)
		fn.relevant = fn.relevant || sendingName(string(cv.Name()))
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
	fn.reads = fn.reads || isKeyboardProp([]byte(name))
	fn.installs = fn.installs || name == "addEventListener" || isDOMHandlerProp(name)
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

// relevantValue is relevant for a value and everything it holds. What a getter
// returns, or a value with too many objects, may be anything.
func (a *analysis) relevantValue(v value, st *state) bool {
	seen := map[allocID]bool{}
	next := []value{v}
	for len(next) != 0 {
		v := next[len(next)-1]
		next = next[:len(next)-1]
		a.budget.work += len(v.fns)
		if len(v.getters) != 0 || slices.ContainsFunc(v.fns, func(fn *funcInfo) bool { return fn.relevant }) || a.keysOrSends(v, st) {
			return true
		}
		for ref := range v.allocs {
			o := st.object(ref)
			if o == nil || seen[ref] {
				continue
			}
			if seen[ref] = true; len(seen) > maxHeldObjects {
				return true
			}
			next = append(next, o.proto, o.union(st.vars, st.work))
		}
	}
	return false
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
