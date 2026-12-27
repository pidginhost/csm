package jstaint

import "github.com/tdewolff/parse/v2/js"

// newPromise returns a promise that settles to v or is rejected with rejected,
// made by a call or by new. A promise of nothing of interest is not tracked.
func (a *analysis) newPromise(st *state, node js.INode, v, rejected value) value {
	site, ok := a.sites[node]
	if !ok || !storable(v) && !storable(rejected) {
		return value{}
	}
	// v may hold the promise this call made before.
	settled, failed := st.hold(v), st.hold(rejected)
	st.promoteCurrent(site)
	v, rejected = st.release(settled), st.release(failed)
	fresh := &object{kind: kindPromise}
	fresh.weakElem(v, false)
	if storable(rejected) {
		fresh.setNamed(st, rejectField, rejected, false)
	}
	return a.installLiteral(st, site, a.loopDepth > 0, fresh)
}

// promiseOf returns the promise, made by node, of a function that ends like this.
func (a *analysis) promiseOf(node js.INode, end flowExit) value {
	if end.kind == js.ThrowToken {
		return a.newPromise(end.state, node, value{}, end.result)
	}
	return a.newPromise(end.state, node, end.result, value{})
}

// settle returns what await makes of v: the value of a promise, also when that
// is a promise again, or v itself.
func (a *analysis) settle(st *state, v value) value {
	promises := false
	for ref := range v.allocs {
		o := st.object(ref)
		promises = promises || o != nil && o.kind == kindPromise
	}
	if !promises {
		return v
	}
	out := value{scalar: v.scalar, fns: v.fns, host: v.host}
	definite := v.allocOnly
	seen := map[allocID]bool{}
	stack := []value{v}
	for len(stack) != 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for ref := range next.allocs {
			o := st.object(ref)
			if o == nil || o.kind != kindPromise {
				out.allocs = out.allocs.with(ref)
				continue
			}
			if seen[ref] {
				continue
			}
			seen[ref] = true
			*st.work += o.size()
			elem := o.elem
			definite = definite && elem.allocOnly
			out = mergeValue(out, value{scalar: elem.scalar, fns: elem.fns, host: elem.host})
			stack = append(stack, elem)
		}
	}
	out.allocOnly = definite && len(out.allocs) != 0
	return out
}

// rejection returns what await throws for v, when v is a promise.
func (a *analysis) rejection(st *state, v value) value {
	var out value
	seen := map[allocID]bool{}
	stack := []value{v}
	for len(stack) != 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for ref := range next.allocs {
			o := st.object(ref)
			if seen[ref] || o == nil || o.kind != kindPromise {
				continue
			}
			seen[ref] = true
			*st.work += o.size()
			out = mergeValue(out, o.fields.value(rejectField))
			stack = append(stack, o.elem)
		}
	}
	return out
}

// promiseMethod applies the methods of a promise and of Promise.
func (a *analysis) promiseMethod(c *callTarget, args []value, st *state) (value, bool) {
	if len(c.fn.fns) != 0 {
		return value{}, false
	}
	switch c.prop {
	case "then", "catch", "finally":
	case "all", "allSettled", "any", "race":
		if a.builtinName(c.base, c.recv, st) != "Promise" {
			return value{}, false
		}
		a.unsupportedValues(st, args[:min(1, len(args))])
		return value{}, true
	case "resolve", "reject":
		if a.builtinName(c.base, c.recv, st) != "Promise" {
			return value{}, false
		}
		if c.prop == "reject" {
			return a.newPromise(st, c.call, value{}, argValue(args, 0)), true
		}
		return a.newPromise(st, c.call, argValue(args, 0), value{}), true
	default:
		return value{}, false
	}
	settled, rejected := a.settle(st, c.recv), a.rejection(st, c.recv)
	left := rejected
	// Each function goes on in a state of its own, with the objects it makes.
	later, promise := a.deadState(), value{}
	add := func(st *state, next value) {
		if st.continues && storable(next) {
			later, promise = mergeResults(later, promise, st, next)
		}
	}
	callbacks := args[:min(1, len(args))]
	if c.prop == "then" {
		callbacks = args[:min(2, len(args))]
	}
	for i, callback := range callbacks {
		given := []value{settled}
		onReject := c.prop == "catch" || i == 1
		switch {
		case c.prop == "finally":
			given = nil
		case onReject:
			given = []value{rejected}
		}
		if callback.host&hostTimer != 0 && len(given) != 0 && a.holdsCode(given[0], st) {
			a.ranUnreadable = true
		}
		if len(callback.fns) == 0 && callback.host&(hostFetch|hostBeacon) == 0 {
			continue
		}
		if onReject {
			left = value{}
		}
		for _, fn := range callback.fns {
			a.addRoot(rootSite{fn: fn, argCount: len(given)})
		}
		a.checkCallSink(st, &callTarget{fn: callback, call: c.call}, given)
		if len(callback.fns) == 0 {
			continue
		}
		literal := c.via == "" && !c.expanded && functionLiteral(c.call.Args.List[i].Value) != nil
		before, recv := st.clone(), heldValue{}
		if c.prop == "finally" {
			recv = before.hold(before.setAside(c.recv))
		}
		for _, end := range a.callLater(c.call, callback.fns, given, literal, before) {
			if c.prop != "finally" || end.kind == js.ThrowToken {
				add(end.state, a.promiseOf(c.call, end))
				continue
			}
			// The promise passes on, unless the function returns a rejected one.
			passed := end.state.now(recv)
			failed := mergeValue(a.rejection(end.state, end.result), a.rejection(end.state, passed))
			add(end.state, a.newPromise(end.state, c.call, a.settle(end.state, passed), failed))
		}
		before.release(recv)
	}
	first := argValue(args, 0)
	switch {
	case c.prop == "finally" && len(first.fns) != 0:
		settled, left = value{}, value{}
	case c.prop == "then" && (len(first.fns) != 0 || first.host&(hostFetch|hostBeacon) != 0):
		settled = value{}
	}
	passed := st.clone()
	add(passed, a.newPromise(passed, c.call, settled, left))
	return st.adopt(later, promise), true
}

// runExecutor runs the function given to new Promise, which gets the functions
// that settle the promise.
func (a *analysis) runExecutor(x *js.NewExpr, args []value, site int, st *state) value {
	made := a.allocateKinded(st, site, kindPromise)
	if len(args) == 0 || len(args[0].fns) == 0 {
		return made
	}
	promise := st.hold(made)
	settle := value{host: hostSettle, allocs: made.allocs}
	reject := value{host: hostReject, allocs: made.allocs}
	thrown, broken := a.contain(func() {
		a.callFuncs(args[0].fns, &invocation{args: []value{settle, reject}, literal: functionLiteral(x.Args.List[0].Value) != nil, site: x}, st)
	})
	if broken != nil {
		// The code after new goes on, with what the function did until then.
		var merged *state
		merged, thrown = mergeResults(st, value{}, broken, thrown)
		st.replaceWith(merged)
	}
	made = st.release(promise)
	a.settlePromises(value{host: hostReject, allocs: made.allocs}, thrown, st)
	return made
}

// settlePromises gives the promises that fn settles or rejects their value.
func (a *analysis) settlePromises(fn, v value, st *state) {
	for id := range fn.allocs {
		if o := st.object(id); o != nil && o.kind == kindPromise {
			st.note(objectHolder(id), v)
			o = st.mutObject(id)
			if fn.host&hostSettle != 0 {
				o.weakElem(v, false)
			}
			if fn.host&hostReject != 0 && storable(v) {
				o.setNamed(st, rejectField, v, false)
			}
		}
	}
}
