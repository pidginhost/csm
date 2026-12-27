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
	st.setCapture(node, v)
	st.setCapture(rejectedOf{node}, rejected)
	a.promoteCurrent(st, site)
	v, rejected = st.captures[node], st.captures[rejectedOf{node}]
	st.delCapture(node)
	st.delCapture(rejectedOf{node})
	fresh := &object{kind: kindPromise}
	fresh.weakElem(v, false)
	if storable(rejected) {
		fresh.setNamed(rejectField, rejected, false)
	}
	return a.installLiteral(st, site, a.loopDepth > 0, fresh)
}

// settle returns what await makes of v: the value of a promise, also when that
// is a promise again, or v itself.
func (a *analysis) settle(st *state, v value) value {
	promises := false
	for ref := range v.allocs {
		o := st.object(ref.id)
		promises = promises || o != nil && o.kind == kindPromise
	}
	if !promises {
		return v
	}
	out := value{scalar: v.scalar, fns: v.fns, host: v.host}
	seen := map[allocRef]bool{}
	stack := []value{v}
	for len(stack) != 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for ref := range next.allocs {
			o := st.object(ref.id)
			if o == nil || o.kind != kindPromise {
				out.allocs = mergeAllocs(out.allocs, allocSet{ref: true})
				continue
			}
			if seen[ref] {
				continue
			}
			seen[ref] = true
			*st.work += o.size()
			elem := applyRefDepth(o.elem, ref)
			out = mergeValue(out, value{scalar: elem.scalar, fns: elem.fns, host: elem.host})
			stack = append(stack, elem)
		}
	}
	return out
}

// rejection returns what await throws for v, when v is a promise.
func (a *analysis) rejection(st *state, v value) value {
	var out value
	seen := map[allocRef]bool{}
	stack := []value{v}
	for len(stack) != 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for ref := range next.allocs {
			o := st.object(ref.id)
			if seen[ref] || o == nil || o.kind != kindPromise {
				continue
			}
			seen[ref] = true
			*st.work += o.size()
			out = mergeValue(out, applyRefDepth(o.fields[rejectField], ref))
			stack = append(stack, applyRefDepth(o.elem, ref))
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
	var out value
	followed := false
	var failed value
	left := rejected
	for i := range args[:min(2, len(args))] {
		if args[i].host&hostTimer != 0 && (a.holdsCode(settled, st) || a.holdsCode(rejected, st)) {
			a.ranUnreadable = true
		}
		if len(args[i].fns) == 0 {
			continue
		}
		for _, fn := range args[i].fns {
			a.addRoot(rootSite{fn: fn, argCount: 1})
		}
		given := []value{settled}
		switch {
		case c.prop == "finally":
			given = nil
		case c.prop == "catch" || i == 1:
			given, left = []value{rejected}, value{}
		}
		literal := c.via == "" && functionLiteral(c.call.Args.List[i].Value) != nil
		ret, thrown := a.callLater(c.call, args[i].fns, given, literal, st)
		out, followed = mergePresentValue(out, followed, ret), true
		failed = mergeValue(failed, thrown)
	}
	if !followed || c.prop != "then" {
		out = mergeValue(out, settled)
	}
	return a.newPromise(st, c.call, out, mergeValue(left, failed)), true
}

// runExecutor runs the function given to new Promise, which gets the functions
// that settle the promise.
func (a *analysis) runExecutor(x *js.NewExpr, args []value, site int, st *state) value {
	made := a.allocateKinded(st, site, kindPromise)
	if len(args) == 0 || len(args[0].fns) == 0 {
		return made
	}
	st.setCapture(x, made)
	settle := value{host: hostSettle, allocs: made.allocs}
	reject := value{host: hostReject, allocs: made.allocs}
	thrown, broken := a.contain(func() {
		a.callFuncs(args[0].fns, invocation{args: []value{settle, reject}, literal: functionLiteral(x.Args.List[0].Value) != nil, site: x}, st)
	})
	if broken != nil {
		// The code after new goes on, with what the function did until then.
		st.replaceWith(mergeState(st, broken))
	}
	made = st.captures[x]
	st.delCapture(x)
	a.settlePromises(value{host: hostReject, allocs: made.allocs}, thrown, st)
	return made
}

// settlePromises gives the promises that fn settles or rejects their value.
func (a *analysis) settlePromises(fn, v value, st *state) {
	for id := range uniqueAllocIDs(fn.allocs) {
		if o := st.object(id); o != nil && o.kind == kindPromise {
			st.note(objectHolder(id), v)
			o = st.mutObject(id)
			if fn.host&hostSettle != 0 {
				o.weakElem(v, false)
			}
			if fn.host&hostReject != 0 && storable(v) {
				o.setNamed(rejectField, v, false)
			}
		}
	}
}
