package jstaint

import "github.com/tdewolff/parse/v2/js"

// newPromise returns a promise that settles to v, made by a call or by new. A
// promise of nothing of interest is not tracked.
func (a *analysis) newPromise(st *state, node js.INode, v value) value {
	site, ok := a.sites[node]
	if !ok || !storable(v) {
		return value{}
	}
	// v may hold the promise this call made before.
	st.setCapture(node, v)
	a.promoteCurrent(st, site)
	v = st.captures[node]
	st.delCapture(node)
	fresh := &object{kind: kindPromise}
	fresh.weakElem(v, false)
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

// promiseMethod applies the methods of a promise and of Promise.
func (a *analysis) promiseMethod(c *callTarget, args []value, st *state) (value, bool) {
	if len(c.fn.fns) != 0 {
		return value{}, false
	}
	switch c.prop {
	case "then", "catch", "finally":
	case "resolve", "reject":
		if a.globalFuncName(c.base, st) != "Promise" {
			return value{}, false
		}
		return a.newPromise(st, c.call, argValue(args, 0)), true
	default:
		return value{}, false
	}
	settled := a.settle(st, c.recv)
	var out value
	followed := false
	for i := range args[:min(2, len(args))] {
		if len(args[i].fns) == 0 {
			continue
		}
		if args[i].fns.many() {
			a.startLater(args[i].fns, 0)
		}
		for _, fn := range args[i].fns {
			a.addRoot(rootSite{fn: fn, argCount: 1})
		}
		given := []value{settled}
		if c.prop == "finally" {
			given = nil
		}
		literal := c.via == "" && functionLiteral(c.call.Args.List[i].Value) != nil
		ret := a.callLater(c.call, args[i].fns, given, literal, st)
		out, followed = mergePresentValue(out, followed, ret), true
	}
	if !followed || c.prop != "then" {
		out = mergeValue(out, settled)
	}
	return a.newPromise(st, c.call, out), true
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
	a.callFuncs(args[0].fns, invocation{args: []value{settle, settle}, literal: functionLiteral(x.Args.List[0].Value) != nil, site: x}, st)
	made = st.captures[x]
	st.delCapture(x)
	return made
}

// settlePromises gives the promises that fn settles their value.
func (a *analysis) settlePromises(fn, v value, st *state) {
	for id := range uniqueAllocIDs(fn.allocs) {
		if o := st.object(id); o != nil && o.kind == kindPromise {
			st.note(objectHolder(id), v)
			st.mutObject(id).weakElem(v, false)
		}
	}
}
