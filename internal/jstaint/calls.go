package jstaint

import (
	"slices"
	"strconv"

	"github.com/tdewolff/parse/v2/js"
)

// maxCallNesting bounds how deep calls are followed from where a callback or the
// top level starts.
const maxCallNesting = 3

// maxKeyNesting is maxCallNesting for calls that are given a key, a handler or
// something that sends data.
const maxKeyNesting = 8

// callTarget is what one call expression calls.
type callTarget struct {
	call *js.CallExpr
	// expr denotes the function. For f.call(x) that is f.
	expr js.IExpr
	// prop and base split a method's expression.
	prop string
	base js.IExpr
	// recv is the object the function is called on, and fn the function.
	recv value
	fn   value
	// method is set when fn was read from recv, and super for super(...).
	method bool
	super  bool
	// via is call, apply or bind when the call goes through one of them.
	via string
	// After expanding a spread, argument positions no longer identify
	// expressions in the original call.
	expanded bool
}

// evalCall evaluates a call's receiver and arguments once, records any network
// sink the call represents, and returns the value the call propagates.
func (a *analysis) evalCall(call *js.CallExpr, st *state) value {
	c := &callTarget{call: call, expr: ungroupExpr(call.X)}
	a.evalCallee(c, st)
	c.prop, c.base, _ = memberAccess(c.expr)
	a.unwrapCall(c)

	list := make([]js.IExpr, len(call.Args.List))
	for i := range list {
		list[i] = call.Args.List[i].Value
	}
	recv, fn := a.holdFor(st, c.recv, list...), a.holdFor(st, c.fn, list...)
	argsSt := st
	argsMayBeSkipped := call.Optional || optionalChainMaySkip(call.X)
	if argsMayBeSkipped {
		argsSt = st.clone()
	}
	given := make([]heldValue, 0, len(list))
	last := len(list) - 1
	for last > 0 && !a.renames(list[last]) {
		last--
	}
	for i := range list {
		v := a.evalExpr(list[i], argsSt)
		if call.Args.List[i].Rest && (c.fn.host&hostFetch != 0 || c.prop == "fill") {
			// Snapshot positional arguments before the next expression
			// can change the array.
			c.expanded = true
			for _, arg := range a.argumentList(argsSt, v) {
				given = append(given, argsSt.hold(arg))
			}
			continue
		}
		h := heldValue{value: v}
		if i < last {
			h = argsSt.hold(v)
		}
		given = append(given, h)
	}
	args := argsSt.releaseAll(given)
	if argsMayBeSkipped {
		st.replaceWith(mergeState(st, argsSt))
	}
	c.recv, c.fn = st.release(recv), st.release(fn)

	switch c.via {
	case "call":
		c.recv, args = argValue(args, 0), args[min(1, len(args)):]
	case "apply":
		c.recv, args = argValue(args, 0), a.argumentList(st, argValue(args, 1))
	case "bind":
		return a.bindFunction(c, args, st)
	}
	return a.callFunction(c, args, st)
}

// callFunction applies the call once its receiver and arguments are known.
func (a *analysis) callFunction(c *callTarget, args []value, st *state) value {
	a.checkCallSink(st, c, args)
	if c.fn.host&(hostSettle|hostReject) != 0 {
		a.settlePromises(c.fn, argValue(args, 0), st)
		return value{}
	}
	if a.xhrOrWSMethod(c, args, st) {
		return value{}
	}
	if len(c.fn.fns) == 0 && a.collectionMethod(c, args, st) {
		return c.recv
	}
	if v, ok := a.textMethod(c, args, st); ok {
		return v
	}
	if v, ok := a.createElementValue(c, st); ok {
		return v
	}
	if v, ok := a.promiseMethod(c, args, st); ok {
		return v
	}
	if c.super {
		inv := &invocation{this: c.recv, hasThis: true, args: args, site: c.call}
		for _, fn := range c.fn.fns {
			a.runConstructor(fn, inv, st)
		}
		return value{}
	}
	inv := &invocation{this: c.recv, hasThis: c.method || c.via != "", args: args, literal: functionLiteral(c.expr) != nil, site: c.call, promise: true}
	if c.fn.known.byKey {
		// Which key it was tells only which function runs.
		a.byKey++
	}
	ret, called := a.callFuncs(c.fn.fns, inv, st)
	c.recv, args = inv.this, inv.args
	if c.fn.known.byKey {
		a.byKey--
	}
	if called {
		return ret
	}
	if len(c.fn.fns) == 0 {
		a.registerCallbacks(c, args, st)
		if !a.knownBuiltin(c, st) && slices.ContainsFunc(args, func(v value) bool { return len(v.scalar) != 0 }) {
			a.keyLost = true
		}
	}
	v := a.evalCallReturn(st, c, args)
	if storable(ret) {
		v = mergeValue(v, ret)
	}
	if a.timers.open && len(v.fns) == 0 {
		v.host |= a.callTextMarks(c, args, st)
	}
	return v
}

// knownBuiltin reports whether a call without functions of the file goes to the
// browser: a global function, or a method of a value the analysis knows.
func (a *analysis) knownBuiltin(c *callTarget, st *state) bool {
	return c.fn.host != 0 || c.recv.host != 0 || len(c.recv.allocs) != 0 || len(c.recv.scalar) != 0 ||
		a.globalFuncName(c.expr, st) != "" || isText(c.base)
}

// evalCallee evaluates the function a call names and the object it is called on.
func (a *analysis) evalCallee(c *callTarget, st *state) {
	var index value
	switch x := c.expr.(type) {
	case *js.DotExpr:
		c.recv = a.evalExpr(x.X, st)
	case *js.IndexExpr:
		recv := a.evalExpr(x.X, st)
		h := a.holdFor(st, recv, x.Y)
		index = a.evalReadIndexKey(x, st)
		c.recv = st.release(h)
	case *js.LiteralExpr:
		if class := a.funcs.supers[x]; class != nil {
			c.recv = st.getEnv(class.this)
			c.fn.fns = a.parentClasses(class, st)
			c.super = true
		}
		return
	default:
		c.fn = a.evalExpr(c.expr, st)
		return
	}
	c.method = true
	if name, base, ok := memberAccess(c.expr); ok {
		if literal, ok := ungroupExpr(base).(*js.LiteralExpr); ok && a.funcs.supers[literal] != nil {
			// super.f() runs the method of the parent on the same object.
			class := a.funcs.supers[literal]
			c.recv = st.getEnv(class.this)
			for _, parent := range a.parentClasses(class, st) {
				method, _ := a.inherited(st, a.prototypeOf(st, parent), fieldKeyOfName(name))
				c.fn.fns = mergeFuncs(c.fn.fns, method.fns)
			}
			return
		}
	}
	if cv := a.namedVar(c.expr, st); cv != nil {
		c.fn = a.varValue(cv, st)
		return
	}
	var fn value
	if x, ok := c.expr.(*js.IndexExpr); ok {
		fn = a.readIndexed(st, x, c.recv, index)
		if keys := propertyKeys(x.Y, index); keys[0].kind == fieldWild {
			// Other reads leave out what is inherited under an unknown name.
			method, _ := a.inherited(st, c.recv, keys[0])
			fn.fns = mergeFuncs(fn.fns, method.fns)
			fn.known = a.pickedBy(index, fn)
		}
		if index.known.eventType {
			// The same handler can get other events, whose functions run without a key.
			others := a.readMember(st, x, c.recv, fieldKey{kind: fieldWild}).fns
			a.startLater(slices.DeleteFunc(slices.Clone(others), func(f *funcInfo) bool { return slices.Contains(fn.fns, f) }), 1, st)
		}
	} else {
		key := fieldKey{kind: fieldWild}
		if name, _, ok := memberAccess(c.expr); ok {
			key = fieldKeyOfName(name)
		}
		fn = a.readMember(st, c.expr, c.recv, key)
	}
	c.fn = value{fns: fn.fns, host: fn.host &^ hostTexts, allocs: fn.allocs, known: fn.known}
}

// unwrapCall looks through call, apply and bind to the function they act on.
func (a *analysis) unwrapCall(c *callTarget) {
	if c.prop != "call" && c.prop != "apply" && c.prop != "bind" || len(c.fn.fns) != 0 {
		return
	}
	known := len(c.recv.fns) != 0 || c.recv.host&hostCallable != 0
	inner := ungroupExpr(c.base)
	prop, base, isMember := memberAccess(inner)
	if !known && (!isMember || c.prop == "bind") {
		return
	}
	c.via, c.expr, c.fn = c.prop, inner, c.recv
	c.prop, c.base = prop, base
}

// argumentList returns the arguments an array passed to apply stands for.
func (a *analysis) argumentList(st *state, list value) []value {
	if len(list.allocs) == 1 && list.allocOnly {
		for ref := range list.allocs {
			o := st.object(ref)
			if o == nil || !o.array || o.elemMay || o.wildMay {
				break
			}
			// Holes still occupy argument positions. Charge the full length
			// before allocating, since one property can have a very high index.
			length := 0
			for name := range o.fields.all {
				*st.work++
				if isArrayIndexName(name) {
					index, _ := strconv.ParseUint(name, 10, 32)
					if index >= maxKept {
						a.err = errWorkLimit
						return nil
					}
					length = max(length, int(index)+1)
				}
			}
			st.vars.refs += 8 * length
			*st.work += length
			if !a.alive() {
				return nil
			}
			args := make([]value, length)
			for i := range args {
				args[i] = a.readField(st, list, fieldKeyOfName(strconv.Itoa(i)))
			}
			return args
		}
	}
	elem := a.arrayLikeElements(st, list)
	return []value{elem, elem, elem, elem}
}

// bindFunction returns the function with its receiver remembered. Bound
// arguments reach the body in a later call.
func (a *analysis) bindFunction(c *callTarget, args []value, st *state) value {
	if len(args) != 0 {
		if c.fn.host&hostTimer != 0 {
			a.registerCallbacks(c, args[1:], st)
		}
		for _, fn := range c.fn.fns {
			if fn.this != nil {
				fn.capturedThis = fn.this
			}
		}
		a.rememberThis(c.fn.fns, args[0], st)
		if anyStorable(args[1:]) {
			// A later call can supply more arguments than this run sees.
			a.unsupportedValues(st, args[1:])
			a.callLater(c.call, c.fn.fns, args[1:], functionLiteral(c.expr) != nil, st)
		}
	}
	return c.fn
}

func anyStorable(args []value) bool {
	return slices.ContainsFunc(args, storable)
}

// rememberThis adds an object the functions may be called on.
func (a *analysis) rememberThis(fns funcSet, this value, st *state) {
	if !storable(this) {
		return
	}
	for _, fn := range fns {
		if fn.this != nil {
			st.setEnv(fn.this, mergeValue(st.getEnv(fn.this), this))
		}
	}
}

// callLater runs functions that are called with these arguments at some later
// time, so the code after the call does not see their effects. It returns how
// they end.
func (a *analysis) callLater(site js.INode, fns funcSet, args []value, literal bool, st *state) []flowExit {
	branch := st.clone()
	var ret value
	thrown, broken := a.contain(func() {
		ret, _ = a.callFuncs(fns, &invocation{args: args, literal: literal, site: site, promise: true}, branch)
	})
	ends := []flowExit{{state: branch, result: ret}}
	if broken != nil {
		ends = append(ends, flowExit{state: broken, kind: js.ThrowToken, result: thrown})
	}
	if a.suspensions != nil {
		for _, end := range ends {
			a.suspensions = append(a.suspensions, end.state)
		}
	}
	return ends
}

// registerCallbacks makes the functions passed to a call that is not followed
// start on their own, as events, timers and libraries do.
func (a *analysis) registerCallbacks(c *callTarget, args []value, st *state) {
	name := c.prop
	if name == "" {
		name = a.globalFuncName(c.expr, st)
	}
	if name == "addEventListener" {
		if event, ok := c.listenerEvent(args); ok {
			a.registerListener(args[1], isDOMEventName(event), st)
			return
		}
	}
	renamed := c.fn.host&hostTimer != 0 && !isScheduledCallbackName(name)
	if renamed {
		name = "setTimeout"
	}
	timer := isScheduledCallbackName(name)
	if timer && !renamed && lacksMethod(st, c.recv, name) {
		// The call throws, so a function written out here never runs.
		for i := range c.call.Args.List {
			if node := functionLiteral(c.call.Args.List[i].Value); node != nil {
				a.reach.dropped[a.funcs.nodes[node]] = true
			}
		}
		return
	}
	if a.isCodeText(c, args, st) {
		a.ranUnreadable = true
	}
	for i, v := range args {
		if len(v.fns) == 0 {
			continue
		}
		provided := 0
		if timer && i == 0 {
			provided = scheduledArgCount(name, len(args))
			if len(args) > 2 && anyStorable(args[2:]) {
				a.callLater(c.call, v.fns, args[2:], c.via == "" && functionLiteral(c.call.Args.List[0].Value) != nil, st)
			}
		}
		for _, fn := range v.fns {
			a.addRoot(rootSite{fn: fn, event: timer && i == 0, argCount: provided})
		}
	}
}

func (c *callTarget) listenerEvent(args []value) (string, bool) {
	if len(args) < 2 || c.via == "apply" || c.expanded {
		return "", false
	}
	// A spread before or at the handler can change its position. With
	// Function.call the receiver also precedes the event name.
	list := c.call.Args.List
	offset := len(list) - len(args)
	if slices.ContainsFunc(list[:offset+2], func(arg js.Arg) bool { return arg.Rest }) {
		return "", false
	}
	if event := args[0].known.text; isDOMEventName(event) {
		return event, true
	}
	return staticStringOrIdent(ungroupExpr(list[offset].Value))
}

// isCodeText reports whether a timer runs text that was not turned into a
// function.
func (a *analysis) isCodeText(c *callTarget, args []value, st *state) bool {
	if c.fn.host&hostTimer == 0 {
		// A built-in such as forEach may call a timer with what it gets.
		return slices.ContainsFunc(args, func(v value) bool { return v.host&hostTimer != 0 }) &&
			(a.holdsCode(c.recv, st) || slices.ContainsFunc(args, func(v value) bool { return a.holdsCode(v, st) }))
	}
	if a.timers.unreadable[c.call] {
		return true
	}
	list := c.call.Args.List
	if joined, ok := a.timers.joined[c.call]; ok && c.via == "" && !c.expanded {
		// A joined value that is code itself changes what the text means, and
		// outside of quotes every string is.
		for i, v := range args[min(joined.first, len(args)):] {
			if marks := a.textMarks(st, v); marks&hostCode != 0 || marks != 0 && joined.bare[i] {
				return true
			}
		}
		return false
	}
	code := argValue(args, 0)
	if c.via == "" && len(list) != 0 && list[0].Rest {
		return a.holdsCode(code, st)
	}
	if len(code.fns) == 0 {
		return a.textMarks(st, code) != 0 || len(code.scalar) != 0 || a.convertsToText(st, code)
	}
	// A property with a known function may only seem to hold text, when text was
	// stored in the object under an unknown name.
	isMember := false
	if c.via == "" && len(list) != 0 {
		_, _, isMember = memberAccess(list[0].Value)
	}
	return code.host&hostTexts != 0 && !isMember
}

// holdsCode reports whether v, or an element of it, is text that was not read.
func (a *analysis) holdsCode(v value, st *state) bool { return a.textMarks(st, v)&hostCode != 0 }

// textMarks returns the kinds of text that the values are or, for an array,
// become.
func (a *analysis) textMarks(st *state, vals ...value) hostKind {
	if !a.timers.open {
		return 0
	}
	var marks hostKind
	for _, v := range vals {
		if len(v.allocs) != 0 {
			v = mergeValue(v, a.collectArrayElements(st, v))
		}
		marks |= v.host & hostTexts
	}
	return marks
}

// joinedMarks is textMarks for values that are put together as text. The text of
// a function is code.
func (a *analysis) joinedMarks(st *state, vals ...value) hostKind {
	marks := a.textMarks(st, vals...)
	for _, v := range vals {
		if a.timers.open && (len(v.fns) != 0 || len(v.allocs) != 0 && len(a.collectArrayElements(st, v).fns) != 0) {
			marks |= hostCode
		}
	}
	return marks
}

// callTextMarks returns the kinds of text that a built-in makes. What a string
// method returns is still that text, also in an array or an iterator.
func (a *analysis) callTextMarks(c *callTarget, args []value, st *state) hostKind {
	marks := c.recv.host & hostTexts
	if !makesText(c) {
		return marks
	}
	if c.prop == "replace" || c.prop == "replaceAll" {
		args = args[min(1, len(args)):]
	}
	return marks | hostText | a.joinedMarks(st, append([]value{c.recv}, args...)...)
}

// convertsToText reports whether v is an object that says itself what its text is.
func (a *analysis) convertsToText(st *state, v value) bool {
	for _, name := range []string{"toString", "valueOf"} {
		if len(v.allocs) != 0 && len(a.readField(st, value{allocs: v.allocs}, fieldKeyOfName(name)).fns) != 0 {
			return true
		}
	}
	return false
}

// startLater leaves the functions to their own analysis. It returns the keys that
// this finds them to return.
func (a *analysis) startLater(fns funcSet, provided int, st *state) value {
	a.budget.work += len(fns)
	var ret value
	for _, fn := range fns {
		a.reach.addCalled(fn, provided)
		ret = mergeValue(ret, st.getEnv(fn.result))
	}
	return ret
}

// lacksMethod reports whether v is an object of this file without the method.
func lacksMethod(st *state, v value, name string) bool {
	if !v.allocOnly || len(v.allocs) == 0 || v.host != 0 || len(v.fns) != 0 {
		return false
	}
	for ref := range v.allocs {
		o := st.object(ref)
		if o == nil || o.wildMay || o.array || o.kind != kindGeneric {
			return false
		}
		if o.fields.get(name) != nil {
			return false
		}
	}
	return true
}

// registerListener starts the handler of an event: a function, or an object
// with a handleEvent method.
func (a *analysis) registerListener(handler value, key bool, st *state) {
	for _, fn := range handler.fns {
		a.addRoot(rootSite{fn: fn, key: key, event: true, argCount: 1})
	}
	if len(handler.allocs) == 0 {
		return
	}
	method := a.readField(st, value{allocs: handler.allocs}, fieldKey{kind: fieldNamed, name: "handleEvent"})
	a.rememberThis(method.fns, value{allocs: handler.allocs}, st)
	for _, fn := range method.fns {
		a.addRoot(rootSite{fn: fn, key: key, event: true, argCount: 1})
	}
}

// invocation is one call of known functions.
type invocation struct {
	this    value
	hasThis bool
	args    []value
	// literal is set when the function is written out where it is called. It then
	// runs as part of the code around it, not as a call.
	literal bool
	// site is the expression that makes the call.
	site js.INode
	// promise is set when an async function returns its promise, and not what that
	// settles to.
	promise bool
}

// callStep is one call edge.
type callStep struct {
	site js.INode
	fn   *funcInfo
}

// stepRun says which root follows a call edge, in which of its runs it did, and
// how often others or the same run followed it since.
type stepRun struct{ root, run, again int }

// maxFollowAgain bounds how often a call inside a called function is followed
// again for the sake of functions or objects that are not relevant.
const maxFollowAgain = 2

// worthFollowing decides whether a call inside a called function is analyzed.
// One callback follows each such call, once in every run, which finds what the
// call sets up. After that a key, its event or a browser object is always worth
// it, and so is every relevant function or object once. Others are followed a few
// times, because the number of paths through nested calls has no useful bound.
func (a *analysis) worthFollowing(fn *funcInfo, inv invocation, st *state) bool {
	step := callStep{site: inv.site, fn: fn}
	isNew := a.passesNew(step, inv, st)
	hasData := a.passesData(step, inv, st)
	last, known := a.followed[step]
	if !known || last.root < 0 && a.root >= 0 || last.root == a.root && last.run != a.run {
		a.followed[step] = stepRun{root: a.root, run: a.run, again: last.again}
		return true
	}
	if isNew || a.handlesKey(inv, st) || slices.ContainsFunc(inv.args, func(v value) bool { return v.host&^(hostTexts|hostTimer|hostBuiltins) != 0 }) {
		return true
	}
	if last.again < maxFollowAgain && (len(inv.this.allocs) != 0 ||
		slices.ContainsFunc(inv.args, func(v value) bool { return len(v.fns) != 0 || len(v.allocs) != 0 })) {
		last.again++
		a.followed[step] = last
		return true
	}
	if slices.ContainsFunc(inv.args, func(v value) bool { return v.known != (nameState{}) }) && !a.passed[passing{step: step, anyName: true}] {
		// Later calls may differ in the name they give. This one stands for all.
		a.passed[passing{step: step, anyName: true}] = true
		for i := range inv.args {
			inv.args[i].known = nameState{}
		}
		return true
	}
	return hasData
}

// handlesKey reports whether a call is made with a key or its event.
func (a *analysis) handlesKey(inv invocation, st *state) bool {
	return a.carriesKey(st, inv.this) || slices.ContainsFunc(inv.args, func(v value) bool { return a.carriesKey(st, v) })
}

// carriesKey reports whether v is or directly holds a key or its event.
func (a *analysis) carriesKey(st *state, v value) bool {
	if v.hot() {
		return true
	}
	for ref := range v.allocs {
		if o := st.object(ref); o != nil {
			a.budget.work++
			if o.hot(st) {
				return true
			}
		}
	}
	return false
}

// hot reports whether v is a key or its event.
func (v value) hot() bool { return len(v.scalar) != 0 || v.host&hostKeyEvent != 0 }

// hot reports whether a property of o is a key or its event.
func (o *object) hot(st *state) bool {
	return o.elem.hot() || o.wild.hot() || len(o.xhrURL) != 0 || len(o.xhrHeader) != 0 || o.union(st.vars, st.work).hot()
}

// callFuncs analyzes the functions a call may reach. It returns the call's value
// and true when at least one was analyzed; otherwise the caller falls back to
// built-in handling, and the value holds only the keys known to be returned. It
// renews the receiver and the arguments in inv.
func (a *analysis) callFuncs(fns funcSet, inv *invocation, st *state) (value, bool) {
	inv.literal = inv.literal && len(fns) == 1
	if len(fns) == 0 {
		return value{}, false
	}
	if !inv.literal && a.nesting >= maxCallNesting {
		lost := a.relevantCall(*inv, st)
		if !lost || a.nesting >= maxKeyNesting {
			a.unfollowed = a.unfollowed || lost
			return a.startLater(fns, len(inv.args), st), false
		}
	}
	var ret value
	if a.tooMany(fns) && !a.handlesKey(*inv, st) {
		called := fns
		if fns = a.tooManyCalled(fns, *inv, st); len(fns) == 0 {
			return a.startLater(called, len(inv.args), st), false
		}
		ret = a.startLater(called, len(inv.args), st)
	}
	// The exit states are joined with the state before the call. That costs less
	// when both name the objects of earlier calls alike from the start.
	h := st.holdCall(inv)
	for _, fn := range fns {
		a.promoteSites(fn, st)
	}
	now := *inv
	now.this, now.args = st.now(h.this), make([]value, len(h.args))
	for i := range h.args {
		now.args[i] = st.now(h.args[i])
	}
	ret, handled := a.runFuncs(fns, now, ret, st)
	st.releaseCall(inv, h)
	return ret, handled
}

// runFuncs is callFuncs for functions that are followed. ret is what the others
// return.
func (a *analysis) runFuncs(fns funcSet, inv invocation, ret value, st *state) (value, bool) {
	if inv.literal {
		if fn := fns[0]; !fn.generator && fn.body != nil && !a.inProgress[fn] {
			return a.analyzeCallee(fn, inv, st), true
		}
		return value{}, false
	}
	haveRet, handled, unmodeledAlternative := storable(ret), false, false
	base := st.clone()
	effects := base.clone()
	for _, fn := range fns {
		if fn.generator || fn.body == nil || a.inProgress[fn] {
			unmodeledAlternative = true
			continue
		}
		if a.nesting > 0 && !a.worthFollowing(fn, inv, st) {
			unmodeledAlternative = true
			continue
		}
		handled = true
		branch := base.clone()
		branchRet := a.analyzeCallee(fn, inv, branch)
		if !haveRet {
			ret, haveRet = branchRet.neutral(), true
		}
		effects, ret = mergeResults(effects, ret, branch, branchRet)
		if !a.alive() {
			break
		}
	}
	if handled {
		st.replaceWith(effects)
		if unmodeledAlternative {
			ret = mergeValue(ret, value{})
		}
	}
	// A user call is not a scheme-preserving operation. Receiver allocations and
	// scalar taint return, but destination classification becomes unknown.
	ret.scheme, ret.known = schemeState{}, nameState{}
	return ret, handled
}

// analyzeCallee analyzes one callee body with its parameters bound to the
// argument values, then publishes its heap effects back to the caller and
// returns the union of its return values.
func (a *analysis) analyzeCallee(fn *funcInfo, inv invocation, st *state) value {
	a.markRun(fn, len(inv.args))
	previousWithin := a.within
	a.within = a.number(origin{within: previousWithin, call: inv.site, fn: fn})
	caller := st.clone()
	sub := st.clone()
	suspensionStart := len(a.suspensions)
	if !inv.literal {
		a.nesting++
	}
	a.inProgress[fn] = true
	previousStop := a.stopAtAwait
	a.stopAtAwait = false
	// The exceptions of an async function go to its promise.
	handled := len(a.broken) != 0 && !fn.async
	previousBroken := a.broken
	if fn.async {
		a.broken = []*state{nil}
	} else if handled {
		a.broken = append(a.broken, nil)
	}
	a.flowExits = append(a.flowExits, nil)
	a.enterFunction(fn, inv, sub)

	sub = a.analyzeBlock(fn.body, sub)

	exits := a.popFlowExits(sub)
	if handled {
		if broken := a.popBroken(); broken != nil {
			exits = append(exits, flowExit{state: broken, kind: js.ThrowToken})
		}
	}
	var thrown value
	var thrownSt *state
	if handled {
		thrown, thrownSt = a.thrownFrom(exits)
		// The statement that handles the exception goes on from there, and not
		// the code after the call.
		exits = slices.DeleteFunc(exits, func(exit flowExit) bool { return exit.kind == js.ThrowToken })
	}
	a.stopAtAwait = previousStop
	// The callee shares the caller's heap identities, so its object mutations and
	// outer-variable writes flow back by unioning its exit state. Invocation-local
	// bindings are removed so they cannot seed a later call.
	effects := a.deadState()
	var ret value
	haveRet := false
	for _, exit := range exits {
		a.budget.work += ret.size() + exit.result.size()
		if !a.alive() {
			break
		}
		result, returns := exit.result, exit.kind != js.ThrowToken
		if fn.async && inv.promise {
			if !inv.literal {
				exit.result.scheme, exit.result.known = schemeState{}, nameState{}
			}
			result = a.promiseOf(inv.site, exit)
			returns = returns || storable(result)
		}
		if !returns {
			result = ret.neutral()
		} else if !haveRet {
			ret, haveRet = result.neutral(), true
		}
		effects, ret = mergeResults(effects, ret, exit.state, result)
	}
	if fn.async && len(a.suspensions) > suspensionStart {
		// The complete exit state is callback-published because the continuation
		// can run later. A second pass stops each path at its first await and keeps
		// no-await alternatives, which is the state visible when the promise returns.
		a.suspensions = append(a.suspensions, effects)
		finished := effects
		effects = a.analyzeAsyncPrefix(fn, inv, caller)
		ret = effects.adopt(finished, ret)
	}
	a.broken, a.within = previousBroken, previousWithin
	a.inProgress[fn] = false
	if !inv.literal {
		a.nesting--
	}
	if thrownSt != nil {
		a.removeFunctionLocals(fn, thrownSt)
		a.mayThrow(thrownSt, thrown)
	}
	a.removeFunctionLocals(fn, effects)
	if inv.literal {
		// The code runs exactly once, so what it overwrites is gone.
		st.replaceWith(effects)
		return ret
	}
	st.replaceWith(mergeState(caller, effects))
	return ret
}

// enterFunction binds what a call gives a function.
func (a *analysis) enterFunction(fn *funcInfo, inv invocation, st *state) {
	a.clearFunctionLocals(fn, st)
	if fn.this != nil {
		switch {
		case inv.hasThis:
			if storable(inv.this) {
				st.setEnv(fn.this, inv.this)
			} else {
				st.delEnv(fn.this)
			}
		case !storable(st.getEnv(fn.this)):
			// A plain call runs on the global object, unless bind chose another.
			st.setEnv(fn.this, value{host: hostWindow})
		}
	}
	a.bindParams(fn.params, inv.args, st)
}

// analyzeAsyncPrefix returns the state when an async function first gives up
// control: at an await, or at its end on a path without one.
func (a *analysis) analyzeAsyncPrefix(fn *funcInfo, inv invocation, caller *state) *state {
	sub := caller.clone()
	previousStop, previousAwaits := a.stopAtAwait, a.awaits
	a.stopAtAwait, a.awaits = true, nil
	a.flowExits = append(a.flowExits, nil)
	a.enterFunction(fn, inv, sub)
	sub = a.analyzeBlock(fn.body, sub)
	exits := append(a.popFlowExits(sub), a.awaits...)
	a.stopAtAwait, a.awaits = previousStop, previousAwaits
	if len(exits) == 0 {
		return a.deadState()
	}
	return a.mergeExitStates(exits)
}
