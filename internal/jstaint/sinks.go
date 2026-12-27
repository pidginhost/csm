package jstaint

import "github.com/tdewolff/parse/v2/js"

// Sink display strings. They are stable because they appear in deterministic
// evidence output.
const (
	sinkFetchURL      = "fetch url argument"
	sinkFetchBody     = "fetch body option"
	sinkFetchReferrer = "fetch referrer option"
	sinkFetchHeader   = "fetch headers option"
	sinkBeaconURL     = "navigator.sendBeacon url argument"
	sinkBeaconData    = "navigator.sendBeacon data argument"
)

// evalCall evaluates a call's receiver and arguments once, records any network
// sink the call represents, and returns the value the call propagates.
func (a *analysis) evalCall(call *js.CallExpr, st *state) value {
	callee := ungroupExpr(call.X)
	recv := a.evalCallCallee(callee, st)
	st.setCapture(call, recv)
	isFetch := a.isGlobalCallee(callee, "fetch")
	isBeacon := a.isBeaconCallee(callee)

	argsSt := st
	argsMayBeSkipped := call.Optional || optionalChainMaySkip(call.X)
	if argsMayBeSkipped {
		argsSt = st.clone()
	}
	args := make([]value, len(call.Args.List))
	for i := range call.Args.List {
		if isFetch && i == 1 {
			a.evalFetchInit(call, args[0], call.Args.List[i].Value, argsSt)
			continue
		}
		args[i] = a.evalExpr(call.Args.List[i].Value, argsSt)
	}
	if argsMayBeSkipped {
		st.replaceWith(mergeState(st, argsSt))
	}
	recv = st.captures[call]
	st.delCapture(call)

	a.checkCallSink(st, call, args, isFetch, isBeacon)
	if a.xhrOrWSMethod(call, recv, args, st) {
		return value{}
	}
	if v, ok := a.textMethod(call, recv, args, st); ok {
		return v
	}
	if v, ok := a.createElementValue(call, st); ok {
		return v
	}
	if ret, ok := a.evalUserCall(callee, args, st); ok {
		return ret
	}
	return a.evalCallReturn(st, call, args, recv)
}

func optionalChainMaySkip(expr js.IExpr) bool {
	switch x := expr.(type) {
	case *js.DotExpr:
		return x.Optional || optionalChainMaySkip(x.X)
	case *js.IndexExpr:
		return x.Optional || optionalChainMaySkip(x.X)
	case *js.CallExpr:
		return x.Optional || optionalChainMaySkip(x.X)
	case *js.TemplateExpr:
		return x.Optional || optionalChainMaySkip(x.Tag)
	default:
		return false
	}
}

// evalCallCallee evaluates a call's receiver and returns its value, which the
// array-method and string-method handling consume.
func (a *analysis) evalCallCallee(callee js.IExpr, st *state) value {
	switch c := callee.(type) {
	case *js.DotExpr:
		return a.evalExpr(c.X, st)
	case *js.IndexExpr:
		recv := a.evalExpr(c.X, st)
		st.setCapture(c, recv)
		if c.Optional || optionalChainMaySkip(c.X) {
			skipped := st.clone()
			taken := st.clone()
			a.evalExpr(c.Y, taken)
			st.replaceWith(mergeState(skipped, taken))
		} else {
			a.evalExpr(c.Y, st)
		}
		recv = st.captures[c]
		st.delCapture(c)
		return recv
	default:
		a.evalExpr(callee, st)
		return value{}
	}
}

// checkCallSink records a finding when a network-call sink receives tainted
// text. A URL or data argument is turned into a string, so an unserialized plain
// object never taints a sink.
func (a *analysis) checkCallSink(st *state, call *js.CallExpr, args []value, isFetch, isBeacon bool) {
	if isFetch {
		if len(args) >= 1 {
			a.recordURL(st, args[0], call, 0, sinkFetchURL)
		}
		return
	}
	if isBeacon {
		if len(args) >= 1 {
			a.recordURL(st, args[0], call, 0, sinkBeaconURL)
		}
		if len(args) >= 2 {
			a.recordBody(st, argValue(args, 0), args[1], call, 1, sinkBeaconData)
		}
	}
}

// evalFetchInit records tainted body, referrer or header text in fetch's second
// argument. It reads the options before later arguments run, as the call does.
func (a *analysis) evalFetchInit(call *js.CallExpr, dest value, initExpr js.IExpr, st *state) {
	init := a.evalExpr(initExpr, st)
	body := a.readField(st, init, fieldKey{kind: fieldNamed, name: "body"})
	referrer := a.readField(st, init, fieldKey{kind: fieldNamed, name: "referrer"})
	headers := a.readField(st, init, fieldKey{kind: fieldNamed, name: "headers"})
	a.recordBody(st, dest, body, call, 1, sinkFetchBody)
	a.recordBody(st, dest, referrer, call, 1, sinkFetchReferrer)
	a.recordBody(st, dest, a.readField(st, headers, fieldKey{kind: fieldWild}), call, 1, sinkFetchHeader)
}

// evalCallReturn returns the value a call propagates for the value-preserving
// built-ins and serializers the analyzer models, and applies the effect of a
// method that changes its array. Any other call returns clean.
func (a *analysis) evalCallReturn(st *state, call *js.CallExpr, args []value, recv value) value {
	callee := ungroupExpr(call.X)
	for _, name := range []string{
		"String", "encodeURIComponent", "encodeURI", "escape", "btoa", "atob",
		"decodeURIComponent", "decodeURI", "unescape", "Number", "BigInt", "parseInt", "parseFloat",
	} {
		if a.isGlobalCallee(callee, name) {
			return value{scalar: a.text(st, argValue(args, 0))}
		}
	}

	prop, base, ok := memberAccess(callee)
	if !ok {
		return value{}
	}
	if (prop == "fromCharCode" || prop == "fromCodePoint") && a.isGlobalCallee(base, "String") {
		return value{scalar: a.unionText(st, args)}
	}
	if prop == "stringify" && a.isGlobalCallee(base, "JSON") {
		return value{scalar: a.serializeStringify(st, argValue(args, 0))}
	}
	if v, ok := a.staticMethod(st, call, prop, base, args); ok {
		return v
	}
	out := a.arrayMethod(st, call, prop, recv, args)
	if prop == "concat" {
		if !isDefiniteNonString(base) && (!recv.allocOnly || len(recv.allocs) == 0) {
			out.scalar = mergeTaint(out.scalar, mergeTaint(recv.scalar, a.unionText(st, args)))
		}
		return out
	}
	if text, ok := a.stringMethod(st, prop, recv, args); ok && len(text) != 0 {
		switch prop {
		case "split", "match", "matchAll":
			return mergeValue(out, a.newArray(st, call, value{scalar: text}))
		}
		out.scalar = mergeTaint(out.scalar, text)
	}
	return out
}

// arrayPush taints the array-element field of the receiver's allocations with the
// pushed values.
func (a *analysis) arrayPush(st *state, recv value, args []value) {
	if len(args) == 0 {
		return
	}
	var v valueUnion
	for i := range args {
		v.add(args[i])
	}
	a.writeArrayElements(st, recv, v.value, true)
}

func (a *analysis) writeArrayElements(st *state, recv value, v value, definite bool) {
	ids := uniqueAllocIDs(recv.allocs)
	strong := len(ids) == 1 && soleCurrent(recv.allocs)
	for id := range ids {
		if o := st.object(id); o == nil || !o.array {
			continue
		}
		st.note(objectHolder(id), v)
		st.mutObject(id).weakElem(v, definite && strong && !id.summary)
	}
	if a.callDepth == 0 && allocsConstrained(recv.allocs) && valueCarriesDepthZero(st, v) {
		resetAllocRefDepth(st, ids)
	}
	a.fact()
}

func argValue(args []value, i int) value {
	if i >= len(args) {
		return value{}
	}
	return args[i]
}

func argScalar(args []value, i int) taintSet {
	return argValue(args, i).scalar
}

func unionArgScalars(args []value) taintSet {
	var out taintSet
	for i := range args {
		out.include(args[i].scalar)
	}
	return out
}

// isDefiniteNonString reports whether concat's receiver is provably not a string,
// so array concat is not treated as string laundering.
func isDefiniteNonString(expr js.IExpr) bool {
	switch x := ungroupExpr(expr).(type) {
	case *js.LiteralExpr:
		return x.TokenType != js.StringToken
	case *js.ArrayExpr, *js.ObjectExpr, *js.NewExpr, *js.ClassDecl, *js.FuncDecl, *js.ArrowFunc:
		return true
	default:
		return false
	}
}

// isGlobalCallee reports whether callee is the named unshadowed global function,
// either bare or as a property of window/self/globalThis.
func (a *analysis) isGlobalCallee(callee js.IExpr, name string) bool {
	switch c := ungroupExpr(callee).(type) {
	case *js.Var:
		return isGlobalRef(c, name)
	case *js.DotExpr, *js.IndexExpr:
		prop, base, ok := memberAccess(callee)
		return ok && prop == name && isGlobalObject(base)
	default:
		return false
	}
}

func (a *analysis) isBeaconCallee(callee js.IExpr) bool {
	prop, base, ok := memberAccess(callee)
	return ok && prop == "sendBeacon" && a.isNavigator(base)
}

// isNavigator reports whether expr is the unshadowed global navigator object.
func (a *analysis) isNavigator(expr js.IExpr) bool {
	switch v := ungroupExpr(expr).(type) {
	case *js.Var:
		return isGlobalRef(v, "navigator")
	case *js.DotExpr, *js.IndexExpr:
		prop, base, ok := memberAccess(expr)
		return ok && prop == "navigator" && isGlobalObject(base)
	default:
		return false
	}
}

// isGlobalObject reports whether expr is one of the unshadowed global object
// aliases.
func isGlobalObject(expr js.IExpr) bool {
	v, ok := ungroupExpr(expr).(*js.Var)
	if !ok {
		return false
	}
	name, ok := globalName(v)
	if !ok {
		return false
	}
	switch name {
	case "window", "self", "globalThis":
		return true
	default:
		return false
	}
}

// globalName returns the name of an unshadowed global reference. The parser
// leaves free identifiers undeclared, so a NoDecl canonical identity is a global
// binding rather than a local of the same spelling.
func globalName(v *js.Var) (string, bool) {
	c := canonicalVar(v)
	if c.Decl != js.NoDecl {
		return "", false
	}
	return string(c.Name()), true
}

// collectGlobals maps each property of the global object that the file names as a
// variable: undeclared names, and file-scope var and function declarations. A
// file-scope let, const or class is not a property of the global object.
func collectGlobals(ast *js.AST) map[string]*js.Var {
	globals := map[string]*js.Var{}
	for _, vars := range []js.VarArray{ast.Undeclared, ast.Declared} {
		for _, v := range vars {
			cv := canonicalVar(v)
			switch cv.Decl {
			case js.NoDecl, js.VariableDecl, js.FunctionDecl:
				globals[string(cv.Name())] = cv
			}
		}
	}
	return globals
}

// namedVar returns the variable expr names: an identifier, or a property of the
// global object, which is the global variable of the same name. It returns nil
// for any other expression.
func (a *analysis) namedVar(expr js.IExpr, st *state) *js.Var {
	expr = ungroupExpr(expr)
	if v, ok := expr.(*js.Var); ok {
		return canonicalVar(v)
	}
	name, base, ok := memberAccess(expr)
	if !ok || !isGlobalObject(base) {
		return nil
	}
	// A script can store its own object under a name such as self.
	if own := st.getEnv(canonicalVar(ungroupExpr(base).(*js.Var))); len(own.allocs) != 0 {
		return nil
	}
	cv, ok := a.globals[name]
	if !ok {
		cv = &js.Var{Data: []byte(name), Decl: js.NoDecl}
		a.globals[name] = cv
	}
	return cv
}
