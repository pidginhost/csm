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

// checkCallSink records a finding when a network-call sink receives tainted
// text. A URL or data argument is turned into a string, so an unserialized plain
// object never taints a sink.
func (a *analysis) checkCallSink(st *state, c *callTarget, args []value) {
	if len(args) == 0 {
		return
	}
	if c.fn.host&hostFetch != 0 {
		a.recordURL(st, args[0], c.call, 0, sinkFetchURL)
		if len(args) > 1 {
			a.checkFetchOptions(st, c.call, args[0], args[1])
		}
		return
	}
	if c.fn.host&hostBeacon != 0 {
		a.recordURL(st, args[0], c.call, 0, sinkBeaconURL)
		if len(args) >= 2 {
			a.recordBody(st, args[0], args[1], c.call, 1, sinkBeaconData)
		}
	}
}

// checkFetchOptions records tainted body, referrer or header text in fetch's
// second argument.
func (a *analysis) checkFetchOptions(st *state, call *js.CallExpr, dest, init value) {
	options := st.hold(init)
	read := func(name string) value {
		return a.readMember(st, call, st.now(options), fieldKey{kind: fieldNamed, name: name})
	}
	a.recordBody(st, dest, read("body"), call, 1, sinkFetchBody)
	// RequestInit properties are read in dictionary order. Getters can
	// change what later properties return even on options we do not send.
	for _, name := range []string{"cache", "credentials", "duplex"} {
		read(name)
	}
	headers := read("headers")
	for ref := range headers.allocs {
		if o := st.object(ref); o != nil {
			a.skipGetters(st, o)
		}
	}
	a.recordBody(st, dest, a.readField(st, headers, fieldKey{kind: fieldWild}), call, 1, sinkFetchHeader)
	for _, name := range []string{"integrity", "keepalive", "method", "mode", "priority", "redirect"} {
		read(name)
	}
	a.recordBody(st, dest, read("referrer"), call, 1, sinkFetchReferrer)
	for _, name := range []string{"referrerPolicy", "signal", "window"} {
		read(name)
	}
	st.release(options)
}

// convertsArgument reports whether a global function of this name returns its
// argument in another form.
func convertsArgument(name string) bool {
	switch name {
	case "encodeURIComponent", "encodeURI", "escape", "btoa", "atob",
		"decodeURIComponent", "decodeURI", "unescape", "Number", "BigInt", "parseInt", "parseFloat":
		return true
	default:
		return false
	}
}

// evalCallReturn returns the value a call propagates for the value-preserving
// built-ins and serializers the analyzer models, and applies the effect of a
// method that changes its array. Any other call returns clean.
func (a *analysis) evalCallReturn(st *state, c *callTarget, args []value) value {
	switch name := a.builtinName(c.expr, c.fn, st); {
	case name == "String" || convertsArgument(name):
		return value{scalar: a.text(st, argValue(args, 0))}
	case isErrorName(name):
		v, _ := a.newError(st, c.call, args)
		return v
	}
	if v, ok := a.staticMethod(st, c, args); ok {
		return v
	}
	if c.prop == "" {
		return value{}
	}
	if v, ok := a.elementCallback(st, c, args); ok {
		return v
	}
	prop, recv := c.prop, c.recv
	out := a.arrayMethod(st, c.call, prop, recv, args)
	if prop == "concat" {
		if !isDefiniteNonString(c.base) && (!recv.allocOnly || len(recv.allocs) == 0) {
			out.scalar = mergeTaint(out.scalar, mergeTaint(recv.scalar, a.unionText(st, args)))
			out.known = recv.known
			for _, arg := range args {
				out.known = joinKnown(out.known, arg.known)
			}
		}
		return out
	}
	if text, ok := a.stringMethod(st, prop, recv, args); ok && len(text) != 0 {
		switch prop {
		case "split", "match", "matchAll":
			return mergeValue(out, a.newArray(st, c.call, value{scalar: text}))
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
	a.writeArrayElements(st, recv, v.finish(), true)
}

func (a *analysis) writeArrayElements(st *state, recv value, v value, definite bool) {
	ids := recv.allocs
	strong := len(ids) == 1 && soleCurrent(recv.allocs)
	for id := range ids {
		if o := st.object(id); o == nil || !o.array {
			continue
		}
		st.note(objectHolder(id), v)
		st.mutObject(id).weakElem(v, definite && strong && !id.summary)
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
	if !ok {
		return nil
	}
	// A script can store its own object under a name such as self.
	if owner := a.peek(base, st); owner.host != hostWindow || len(owner.allocs) != 0 {
		return nil
	}
	return a.globalVar(name)
}

// globalVar returns the variable that is this property of the global object.
func (a *analysis) globalVar(name string) *js.Var {
	cv, ok := a.globals[name]
	if !ok {
		cv = &js.Var{Data: []byte(name), Decl: js.NoDecl}
		a.globals[name] = cv
	}
	return cv
}
