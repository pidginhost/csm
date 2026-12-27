package jstaint

import "github.com/tdewolff/parse/v2/js"

// hostKind is the set of browser objects a value may be. A script can hand each
// of them to a function or keep it under another name.
type hostKind uint32

const (
	hostWindow hostKind = 1 << iota
	hostDocument
	hostNavigator
	hostKeyEvent // the event of a keyboard handler
	hostFetch
	hostBeacon
	hostXHR
	hostWebSocket
	hostImage
	hostSettle // the function that settles the promises among the allocations
	hostReject // the function that rejects them
	hostCode   // text that a timer may run and the analysis did not read
	hostText   // text that the script put together, which a timer may run
	hostTimer  // setTimeout or setInterval

	// The built-ins that carry values on. See builtinName.
	hostConvert // functions that turn their argument into a text or a number
	hostForm    // constructors of FormData and the like
	hostError   // constructors of errors
	hostString
	hostArray
	hostObject
	hostJSON
	hostPromise
	hostFromCharCode
	hostStringify
	hostParse
	hostListOf
	hostListFrom
	hostAssign
	hostCollection
)

// hostTexts are the kinds that text joined with more text keeps.
const hostTexts = hostCode | hostText

const hostCallable = hostFetch | hostBeacon | hostXHR | hostWebSocket | hostImage | hostSettle | hostReject | hostTimer |
	hostConvert | hostString | hostFromCharCode | hostStringify | hostParse | hostListOf | hostListFrom | hostAssign

// hostBuiltins are the kinds that say nothing about the page.
const hostBuiltins = hostConvert | hostForm | hostError | hostString | hostArray | hostObject | hostJSON | hostPromise |
	hostFromCharCode | hostStringify | hostParse | hostListOf | hostListFrom | hostAssign | hostCollection

// hostSends are the kinds that send data or make something that does.
const hostSends = hostFetch | hostBeacon | hostXHR | hostWebSocket | hostImage

// hostGlobal returns the browser object a global variable holds.
func hostGlobal(name string) hostKind {
	switch name {
	case "window", "self", "globalThis", "top", "parent", "frames":
		return hostWindow
	case "document":
		return hostDocument
	case "navigator":
		return hostNavigator
	case "fetch":
		return hostFetch
	case "XMLHttpRequest":
		return hostXHR
	case "WebSocket":
		return hostWebSocket
	case "Image":
		return hostImage
	case "setTimeout", "setInterval":
		return hostTimer
	case "String":
		return hostString
	case "Array":
		return hostArray
	case "Object":
		return hostObject
	case "JSON":
		return hostJSON
	case "Map", "Set", "WeakMap", "WeakSet":
		return hostCollection
	case "Promise":
		return hostPromise
	}
	switch {
	case convertsArgument(name):
		return hostConvert
	case isTextObject(name):
		return hostForm
	case isErrorName(name):
		return hostError
	}
	return 0
}

// builtinMethods lists the functions that a script can take from their object.
var builtinMethods = []struct {
	kind, owner hostKind
	object      string
	name        string
}{
	{hostFromCharCode, hostString, "String", "fromCharCode"},
	{hostFromCharCode, hostString, "String", "fromCodePoint"},
	{hostStringify, hostJSON, "JSON", "stringify"},
	{hostParse, hostJSON, "JSON", "parse"},
	{hostListOf, hostArray, "Array", "of"},
	{hostListFrom, hostArray, "Array", "from"},
	{hostAssign, hostObject, "Object", "assign"},
}

// builtinName returns the name of the global built-in that expr is, when v is its
// value: also when the script keeps the built-in under another name. Built-ins
// that do the same share one name.
func (a *analysis) builtinName(expr js.IExpr, v value, st *state) string {
	if name := a.globalFuncName(expr, st); name != "" && (name == "Number" || hostGlobal(name)&hostBuiltins != 0) {
		return name
	}
	switch {
	case v.host&hostString != 0:
		return "String"
	case v.host&hostConvert != 0:
		return "escape"
	case v.host&hostForm != 0:
		return "FormData"
	case v.host&hostError != 0:
		return "Error"
	case v.host&hostArray != 0:
		return "Array"
	case v.host&hostObject != 0:
		return "Object"
	case v.host&hostJSON != 0:
		return "JSON"
	case v.host&hostPromise != 0:
		return "Promise"
	}
	return ""
}

// staticName returns the object and the name of the built-in function that c
// calls, such as JSON and stringify.
func (a *analysis) staticName(c *callTarget, st *state) (object, name string) {
	if c.prop != "" {
		if object := a.builtinName(c.base, c.recv, st); object != "" {
			return object, c.prop
		}
	}
	for _, m := range builtinMethods {
		if c.fn.host&m.kind != 0 {
			return m.object, m.name
		}
	}
	return "", ""
}

// hostProperty returns the browser object kept in a property of another.
func hostProperty(base hostKind, name string) hostKind {
	var out hostKind
	if base&hostWindow != 0 {
		out |= hostGlobal(name)
	}
	if base&hostDocument != 0 && name == "defaultView" {
		out |= hostWindow
	}
	if base&hostNavigator != 0 && name == "sendBeacon" {
		out |= hostBeacon
	}
	if base&hostKeyEvent != 0 && isEventWrapperProp([]byte(name)) {
		out |= hostKeyEvent
	}
	if base&hostBuiltins != 0 {
		for _, m := range builtinMethods {
			if base&m.owner != 0 && name == m.name {
				out |= m.kind
			}
		}
	}
	return out
}

// varValue returns what a variable holds, with the functions the file assigns to
// it and the browser object it names.
func (a *analysis) varValue(cv *js.Var, st *state) value {
	v := st.getEnv(cv)
	v.fns = mergeFuncs(v.fns, a.funcs.vars[cv])
	if cv.Decl == js.NoDecl && len(v.allocs) == 0 {
		v.host |= hostGlobal(string(cv.Name()))
	}
	return v
}

// thisValue returns the object a function was called on.
func (a *analysis) thisValue(this *js.LiteralExpr, st *state) value {
	cv := a.funcs.this[this]
	if cv == nil {
		return value{host: hostWindow}
	}
	return st.getEnv(cv)
}

// readMember reads a property, including those of functions and browser objects.
// node identifies the read.
func (a *analysis) readMember(st *state, node js.INode, base value, key fieldKey) value {
	return a.propertyValue(st, node, base, a.peekMember(st, node, base, key))
}

// propertyValue invokes getters only on a real read. A spread copies the
// returned value and leaves the accessor on the original object.
func (a *analysis) propertyValue(st *state, node js.INode, base, v value) value {
	if len(v.getters) == 0 {
		return v
	}
	result, called := a.callFuncs(v.getters, &invocation{this: base, hasThis: true, site: node}, st)
	if !called && a.relevantValue(value{getters: v.getters}, st) {
		a.unfollowed = true
	}
	v.getters = nil
	return mergeValue(v, result)
}

func (a *analysis) peekMember(st *state, node js.INode, base value, key fieldKey) value {
	base = a.withFuncObjects(st, base)
	v := a.readField(st, base, key)
	if key.name == "prototype" && len(base.fns) != 0 {
		v = mergeValue(v, a.prototypes(st, base.fns))
	}
	if key.kind != fieldNamed || isArrayIndexName(key.name) || key.name == "value" {
		// A character or a match of a text is still that text, also from an iterator.
		v.host |= base.host & hostTexts
	}
	if key.name == "name" && a.timers.bare && len(base.fns) != 0 {
		v.host |= hostText
	}
	if base.host == 0 || key.kind == fieldWild {
		return v
	}
	if base.host&hostKeyEvent != 0 && isKeyboardProp([]byte(key.name)) {
		// Helpers often get the event and read the key themselves.
		v = mergeValue(v, a.srcValue(a.lateSource(node, key.name)))
	}
	if base.host&hostWindow != 0 {
		v = mergeValue(v, a.varValue(a.globalVar(key.name), st))
	}
	v.host |= hostProperty(base.host, key.name)
	if a.names && key.name == "type" && base.host == hostKeyEvent && len(base.allocs) == 0 {
		v.known = nameState{eventType: true}
	}
	return v
}

// lateSource numbers a keyboard property read off a value that turned out to be
// the event.
func (a *analysis) lateSource(node js.INode, name string) int {
	id, ok := a.lateSources[node]
	if !ok {
		id = len(a.display)
		a.lateSources[node] = id
		if expr, isExpr := node.(js.IExpr); isExpr {
			name = memberDisplay(expr)
		}
		a.display[id] = name
	}
	return id
}

// peek returns the value of a variable, this, or a property of one, without
// running anything.
func (a *analysis) peek(expr js.IExpr, st *state) value {
	a.budget.work++
	if !a.alive() {
		return value{}
	}
	switch x := ungroupExpr(expr).(type) {
	case *js.Var:
		return a.varValue(canonicalVar(x), st)
	case *js.LiteralExpr:
		if x.TokenType == js.ThisToken {
			return a.thisValue(x, st)
		}
	case *js.DotExpr, *js.IndexExpr:
		if name, base, ok := memberAccess(x); ok {
			return a.peekMember(st, x, a.peek(base, st), fieldKeyOfName(name))
		}
	case *js.BinaryExpr:
		if isLogicalOp(x.Op) {
			return mergeValue(a.peek(x.X, st), a.peek(x.Y, st))
		}
	case *js.CondExpr:
		return mergeValue(a.peek(x.X, st), a.peek(x.Y, st))
	}
	return value{}
}

func (a *analysis) isWindow(expr js.IExpr, st *state) bool {
	return isGlobalObject(expr) || a.peek(expr, st).host&hostWindow != 0
}

// globalFuncName returns the name of the global function callee refers to.
func (a *analysis) globalFuncName(callee js.IExpr, st *state) string {
	switch c := ungroupExpr(callee).(type) {
	case *js.Var:
		name, _ := globalName(c)
		return name
	case *js.DotExpr, *js.IndexExpr:
		if name, base, ok := memberAccess(c); ok && a.isWindow(base, st) {
			return name
		}
	}
	return ""
}
