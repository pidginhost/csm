package jstaint

import "github.com/tdewolff/parse/v2/js"

// funcInfo is a normalized view of a function expression, declaration, or arrow
// function. The two AST shapes (FuncDecl and ArrowFunc) share nothing but these
// fields for the analyzer's purposes.
type funcInfo struct {
	params    js.Params
	body      *js.BlockStmt
	generator bool
	async     bool
}

// handlerSite is one discovered keyboard-event handler registration. eventVar is
// the canonical identity of the handler's first parameter, or nil when that
// parameter is not a plain identifier (a destructured or absent parameter).
type handlerSite struct {
	fn       *funcInfo
	eventVar *js.Var
}

// discoverHandlers finds every statically resolvable keyboard-handler
// registration in the parse unit and returns one site per resolved function.
// When a handler identifier resolves to more than one function value, each is
// returned so their analyses can be unioned.
func discoverHandlers(ast *js.AST) []handlerSite {
	funcs := collectFuncValues(ast)
	var sites []handlerSite
	seen := map[*funcInfo]bool{}
	v := &handlerVisitor{funcs: funcs, add: func(fn *funcInfo) {
		if seen[fn] {
			return
		}
		seen[fn] = true
		sites = append(sites, handlerSite{fn: fn, eventVar: firstParamVar(fn.params)})
	}}
	js.Walk(v, ast)
	return sites
}

type handlerVisitor struct {
	funcs map[*js.Var][]*funcInfo
	add   func(*funcInfo)
}

func (v *handlerVisitor) Exit(js.INode) {}

func (v *handlerVisitor) Enter(n js.INode) js.IVisitor {
	if walkComputedClassName(v, n) {
		return v
	}
	switch e := n.(type) {
	case *js.BinaryExpr:
		if e.Op == js.EqToken && isKeyHandlerProperty(e.X) {
			v.emit(e.Y)
		}
	case *js.CallExpr:
		if name, fn, ok := addEventListenerHandler(e); ok && isDOMEventName(name) {
			v.emit(fn)
		}
	case *js.Property:
		if e.Name != nil && !e.Name.IsComputed() && isReactHandlerProp(e.Name.String()) {
			v.emit(e.Value)
		}
	}
	return v
}

// emit resolves expr to zero or more concrete functions and records a handler
// site for each. A generator is never a handler.
func (v *handlerVisitor) emit(expr js.IExpr) {
	for _, fn := range resolveFuncValues(expr, v.funcs) {
		if !fn.generator {
			v.add(fn)
		}
	}
}

// isKeyHandlerProperty reports whether target names a DOM keyboard on* property.
func isKeyHandlerProperty(target js.IExpr) bool {
	name, ok := assignedPropName(target)
	return ok && isDOMHandlerProp(name)
}

// assignedPropName returns the property an assignment writes: a member access in
// dot or static-bracket form, or an undeclared name, which is a property of the
// global object.
func assignedPropName(target js.IExpr) (string, bool) {
	if v, ok := ungroupExpr(target).(*js.Var); ok {
		return globalName(v)
	}
	name, _, ok := memberAccess(target)
	return name, ok
}

// DOM on* properties are lowercase; the DOM does not fire a camelCase
// element.onKeyDown assignment.
func isDOMHandlerProp(name string) bool {
	switch name {
	case "onkeydown", "onkeypress", "onkeyup":
		return true
	default:
		return false
	}
}

// DOM event type strings passed to addEventListener are case-sensitive
// lowercase.
func isDOMEventName(name string) bool {
	switch name {
	case "keydown", "keypress", "keyup":
		return true
	default:
		return false
	}
}

// React object-literal handler props are camelCase.
func isReactHandlerProp(name string) bool {
	switch name {
	case "onKeyDown", "onKeyPress", "onKeyUp":
		return true
	default:
		return false
	}
}

// addEventListenerHandler matches the receiver form, el.addEventListener or
// el["addEventListener"], and the bare unshadowed-global form, returning the event name and handler value.
func addEventListenerHandler(call *js.CallExpr) (string, js.IExpr, bool) {
	if len(call.Args.List) < 2 {
		return "", nil, false
	}
	if call.Args.List[0].Rest || call.Args.List[1].Rest {
		return "", nil, false
	}
	callee := ungroupExpr(call.X)
	if v, ok := callee.(*js.Var); ok {
		if !isGlobalRef(v, "addEventListener") {
			return "", nil, false
		}
	} else if name, _, ok := memberAccess(callee); !ok || name != "addEventListener" {
		return "", nil, false
	}
	eventName, ok := staticStringOrIdent(ungroupExpr(call.Args.List[0].Value))
	if !ok {
		return "", nil, false
	}
	return eventName, call.Args.List[1].Value, true
}

func ungroupExpr(expr js.IExpr) js.IExpr {
	for {
		group, ok := expr.(*js.GroupExpr)
		if !ok {
			return expr
		}
		expr = group.X
	}
}

// isGlobalRef reports whether v is an unshadowed reference to the named global
// binding. The parser leaves free identifiers undeclared, so a NoDecl canonical
// identity with the expected name is a global; a local declaration of the same
// name has a declaration type and is therefore not the platform global.
func isGlobalRef(v *js.Var, name string) bool {
	n, ok := globalName(v)
	return ok && n == name
}

func firstParamVar(params js.Params) *js.Var {
	if len(params.List) == 0 {
		return nil
	}
	if v, ok := params.List[0].Binding.(*js.Var); ok {
		return canonicalVar(v)
	}
	return nil
}

// resolveFuncValues returns the concrete functions expr can denote: a direct,
// possibly parenthesized function or arrow literal, or a same-file identifier
// whose collected values are functions.
func resolveFuncValues(expr js.IExpr, funcs map[*js.Var][]*funcInfo) []*funcInfo {
	expr = ungroupExpr(expr)
	if fn := literalFuncValue(expr); fn != nil {
		return []*funcInfo{fn}
	}
	switch e := expr.(type) {
	case *js.Var:
		return funcs[canonicalVar(e)]
	default:
		return nil
	}
}

// collectFuncValues maps each canonical variable to the function values assigned
// to it anywhere in the file: named declarations, declaration initializers, and
// plain assignments. Multiple values accumulate so a later union covers every
// possibility.
func collectFuncValues(ast *js.AST) map[*js.Var][]*funcInfo {
	c := &funcValueCollector{funcs: map[*js.Var][]*funcInfo{}}
	js.Walk(c, ast)
	return c.funcs
}

type funcValueCollector struct {
	funcs map[*js.Var][]*funcInfo
}

func (c *funcValueCollector) Exit(js.INode) {}

func (c *funcValueCollector) Enter(n js.INode) js.IVisitor {
	if walkComputedClassName(c, n) {
		return c
	}
	switch e := n.(type) {
	case *js.FuncDecl:
		if e.Name != nil {
			c.bind(e.Name, newFuncInfo(e.Params, &e.Body, e.Generator, e.Async))
		}
	case *js.VarDecl:
		for i := range e.List {
			be := e.List[i]
			target, ok := be.Binding.(*js.Var)
			if !ok || be.Default == nil {
				continue
			}
			for _, fn := range literalFuncValues(be.Default) {
				c.bind(target, fn)
			}
		}
	case *js.BinaryExpr:
		if e.Op != js.EqToken {
			return c
		}
		if target, ok := e.X.(*js.Var); ok {
			for _, fn := range literalFuncValues(e.Y) {
				c.bind(target, fn)
			}
		}
	}
	return c
}

func (c *funcValueCollector) bind(v *js.Var, fn *funcInfo) {
	key := canonicalVar(v)
	c.funcs[key] = append(c.funcs[key], fn)
}

// literalFuncValues returns a function value only for a direct, possibly
// parenthesized function or arrow literal. It does not chase identifier aliases,
// so binding collection cannot recurse without bound.
func literalFuncValues(expr js.IExpr) []*funcInfo {
	if fn := literalFuncValue(ungroupExpr(expr)); fn != nil {
		return []*funcInfo{fn}
	}
	return nil
}

func literalFuncValue(expr js.IExpr) *funcInfo {
	switch e := expr.(type) {
	case *js.FuncDecl:
		return newFuncInfo(e.Params, &e.Body, e.Generator, e.Async)
	case *js.ArrowFunc:
		return newFuncInfo(e.Params, &e.Body, false, e.Async)
	default:
	}
	return nil
}

func newFuncInfo(params js.Params, body *js.BlockStmt, generator, async bool) *funcInfo {
	return &funcInfo{params: params, body: body, generator: generator, async: async}
}

// collectFunctionLocals records bindings owned by one invocation. They must not
// escape into the caller state when an inline callee returns.
func collectFunctionLocals(body *js.BlockStmt) map[*js.Var]bool {
	c := &functionLocalCollector{locals: map[*js.Var]bool{}}
	js.Walk(c, body)
	return c.locals
}

type functionLocalCollector struct {
	locals map[*js.Var]bool
}

func (c *functionLocalCollector) Exit(js.INode) {}

func (c *functionLocalCollector) Enter(n js.INode) js.IVisitor {
	for _, v := range declaredVars(n) {
		c.locals[canonicalVar(v)] = true
	}
	if isFunctionNode(n) {
		return nil
	}
	return c
}

// declaredVars returns the variables a node's own scope declares.
func declaredVars(n js.INode) js.VarArray {
	switch x := n.(type) {
	case *js.BlockStmt:
		return x.Declared
	case *js.SwitchStmt:
		return x.Declared
	default:
		return nil
	}
}

func isFunctionNode(n js.INode) bool {
	switch n.(type) {
	case *js.FuncDecl, *js.ArrowFunc, *js.MethodDecl:
		return true
	default:
		return false
	}
}

// addCapturedVars adds every variable that a nested function uses to shared. A
// closure keeps such a variable alive after the declaring call returns.
func addCapturedVars(ast *js.AST, shared map[*js.Var]bool) {
	js.Walk(&captureVisitor{owner: map[*js.Var]js.INode{}, shared: shared}, ast)
}

type captureVisitor struct {
	functions []js.INode
	owner     map[*js.Var]js.INode
	shared    map[*js.Var]bool
}

func (c *captureVisitor) Enter(n js.INode) js.IVisitor {
	if isFunctionNode(n) {
		c.functions = append(c.functions, n)
	}
	for _, v := range declaredVars(n) {
		c.owner[canonicalVar(v)] = c.function()
	}
	if v, ok := n.(*js.Var); ok {
		cv := canonicalVar(v)
		if owner, ok := c.owner[cv]; ok && owner != c.function() {
			c.shared[cv] = true
		}
	}
	walkComputedClassName(c, n)
	return c
}

func (c *captureVisitor) Exit(n js.INode) {
	if isFunctionNode(n) {
		c.functions = c.functions[:len(c.functions)-1]
	}
}

func (c *captureVisitor) function() js.INode {
	if len(c.functions) == 0 {
		return nil
	}
	return c.functions[len(c.functions)-1]
}
