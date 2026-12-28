package jstaint

import (
	"strconv"

	"github.com/tdewolff/parse/v2/js"
)

// srcValue is the abstract value of a keyboard-source read: scalar taint tagged
// with the source occurrence and an empty laundering chain.
func (a *analysis) srcValue(id int) value {
	a.keyRead = true
	return value{scalar: taintSet{id: nil}}
}

// analyzeBlock threads the state through a statement list in source order.
func (a *analysis) analyzeBlock(block *js.BlockStmt, st *state) *state {
	if block == nil {
		return st
	}
	for i := range block.List {
		if !a.alive() || !st.continues {
			return st
		}
		st = a.analyzeStmt(block.List[i], st)
	}
	return st
}

func (a *analysis) analyzeStmt(stmt js.IStmt, st *state) *state {
	if !a.alive() || !st.continues {
		return st
	}
	// Nested loops and finally blocks run the same statement many times.
	a.budget.work++
	labels := a.stmtLabels
	a.stmtLabels = nil
	risks := a.risks
	switch s := stmt.(type) {
	case *js.VarDecl:
		for i := range s.List {
			a.analyzeBinding(&s.List[i], st, s.TokenType != js.VarToken)
		}
	case *js.ClassDecl:
		a.evalClass(s, st)
	case *js.ExportStmt:
		switch decl := s.Decl.(type) {
		case *js.VarDecl:
			st = a.analyzeStmt(decl, st)
		case *js.FuncDecl:
		default:
			a.evalExpr(decl, st)
		}
	case *js.ExprStmt:
		a.analyzeExprStmt(s.Value, st)
	case *js.BlockStmt:
		st = a.analyzeBlock(s, st)
	case *js.IfStmt:
		a.evalExpr(s.Cond, st)
		thenSt, elseSt := st.clone(), st.clone()
		a.narrow(s.Cond, true, thenSt)
		a.narrow(s.Cond, false, elseSt)
		thenSt = a.analyzeStmt(s.Body, thenSt)
		if s.Else != nil {
			elseSt = a.analyzeStmt(s.Else, elseSt)
		}
		st = mergeState(thenSt, elseSt)
	case *js.ForStmt:
		a.analyzeInit(s.Init, st)
		st = a.analyzeLoop(s.Body, s.Cond, s.Post, labels, st)
	case *js.WhileStmt:
		st = a.analyzeLoop(s.Body, s.Cond, nil, labels, st)
	case *js.DoWhileStmt:
		st = a.analyzeDoLoop(s.Body, s.Cond, labels, st)
	case *js.ForInStmt:
		a.evalExpr(s.Value, st)
		// The names of properties are text.
		name := value{}
		if a.timers.bare {
			name.host = hostText
		}
		st = a.analyzeIterationLoop(s.Body, s.Init, name, false, labels, st)
	case *js.ForOfStmt:
		iter := a.evalExpr(s.Value, st)
		a.risks++
		if s.Await && !a.suspend(st) {
			break
		}
		st = a.analyzeIterationLoop(s.Body, s.Init, iter, true, labels, st)
	case *js.SwitchStmt:
		st = a.analyzeSwitch(s, st)
	case *js.TryStmt:
		st = a.analyzeTry(s, st)
	case *js.ReturnStmt:
		var rv value
		if s.Value != nil {
			rv = a.evalExpr(s.Value, st)
		}
		a.jump(st, js.ReturnToken, "", rv)
	case *js.ThrowStmt:
		thrown := a.evalExpr(s.Value, st)
		a.jump(st, js.ThrowToken, "", thrown)
	case *js.WithStmt:
		a.evalExpr(s.Cond, st)
		a.risks++
		bodySt := a.analyzeStmt(s.Body, st.clone())
		st = mergeState(st, bodySt)
	case *js.LabelledStmt:
		st = a.analyzeLabelled(s, labels, st)
	case *js.BranchStmt:
		a.jump(st, s.Type, string(s.Label), value{})
	}
	switch stmt.(type) {
	case *js.VarDecl, *js.ExportStmt, *js.ExprStmt, *js.BlockStmt:
	default:
		if a.risks != risks {
			// A write on one path does not come after what another path ran.
			a.risks++
		}
	}
	return st
}

// analyzeInit handles a for-loop initializer, which may be a var declaration or
// an expression.
func (a *analysis) analyzeInit(init js.IExpr, st *state) {
	if init == nil {
		return
	}
	if vd, ok := init.(*js.VarDecl); ok {
		for i := range vd.List {
			a.analyzeBinding(&vd.List[i], st, vd.TokenType != js.VarToken)
		}
		return
	}
	a.evalExpr(init, st)
}

// analyzeBinding applies a declaration binding. A tainted initializer taints the
// bound variable, while a clean initializer is a strong update. An absent lexical
// initializer writes undefined; an absent var initializer is only a declaration.
func (a *analysis) analyzeBinding(be *js.BindingElement, st *state, clearAbsent bool) {
	v, ok := be.Binding.(*js.Var)
	if !ok {
		var rhs value
		if be.Default != nil {
			rhs = a.evalExpr(be.Default, st)
		}
		a.risks++
		a.bindParamPattern(be.Binding, rhs, st)
		return
	}
	cv := canonicalVar(v)
	if be.Default == nil {
		if clearAbsent {
			st.delEnv(cv)
		}
		return
	}
	rhs := a.evalExpr(be.Default, st)
	a.bindVar(st, cv, rhs)
}

// bindVar performs a strong update binding a variable to a value, appending the
// variable name to the laundering chain and preserving aliased allocations.
func (a *analysis) bindVar(st *state, cv *js.Var, rhs value) {
	nt := rhs
	nt.scalar = appendVia(rhs.scalar, string(cv.Name()))
	if len(nt.fns) != 0 && containsFuncs(a.funcs.vars[cv], nt.fns) {
		// varValue adds these.
		nt.fns = nil
	}
	if len(a.broken) != 0 {
		var old value
		if v, ok := st.env.get(st.vars.id(cv)); ok {
			old = *v
		}
		a.beforeWrite(st, place{cv: cv}, old, nt)
	}
	if !storable(nt) {
		st.delEnv(cv)
		return
	}
	st.setEnv(cv, nt)
	a.fact()
}

// storable reports whether a value carries information worth keeping in the
// environment: taint, an allocation identity, a definite URL scheme, a function
// or a browser object.
func storable(v value) bool {
	return len(v.scalar) != 0 || len(v.allocs) != 0 || v.scheme.set || v.known != (nameState{}) || len(v.fns) != 0 || v.host != 0
}

func (a *analysis) analyzeExprStmt(expr js.IExpr, st *state) {
	expr = ungroupExpr(expr)
	if be, ok := expr.(*js.BinaryExpr); ok && isAssignOp(be.Op) {
		a.handleAssign(be, st)
		a.noteRisk(expr)
		return
	}
	a.evalExpr(expr, st)
}

// handleAssign updates state for target = rhs. A plain assignment is a strong
// update that can clear taint; a compound assignment reads the old value and
// combines it. A logical assignment writes only when its short-circuit condition
// allows, so the write and its right side are may-state.
func (a *analysis) handleAssign(be *js.BinaryExpr, st *state) value {
	v, name := a.assign(be, st)
	if isEventProp(name) {
		if _, literal := ungroupExpr(be.Y).(*js.LiteralExpr); !literal {
			a.registerListener(value{fns: v.fns}, isDOMHandlerProp(name), st)
		}
	}
	return v
}

// Return the assigned name as evaluated before the right-hand side. It can
// change while the handler is being built.
func (a *analysis) assign(be *js.BinaryExpr, st *state) (value, string) {
	target := ungroupExpr(be.X)
	if isLogicalAssignOp(be.Op) {
		return a.handleLogicalAssign(be, target, st)
	}
	if cv := a.namedVar(target, st); cv != nil {
		previous := a.holdFor(st, st.getEnv(cv), be.Y)
		rhs := a.evalExpr(be.Y, st)
		old := st.release(previous)
		name, _ := assignedPropName(target)
		return a.assignVar(st, cv, old, rhs, be.Op), name
	}
	switch target.(type) {
	case *js.DotExpr, *js.IndexExpr:
		return a.assignMember(be, target, st)
	default:
		a.evalExpr(target, st)
		return a.evalExpr(be.Y, st), ""
	}
}

func (a *analysis) assignVar(st *state, cv *js.Var, old, rhs value, op js.TokenType) value {
	name := string(cv.Name())
	unread := a.joinedMarks(st, old, rhs)
	if op != js.EqToken {
		old, rhs = a.asText(st, old), a.asText(st, rhs)
	}
	if op == js.EqToken {
		a.bindVar(st, cv, rhs)
		rhs.scalar = appendVia(rhs.scalar, name)
		return rhs
	}
	// A compound assignment coerces to a string or number, so the result is a
	// scalar and carries no allocation identity.
	nt := value{scalar: appendVia(mergeTaint(old.scalar, rhs.scalar), name)}
	if op == js.AddEqToken {
		nt.scheme, nt.known = old.scheme, joinKnown(old.known, rhs.known)
		nt.host = unread
	}
	if !storable(nt) {
		st.delEnv(cv)
		return value{}
	}
	st.setEnv(cv, nt)
	a.fact()
	return nt
}

func (a *analysis) assignMember(be *js.BinaryExpr, target js.IExpr, st *state) (value, string) {
	recv, key, name := a.evalMemberTarget(target, st)
	var old value
	if be.Op != js.EqToken {
		// Compound assignment captures the current property value before the RHS
		// runs. The RHS may overwrite the same field.
		old = a.readField(st, recv, key)
	}
	object, previous := a.holdFor(st, recv, be.Y), a.holdFor(st, old, be.Y)
	rhs := a.evalExpr(be.Y, st)
	recv, old = st.release(object), st.release(previous)
	writeVal := rhs
	if be.Op != js.EqToken {
		writeVal = value{scalar: mergeTaint(a.text(st, old), a.text(st, rhs))}
		if be.Op == js.AddEqToken {
			writeVal.scheme, writeVal.known = old.scheme, joinKnown(old.known, rhs.known)
			writeVal.host = a.joinedMarks(st, old, rhs)
		}
	}
	a.resourceSrcSink(recv, key, writeVal, be, st)
	lit, literal := ungroupExpr(be.Y).(*js.LiteralExpr)
	a.writeProperty(st, recv, key, writeVal, be.Op == js.EqToken && literal && lit.TokenType == js.NullToken)
	return writeVal, name
}

// handleLogicalAssign models &&=, ||=, and ??=, whose right side and write are
// only reached on the short-circuit path, so both are merged as may-state.
func (a *analysis) handleLogicalAssign(be *js.BinaryExpr, target js.IExpr, st *state) (value, string) {
	if cv := a.namedVar(target, st); cv != nil {
		skipped := st.clone()
		taken := st.clone()
		rhs := a.evalExpr(be.Y, taken)
		a.assignVar(taken, cv, taken.getEnv(cv), rhs, js.EqToken)
		st.replaceWith(mergeState(skipped, taken))
		name, _ := assignedPropName(target)
		return st.getEnv(cv), name
	}
	recv, key, name := a.evalMemberTarget(target, st)
	object := a.holdFor(st, recv, be.Y)
	skipped := st.clone()
	taken := st.clone()
	rhs := a.evalExpr(be.Y, taken)
	takenRecv := taken.now(object)
	a.resourceSrcSink(takenRecv, key, rhs, be, taken)
	a.writeField(taken, takenRecv, key, rhs)
	st.replaceWith(mergeState(skipped, taken))
	return a.readField(st, st.release(object), key), name
}

// evalMemberTarget evaluates the receiver and key of a member assignment target
// before the right-hand side. On the first pass an event name can register
// a handler without narrowing the set of fields the assignment may write.
func (a *analysis) evalMemberTarget(target js.IExpr, st *state) (value, fieldKey, string) {
	switch t := ungroupExpr(target).(type) {
	case *js.DotExpr:
		recv := a.evalExpr(t.X, st)
		key := fieldKeyOf(ungroupExpr(t.Y))
		return a.writableFuncObjects(st, recv), key, key.name
	case *js.IndexExpr:
		recv := a.evalExpr(t.X, st)
		object := a.holdFor(st, recv, t.Y)
		key := a.evalExpr(t.Y, st)
		recv = st.release(object)
		keys := propertyKeys(t.Y, key)
		if len(keys) != 1 {
			keys[0] = fieldKey{kind: fieldWild}
		}
		name := keys[0].name
		if key.known.eventPart && isDOMHandlerProp(key.known.text) {
			name = key.known.text
		}
		return a.writableFuncObjects(st, recv), keys[0], name
	}
	return value{}, fieldKey{}, ""
}

// analyzeLoop iterates the body to a fixed point over the loop state.
func (a *analysis) analyzeLoop(body js.IStmt, cond, post js.IExpr, labels []string, st *state) *state {
	a.loopDepth++
	defer func() { a.loopDepth-- }()
	broken := a.deadState()
	cur := st.clone()
	for {
		if !a.alive() {
			return cur
		}
		tested := cur.clone()
		if cond != nil {
			a.evalExpr(cond, tested)
		}
		var bodyOut *state
		bodyOut, broken = a.analyzeLoopBody(body, labels, tested.clone(), broken)
		if post != nil {
			a.evalExpr(post, bodyOut)
		}
		merged := mergeState(cur, bodyOut)
		if stateEqual(merged, cur) || !a.fact() {
			// A for loop without a test can leave only through a jump.
			if cond == nil {
				return broken
			}
			return mergeState(tested, broken)
		}
		cur = merged
	}
}

// analyzeDoLoop applies the first body execution before merging later iterations,
// because a do-while body always runs at least once.
func (a *analysis) analyzeDoLoop(body js.IStmt, cond js.IExpr, labels []string, st *state) *state {
	a.loopDepth++
	defer func() { a.loopDepth-- }()
	cur, broken := a.analyzeLoopBody(body, labels, st.clone(), a.deadState())
	if !cur.continues {
		return broken
	}
	if cond != nil {
		a.evalExpr(cond, cur)
	}
	for {
		if !a.alive() {
			return cur
		}
		var bodyOut *state
		bodyOut, broken = a.analyzeLoopBody(body, labels, cur.clone(), broken)
		if cond != nil {
			a.evalExpr(cond, bodyOut)
		}
		merged := mergeState(cur, bodyOut)
		if stateEqual(merged, cur) || !a.fact() {
			return mergeState(merged, broken)
		}
		cur = merged
	}
}

// analyzeIterationLoop applies the implicit iteration assignment before each body
// execution. The incoming state remains an exit alternative because an iterable
// can be empty.
func (a *analysis) analyzeIterationLoop(
	body js.IStmt,
	init js.IExpr,
	iter value,
	forOf bool,
	labels []string,
	st *state,
) *state {
	a.loopDepth++
	defer func() { a.loopDepth-- }()
	broken := a.deadState()
	list := st.hold(iter)
	cur := st.clone()
	for {
		if !a.alive() {
			return cur
		}
		bodyIn := cur.clone()
		elem := bodyIn.now(list)
		if forOf {
			elem = a.iterationElement(bodyIn, elem)
		}
		a.applyIterationBinding(init, elem, bodyIn)
		var bodyOut *state
		bodyOut, broken = a.analyzeLoopBody(body, labels, bodyIn, broken)
		merged := mergeState(cur, bodyOut)
		if stateEqual(merged, cur) || !a.fact() {
			out := mergeState(merged, broken)
			out.release(list)
			return out
		}
		cur = merged
	}
}

// iterationElement is the value each element of a for-of iterable can carry:
// scalar taint from iterating a tainted string, plus the iterable's element
// field for an array of values.
func (a *analysis) iterationElement(st *state, iter value) value {
	return a.collectArrayElements(st, iter)
}

func (a *analysis) applyIterationBinding(init js.IExpr, elem value, st *state) {
	if decl, ok := init.(*js.VarDecl); ok {
		if len(decl.List) != 0 {
			a.assignIterationVar(decl.List[0].Binding, elem, st)
		}
		return
	}
	if cv := a.namedVar(init, st); cv != nil {
		a.bindVar(st, cv, elem)
		return
	}
	target := ungroupExpr(init)
	switch target.(type) {
	case *js.DotExpr, *js.IndexExpr:
		h := st.hold(elem)
		recv, key, _ := a.evalMemberTarget(target, st)
		elem = st.release(h)
		a.resourceSrcSink(recv, key, elem, target, st)
		a.writeField(st, recv, key, elem)
	default:
		a.evalExpr(target, st)
	}
}

func (a *analysis) assignIterationVar(binding js.IBinding, elem value, st *state) {
	if v, ok := binding.(*js.Var); ok {
		a.bindVar(st, canonicalVar(v), elem)
		return
	}
	a.bindParamPattern(binding, elem, st)
}

// evalBindingPattern evaluates computed property names and nested defaults. This
// phase does not bind values extracted from a destructuring pattern, but the
// pattern's expressions still execute and can contain sinks or scalar writes.
func (a *analysis) evalBindingPattern(binding js.IBinding, st *state) {
	switch b := binding.(type) {
	case *js.BindingArray:
		for i := range b.List {
			a.evalNestedBinding(&b.List[i], st)
		}
		if b.Rest != nil {
			a.evalBindingPattern(b.Rest, st)
		}
	case *js.BindingObject:
		for i := range b.List {
			item := &b.List[i]
			if item.Key != nil {
				a.evalExpr(item.Key.Computed, st)
			}
			a.evalNestedBinding(&item.Value, st)
		}
	}
}

func (a *analysis) evalNestedBinding(be *js.BindingElement, st *state) {
	if be.Default != nil {
		taken := st.clone()
		a.evalExpr(be.Default, taken)
		st.replaceWith(mergeState(st, taken))
	}
	a.evalBindingPattern(be.Binding, st)
}

func (a *analysis) analyzeSwitch(s *js.SwitchStmt, st *state) *state {
	a.evalExpr(s.Init, st)
	mark := a.exitMark()
	// The default clause is selected only after every case test fails,
	// including tests that follow it. Fallthrough skips the tests.
	entries := make([]*state, len(s.List))
	defaultIndex := -1
	for i := range s.List {
		if !a.alive() {
			return st
		}
		if cond := s.List[i].Cond; cond != nil {
			a.evalExpr(cond, st)
			entries[i] = st.clone()
		} else {
			defaultIndex = i
		}
	}
	unmatched := st
	if defaultIndex >= 0 {
		entries[defaultIndex] = st
		unmatched = a.deadState()
	}
	fall := a.deadState()
	for i := range s.List {
		if !a.alive() {
			return st
		}
		fall = mergeState(entries[i], fall)
		for _, stmt := range s.List[i].List {
			fall = a.analyzeStmt(stmt, fall)
		}
	}
	return a.takeExits(mergeState(unmatched, fall), mark, js.BreakToken, "")
}

// analyzeTry models that an exception can occur anywhere in the body, so the
// catch clause sees the pre-body state merged with taint the body may have set,
// also when the body overwrites it later,
// and the finally clause applies to every outgoing edge.
func (a *analysis) analyzeTry(s *js.TryStmt, st *state) *state {
	mark := a.exitMark()
	bodySt, broken := a.analyzeProtected(s.Body, st.clone(), false)
	if broken != nil {
		a.mayThrow(broken, value{})
	}
	merged := bodySt
	if s.Catch != nil {
		// An implicit exception may precede any jump. Only explicit throws
		// supply a known value for the catch binding.
		catchIn := mergeState(st, bodySt)
		n := len(a.flowExits) - 1
		kept := a.flowExits[n][:mark]
		var thrown value
		for _, exit := range a.flowExits[n][mark:] {
			if !a.alive() {
				return st
			}
			var result value
			if exit.kind == js.ThrowToken {
				a.budget.work += thrown.size() + exit.result.size()
				result = exit.result
			} else {
				kept = append(kept, exit)
			}
			catchIn, thrown = mergeResults(catchIn, thrown, exit.state, result)
		}
		a.flowExits[n] = kept
		if s.Binding != nil {
			a.bindParamPattern(s.Binding, thrown, catchIn)
		}
		var catchSt *state
		if s.Finally == nil {
			catchSt = a.analyzeHandler(s.Catch, catchIn)
		} else if catchSt, broken = a.analyzeProtected(s.Catch, catchIn, true); broken != nil {
			a.mayThrow(broken, value{})
		}
		merged = mergeState(bodySt, catchSt)
	}
	if s.Finally != nil {
		n := len(a.flowExits) - 1
		pending := a.joinExits(a.flowExits[n][mark:])
		a.flowExits[n] = a.flowExits[n][:mark]
		if merged.continues {
			merged = a.analyzeHandler(s.Finally, merged.clone())
		}
		for i := range pending {
			result := pending[i].state.hold(pending[i].result)
			pending[i].state = a.analyzeHandler(s.Finally, pending[i].state)
			pending[i].result = pending[i].state.release(result)
			if pending[i].state.continues {
				a.flowExits[n] = append(a.flowExits[n], pending[i])
			}
		}
	}
	return merged
}

func (a *analysis) evalClass(class *js.ClassDecl, st *state) {
	a.evalExpr(class.Extends, st)
	a.risks++
	// Every computed key is evaluated while the class elements are defined. Static
	// fields and blocks initialize only after all keys have been computed.
	for i := range class.List {
		item := &class.List[i]
		if item.Method != nil {
			a.evalExpr(item.Method.Name.Computed, st)
		} else if item.StaticBlock == nil {
			a.evalExpr(item.Name.Computed, st)
		}
	}
	fn := a.funcs.nodes[class]
	self := value{fns: funcSet{fn}}
	a.defineClass(fn, st)
	for i := range class.List {
		item := &class.List[i]
		switch {
		case item.StaticBlock != nil:
			st.setEnv(fn.static, self)
			blockSt := a.analyzeBlock(item.StaticBlock, st.clone())
			st.replaceWith(blockSt)
		case item.Method == nil && item.Static:
			st.setEnv(fn.static, self)
			a.initField(item, &invocation{this: a.writableFuncObjects(st, self)}, st)
		}
	}
}

// evalExpr returns the abstract value of expr and records any sink it reaches. It
// mutates state only through an assignment used as a value or a may-state merge.
func (a *analysis) evalExpr(expr js.IExpr, st *state) value {
	v := a.evalNode(expr, st)
	a.noteRisk(expr)
	if len(v.fns) == 0 && len(v.allocs) == 0 && a.timers.unreadText(expr) {
		v.host |= hostCode
	}
	if a.timers.bare && isText(expr) {
		v.host |= hostText
	}
	// Every operator, assignment and sink copies its operands at least once.
	a.budget.work += v.size()
	v.allocs = st.vars.intern(v.allocs)
	return v
}

func (a *analysis) evalNode(expr js.IExpr, st *state) value {
	if !a.alive() || !st.continues {
		return value{}
	}
	expr = ungroupExpr(expr)
	switch x := expr.(type) {
	case nil:
		return value{}
	case *js.Var:
		return a.varValue(canonicalVar(x), st)
	case *js.LiteralExpr:
		if x.TokenType == js.ThisToken {
			return a.thisValue(x, st)
		}
		return value{scheme: schemeOfLiteral(x), known: a.nameOf(x)}
	case *js.FuncDecl, *js.ArrowFunc, *js.MethodDecl:
		return value{fns: funcSet{a.funcs.nodes[x]}}
	case *js.DotExpr:
		if occ, ok := a.sources[expr]; ok {
			return a.srcValue(occ.id)
		}
		if cv := a.namedVar(expr, st); cv != nil {
			return a.varValue(cv, st)
		}
		base := a.evalExpr(x.X, st)
		name, ok := staticStringOrIdent(ungroupExpr(x.Y))
		if !ok {
			return value{}
		}
		return a.readMember(st, x, base, fieldKey{kind: fieldNamed, name: name})
	case *js.IndexExpr:
		if occ, ok := a.sources[expr]; ok {
			return a.srcValue(occ.id)
		}
		if cv := a.namedVar(expr, st); cv != nil {
			return a.varValue(cv, st)
		}
		base := a.evalExpr(x.X, st)
		object := a.holdFor(st, base, x.Y)
		key := a.evalReadIndexKey(x, st)
		base = st.release(object)
		return a.readIndexed(st, x, base, key)
	case *js.BinaryExpr:
		if isAssignOp(x.Op) {
			return a.handleAssign(x, st)
		}
		lx := a.evalExpr(x.X, st)
		var rx value
		if isLogicalOp(x.Op) {
			left := a.holdFor(st, lx, x.Y)
			skipped := st.clone()
			taken := st.clone()
			if x.Op != js.NullishToken {
				a.narrow(x.X, x.Op == js.AndToken, taken)
			}
			rx = a.evalExpr(x.Y, taken)
			st.replaceWith(mergeState(skipped, taken))
			lx = st.release(left)
		} else {
			left := a.holdFor(st, lx, x.Y)
			rx = a.evalExpr(x.Y, st)
			lx = st.release(left)
		}
		if binaryOpPropagates(x.Op) {
			if isLogicalOp(x.Op) {
				// ||, &&, and ?? return one operand value, so both allocations and
				// scalars can flow through. The operator itself is not one of the
				// scheme-preserving forms, so destination classification is reset.
				out := mergeValue(lx, rx)
				out.scheme, out.known = schemeState{}, nameState{}
				return out
			}
			out := value{scalar: mergeTaint(a.text(st, lx), a.text(st, rx))}
			if x.Op == js.AddToken {
				// A concatenation's URL scheme is fixed by its leftmost prefix.
				out.scheme, out.known = lx.scheme, joinKnown(lx.known, rx.known)
				out.host = a.joinedMarks(st, lx, rx)
			}
			return out
		}
		return value{}
	case *js.UnaryExpr:
		return a.evalUnary(x, st)
	case *js.CondExpr:
		a.evalExpr(x.Cond, st)
		thenSt := st.clone()
		elseSt := st.clone()
		a.narrow(x.Cond, true, thenSt)
		a.narrow(x.Cond, false, elseSt)
		thenVal := a.evalExpr(x.X, thenSt)
		elseVal := a.evalExpr(x.Y, elseSt)
		merged, v := mergeResults(thenSt, thenVal, elseSt, elseVal)
		st.replaceWith(merged)
		return v
	case *js.TemplateExpr:
		return a.evalTemplate(x, st)
	case *js.CommaExpr:
		var last value
		for i := range x.List {
			last = a.evalExpr(x.List[i], st)
		}
		last.scheme, last.known = schemeState{}, nameState{}
		return last
	case *js.CallExpr:
		return a.evalCall(x, st)
	case *js.NewExpr:
		return a.evalNew(x, st)
	case *js.ArrayExpr:
		return a.evalArray(x, st)
	case *js.ObjectExpr:
		return a.evalObject(x, st)
	case *js.ClassDecl:
		a.evalClass(x, st)
		return value{fns: funcSet{a.funcs.nodes[x]}}
	default:
		return value{}
	}
}

func (a *analysis) evalUnary(x *js.UnaryExpr, st *state) value {
	if x.Op == js.DeleteToken {
		a.evalDelete(x.X, st)
		return value{}
	}
	if isUpdateOp(x.Op) {
		return a.evalUpdate(x.X, x.Op, st)
	}
	xt := a.evalExpr(x.X, st)
	if x.Op == js.AwaitToken {
		if !a.suspend(st) {
			return value{}
		}
		if rejected := a.rejection(st, xt); storable(rejected) {
			a.mayThrow(st, rejected)
		}
		xt = a.settle(st, xt)
		xt.scheme, xt.known = schemeState{}, nameState{}
		return xt
	}
	if unaryOpPropagates(x.Op) {
		return value{scalar: xt.scalar}
	}
	return value{}
}

// suspend is where an async function gives up control. It reports whether the
// analysis goes on after it.
func (a *analysis) suspend(st *state) bool {
	if a.stopAtAwait {
		a.awaits = append(a.awaits, flowExit{state: st.clone()})
		st.continues = false
		return false
	}
	if a.suspensions != nil {
		a.suspensions = append(a.suspensions, st.clone())
	}
	return true
}

func (a *analysis) evalDelete(target js.IExpr, st *state) {
	target = ungroupExpr(target)
	if cv := a.namedVar(target, st); cv != nil {
		// A declared variable cannot be deleted.
		if cv.Decl == js.NoDecl {
			a.beforeWrite(st, place{cv: cv}, st.getEnv(cv), value{})
			st.delEnv(cv)
		}
		return
	}
	switch target.(type) {
	case *js.DotExpr, *js.IndexExpr:
		if optionalChainMaySkip(target) {
			skipped := st.clone()
			taken := st.clone()
			recv, key, _ := a.evalMemberTarget(target, taken)
			a.deleteField(taken, recv, key)
			st.replaceWith(mergeState(skipped, taken))
			return
		}
		recv, key, _ := a.evalMemberTarget(target, st)
		a.deleteField(st, recv, key)
	default:
		a.evalExpr(target, st)
	}
}

func (a *analysis) evalUpdate(target js.IExpr, op js.TokenType, st *state) value {
	target = ungroupExpr(target)
	if cv := a.namedVar(target, st); cv != nil {
		return a.assignVar(st, cv, st.getEnv(cv), value{}, op)
	}
	switch target.(type) {
	case *js.DotExpr, *js.IndexExpr:
		recv, key, _ := a.evalMemberTarget(target, st)
		old := a.readField(st, recv, key)
		updated := value{scalar: old.scalar}
		a.writeField(st, recv, key, updated)
		return updated
	default:
		old := a.evalExpr(target, st)
		return value{scalar: old.scalar}
	}
}

func isUpdateOp(op js.TokenType) bool {
	switch op {
	case js.PreIncrToken, js.PreDecrToken, js.PostIncrToken, js.PostDecrToken:
		return true
	default:
		return false
	}
}

func (a *analysis) evalTemplate(x *js.TemplateExpr, st *state) value {
	if x.Tag != nil {
		a.evalExpr(x.Tag, st)
		valuesSt := st
		if x.Optional {
			valuesSt = st.clone()
		}
		var raw value
		for i := range x.List {
			v := a.evalExpr(x.List[i].Expr, valuesSt)
			raw.scalar = mergeTaint(raw.scalar, a.text(valuesSt, v))
			raw.host |= a.joinedMarks(valuesSt, v)
		}
		if x.Optional {
			st.replaceWith(mergeState(st, valuesSt))
		}
		if name, base, ok := memberAccess(x.Tag); ok && name == "raw" && isGlobalNamed(base, "String") {
			if a.timers.open {
				raw.host |= hostText
			}
			return raw
		}
		// The return value of any other tag function is not modeled.
		return value{}
	}
	var ts taintSet
	var marks hostKind
	var firstScheme schemeState
	if len(x.List) == 0 {
		return value{scheme: templateScheme(x, firstScheme), known: a.nameOf(x)}
	}
	name := a.templatePart(x.List[0].Value)
	for i := range x.List {
		v := a.evalExpr(x.List[i].Expr, st)
		if i == 0 {
			firstScheme = v.scheme
		} else {
			name = joinKnown(name, a.templatePart(x.List[i].Value))
		}
		name = joinKnown(name, v.known)
		ts.include(a.text(st, v))
		marks |= a.joinedMarks(st, v)
	}
	return value{scalar: ts, scheme: templateScheme(x, firstScheme), known: joinKnown(name, a.templatePart(x.Tail)), host: marks}
}

// evalReadIndexKey evaluates a read index expression, honoring optional-chain
// short-circuit for its side effects, and returns the field key it selects.
func (a *analysis) evalReadIndexKey(x *js.IndexExpr, st *state) value {
	if x.Optional || optionalChainMaySkip(x.X) {
		skipped := st.clone()
		taken := st.clone()
		key := a.evalExpr(x.Y, taken)
		st.replaceWith(mergeState(skipped, taken))
		return key
	}
	return a.evalExpr(x.Y, st)
}

func (a *analysis) evalNew(x *js.NewExpr, st *state) value {
	ctor := a.evalExpr(x.X, st)
	site, ok := a.sites[x]
	if !ok {
		return value{}
	}
	var given []heldValue
	if x.Args != nil {
		given = make([]heldValue, len(x.Args.List))
		for i := range x.Args.List {
			given[i] = st.hold(a.evalExpr(x.Args.List[i].Value, st))
		}
	}
	st.promoteCurrent(site)
	args := st.releaseAll(given)
	if v, handled := a.evalNewSink(x, ctor, args, site, st); handled {
		return v
	}
	if !a.handlesKey(invocation{args: args}, st) && a.tooMany(ctor.fns) {
		a.lostSetup = true
		return a.startLater(ctor.fns, 0, st)
	} else if len(ctor.fns) != 0 {
		return a.construct(x, ctor.fns, args, site, st)
	}
	switch a.builtinName(x.X, ctor, st) {
	case "Promise":
		return a.runExecutor(x, args, site, st)
	case "String":
		v := a.asText(st, argValue(args, 0))
		v.host = a.joinedMarks(st, argValue(args, 0))
		return v
	case "Array":
	default:
		// An observer or a library calls the functions it gets.
		for _, v := range args {
			a.registerListener(value{fns: v.fns}, false, st)
		}
		return a.allocate(st, site, a.loopDepth > 0)
	}
	fresh := &object{array: true}
	if len(args) != 1 || !isNumericLiteralExpr(x.Args.List[0].Value) {
		for i := range args {
			fresh.setNamed(st, strconv.Itoa(i), args[i], true)
			a.fact()
		}
	}
	return a.installLiteral(st, site, a.loopDepth > 0, fresh)
}

func isNumericLiteralExpr(expr js.IExpr) bool {
	_, ok := numericPropertyNameOf(expr)
	return ok
}

func (a *analysis) evalArray(x *js.ArrayExpr, st *state) value {
	site, ok := a.sites[x]
	if !ok {
		for i := range x.List {
			if x.List[i].Value != nil {
				a.evalExpr(x.List[i].Value, st)
			}
		}
		return value{}
	}
	elems := make([]heldValue, len(x.List))
	for i := range x.List {
		el := &x.List[i]
		if el.Value == nil {
			continue
		}
		ev := a.evalExpr(el.Value, st)
		if el.Spread {
			ev = a.spreadElements(st, ev)
		}
		elems[i] = st.hold(ev)
	}
	st.promoteCurrent(site)
	fresh := &object{array: true}
	unknownIndex := false
	for i, ev := range st.releaseAll(elems) {
		el := &x.List[i]
		switch {
		case el.Value == nil:
			continue
		case el.Spread:
			fresh.weakElem(ev, false)
			unknownIndex = true
		case unknownIndex:
			fresh.weakElem(ev, true)
		default:
			fresh.setNamed(st, strconv.Itoa(i), ev, true)
		}
		a.fact()
	}
	return a.installLiteral(st, site, a.loopDepth > 0, fresh)
}

func (a *analysis) evalObject(x *js.ObjectExpr, st *state) value {
	site, ok := a.sites[x]
	if !ok {
		a.evalObjectSideEffects(x, st)
		return value{}
	}
	// A literal's properties are collected in one fresh runtime object. Only
	// after the final property is known is that object merged into a loop summary.
	fresh := &object{}
	var waiting []property
	for i := range x.List {
		if !a.alive() {
			return value{}
		}
		p := &x.List[i]
		if p.Spread {
			sv := a.evalExpr(p.Value, st)
			// The copy is made now, so it waits together with what it overwrites.
			fresh = a.addProperties(st, fresh, waiting)
			a.spreadInto(st, fresh, sv)
			a.park(st, fresh)
			waiting = append(waiting[:0], property{parked: true})
			continue
		}
		// Method definitions carry their own property name in the parser.
		name := p.Name
		method, isMethod := p.Value.(*js.MethodDecl)
		if isMethod {
			name = &method.Name.PropertyName
		}
		key := fieldKey{kind: fieldWild}
		if name != nil {
			if name.IsComputed() {
				a.evalExpr(name.Computed, st)
				key = fieldKeyOf(ungroupExpr(name.Computed))
			} else {
				key = fieldKeyOf(&name.Literal)
			}
		}
		pv := a.evalExpr(p.Value, st)
		if isMethod && method.Get {
			pv = value{getters: pv.fns}
		} else if isMethod && method.Set {
			pv = value{}
		}
		if p.Init != nil {
			a.evalExpr(p.Init, st)
		}
		if isReactHandlerProp(key.name) {
			a.registerListener(value{fns: pv.fns}, true, st)
		}
		v, variable := p.Value.(*js.Var)
		prototype := key.name == protoField && !isMethod && !name.IsComputed() && (!variable || !name.IsIdent(v.Data))
		waiting = append(waiting, property{key: key, heldValue: st.hold(pv), prototype: prototype, setter: isMethod && method.Set})
	}
	st.promoteCurrent(site)
	fresh = a.addProperties(st, fresh, waiting)
	return a.installLiteral(st, site, a.loopDepth > 0, fresh)
}

// property is an evaluated property of an unfinished object literal, or all that
// came before when parked is set.
type property struct {
	key fieldKey
	heldValue
	parked, prototype, setter bool
}

// addProperties puts the properties into the object of the literal.
func (a *analysis) addProperties(st *state, fresh *object, props []property) *object {
	for _, p := range props {
		if p.parked {
			fresh = a.unpark(st)
			continue
		}
		v := st.release(p.heldValue)
		if p.setter && p.key.kind != fieldWild {
			// A setter definition keeps a preceding getter of the same name.
			v.getters = fresh.fields.value(p.key.name).getters
		}
		if p.prototype {
			fresh.proto = value{allocs: v.allocs}
			continue
		}
		switch p.key.kind {
		case fieldNamed:
			fresh.setNamed(st, p.key.name, v, true)
		case fieldElem:
			if p.key.name != "" {
				fresh.setNamed(st, p.key.name, v, true)
			} else {
				fresh.weakElem(v, true)
			}
		default:
			a.writeWild(fresh, v, true)
		}
		a.fact()
	}
	return fresh
}

// evalObjectSideEffects evaluates an object literal's expressions without
// recording fields, used only when the literal had no allocation site assigned.
func (a *analysis) evalObjectSideEffects(x *js.ObjectExpr, st *state) {
	for i := range x.List {
		p := &x.List[i]
		if p.Name != nil && p.Name.Computed != nil {
			a.evalExpr(p.Name.Computed, st)
		}
		a.evalExpr(p.Value, st)
		if p.Init != nil {
			a.evalExpr(p.Init, st)
		}
	}
}

// spreadElements collapses a spread source's element taint into one value for
// insertion into the target array element field.
func (a *analysis) spreadElements(st *state, src value) value {
	return a.collectArrayElements(st, src)
}

func (a *analysis) collectArrayElements(st *state, src value) value {
	var out valueUnion
	if len(src.scalar) != 0 || src.host&hostTexts != 0 {
		out.add(value{scalar: src.scalar, host: src.host & hostTexts})
	}
	for ref := range src.allocs {
		o := st.object(ref)
		if o == nil || !o.array {
			continue
		}
		*st.work += o.size()
		for name, f := range o.fields.all {
			if isArrayIndexName(name) {
				out.add(f.value)
			}
		}
		if o.elemMay {
			out.add(o.elem)
		}
		if o.wildMay {
			out.add(o.wild)
		}
	}
	if !src.allocOnly {
		out.allocOnly = false
	}
	return out.finish()
}

// readSpread materializes accessors on a private copy. Keep the copy in the
// state so later getter calls can rename objects returned by earlier ones.
func (a *analysis) readSpread(st *state, src value, so *object) *object {
	id := a.parkedID()
	a.park(st, so.clone())
	receiver := st.hold(src)
	for name, f := range so.fields.all {
		if !a.alive() {
			break
		}
		if len(f.value.getters) == 0 {
			continue
		}
		v := a.propertyValue(st, nil, st.now(receiver), st.object(id).fields.value(name))
		st.note(objectHolder(id), v)
		st.mutObject(id).fields.set(st.vars, name, v, f.must)
	}
	if len(so.wild.getters) != 0 {
		v := a.propertyValue(st, nil, st.now(receiver), st.object(id).wild)
		st.note(objectHolder(id), v)
		o := st.mutObject(id)
		o.wild = v
		if o.wildMust && len(o.wildReq.getters) != 0 {
			o.wildReq = v
		}
	}
	st.release(receiver)
	out := a.unpark(st)
	out.all, out.fields.hasGetter = nil, false
	return out
}

// spreadInto copies a spread source onto a fresh object literal. A named field
// present on every possible source definitely overwrites the earlier property;
// partial and unresolved fields remain weak updates.
func (a *analysis) spreadInto(st *state, dst *object, src value) {
	fields := map[string]value{}
	definite := map[string]int{}
	elemDefinite := 0
	wildDefinite := 0
	var elem, wild, wildReq value
	elemMay := false
	wildMay := false
	wildReqSeen := false
	for ref := range src.allocs {
		so := st.object(ref)
		if so == nil {
			continue
		}
		if so.fields.hasGetter || len(so.wild.getters) != 0 {
			// A getter can allocate at a site used by an earlier property.
			a.park(st, dst.clone())
			so = a.readSpread(st, src, so)
			*dst = *a.unpark(st)
		}
		if src.allocOnly && len(src.allocs) == 1 && dst.fields.names == nil && !dst.wildMay && !dst.elemMay && !so.wildMay {
			// A plain copy shares the properties.
			dst.fields, dst.all = so.fields, nil
			dst.elem, dst.elemMay, dst.elemMust = so.elem, so.elemMay, so.elemMust
			a.fact()
			return
		}
		*st.work += so.size()
		for k, f := range so.fields.all {
			if old, ok := fields[k]; ok {
				fields[k] = mergeValue(old, f.value)
			} else {
				fields[k] = f.value
			}
			if f.must {
				definite[k]++
			}
		}
		if so.elemMay {
			elem, elemMay = mergePresentValue(elem, elemMay, so.elem), true
		}
		if so.wildMay {
			wild, wildMay = mergePresentValue(wild, wildMay, so.wild), true
		}
		if so.elemMust {
			elemDefinite++
		}
		if so.wildMust {
			wildDefinite++
			if wildReqSeen {
				wildReq = mergeValue(wildReq, so.wildReq)
			} else {
				wildReq = so.wildReq
				wildReqSeen = true
			}
		}
	}
	// A scalar spread contributes character properties at numeric keys.
	if len(src.scalar) != 0 {
		elem, elemMay = mergePresentValue(elem, elemMay, value{scalar: src.scalar}), true
	}
	allSources := src.allocOnly && len(src.allocs) != 0
	if wildMay {
		a.writeWild(dst, wild, false)
	}
	if allSources && wildDefinite == len(src.allocs) {
		dst.wildMust = true
		dst.wildReq = wildReq
	}
	if elemMay {
		dst.updateIndexes(st, elem, false)
		dst.weakElem(elem, allSources && elemDefinite == len(src.allocs))
	}
	for k, fv := range fields {
		dst.setNamed(st, k, fv, allSources && definite[k] == len(src.allocs))
	}
	a.fact()
}

func isLogicalOp(op js.TokenType) bool {
	return op == js.AndToken || op == js.OrToken || op == js.NullishToken
}

func isLogicalAssignOp(op js.TokenType) bool {
	return op == js.AndEqToken || op == js.OrEqToken || op == js.NullishEqToken
}

func isAssignOp(op js.TokenType) bool {
	switch op {
	case js.EqToken, js.AddEqToken, js.SubEqToken, js.MulEqToken, js.DivEqToken,
		js.ModEqToken, js.ExpEqToken, js.LtLtEqToken, js.GtGtEqToken, js.GtGtGtEqToken,
		js.BitAndEqToken, js.BitOrEqToken, js.BitXorEqToken,
		js.AndEqToken, js.OrEqToken, js.NullishEqToken:
		return true
	default:
		return false
	}
}
