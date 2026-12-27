package jstaint

import "github.com/tdewolff/parse/v2/js"

// rejectField keeps the value a promise is rejected with, next to the one it
// settles to. No script can name it.
const rejectField = "\x00reject"

// rejectedOf is the capture of a value that a promise is about to be rejected
// with, while node's own capture holds the other one.
type rejectedOf struct{ js.INode }

// analyzeProtected analyzes a block whose exceptions go somewhere. It also
// returns the state an exception may leave behind that no later state covers, or
// nil.
func (a *analysis) analyzeProtected(block *js.BlockStmt, st *state, handler bool) (out, broken *state) {
	a.broken = append(a.broken, nil)
	if handler {
		out = a.analyzeHandler(block, st)
	} else {
		out = a.analyzeBlock(block, st)
	}
	return out, a.popBroken()
}

func (a *analysis) popBroken() *state {
	n := len(a.broken) - 1
	broken := a.broken[n]
	a.broken = a.broken[:n]
	return broken
}

// place is a variable or a property of an object.
type place struct {
	cv   *js.Var
	id   allocID
	name string
}

// beforeWrite is called before next replaces old at a place. When an exception
// may have come since old was written, the code that handles it still sees old.
func (a *analysis) beforeWrite(st *state, at place, old, next value) {
	n := len(a.broken) - 1
	if n < 0 || !st.continues {
		return
	}
	since := max(a.written[at], a.handling)
	a.written[at] = a.risks
	if a.risks == since || valueEqual(old, next) ||
		len(old.scalar) == 0 && len(old.allocs) == 0 && len(old.fns) == 0 && old.host == 0 {
		return
	}
	if a.broken[n] == nil {
		a.broken[n] = st.clone()
		return
	}
	a.broken[n] = mergeState(a.broken[n], st)
}

// noteRisk counts what may throw. Only a few expressions cannot.
func (a *analysis) noteRisk(expr js.IExpr) {
	switch x := ungroupExpr(expr).(type) {
	case nil, *js.LiteralExpr, *js.FuncDecl, *js.ArrowFunc, *js.CommaExpr:
		return
	case *js.Var:
		if decl := canonicalVar(x).Decl; decl != js.NoDecl && decl != js.LexicalDecl {
			return
		}
	case *js.BinaryExpr:
		if x.Op == js.EqToken {
			return
		}
	}
	a.risks++
}

// analyzeHandler analyzes a catch or finally block. What was written before has
// already led here, so only an exception in the block itself matters to others.
func (a *analysis) analyzeHandler(block *js.BlockStmt, st *state) *state {
	previous := a.handling
	a.handling = a.risks
	st = a.analyzeBlock(block, st)
	a.handling = previous
	return st
}

// mayThrow records that st may end here with an exception.
func (a *analysis) mayThrow(st *state, thrown value) {
	n := len(a.flowExits) - 1
	a.flowExits[n] = append(a.flowExits[n], flowExit{state: st.clone(), kind: js.ThrowToken, result: thrown})
}

// leaveExpr drops the captures of the expressions that an exception ended. outer
// is a state from before them.
func (s *state) leaveExpr(outer *state) {
	if len(s.captures) <= len(outer.captures) {
		return
	}
	*s.work += len(s.captures)
	kept := make(map[js.INode]value, len(outer.captures))
	for node := range outer.captures {
		if v, ok := s.captures[node]; ok {
			kept[node] = v
		}
	}
	s.captures, s.capsVer, s.capsShared = kept, nextMut(), false
}

// thrownFrom joins the exceptions among exits. The state is nil without one.
func (a *analysis) thrownFrom(exits []flowExit) (value, *state) {
	var thrown value
	var st *state
	for _, exit := range exits {
		if exit.kind != js.ThrowToken || !a.alive() {
			continue
		}
		a.budget.work += thrown.size() + exit.result.size()
		thrown = mergeValue(thrown, exit.result)
		if st == nil {
			st = exit.state
		} else {
			st = mergeState(st, exit.state)
		}
	}
	return thrown, st
}

// contain runs code that others start, whose exceptions do not reach the
// statement around it. It returns what the code throws and the state it leaves
// then, or nil.
func (a *analysis) contain(run func()) (value, *state) {
	previous := a.broken
	a.broken = []*state{nil}
	a.flowExits = append(a.flowExits, nil)
	run()
	n := len(a.flowExits) - 1
	exits := a.flowExits[n]
	a.flowExits = a.flowExits[:n]
	a.broken = previous
	return a.thrownFrom(exits)
}

// isErrorName reports whether name constructs an error, which keeps its first
// argument as its message.
func isErrorName(name string) bool {
	switch name {
	case "Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError", "URIError", "DOMException":
		return true
	default:
		return false
	}
}

// newError returns an error with a message of interest, made by node.
func (a *analysis) newError(st *state, node js.INode, args []value) (value, bool) {
	text := a.text(st, argValue(args, 0))
	site, ok := a.sites[node]
	if len(text) == 0 || !ok {
		return value{}, false
	}
	a.promoteCurrent(st, site)
	fresh := &object{kind: kindError}
	fresh.setNamed("message", value{scalar: text}, true)
	fresh.setNamed("stack", value{scalar: text}, true)
	return a.installLiteral(st, site, a.loopDepth > 0, fresh), true
}
