package jstaint

import (
	"slices"

	"github.com/tdewolff/parse/v2/js"
)

// flowExit is one way control leaves a statement list other than by reaching
// its end. kind is the token of the jump, or zero for the end of a function.
type flowExit struct {
	state *state
	kind  js.TokenType
	label string
	// Only return and throw carry a value.
	result value
}

// jump records the current state for the statement that receives the jump and
// ends this path, so later statements neither run nor clear anything.
func (a *analysis) jump(st *state, kind js.TokenType, label string, result value) {
	n := len(a.flowExits) - 1
	a.flowExits[n] = append(a.flowExits[n], flowExit{state: st.clone(), kind: kind, label: label, result: result})
	st.continues = false
}

// exitMark is the number of jumps pending in the current function. A statement
// takes only the jumps recorded after its own mark.
func (a *analysis) exitMark() int {
	return len(a.flowExits[len(a.flowExits)-1])
}

// takeExits removes the matching jumps recorded since mark and returns st joined
// with their states.
func (a *analysis) takeExits(st *state, mark int, kind js.TokenType, labels ...string) *state {
	n := len(a.flowExits) - 1
	kept := a.flowExits[n][:mark]
	for _, exit := range a.flowExits[n][mark:] {
		if !a.alive() {
			break
		}
		if exit.kind == kind && slices.Contains(labels, exit.label) {
			st = mergeState(st, exit.state)
		} else {
			kept = append(kept, exit)
		}
	}
	a.flowExits[n] = kept
	return st
}

// joinExits merges pending jumps that share a target. A finally block runs once
// for each, so nested blocks must not multiply them.
func (a *analysis) joinExits(exits []flowExit) []flowExit {
	var out []flowExit
	for _, exit := range exits {
		a.budget.work += len(out)
		if !a.alive() {
			break
		}
		i := slices.IndexFunc(out, func(o flowExit) bool { return o.kind == exit.kind && o.label == exit.label })
		if i < 0 {
			out = append(out, exit)
			continue
		}
		out[i].state = mergeState(out[i].state, exit.state)
		a.budget.work += out[i].result.size() + exit.result.size()
		out[i].result = mergeValue(out[i].result, exit.result)
	}
	return out
}

// analyzeLoopBody runs one iteration of a loop with these labels. next is the
// state that reaches the loop condition, and left also covers the paths that
// broke out of the loop.
func (a *analysis) analyzeLoopBody(body js.IStmt, labels []string, st, broken *state) (next, left *state) {
	mark := a.exitMark()
	next = a.analyzeStmt(body, st)
	next = a.takeExits(next, mark, js.ContinueToken, append([]string{""}, labels...)...)
	return next, a.takeExits(broken, mark, js.BreakToken, "")
}

// analyzeLabelled runs a statement and its labels.
func (a *analysis) analyzeLabelled(s *js.LabelledStmt, labels []string, st *state) *state {
	labels = append(labels, string(s.Label))
	mark := a.exitMark()
	// The next statement takes the labels, so a loop knows its own names.
	a.stmtLabels = labels
	st = a.analyzeStmt(s.Value, st)
	return a.takeExits(st, mark, js.BreakToken, string(s.Label))
}

// deadState is an unreachable state, the start value for a join of jumps.
func (a *analysis) deadState() *state {
	st := a.newState()
	st.continues = false
	return st
}
