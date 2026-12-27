package jstaint

import (
	"slices"

	"github.com/tdewolff/parse/v2/js"
)

// heldValue is a value that is used again after other code ran. That code can
// rename the objects of the value, and only what the state refers to is renamed
// with them. The value then waits in a slot, a variable that no script can name.
type heldValue struct {
	value // as it was called when it was held
	// slot is the number of the variable, and waits is set when it is used.
	slot  uint32
	waits bool
}

// searchedSlots is how many slots a renaming searches. That costs less than to
// list them as holders, but a literal can have thousands of elements.
const searchedSlots = 16

// hold keeps v until release. Whoever holds values releases all of them before
// holding others, so the slots in use are always the first ones.
func (s *state) hold(v value) heldValue {
	for ref := range v.allocs {
		if ref == (allocRef{id: allocID{site: ref.id.site, summary: true}}) {
			// It keeps this name. See resetAllocRefDepth for the depth.
			continue
		}
		x := s.vars
		if x.holding == len(x.slots) {
			x.slots = append(x.slots, x.id(&js.Var{Data: []byte("held"), Decl: js.VariableDecl}))
		}
		slot := x.slots[x.holding]
		if x.holding >= searchedSlots {
			s.note(varHolder(slot), v)
		}
		x.holding++
		for ref := range v.allocs {
			x.heldSites[ref.id.site]++
		}
		*s.work += 1 + len(v.allocs)
		s.env = s.env.set(slot, &v)
		return heldValue{value: v, slot: slot, waits: true}
	}
	return heldValue{value: v}
}

// now returns what the value is called in s.
func (s *state) now(h heldValue) value {
	if !h.waits {
		return h.value
	}
	if v, ok := s.env.get(h.slot); ok {
		return *v
	}
	return value{}
}

// release ends hold and returns the value as it is called in s.
func (s *state) release(h heldValue) value {
	v := s.now(h)
	if h.waits {
		*s.work++
		s.env = s.env.del(h.slot)
		s.vars.holding--
		for ref := range h.allocs {
			s.vars.heldSites[ref.id.site]--
		}
	}
	return v
}

// holdFor is hold for the time in which the expressions are evaluated.
func (a *analysis) holdFor(st *state, v value, next ...js.IExpr) heldValue {
	if len(v.allocs) != 0 && slices.ContainsFunc(next, a.renames) {
		return st.hold(v)
	}
	return heldValue{value: v}
}

// renames reports whether evaluating expr may change how the state refers to an
// object: when it makes one, runs a function or writes to a property.
func (a *analysis) renames(expr js.IExpr) bool {
	a.budget.work++
	switch x := ungroupExpr(expr).(type) {
	case nil, *js.Var, *js.LiteralExpr, *js.FuncDecl, *js.ArrowFunc, *js.MethodDecl:
		return false
	case *js.DotExpr:
		return a.renames(x.X)
	case *js.IndexExpr:
		return a.renames(x.X) || a.renames(x.Y)
	case *js.UnaryExpr:
		return isUpdateOp(x.Op) || a.renames(x.X)
	case *js.BinaryExpr:
		return isAssignOp(x.Op) || a.renames(x.X) || a.renames(x.Y)
	case *js.CondExpr:
		return a.renames(x.Cond) || a.renames(x.X) || a.renames(x.Y)
	default:
		return true
	}
}

func (s *state) holdAll(vals []value) []heldValue {
	out := make([]heldValue, len(vals))
	for i, v := range vals {
		out[i] = s.hold(v)
	}
	return out
}

func (s *state) releaseAll(vals []heldValue) []value {
	out := make([]value, len(vals))
	for i, h := range vals {
		out[i] = s.release(h)
	}
	return out
}

// heldCall is the receiver and the arguments of a call that waits.
type heldCall struct {
	this heldValue
	args []heldValue
}

func (s *state) holdCall(inv *invocation) heldCall {
	return heldCall{s.hold(inv.this), s.holdAll(inv.args)}
}

func (s *state) releaseCall(inv *invocation, h heldCall) {
	inv.this, inv.args = s.release(h.this), s.releaseAll(h.args)
}

// park keeps an unfinished object until unpark, as hold keeps a value.
func (a *analysis) park(st *state, o *object) {
	st.installObject(a.parkedID(), o)
	a.parked++
}

// unpark returns the object that was parked last.
func (a *analysis) unpark(st *state) *object {
	a.parked--
	id := a.parkedID()
	o := st.mutObject(id)
	if o == nil {
		// The code since park did not come to its end.
		return &object{}
	}
	st.dropObject(id)
	return o
}

// parkedID comes after the objects of functions. See funcObject.
func (a *analysis) parkedID() allocID {
	return allocID{site: len(a.sites) + 2*len(a.funcs.nodes) + a.parked}
}
