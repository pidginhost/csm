package phptaint

import (
	"slices"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
)

func (v *factVisitor) StmtForeach(n *ast.StmtForeach) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.loops = append(v.f.loops, n)
}

func (v *factVisitor) ExprYield(n *ast.ExprYield)         { v.yield(n, n.Key, n.Val) }
func (v *factVisitor) ExprYieldFrom(n *ast.ExprYieldFrom) { v.yield(n, n.Expr) }

func (v *factVisitor) yield(n ast.Vertex, values ...ast.Vertex) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	// The traverser visits the outside first. Its subtree already includes
	// every nested yield, including the key. Collecting each one separately
	// would revisit the same calls once per level.
	f := v.f
	if delegate, ok := n.(*ast.ExprYieldFrom); ok {
		f.delegates = append(f.delegates, delegate)
	}
	for _, value := range values {
		if value != nil {
			f.yieldValues = append(f.yieldValues, value)
		}
	}
	if len(f.yields) > 0 {
		prev, ok := spanOf(f.yields[len(f.yields)-1].Expr)
		if span, known := spanOf(n); ok && known && span.end <= prev.end {
			return
		}
	}
	f.yields = append(f.yields, &ast.StmtReturn{Position: n.GetPosition(), Expr: n})
}

type loopTarget struct {
	name string
	ref  bool
}

// binding is a statement that hands one value to any number of targets: a
// loop, or an assignment to a list. head is the assignment that holds the value.
type binding struct {
	loop              *ast.StmtForeach // nil for a list
	key, target, expr ast.Vertex
	ref               bool
	head              int
}

func loopBinding(n *ast.StmtForeach, head int) binding {
	return binding{loop: n, key: n.Key, target: n.Var, expr: n.Expr, ref: n.AmpersandTkn != nil, head: head}
}

func isList(n *ast.ExprAssign) bool { return arrayItems(n.Var) != nil }

func listBinding(n *ast.ExprAssign, head int) binding {
	return binding{target: n.Var, expr: n.Expr, head: head}
}

// bindings lists them without a head, for checks that need no solver.
func (f *scopeFacts) bindings() []binding {
	out := make([]binding, 0, len(f.loops))
	for _, n := range f.loops {
		out = append(out, loopBinding(n, 0))
	}
	for _, n := range f.assigns {
		if isList(n) {
			out = append(out, listBinding(n, 0))
		}
	}
	return out
}

// A list can mix references, ordinary values, holes and nested lists.
func (n binding) targets() []loopTarget {
	var targets []loopTarget
	work := []ast.Vertex{n.target}
	for len(work) > 0 {
		node := work[len(work)-1]
		work = work[:len(work)-1]
		ref := n.ref
		if item, ok := node.(*ast.ExprArrayItem); ok {
			node, ref = item.Val, item.AmpersandTkn != nil
		}
		if node == nil {
			continue
		}
		if items := arrayItems(node); items != nil {
			work = append(work, items...)
		} else {
			targets = append(targets, loopTarget{assignedTargetKey(node), ref})
		}
	}
	return targets
}

// Only the alternatives that supply the iterable contribute their properties.
// In particular, a method call does not enumerate its receiver.
func iterableKeys(expr ast.Vertex) []string {
	var keys []string
	work := []ast.Vertex{expr}
	for len(work) > 0 {
		n := work[len(work)-1]
		work = work[:len(work)-1]
		switch e := n.(type) {
		case *ast.ExprBrackets:
			work = append(work, e.Expr)
		case *ast.ExprCastArray:
			work = append(work, e.Expr)
		case *ast.ExprCastObject:
			work = append(work, e.Expr)
		case *ast.ExprErrorSuppress:
			work = append(work, e.Expr)
		case *ast.ExprAssign:
			work = append(work, e.Expr)
		case *ast.ExprBinaryCoalesce:
			work = append(work, e.Left, e.Right)
		case *ast.ExprTernary:
			yes := e.IfTrue
			if yes == nil {
				yes = e.Cond
			}
			work = append(work, yes, e.IfFalse)
		case *ast.ExprMatch:
			for _, arm := range e.Arms {
				if a, ok := arm.(*ast.MatchArm); ok {
					work = append(work, a.ReturnExpr)
				}
			}
		default:
			if key := assignedTargetKey(n); key != "" {
				keys = append(keys, key)
			}
		}
	}
	return keys
}

// A cast to array creates a temporary. A cast to object or an error
// suppression expression still refers to the same object, but makes a copy
// of an array. Distinguish the two using local construction and property use.
func (f *scopeFacts) objectBindings() map[string]bool {
	objects := map[string]bool{"this": true}
	for _, a := range f.assigns {
		switch unparenthesized(a.Expr).(type) {
		case *ast.ExprNew, *ast.ExprCastObject:
			objects[assignedTargetKey(a.Var)] = true
		}
	}
	for _, n := range f.propNodes {
		base, _, _ := propertyFetchParts(n)
		if v, ok := unparenthesized(base).(*ast.ExprVariable); ok {
			objects[varName(v.Name)] = true
		}
	}
	delete(objects, "")
	return objects
}

// The bool distinguishes an unnamed binding from a copy.
func referenceDestination(expr ast.Vertex, objects map[string]bool) (string, bool) {
	objectOnly := false
	for {
		switch e := unparenthesized(expr).(type) {
		case *ast.ExprCastObject:
			expr, objectOnly = e.Expr, true
		case *ast.ExprErrorSuppress:
			expr, objectOnly = e.Expr, true
		case *ast.ExprVariable, *ast.ExprArrayDimFetch, *ast.ExprPropertyFetch, *ast.ExprStaticPropertyFetch:
			key := assignedTargetKey(e)
			return key, !objectOnly || objects[key]
		default:
			return "", false
		}
	}
}

// A loop can have many targets, so distribute its origins just once.
func (f *scopeFacts) appendLoopHeads(assignments []taintAssignment, bound []binding) ([]taintAssignment, []binding, bool) {
	for _, loop := range f.loops {
		rhs, ok := spanOf(loop.Expr)
		if !ok {
			return nil, nil, false
		}
		bound = append(bound, loopBinding(loop, len(assignments)))
		assignments = append(assignments, taintAssignment{node: loop, rhs: rhs})
	}
	return assignments, bound, true
}

type loopGraph struct {
	assignments []taintAssignment
	properties  map[string]int
}

func (g *loopGraph) add(a taintAssignment) int {
	i := len(g.assignments)
	g.assignments = append(g.assignments, a)
	return i
}

func (g *loopGraph) link(to, from int) {
	a := &g.assignments[to]
	a.origins = append(a.origins, taintOrigin{assignment: from})
}

func (g *loopGraph) readProperties(to int, key string) {
	i, ok := g.properties[key]
	if !ok {
		i = g.add(taintAssignment{})
		g.properties[key] = i
	}
	g.link(to, i)
}

func (f *scopeFacts) appendTargets(assignments []taintAssignment, bound []binding) []taintAssignment {
	if len(bound) == 0 && len(f.yieldValues) == 0 {
		return assignments
	}
	g := loopGraph{assignments: assignments, properties: map[string]int{}}
	// A reference writes back changes to the binding. Feeding its own
	// initial value back would taint every property of an unchanged object.
	reverse := map[int]int{}
	var objects map[string]bool
	for _, b := range bound {
		bind := func(key string, from int) int {
			id := g.add(taintAssignment{target: key, dropped: key == ""})
			g.link(id, from)
			return id
		}
		if b.key != nil {
			// Static property names are keys, their contents are values.
			bind(assignedTargetKey(b.key), b.head)
		}
		value := g.add(taintAssignment{})
		g.link(value, b.head)
		if it, ok := f.iterators[b.loop]; !ok || it.usesProperties {
			for _, key := range iterableKeys(b.expr) {
				g.readProperties(value, key)
			}
		}
		if objects == nil {
			switch unparenthesized(b.expr).(type) {
			case *ast.ExprCastObject, *ast.ExprErrorSuppress:
				objects = f.objectBindings()
			}
		}
		dest, writable := referenceDestination(b.expr, objects)
		back := -1
		for _, t := range b.targets() {
			id := bind(t.name, value)
			if !t.ref || t.name == "" || !writable {
				continue
			}
			if back < 0 {
				back = g.add(taintAssignment{target: dest, dropped: dest == ""})
			}
			reverse[id] = back
			g.readProperties(back, t.name)
		}
	}
	if len(f.yieldValues) > 0 {
		out := g.add(taintAssignment{yielded: true})
		for _, v := range f.yieldValues {
			for _, key := range iterableKeys(v) {
				g.readProperties(out, key)
			}
		}
	}
	g.writeBack(reverse)
	g.appendLoopedProperties()
	return g.assignments
}

// Link each reference to every other writer of its name. Shared prefixes
// and suffixes keep repeated bindings to the same name linear.
func (g *loopGraph) writeBack(reverse map[int]int) {
	if len(reverse) == 0 {
		return
	}
	writers := map[string][]int{}
	for id := range reverse {
		writers[g.assignments[id].target] = nil
	}
	for id, a := range g.assignments {
		if _, ok := writers[a.target]; ok {
			writers[a.target] = append(writers[a.target], id)
		}
	}
	for _, ids := range writers {
		for range 2 {
			prev := -1
			for i, id := range ids {
				if prev >= 0 {
					if to, ok := reverse[id]; ok {
						g.link(to, prev)
					}
				}
				if i+1 == len(ids) {
					break
				}
				if prev < 0 {
					prev = id
					continue
				}
				next := g.add(taintAssignment{})
				g.link(next, prev)
				g.link(next, id)
				prev = next
			}
			slices.Reverse(ids)
		}
	}
}

// Each property contributes to its closest iterated ancestor. The ancestor
// groups form a tree so even nested paths share the work on descendants.
func (g *loopGraph) appendLoopedProperties() {
	if len(g.properties) == 0 {
		return
	}
	type entry struct {
		name string
		id   int
	}
	var entries []entry
	for key, id := range g.properties {
		entries = append(entries, entry{key + "->", id})
	}
	for i, a := range g.assignments {
		if strings.Contains(a.target, "->") {
			entries = append(entries, entry{a.target, i})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	var stack []entry
	for _, e := range entries {
		for len(stack) > 0 && !strings.HasPrefix(e.name, stack[len(stack)-1].name) {
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 {
			g.link(stack[len(stack)-1].id, e.id)
		}
		if strings.HasSuffix(e.name, "->") {
			stack = append(stack, e)
		}
	}
}

// Keep the common case of fully named bindings off the loss-check solver.
func (f *scopeFacts) canDropBoundValue() bool {
	for _, b := range f.bindings() {
		if b.key != nil && assignedTargetKey(b.key) == "" {
			return true
		}
		dest, writable := referenceDestination(b.expr, nil)
		for _, t := range b.targets() {
			if t.name == "" || (t.ref && writable && dest == "") {
				return true
			}
		}
	}
	return false
}

// A generator hands its yields to the iterator. Its final return is only
// available to a consumer that requests the generator's return value.
func (f *scopeFacts) results() []*ast.StmtReturn {
	if len(f.yields) > 0 {
		return f.yields
	}
	return f.returns
}

// A generator has two outputs. Both getReturn() and the result of yield
// from read the final return. Compute it once for all reads in this scope.
func (s summaryTables) forScope(f *scopeFacts) summaryTables {
	if s.terminal == nil || (!f.calls["getreturn"] && len(f.delegates) == 0) {
		return s
	}
	st := taintedLocals(f, *s.terminal)
	s.returnReads = map[ast.Vertex]gradeSet{}
	s.delegatedReads = map[ast.Vertex]gradeSet{}
	calls := make(map[ast.Vertex]callSite)
	for _, c := range f.callSites {
		calls[c.node] = c
	}
	record := func(values map[ast.Vertex]gradeSet, receiver ast.Vertex) {
		receiver = unparenthesized(receiver)
		if key := assignedTargetKey(receiver); key != "" {
			values[accessBase(receiver)] = st[key]
		} else if c, ok := calls[receiver]; ok {
			values[receiver], _ = s.terminal.lookup(c)
		}
	}
	for _, call := range f.callSites {
		if call.name != "getreturn" {
			continue
		}
		switch n := call.node.(type) {
		case *ast.ExprMethodCall:
			record(s.returnReads, n.Var)
		case *ast.ExprNullsafeMethodCall:
			record(s.returnReads, n.Var)
		}
	}
	for _, expr := range f.delegates {
		record(s.delegatedReads, expr.Expr)
	}
	return s
}

func (s summaryTables) finalValue(n ast.Vertex) (gradeSet, bool) {
	if set, ok := s.delegatedReads[n]; ok {
		return set, true
	}
	set, ok := s.returnReads[n]
	return set, ok
}

func (s summaryTables) read(v namedNodeSpan, st taintState) (gradeSet, bool) {
	if set, ok := s.finalValue(v.node); ok {
		return set, !set.isEmpty()
	}
	set, ok := st[v.name]
	return set, ok
}
