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
	} else {
		// Its value is what a caller sends; see summaryTables.lookup.
		f.callSites = append(f.callSites, callSite{name: "yield", node: n})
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
	name          string
	ref, computed bool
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
		if items := arrayItems(unparenthesized(node)); items != nil {
			work = append(work, items...)
		} else {
			name := assignedTargetKey(node)
			targets = append(targets, loopTarget{name, ref, computedProperty(node, name)})
		}
	}
	return targets
}

// Only the alternatives that supply the iterable contribute their properties.
// In particular, a method call does not enumerate its receiver. Return
// the lists that supply this binding directly, stopping at each one.
func walkIterable(expr ast.Vertex, kind readContext, read func(ast.Vertex, string)) []*ast.ExprAssign {
	type input struct {
		node     ast.Vertex
		assigned bool
	}
	var nested []*ast.ExprAssign
	work := []input{{node: expr}}
	for len(work) > 0 {
		current := work[len(work)-1]
		work = work[:len(work)-1]
		push := func(n ast.Vertex) { work = append(work, input{n, current.assigned}) }
		switch e := current.node.(type) {
		case *ast.ExprBrackets:
			push(e.Expr)
		case *ast.ExprCastArray:
			push(e.Expr)
		case *ast.ExprCastObject:
			push(e.Expr)
		case *ast.ExprErrorSuppress:
			push(e.Expr)
		case *ast.ExprAssign:
			// A nested list supplies its own property reads. Walking its
			// RHS again for each enclosing list would multiply the chain
			// length by the number of alternatives at the end.
			if isList(e) {
				if !current.assigned {
					nested = append(nested, e)
				}
			} else {
				// A regular assignment between two lists must receive
				// the inner list's full value through its own RHS.
				work = append(work, input{node: e.Expr, assigned: true})
			}
		case *ast.ExprYield:
			// send() can hand the value back. For generator output the
			// yield visitor already collected each operand separately.
			if kind == expressionValue {
				push(e.Val)
			}
		case *ast.ExprBinaryCoalesce:
			push(e.Left)
			push(e.Right)
		case *ast.ExprAssignCoalesce:
			push(e.Var)
			work = append(work, input{node: e.Expr, assigned: true})
		case *ast.ExprTernary:
			yes := e.IfTrue
			if yes == nil {
				yes = e.Cond
			}
			push(yes)
			push(e.IfFalse)
		case *ast.ExprMatch:
			for _, arm := range e.Arms {
				if a, ok := arm.(*ast.MatchArm); ok {
					push(a.ReturnExpr)
				}
			}
		default:
			if read == nil {
				continue
			}
			if key := assignedTargetKey(current.node); key != "" {
				read(accessBase(current.node), arrayName(key))
			}
		}
	}
	return nested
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

func (g *loopGraph) propertyGroup(key string) int {
	i, ok := g.properties[key]
	if !ok {
		i = g.add(taintAssignment{})
		g.properties[key] = i
	}
	return i
}

// A list returns its entire input. When another binding consumes it
// directly, pass the properties separately from the other origins so
// they reach foreach values without also reaching the keys.
func (f *scopeFacts) bindingValues(g *loopGraph, bound []binding) []int {
	nested := map[ast.Vertex]int{}
	values := make([]int, len(bound))
	for i, b := range bound {
		value := g.add(taintAssignment{})
		values[i] = value
		if it, ok := f.iterators[b.loop]; ok && !it.usesProperties {
			continue
		}
		lists := walkIterable(b.expr, expressionValue, func(_ ast.Vertex, key string) {
			group := g.propertyGroup(key)
			if b.loop == nil {
				g.assignments[group].target = key + "->"
			}
			g.link(value, group)
		})
		for _, list := range lists {
			nested[list.Var] = value
		}
	}
	for i, b := range bound {
		value := values[i]
		if b.loop == nil {
			if parent, ok := nested[b.target]; ok {
				g.link(parent, value)
			} else {
				// An ordinary expression consumes both parts together.
				g.link(b.head, value)
				values[i] = b.head
				continue
			}
		}
		g.link(value, b.head)
	}
	return values
}

func (f *scopeFacts) appendTargets(assignments []taintAssignment, bound []binding) []taintAssignment {
	if len(bound) == 0 && len(f.yieldValues) == 0 && len(f.sends) == 0 {
		return assignments
	}
	g := loopGraph{assignments: assignments, properties: map[string]int{}}
	values := f.bindingValues(&g, bound)
	// A reference writes back changes to the binding. Feeding its own
	// initial value back would taint every property of an unchanged object.
	reverse := map[int]int{}
	var objects map[string]bool
	for i, b := range bound {
		bind := func(key string, computed bool, from int) int {
			id := g.add(taintAssignment{target: key, dropped: key == "", computed: computed})
			g.link(id, from)
			return id
		}
		if b.key != nil {
			// Static property names are keys, their contents are values.
			key := assignedTargetKey(b.key)
			bind(key, computedProperty(b.key, key), b.head)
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
			id := bind(t.name, t.computed, values[i])
			if !t.ref || t.name == "" || !writable {
				continue
			}
			if back < 0 {
				back = g.add(taintAssignment{target: dest, dropped: dest == "", computed: computedProperty(b.expr, dest)})
			}
			reverse[id] = back
			g.link(back, g.propertyGroup(arrayName(t.name)))
		}
	}
	if len(f.yieldValues) > 0 {
		out := g.add(taintAssignment{yielded: true})
		for _, v := range f.yieldValues {
			walkIterable(v, generatorOutput, func(_ ast.Vertex, key string) {
				g.link(out, g.propertyGroup(key))
			})
		}
	}
	// Sending an object or its array cast hands the receiver its properties.
	// Keep them separate from the result of the send call itself.
	if len(f.sends) > 0 {
		out := g.add(taintAssignment{sent: true})
		for _, s := range f.sends {
			walkIterable(s.value, expressionValue, func(_ ast.Vertex, key string) {
				g.link(out, g.propertyGroup(key))
			})
		}
	}
	g.writeBack(reverse)
	g.appendLoopedProperties()
	return g.assignments
}

// A property chain collapses to its base only when a name is computed.
func computedProperty(target ast.Vertex, key string) bool {
	_, _, property := propertyFetchParts(accessBase(target))
	return property && key != "" && !strings.Contains(key, "->")
}

// Link each reference to every other writer of its name. Shared prefixes
// and suffixes keep repeated bindings to the same name linear.
func (g *loopGraph) writeBack(reverse map[int]int) {
	if len(reverse) == 0 {
		return
	}
	// A computed property write can update any property reference on
	// this object. Replacing the whole object cannot. Share those writes
	// across references without linking each writer to each reference.
	computed := map[string]int{}
	writers := map[string][]int{}
	for id, back := range reverse {
		name := g.assignments[id].target
		writers[readName(name)] = nil
		if base, _, ok := strings.Cut(name, "->"); ok {
			group, found := computed[base]
			if !found {
				group = g.add(taintAssignment{})
				computed[base] = group
			}
			g.link(back, group)
		}
	}
	for id, a := range g.assignments {
		if a.computed {
			if group, ok := computed[arrayName(a.target)]; ok {
				g.link(group, id)
			}
		}
		name := readName(a.target)
		if _, ok := writers[name]; ok {
			writers[name] = append(writers[name], id)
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
		if strings.Contains(a.target, "->") && !strings.HasSuffix(a.target, "->") {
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
			values[accessBase(receiver)] = st[readName(key)]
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
