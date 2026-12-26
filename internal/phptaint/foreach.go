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

// A generator hands what it yields to whoever loops over the call, so for the
// caller a yield is a return.
func (v *factVisitor) ExprYield(n *ast.ExprYield) {
	v.yield(n, n.Key)
	v.yield(n, n.Val)
}

func (v *factVisitor) ExprYieldFrom(n *ast.ExprYieldFrom) { v.yield(n, n.Expr) }

func (v *factVisitor) yield(n, value ast.Vertex) {
	if value != nil && v.f.count() && !v.excluded(n) {
		v.f.returns = append(v.f.returns, &ast.StmtReturn{Position: n.GetPosition(), Expr: value})
	}
}

// loopTargets lists what a loop assigns on each pass, and which of those are
// references: a write through one reaches the looped value.
func loopTargets(n *ast.StmtForeach) (targets, references []ast.Vertex) {
	if n.Key != nil {
		targets = append(targets, n.Key)
	}
	if n.AmpersandTkn != nil {
		references = append(references, n.Var)
	}
	work := []ast.Vertex{n.Var}
	for len(work) > 0 {
		node := work[len(work)-1]
		work = work[:len(work)-1]
		items := arrayItems(node)
		if items == nil {
			targets = append(targets, node)
			continue
		}
		for _, item := range items {
			if i, ok := item.(*ast.ExprArrayItem); ok && i.Val != nil {
				if i.AmpersandTkn != nil {
					references = append(references, i.Val)
				}
				work = append(work, i.Val)
			}
		}
	}
	return targets, references
}

// loopedKey is the taint key of the looped expression, empty when it has none.
func loopedKey(n *ast.StmtForeach) string {
	expr := n.Expr
	for {
		switch e := expr.(type) {
		case *ast.ExprBrackets:
			expr = e.Expr
		case *ast.ExprCastArray:
			expr = e.Expr
		default:
			return assignedTargetKey(expr)
		}
	}
}

// loopHead is one loop among the assignments of its scope. A loop can have
// many targets, so its expression gets an assignment of its own to read from.
type loopHead struct {
	loop       *ast.StmtForeach
	assignment int
}

// appendLoopHeads adds the looped expressions, before origins are distributed.
func (f *scopeFacts) appendLoopHeads(assignments []taintAssignment) ([]taintAssignment, []loopHead, bool) {
	heads := make([]loopHead, 0, len(f.loops))
	for _, loop := range f.loops {
		rhs, ok := spanOf(loop.Expr)
		if !ok {
			return nil, nil, false
		}
		heads = append(heads, loopHead{loop: loop, assignment: len(assignments)})
		assignments = append(assignments, taintAssignment{node: loop, rhs: rhs})
	}
	return assignments, heads, true
}

// appendLoopTargets links each loop variable to its loop, and a reference back
// to the looped value.
func appendLoopTargets(assignments []taintAssignment, heads []loopHead) []taintAssignment {
	link := func(target string, origin taintOrigin) {
		if target != "" {
			assignments = append(assignments, taintAssignment{target: target, origins: []taintOrigin{origin}})
		}
	}
	for _, head := range heads {
		targets, references := loopTargets(head.loop)
		for _, target := range targets {
			link(assignedTargetKey(target), taintOrigin{assignment: head.assignment})
		}
		for _, reference := range references {
			if source := assignedTargetKey(reference); source != "" {
				link(loopedKey(head.loop), taintOrigin{variable: source, assignment: -1})
			}
		}
	}
	return appendLoopedProperties(assignments, heads)
}

// appendLoopedProperties makes a loop over an object read the properties this
// scope writes, which have keys of their own. Loops over the same object share
// one list.
func appendLoopedProperties(assignments []taintAssignment, heads []loopHead) []taintAssignment {
	if len(heads) == 0 {
		return assignments
	}
	var properties []string
	for _, a := range assignments {
		if strings.Contains(a.target, "->") {
			properties = append(properties, a.target)
		}
	}
	slices.Sort(properties)
	properties = slices.Compact(properties)
	shared := map[string]int{}
	for _, head := range heads {
		key := loopedKey(head.loop)
		if key == "" {
			continue
		}
		list, known := shared[key]
		if !known {
			prefix := key + "->"
			first, _ := slices.BinarySearch(properties, prefix)
			var origins []taintOrigin
			for _, property := range properties[first:] {
				if !strings.HasPrefix(property, prefix) {
					break
				}
				origins = append(origins, taintOrigin{variable: property, assignment: -1})
			}
			list = -1
			if len(origins) > 0 {
				list = len(assignments)
				assignments = append(assignments, taintAssignment{origins: origins})
			}
			shared[key] = list
		}
		if list >= 0 {
			loop := &assignments[head.assignment]
			loop.origins = append(loop.origins, taintOrigin{assignment: list})
		}
	}
	return assignments
}

// raiseLoop is the fallback solver's version of the links above.
func (f *scopeFacts) raiseLoop(loop *ast.StmtForeach, st taintState, summaries summaryTables) bool {
	changed := false
	targets, references := loopTargets(loop)
	key := loopedKey(loop)
	for _, reference := range references {
		if g, tainted := f.exprTaint(reference, st, summaries); tainted {
			changed = st.raise(key, g) || changed
		}
	}
	g, tainted := f.exprTaint(loop.Expr, st, summaries)
	if key != "" {
		for name, set := range st {
			if strings.HasPrefix(name, key+"->") {
				g.add(set)
				tainted = true
			}
		}
	}
	if !tainted {
		return changed
	}
	for _, target := range targets {
		changed = st.raise(assignedTargetKey(target), g) || changed
	}
	return changed
}

// unnamedLoopParts lists the expressions whose content a loop hands to a
// target without a key.
func unnamedLoopParts(loop *ast.StmtForeach) []ast.Vertex {
	var out []ast.Vertex
	targets, references := loopTargets(loop)
	for _, target := range targets {
		if assignedTargetKey(target) == "" {
			out = append(out, loop.Expr)
			break
		}
	}
	if loopedKey(loop) != "" {
		return out
	}
	// A write to an element of a temporary value is lost in PHP too.
	switch loop.Expr.(type) {
	case *ast.ExprVariable, *ast.ExprArrayDimFetch, *ast.ExprPropertyFetch, *ast.ExprStaticPropertyFetch:
		out = append(out, references...)
	}
	return out
}
