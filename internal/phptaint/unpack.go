package phptaint

import (
	"math/bits"
	"sort"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// Consecutive assignments to a fresh array have a known insertion order.
// Preserve it before the general array model merges all appends.
func (g *pathGraph) spreadOperand(expr ast.Vertex, scope *frame) ast.Vertex {
	v, ok := expr.(*ast.ExprVariable)
	if !ok || !g.chargeName(v.Name) {
		return expr
	}
	name := varName(v.Name)
	defs := g.index.variables[varKey{scope.decl, name}]
	if len(defs) < 2 || requestGlobals[name] || name == "_SERVER" {
		return expr
	}
	if _, param := g.parametersOf(scope.decl)[name]; param {
		return expr
	}
	first := g.index.definitions[defs[0]]
	base, literal := first.expr.(*ast.ExprArray)
	if _, plain := first.target.(*ast.ExprVariable); !plain || !literal {
		return expr
	}
	var stmts []ast.Vertex
	switch d := scope.decl.(type) {
	case nil:
		stmts = g.index.top
	case *ast.StmtFunction:
		stmts = d.Stmts
	case *ast.StmtClassMethod:
		stmts = methodStmts(d.Stmt)
	default:
		return expr
	}
	if !g.work(1 + bits.Len(uint(len(stmts)))) {
		return expr
	}
	start := sort.Search(len(stmts), func(i int) bool {
		s, _ := spanOf(stmts[i])
		return s.start >= first.node.GetPosition().StartPos
	})
	if len(stmts)-start < len(defs) || !g.reserve(len(base.Items)+argumentState*len(defs)) {
		return expr
	}
	items := make([]ast.Vertex, len(base.Items), len(base.Items)+len(defs)-1)
	copy(items, base.Items)
	for j, i := range defs {
		d := g.index.definitions[i]
		stmt, ok := stmts[start+j].(*ast.StmtExpression)
		if !ok || stmt.Expr != d.node || d.kind != defineAssign || stmt.GetPosition().EndPos > v.GetPosition().StartPos {
			return expr
		}
		if _, assign := d.node.(*ast.ExprAssign); !assign {
			return expr
		}
		if j == 0 {
			continue
		}
		target, ok := d.target.(*ast.ExprArrayDimFetch)
		if !ok {
			return expr
		}
		if _, plain := target.Var.(*ast.ExprVariable); !plain {
			return expr
		}
		items = append(items, &ast.ExprArrayItem{Key: target.Dim, Val: d.expr})
	}
	return &ast.ExprArray{Items: items}
}

func (g *pathGraph) readArgument(args int32, index int, name string, to int32) bool {
	supplied, _ := g.argumentSupply(args, index, name, to)
	return supplied
}

// An older array layout may have a different length or order. Its
// positions and defaults contribute only to the plain path proof.
func (g *pathGraph) argumentSupply(args int32, index int, name string, to int32) (current, plain bool) {
	reader := argumentReader{g: g, index: index, name: name, to: to}
	current = reader.read(g.nodes[args], argumentCount{}, 0).required > index
	if !reader.skipped || g.err != nil {
		return current, current
	}
	reader.plain = true
	reader.to = g.node(relNone, 0)
	g.texts.muted[reader.to] = true
	g.link(reader.to, pathLink{kind: linkCopy, to: to})
	plain = reader.read(g.nodes[args], argumentCount{}, 0).required > index
	return current, plain
}

// unpackPart is a positional value or a spread in an array literal.
// Named elements are already available through linkKey.
type unpackPart struct {
	value  int32
	spread bool
}

// Count positions before the requested parameter. required is the minimum
// among alternatives that did not supply it by name. Counts saturate one
// past the parameter, where the default no longer applies.
type argumentCount struct {
	minimum, maximum, required int
}

type argumentReader struct {
	g              *pathGraph
	index          int
	name           string
	to             int32
	plain, skipped bool
}

func (r *argumentReader) advance(c argumentCount, n int) argumentCount {
	end := r.index + 1
	return argumentCount{min(end, c.minimum+n), min(end, c.maximum+n), min(end, c.required+n)}
}

// spreadLevel decides whether to follow layouts or read the flattened
// numeric elements. Check all alternatives first so a missing layout
// cannot discard a shorter alternative or make the result order dependent.
func (g *pathGraph) spreadLevel(value pathNode, depth uint8, plain bool) uint8 {
	if depth >= maxSpreadLevels {
		return maxSpreadLevels
	}
	for m := value.firstSite; m != 0 && g.step(); m = g.memberships[m-1].next {
		id := g.memberships[m-1].site
		if layout, spread := g.layouts[id]; spread && layout == nil && (plain || !g.sites[id].plainOnly) {
			return maxSpreadLevels
		}
	}
	return depth
}

// read follows the original spreads after propagation. Their projections
// alone cannot distinguish two pieces of one literal from two alternatives.
func (r *argumentReader) read(value pathNode, before argumentCount, depth uint8) argumentCount {
	g := r.g
	depth = g.spreadLevel(value, depth, r.plain)
	unordered := depth == maxSpreadLevels
	if unordered {
		g.loose = true
	}
	var result argumentCount
	found := false
	for m := value.firstSite; m != 0; m = g.memberships[m-1].next {
		if !g.work(1 + len(r.name)/64) {
			return before
		}
		id := g.memberships[m-1].site
		if !r.plain && g.sites[id].plainOnly {
			r.skipped = true
			continue
		}
		if view := g.sites[id].projection; view != nil {
			if !unordered {
				continue
			}
			id = view.site
		}
		site := g.sites[id]
		layout, spread := g.layouts[id]
		// At the limit the flattened projections carry the spread's
		// elements. A wrapper with no writes adds no empty alternative.
		if unordered && spread && len(site.keyed) == 0 && site.numeric == 0 && g.nodes[site.unkeyed].relation == relNone {
			continue
		}
		if site.unkeyed != 0 && before.minimum <= r.index {
			g.link(site.unkeyed, pathLink{kind: linkCopy, to: r.to})
		}
		count := before
		if _, named := site.keyed[r.name]; named {
			count.required = r.index + 1
		}
		switch {
		case site.unpacked != 0:
			count = r.read(g.nodes[site.unpacked], count, depth+1)
		case !unordered && spread:
			for _, part := range layout {
				if !g.step() {
					return before
				}
				if part.spread {
					count = r.read(g.nodes[part.value], count, depth+1)
				} else {
					if count.minimum <= r.index && count.maximum >= r.index {
						g.link(part.value, pathLink{kind: linkCopy, to: r.to})
					}
					count = r.advance(count, 1)
				}
			}
		case unordered || site.unordered:
			// Writes outside a straight sequence may be conditional.
			// Preserve the original array as another alternative.
			if before.minimum <= r.index {
				if site.numeric != 0 {
					g.link(site.numeric, pathLink{kind: linkCopy, to: r.to})
				}
				for _, n := range site.numbers {
					if !g.step() {
						return before
					}
					g.link(n, pathLink{kind: linkCopy, to: r.to})
				}
			}
			n := len(site.numbers)
			if site.numeric != 0 {
				n++
			}
			count = r.advance(count, n)
			if site.unordered || n > 0 {
				count.maximum = r.index + 1
			}
		default:
			for i := max(0, r.index-before.maximum); i < len(site.numbers) && i <= r.index-before.minimum && g.step(); i++ {
				g.link(site.numbers[i], pathLink{kind: linkCopy, to: r.to})
			}
			count = r.advance(count, len(site.numbers))
		}
		if !found {
			result = count
			found = true
		} else {
			result.minimum = min(result.minimum, count.minimum)
			result.maximum = max(result.maximum, count.maximum)
			result.required = min(result.required, count.required)
		}
	}
	// A caller can still insert positional arguments before any later
	// elements. Defer those positions until its frame is bound.
	if value.starts&startsParam != 0 {
		g.join(r.to, relUnknown, startsOther|startsParam)
		return argumentCount{r.index + 1, r.index + 1, r.index + 1}
	}
	if !found {
		result = before
		result.maximum = r.index + 1
	}
	return result
}
