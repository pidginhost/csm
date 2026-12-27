package phptaint

import (
	"sort"

	"github.com/VKCOM/php-parser/pkg/ast"
)

type readContext uint8

const (
	expressionValue readContext = iota
	generatorOutput
)

// A write target can contain a yield, and a yield can itself contain a
// write. The innermost region decides which result a read contributes to.
type region struct {
	nodeSpan
	active bool
}

type boundary struct {
	offset int
	active bool
}

type regionIndex []boundary

func (f *scopeFacts) readIndex(kind readContext) regionIndex {
	return indexRegions(f.readRegions(kind, 0))
}

func (f *scopeFacts) readRegions(kind readContext, extra int) []region {
	writes := f.writeTargets()
	size := len(writes) + len(f.choices) + extra
	if kind == generatorOutput {
		size += len(f.yieldValues)
	}
	regions := make([]region, 0, size)
	add := func(n ast.Vertex, blocked bool) {
		if span, ok := spanOf(n); ok && span.start < span.end {
			regions = append(regions, region{span, blocked})
		}
	}
	for _, target := range writes {
		add(target, true)
	}
	for _, n := range f.choices {
		add(n, true)
	}
	for _, call := range f.callNodes {
		// A function of this file can take the builtin's name in a namespace.
		// Output parameters carry the text separately. The call itself
		// yields only a count, a status or no value.
		name := calleeName(call.Function)
		_, output := outputParameters[name]
		if (alwaysBoolPredicates[name] || output) && !f.declared[name] {
			add(call, true)
		}
	}
	// Outside a target a plain yield keeps its operand either way: send() can
	// hand the same value back, even from another file.
	if kind == generatorOutput {
		for _, value := range f.yieldValues {
			add(value, false)
		}
	} else {
		// Delegating to an array always returns null. Only the iterator
		// and assignments within the array can consume its elements.
		for _, d := range f.delegates {
			if isArrayExpression(d.Expr) {
				add(d.Expr, true)
			}
		}
	}
	return regions
}

func isArrayExpression(expr ast.Vertex) bool {
	for {
		switch e := unparenthesized(expr).(type) {
		case *ast.ExprArray, *ast.ExprCastArray:
			return true
		case *ast.ExprAssign:
			expr = e.Expr
		case *ast.ExprErrorSuppress:
			expr = e.Expr
		default:
			return false
		}
	}
}

// A resumed value can pass through a decoder and be yielded again.
// A write target breaks that path. Delegation also forwards its stream
// unchanged, even if a decoder acts on the delegate's final return.
func (f *scopeFacts) decoderIndex(spans []nodeSpan, kind readContext) regionIndex {
	if len(spans) == 0 {
		return nil
	}
	size := len(spans)
	var writes []ast.Vertex
	if kind == generatorOutput {
		writes = f.writeTargets()
		size += len(writes) + len(f.delegates)
	}
	regions := make([]region, 0, size)
	for _, span := range spans {
		regions = append(regions, region{span, true})
	}
	if kind == generatorOutput {
		block := func(n ast.Vertex) {
			if span, ok := spanOf(n); ok {
				regions = append(regions, region{span, false})
			}
		}
		for _, target := range writes {
			block(target)
		}
		for _, d := range f.delegates {
			block(d.Expr)
		}
	}
	return indexRegions(regions)
}

func indexRegions(regions []region) regionIndex {
	if len(regions) == 0 {
		return nil
	}
	// PHP subtrees nest or are disjoint. At a shared start, enter the
	// larger subtree first. In $a = !$b the right side and the choice are the
	// same subtree, and the choice decides. Flatten once so even deeply nested
	// reads and property chains need only a binary search, never a walk up the
	// stack.
	sort.Slice(regions, func(i, j int) bool {
		if regions[i].start != regions[j].start {
			return regions[i].start < regions[j].start
		}
		if regions[i].end != regions[j].end {
			return regions[i].end > regions[j].end
		}
		return !regions[i].active && regions[j].active
	})
	open := regions[:0]
	index := make(regionIndex, 0, 2*len(regions))
	closeRegion := func() {
		last := open[len(open)-1]
		open = open[:len(open)-1]
		index = append(index, boundary{last.end, len(open) > 0 && open[len(open)-1].active})
	}
	for _, r := range regions {
		for len(open) > 0 && open[len(open)-1].end <= r.start {
			closeRegion()
		}
		index = append(index, boundary{r.start, r.active})
		open = append(open, r)
	}
	for len(open) > 0 {
		closeRegion()
	}
	return index
}

func (index regionIndex) allows(n ast.Vertex) bool {
	if len(index) == 0 {
		return true
	}
	span, ok := spanOf(n)
	if !ok {
		return true
	}
	return !index.at(span.start)
}

func (index regionIndex) at(offset int) bool {
	i := sort.Search(len(index), func(i int) bool { return index[i].offset > offset })
	return i > 0 && index[i-1].active
}
