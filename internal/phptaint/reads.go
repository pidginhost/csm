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
	size := len(f.writes) + extra
	if kind == generatorOutput {
		size += len(f.yieldValues)
	} else {
		size += len(f.plainYields)
	}
	regions := make([]region, 0, size)
	add := func(n ast.Vertex, blocked bool) {
		if span, ok := spanOf(n); ok && span.start < span.end {
			regions = append(regions, region{span, blocked})
		}
	}
	for _, target := range f.writes {
		add(target, true)
	}
	if kind == generatorOutput {
		for _, value := range f.yieldValues {
			add(value, false)
		}
	} else {
		// A yield sends its operands to the iterator, not to the
		// surrounding expression. Yield from has its own return value.
		for _, y := range f.plainYields {
			add(y, true)
		}
	}
	return regions
}

// A decoder around a yield acts on the value received when the generator
// resumes. Only a decoder inside the yielded operand applies to its output.
func (f *scopeFacts) decoderIndex(spans []nodeSpan) regionIndex {
	if len(spans) == 0 {
		return nil
	}
	regions := make([]region, 0, len(spans)+len(f.yieldValues))
	for _, span := range spans {
		regions = append(regions, region{span, true})
	}
	for _, value := range f.yieldValues {
		if span, ok := spanOf(value); ok {
			regions = append(regions, region{span, false})
		}
	}
	return indexRegions(regions)
}

func indexRegions(regions []region) regionIndex {
	if len(regions) == 0 {
		return nil
	}
	// PHP subtrees nest or are disjoint. At a shared start, enter the
	// larger subtree first. Flatten once so even deeply nested reads and
	// property chains need only a binary search, never a walk up the stack.
	sort.Slice(regions, func(i, j int) bool {
		if regions[i].start != regions[j].start {
			return regions[i].start < regions[j].start
		}
		if regions[i].end != regions[j].end {
			return regions[i].end > regions[j].end
		}
		// In $x = yield $v the RHS and yield spans coincide.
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
