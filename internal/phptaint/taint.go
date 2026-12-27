package phptaint

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// decoders preserve taint and raise confidence: fetching plaintext and
// executing it has a small benign population, but fetching, decoding, then
// executing has effectively none. Each maps to the name of the parameter that
// carries the data, which is argument zero; pack is the exception, see
// decoderInputs.
var decoders = map[string]string{
	"base64_decode": "string", "gzinflate": "data", "gzuncompress": "data",
	"gzdecode": "data", "str_rot13": "string", "hex2bin": "string",
	"convert_uudecode": "string", "unserialize": "data", "pack": "values",
}

// There is no passthrough allowlist: taint propagation is structural, not
// name-based. exprTaint marks any expression tainted if it references a
// tainted variable anywhere in its subtree, so trim($a), sprintf($a), and an
// unlisted some_helper($a) are all already covered without naming a single
// one of them. A name list here could only ever be narrower than that rule.

// taintState maps a variable name to every proof, one per (basis,
// confidence) key, with which it carries remote content. See gradeSet for
// why it is not a single grade.
type taintState map[string]gradeSet

// summaryTables holds interprocedural summaries in two namespaces so a
// function and a method that happen to share a name can never collide: PHP
// resolves f(), $obj->f(), and Class::f() through distinct call syntax, and
// callSite.node retains which syntax was used, so a lookup can always pick
// the namespace the call site itself selects. A single shared map would let
// a tainted method anywhere in the file poison every same-named plain
// function call site, which is false-positive-only but unacceptable given
// this analyzer's zero-false-positive bar against real WordPress/plugin code.
type summaryTables struct {
	terminal       *summaryTables
	returnReads    map[ast.Vertex]gradeSet
	delegatedReads map[ast.Vertex]gradeSet
	sent           gradeSet // what any send() in the file passes to a generator
	funcs          map[string]gradeSet
	methods        map[string]gradeSet
	// Only a call that resolves to the same declaration can use a helper
	// proof. The bare-name tables keep the pre-existing source grades.
	targets map[ast.Vertex]ast.Vertex
	helpers map[ast.Vertex]gradeSet
	flow    *sharedFlow // what bodies leave for each other outside calls' results
}

// lookup resolves a call site's summary in the namespace its call syntax
// selects. A node shape outside the three call kinds facts.go records
// (should not occur) resolves to nothing rather than guessing a namespace.
func (s summaryTables) lookup(call callSite) (gradeSet, bool) {
	if set, ok := s.finalValue(call.node); ok {
		return set, !set.isEmpty()
	}
	var set gradeSet
	switch call.node.(type) {
	case *ast.ExprFunctionCall:
		set = s.funcs[call.name]
	case *ast.ExprMethodCall, *ast.ExprNullsafeMethodCall, *ast.ExprStaticCall:
		set = s.methods[call.name]
	case *ast.ExprYield:
		set = s.sent
	}
	if target := s.targets[call.node]; target != nil {
		set.add(s.helpers[target])
	}
	return set, !set.isEmpty()
}

// callGrades is what a call to a function or method of this file returns: its
// summary, and for a method what the arguments of this very call prove. The
// same proof about a function call comes from sourceGrades.
func (f *scopeFacts) callGrades(call callSite, summaries summaryTables) (gradeSet, bool) {
	set, ok := summaries.lookup(call)
	if _, function := call.node.(*ast.ExprFunctionCall); function || len(f.fetches) == 0 {
		return set, ok
	}
	if span, positioned := spanOf(call.node); positioned {
		if g, raised := f.fetches[span]; raised {
			set.add(g)
			ok = true
		}
	}
	return set, ok
}

// raise joins g into name's proofs.
func (s taintState) raise(name string, g gradeSet) {
	if name == "" || g.isEmpty() {
		return
	}
	cur := s[name]
	cur.add(g)
	s[name] = cur
}

type taintAssignment struct {
	target                     string
	node                       ast.Vertex
	rhs                        nodeSpan
	origins                    []taintOrigin
	dropped, yielded, computed bool
	sent                       bool
	passed                     int32 // 1-based index into the passes of the scope
}

// taintOrigin is one input of an assignment: a variable read, another
// assignment's output, or a fixed value from a source or summarized call.
// Only fixed origins carry proofs of their own, so those live out of line in
// compiledAssignments.fixed and the origin holds an index: an attacker picks
// how many origins a file has, and a gradeSet in every one of them tripled
// what analysis allocated.
type taintOrigin struct {
	variable   string
	assignment int
	// fixed is the 1-based index of this origin's value in
	// compiledAssignments.fixed; 0 means the origin is not fixed.
	fixed   int32
	decoded bool
}

// compiledAssignments is one scope's solver input. fixed holds each distinct
// fixed origin value once.
type compiledAssignments struct {
	assignments []taintAssignment
	fixed       []gradeSet
}

// fixedValues interns fixed origin values for one compileAssignments call.
type fixedValues struct {
	values []gradeSet
	index  map[gradeSet]int32
}

// ref returns the 1-based reference to set, adding it on first use.
func (v *fixedValues) ref(set gradeSet) int32 {
	if i, ok := v.index[set]; ok {
		return i
	}
	if v.index == nil {
		v.index = make(map[gradeSet]int32)
	}
	v.values = append(v.values, set)
	i := int32(len(v.values)) // #nosec G115 -- one value per collected call, and maxCollectedNodes bounds those far below int32
	v.index[set] = i
	return i
}

type positionedOrigin struct {
	nodeSpan
	origin taintOrigin
	self   int
}

// assignmentInterval is the right side of an assignment, or an input of a
// decoder when assignment is insideDecoder.
type assignmentInterval struct {
	nodeSpan
	assignment int
}

const insideDecoder = -2 // -1 is an origin that is no assignment

// taintedLocals computes the tainted variables of one scope to a fixpoint. It
// is flow-insensitive: assignment order within the scope is not modelled. A
// dependency worklist reaches arbitrarily long local chains without borrowing
// the interprocedural summary-round limit or silently returning a partial state.
func taintedLocals(f *scopeFacts, summaries summaryTables) taintState {
	return solveLocals(f, summaries).state
}

func solveLocals(f *scopeFacts, summaries summaryTables) scopeSolution {
	compiled, ok := compileAssignments(f, summaries)
	if !ok {
		return fallbackScope(f, summaries)
	}
	return solveScope(compiled)
}

// originValues resolves variable reads and assigns each fixed value a
// number from 1. Zero means the call is not an origin.
type originValues interface {
	read(namedNodeSpan) (taintOrigin, bool)
	source(*ast.ExprFunctionCall) int32
	summary(callSite) int32
}

// gradeOrigins numbers the grades of source calls and summarized calls.
type gradeOrigins struct {
	f         *scopeFacts
	summaries summaryTables
	fixed     fixedValues
}

func (o *gradeOrigins) read(v namedNodeSpan) (taintOrigin, bool) {
	if set, ok := o.summaries.finalValue(v.node); ok {
		if set.isEmpty() {
			return taintOrigin{}, false
		}
		return taintOrigin{fixed: o.fixed.ref(set)}, true
	}
	return taintOrigin{variable: v.name}, true
}

func (o *gradeOrigins) source(call *ast.ExprFunctionCall) int32 {
	if g, ok := o.f.sourceGrades(call); ok {
		return o.fixed.ref(g)
	}
	return 0
}

func (o *gradeOrigins) summary(call callSite) int32 {
	if set, ok := o.f.callGrades(call, o.summaries); ok {
		return o.fixed.ref(set)
	}
	return 0
}

func compileAssignments(f *scopeFacts, summaries summaryTables) (compiledAssignments, bool) {
	values := &gradeOrigins{f: f, summaries: summaries}
	assignments, ok := compileOrigins(f, values)
	if summaries.flow != nil {
		for _, v := range f.imports {
			if set := summaries.flow.value(v.ref); !set.isEmpty() {
				assignments = append(assignments, taintAssignment{
					target: v.name, origins: []taintOrigin{{fixed: values.fixed.ref(set), assignment: -1}},
				})
			}
		}
	}
	return compiledAssignments{assignments: assignments, fixed: values.fixed.values}, ok
}

// inputs lists what this scope reads: variables, and the calls values knows.
func (f *scopeFacts) inputs(values originValues, reads regionIndex, variables []namedNodeSpan) ([]positionedOrigin, bool) {
	out := make([]positionedOrigin, 0, len(f.varNodes)+len(f.callSites))
	add := func(node ast.Vertex, origin taintOrigin) bool {
		span, ok := spanOf(node)
		origin.assignment = -1
		out = append(out, positionedOrigin{nodeSpan: span, origin: origin, self: -1})
		return ok
	}
	for _, variable := range variables {
		if origin, ok := values.read(variable); ok && !add(variable.node, origin) {
			return nil, false
		}
	}
	for _, call := range f.callNodes {
		if !reads.allows(call) {
			continue
		}
		if ref := values.source(call); ref != 0 && !add(call, taintOrigin{fixed: ref}) {
			return nil, false
		}
	}
	for _, call := range f.callSites {
		if !reads.allows(call.node) {
			continue
		}
		if ref := values.summary(call); ref != 0 && !add(call.node, taintOrigin{fixed: ref}) {
			return nil, false
		}
	}
	return out, true
}

// decoderSpans lists the inputs of the decoders of this scope.
func (f *scopeFacts) decoderSpans(reads regionIndex) ([]nodeSpan, bool) {
	spans := make([]nodeSpan, 0)
	positioned := true
	for _, call := range f.callNodes {
		// A decoder used only to compute a write target cannot decode
		// a value that the generator emits from inside that target.
		inputs := decoderInputs(call)
		if len(inputs) == 0 || !reads.allows(call) {
			continue
		}
		for _, input := range inputs {
			if span, ok := spanOf(input); ok {
				spans = append(spans, span)
			} else {
				positioned = false
			}
		}
	}
	return spans, positioned
}

// markDecoded flags the origins that pass through a decoder of this scope.
func (f *scopeFacts) markDecoded(origins []positionedOrigin, kind readContext, reads regionIndex) bool {
	spans, ok := f.decoderSpans(reads)
	if !ok {
		return false
	}
	decoders := f.decoderIndex(spans, kind)
	for i := range origins {
		origins[i].origin.decoded = decoders.at(origins[i].start)
	}
	return true
}

// compileOrigins links every assignment of a scope to what flows into it.
func compileOrigins(f *scopeFacts, values originValues) ([]taintAssignment, bool) {
	assignments := make([]taintAssignment, 0, len(f.assigns)+len(f.references)*2+len(f.compounds))
	var bound []binding
	for _, a := range f.assigns {
		if isList(a) {
			rhs, ok := spanOf(a.Expr)
			if !ok {
				return nil, false
			}
			bound = append(bound, listBinding(a, len(assignments)))
			assignments = append(assignments, taintAssignment{node: a, rhs: rhs})
			continue
		}
		var ok bool
		assignments, _, ok = appendAssignment(assignments, a, a.Var, a.Expr)
		if !ok {
			return nil, false
		}
	}
	for _, a := range f.references {
		var ok bool
		assignments, _, ok = appendAssignment(assignments, a, a.Var, a.Expr)
		if !ok {
			return nil, false
		}
	}
	for _, a := range f.compounds {
		var index int
		var ok bool
		assignments, index, ok = appendAssignment(assignments, a.node, a.target, a.expr)
		if !ok {
			return nil, false
		}
		if index >= 0 {
			assignments[index].origins = append(assignments[index].origins, taintOrigin{
				variable: assignedTargetKey(a.target), assignment: -1,
			})
		}
	}
	for _, a := range f.outputs() {
		var ok bool
		assignments, _, ok = appendAssignment(assignments, a.node, a.target, a.expr)
		if !ok {
			return nil, false
		}
	}
	for _, s := range f.sends {
		rhs, ok := spanOf(s.value)
		if !ok {
			return nil, false
		}
		assignments = append(assignments, taintAssignment{node: s.call, rhs: rhs, sent: true})
	}
	for _, w := range f.exportWrites {
		rhs, ok := spanOf(w.value)
		if !ok {
			return nil, false
		}
		assignments = append(assignments, taintAssignment{target: w.target, node: w.value, rhs: rhs})
	}
	for i, arg := range f.passes {
		rhs, ok := spanOf(arg.value)
		if !ok {
			return nil, false
		}
		// The call can also return the argument, so it stays part of the
		// expression around it.
		assignments = append(assignments, taintAssignment{node: arg.value, rhs: rhs, passed: int32(i + 1)}) // #nosec G115 -- bounded by maxCollectedNodes
	}

	decoders, ok := f.decoderSpans(nil)
	if !ok {
		return nil, false
	}
	forwardCount := len(assignments)
	assignments, bound, ok = f.appendLoopHeads(assignments, bound)
	if !ok {
		return nil, false
	}
	// An assignment consumes its own RHS even inside a target index
	// or a yielded expression.
	regions := f.readRegions(expressionValue, forwardCount)
	for _, a := range assignments[:forwardCount] {
		regions = append(regions, region{a.rhs, false})
	}
	reads := indexRegions(regions)
	// appendTargets links property groups to the list head itself.
	// Attaching them to a nested assignment would taint the whole
	// object in ['a'=>$v] = (array)($copy=$o).
	positioned, ok := f.inputs(values, reads, f.localReads(reads, nil))
	if !ok {
		return nil, false
	}
	for i := 0; i < forwardCount; i++ {
		// The operator is outside both the target and the RHS. Its
		// enclosing region consumes the assignment expression's result.
		if reads.at(assignments[i].rhs.start - 1) {
			continue
		}
		span, ok := spanOf(assignments[i].node)
		if !ok {
			return nil, false
		}
		positioned = append(positioned, positionedOrigin{
			nodeSpan: span,
			origin:   taintOrigin{assignment: i},
			self:     i,
		})
	}

	distributeOrigins(assignments, positioned, decoders)

	// PHP references alias both names. A later write through either side
	// changes the other, so add the persistent reverse dependency after the
	// concrete assignment expression has received its own RHS origins.
	for _, reference := range f.references {
		target := assignedTargetKey(reference.Expr)
		source := readName(assignedTargetKey(reference.Var))
		if target == "" || source == "" {
			continue
		}
		assignments = append(assignments, taintAssignment{
			target: target, computed: computedProperty(reference.Expr, target),
			origins: []taintOrigin{{
				variable: source, assignment: -1,
			}},
		})
	}
	return f.appendTargets(f.entryLinks(f.bufferLinks(assignments)), bound), true
}

func appendAssignment(assignments []taintAssignment, node, target, expr ast.Vertex) ([]taintAssignment, int, bool) {
	name := assignedTargetKey(target)
	if name == "" {
		return assignments, -1, true
	}
	rhs, ok := spanOf(expr)
	if !ok {
		return nil, -1, false
	}
	assignments = append(assignments, taintAssignment{target: name, computed: computedProperty(target, name), node: node, rhs: rhs})
	return assignments, len(assignments) - 1, true
}

// distributeOrigins gives each origin to the innermost assignment around it. It
// is decoded when a decoder stands between the two: in $x = base64_decode($b =
// $a) that is so for $x but not for $b.
func distributeOrigins(assignments []taintAssignment, origins []positionedOrigin, decoders []nodeSpan) {
	intervals := make([]assignmentInterval, 0, len(assignments)+len(decoders))
	for _, span := range decoders {
		intervals = append(intervals, assignmentInterval{nodeSpan: span, assignment: insideDecoder})
	}
	for i := range assignments {
		if assignments[i].node != nil {
			intervals = append(intervals, assignmentInterval{nodeSpan: assignments[i].rhs, assignment: i})
		}
	}
	passes := func(i assignmentInterval) bool { return i.assignment >= 0 && assignments[i.assignment].passed > 0 }
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].start != intervals[j].start {
			return intervals[i].start < intervals[j].start
		}
		if intervals[i].end != intervals[j].end {
			return intervals[i].end > intervals[j].end
		}
		// An argument hands what it receives on, so it goes innermost.
		return !passes(intervals[i]) && passes(intervals[j])
	})
	sort.Slice(origins, func(i, j int) bool {
		if origins[i].start != origins[j].start {
			return origins[i].start < origins[j].start
		}
		return origins[i].end < origins[j].end
	})

	stack := make([]assignmentInterval, 0)
	next := 0
	for _, origin := range origins {
		for next < len(intervals) && intervals[next].start <= origin.start {
			interval := intervals[next]
			for len(stack) > 0 && stack[len(stack)-1].end < interval.start {
				stack = stack[:len(stack)-1]
			}
			next++
			if interval.assignment == insideDecoder && len(stack) > 0 && stack[len(stack)-1].assignment == insideDecoder {
				continue // one decoder says as much as many, and keeps the walk below short
			}
			stack = append(stack, interval)
		}
		for len(stack) > 0 && stack[len(stack)-1].end < origin.end {
			stack = stack[:len(stack)-1]
		}
		for i := len(stack) - 1; i >= 0; i-- {
			interval := stack[i]
			if interval.assignment == origin.self || interval.start > origin.start || interval.end < origin.end {
				continue
			}
			if interval.assignment == insideDecoder {
				origin.origin.decoded = true
				continue
			}
			assignments[interval.assignment].origins = append(assignments[interval.assignment].origins, origin.origin)
			break
		}
	}
}

type spanIndex struct {
	spans   []nodeSpan
	maxEnds []int
}

func newSpanIndex(spans []nodeSpan) spanIndex {
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	index := spanIndex{spans: spans, maxEnds: make([]int, len(spans))}
	maxEnd := -1
	for i, span := range spans {
		if span.end > maxEnd {
			maxEnd = span.end
		}
		index.maxEnds[i] = maxEnd
	}
	return index
}

func (index spanIndex) contains(span nodeSpan) bool {
	i := sort.Search(len(index.spans), func(i int) bool { return index.spans[i].start > span.start }) - 1
	return i >= 0 && index.maxEnds[i] >= span.end
}

func solveAssignments(compiled compiledAssignments) taintState {
	return solveScope(compiled).state
}

type scopeSolution struct {
	state   taintState
	dropped bool
	yielded gradeSet
	sent    gradeSet
	passed  map[int32]gradeSet // by index into the passes of the scope
	// computed holds what was stored under a computed property name, by the
	// variable the access starts from.
	computed map[string]gradeSet
}

func joinInto[K comparable](sets *map[K]gradeSet, key K, basis int, conf Confidence, e gradeEntry) {
	if *sets == nil {
		*sets = map[K]gradeSet{}
	}
	set := (*sets)[key]
	if joinEntry(&set.entries[basis][conf], e) {
		(*sets)[key] = set
	}
}

// A decoder changes confidence, never basis or offset. Propagate proofs in
// ascending offset order so the first visit to an (assignment, basis,
// confidence) slot is final. A long chain of loops cannot queue every
// intermediate offset, and a shared property list never rescans its inputs.
func solveScope(compiled compiledAssignments) scopeSolution {
	type edge struct {
		to      int32
		decoded bool
	}
	type seed struct {
		index int
		basis int
		conf  Confidence
		entry gradeEntry
	}
	var seeds []seed
	for i, set := range compiled.fixed {
		for b, row := range set.entries {
			for c, e := range row {
				if e.present() {
					seeds = append(seeds, seed{i, b, Confidence(c), e})
				}
			}
		}
	}
	sort.Slice(seeds, func(i, j int) bool { return seeds[i].entry < seeds[j].entry })
	result := scopeSolution{state: taintState{}}
	if len(seeds) == 0 {
		return result
	}

	variables := map[string][]edge{}
	outputs := make([][]edge, len(compiled.assignments))
	fixed := make([][]edge, len(compiled.fixed))
	for i, a := range compiled.assignments {
		for _, o := range a.origins {
			e := edge{int32(i), o.decoded} // #nosec G115 -- assignments are bounded by the collected nodes and loop bindings
			switch {
			case o.fixed > 0:
				fixed[o.fixed-1] = append(fixed[o.fixed-1], e)
			case o.assignment >= 0:
				outputs[o.assignment] = append(outputs[o.assignment], e)
			case o.variable != "":
				variables[o.variable] = append(variables[o.variable], e)
			}
		}
	}
	seen := make([]gradeSet, len(compiled.assignments))
	var work []edge
	for _, s := range seeds {
		visit := func(edges []edge, decoded bool) {
			for _, e := range edges {
				e.decoded = e.decoded || decoded
				conf := s.conf
				if e.decoded {
					conf = upgradedConfidence(s.basis, s.conf)
				}
				if joinEntry(&seen[e.to].entries[s.basis][conf], s.entry) {
					work = append(work, e)
				}
			}
		}
		visit(fixed[s.index], false)
		for len(work) > 0 {
			e := work[len(work)-1]
			work = work[:len(work)-1]
			a := compiled.assignments[e.to]
			visit(outputs[e.to], e.decoded)
			result.dropped = result.dropped || a.dropped
			conf := s.conf
			if e.decoded {
				conf = upgradedConfidence(s.basis, s.conf)
			}
			if a.yielded {
				joinEntry(&result.yielded.entries[s.basis][conf], s.entry)
			}
			if a.sent {
				joinEntry(&result.sent.entries[s.basis][conf], s.entry)
			}
			if a.passed > 0 {
				joinInto(&result.passed, a.passed-1, s.basis, conf, s.entry)
			}
			if a.computed {
				joinInto(&result.computed, a.target, s.basis, conf, s.entry)
			}
			if a.target != "" {
				set := result.state[a.target]
				if joinEntry(&set.entries[s.basis][conf], s.entry) {
					result.state[a.target] = set
					visit(variables[a.target], e.decoded)
				}
			}
		}
	}
	return result
}

// taintedLocalsFallback is the oracle path: no compiled solver, just direct
// fixpoint iteration over the raw facts, until a round changes nothing. A set
// of grades only grows and has finitely many values, so this terminates. A
// limit on the rounds would have to allow for a grade that a decoder raises
// passing around a cycle a second time.
func taintedLocalsFallback(f *scopeFacts, summaries summaryTables) taintState {
	return fallbackScope(f, summaries).state
}

// For an AST without usable positions, evaluate the original expressions
// directly. Only links that name a variable or an assignment need no position.
func fallbackScope(f *scopeFacts, summaries summaryTables) scopeSolution {
	var exprs []ast.Vertex
	var assignments []taintAssignment
	add := func(target, expr ast.Vertex) {
		name := assignedTargetKey(target)
		assignments = append(assignments, taintAssignment{target: name, computed: computedProperty(target, name)})
		exprs = append(exprs, expr)
	}
	var bound []binding
	for _, a := range f.assigns {
		if isList(a) {
			bound = append(bound, listBinding(a, len(assignments)))
		}
		add(a.Var, a.Expr)
	}
	for _, a := range f.references {
		add(a.Var, a.Expr)
		add(a.Expr, a.Var)
	}
	for _, a := range append(f.outputs(), f.compounds...) {
		add(a.target, a.expr)
	}
	// An implicit getIterator call belongs to the loop, outside the
	// expression the fallback collects for the iterable.
	implicit := make(map[int]gradeSet)
	for _, loop := range f.loops {
		if it, ok := f.iterators[loop]; ok {
			implicit[len(assignments)], _ = f.callGrades(it.call, summaries)
		}
		bound = append(bound, loopBinding(loop, len(assignments)))
		add(nil, loop.Expr)
	}
	for _, s := range f.sends {
		assignments = append(assignments, taintAssignment{sent: true})
		exprs = append(exprs, s.value)
	}
	for _, w := range f.exportWrites {
		assignments = append(assignments, taintAssignment{target: w.target})
		exprs = append(exprs, w.value)
	}
	for i, arg := range f.passes {
		assignments = append(assignments, taintAssignment{passed: int32(i + 1)}) // #nosec G115 -- bounded by maxCollectedNodes
		exprs = append(exprs, arg.value)
	}
	assignments = f.appendTargets(f.entryLinks(f.bufferLinks(assignments)), bound)
	calls := newResolvedCallIndex(f)
	outputs := make([]gradeSet, len(assignments))
	result := scopeSolution{state: taintState{}}
	if summaries.flow != nil {
		for _, v := range f.imports {
			result.state.raise(v.name, summaries.flow.value(v.ref))
		}
	}
	for {
		changed := false
		for i, a := range assignments {
			var g gradeSet
			if i < len(exprs) {
				g, _ = f.exprTaintWithBindings(exprs[i], result.state, summaries, calls, a.target == "" && !a.sent && a.passed == 0)
				g.add(implicit[i])
			}
			for _, o := range a.origins {
				if o.variable != "" {
					g.add(result.state[o.variable])
				} else {
					g.add(outputs[o.assignment])
				}
			}
			if !outputs[i].add(g) {
				continue
			}
			changed = true
			result.state.raise(a.target, g)
			if a.dropped {
				result.dropped = true
			}
			if a.yielded {
				result.yielded.add(g)
			}
			if a.sent {
				result.sent.add(g)
			}
			if a.passed > 0 {
				if result.passed == nil {
					result.passed = map[int32]gradeSet{}
				}
				result.passed[a.passed-1] = outputs[i]
			}
			if a.computed && a.target != "" {
				if result.computed == nil {
					result.computed = map[string]gradeSet{}
				}
				set := result.computed[a.target]
				set.add(g)
				result.computed[a.target] = set
			}
		}
		if !changed {
			return result
		}
	}
}

// assignedVarName returns the root local variable written by an assignment,
// flattening any array-element or property-fetch chain onto its base
// variable. This remains the array-element behavior (containers are
// over-approximated on purpose, and array keys are not tracked at all), and
// it is also assignedTargetKey's fallback for a property chain it cannot key
// more precisely -- see there for when that applies.
func assignedVarName(target ast.Vertex) string {
	for target != nil {
		switch n := accessBase(target).(type) {
		case *ast.ExprVariable:
			return accessRoot(target)
		case *ast.ExprPropertyFetch:
			target = n.Var
		default:
			return ""
		}
	}
	return ""
}

// propertyFetchParts returns the base expression and the (possibly dynamic)
// property vertex of a property fetch, regardless of whether it used the
// regular ("->") or nullsafe ("?->") operator. Nullsafe fetches cannot
// appear as an assignment target in valid PHP, but a property that was
// WRITTEN through the regular operator must still be found by a later READ
// spelled with "?->", so both node types resolve through the one path
// assignedTargetKey uses for both directions.
func propertyFetchParts(n ast.Vertex) (base, prop ast.Vertex, ok bool) {
	switch v := n.(type) {
	case *ast.ExprPropertyFetch:
		return v.Var, v.Prop, true
	case *ast.ExprNullsafePropertyFetch:
		return v.Var, v.Prop, true
	}
	return nil, nil, false
}

// assignedTargetKey returns the taint-state key an assignment target -- or,
// via readVarNodes, a later read of the identical expression shape --
// resolves to. A bare variable resolves to its own name.
//
// The WHOLE access chain is walked, in whatever order property fetches
// ("->"/"?->") and array-dim fetches ("[...]") appear and however deeply
// nested: each property fetch contributes its name to the compound key, and
// each array-dim fetch is transparent, unwrapped without contributing a
// segment of its own. That is what keeps array indices over-approximated
// (containers are over-approximated on purpose: $a->log[] = X and
// $a->log[3] = Y both key to "a->log" as a whole -- array keys are not
// tracked) while still scoping precisely to the property chain around them.
//
// This generality is load-bearing, not incidental: an earlier version
// only unwrapped property fetches, so an array-dim fetch sitting
// OUTERMOST over a property fetch ($this->log[] = <tainted>, one of the
// most common idioms in OO PHP -- logs, queues, error collections, caches)
// broke the walk immediately and fell back to the bare base variable,
// reintroducing the exact wholesale-$this false-positive class this key
// scoping exists to close. Handling only that one shape and stopping would
// leave the same gap for every other ordering ($a[0]->b, $a->b[0]->c[1],
// ...), so the loop below handles both access kinds generically, in any
// order, rather than adding a case for the reported shape and calling it
// done.
//
// A property fetch is different from a bare variable or array element:
// $this->body = <tainted> must NOT taint every later use of bare $this,
// because $this appears in nearly every method of a class and one tainted
// property would otherwise poison every sink in it. This is deliberately
// not special-cased to the name "$this": $obj->prop = <tainted> gets
// exactly the same treatment. The key scopes to
// the full static property path (so $this->a->b is distinct from both
// $this->a and $this->a->c), joining base and property names with "->", a
// sequence no PHP variable name can contain, so a compound key can never
// collide with a bare one.
//
// The walk is iterative, not recursive: an access chain's depth is
// attacker-controlled PHP source ($a->b->c->... or $a[0][0][0]...), and Go
// recursion over unbounded attacker-controlled depth is an unrecoverable
// stack overflow, the same hazard TestTaintHandlesDeeplyNestedAssignments
// guards elsewhere in this package.
//
// A property whose name is not statically known ($obj->$name = X) has no
// specific key to scope to, so the ENTIRE chain falls back to
// assignedVarName's base-variable over-approximation, rather than a
// partially-keyed name nothing else would ever match.
func assignedTargetKey(target ast.Vertex) string {
	base, props := accessPath(target)
	if props == "" {
		return base
	}
	return arrayName(base) + props
}

// accessPath splits that key into the variable and the properties after it.
func accessPath(target ast.Vertex) (base, properties string) {
	var props []string
	node := target
	for {
		root := node
		node = accessBase(node)
		if base, prop, ok := propertyFetchParts(node); ok {
			name := propertyName(prop)
			if name == "" {
				return assignedVarName(target), ""
			}
			props = append(props, name)
			node = base
			continue
		}
		node = root
		break
	}
	base = assignedVarName(node)
	if base == "" || len(props) == 0 {
		return base, ""
	}
	for i, j := 0, len(props)-1; i < j; i, j = i+1, j-1 {
		props[i], props[j] = props[j], props[i]
	}
	return base, "->" + strings.Join(props, "->")
}

// exprTaint reports whether an expression carries remote content, and with
// which proofs. It collects the subtree once and correlates decoder inputs by
// source positions, without recursing over the parsed structure. f is the
// scope e belongs to.
func (f *scopeFacts) exprTaint(e ast.Vertex, st taintState, summaries summaryTables) (gradeSet, bool) {
	return f.exprTaintWithBindings(e, st, summaries, newResolvedCallIndex(f), false)
}

func (f *scopeFacts) exprTaintWithBindings(e ast.Vertex, st taintState, summaries summaryTables, calls resolvedCallIndex, bindingHead bool) (gradeSet, bool) {
	if e == nil {
		return gradeSet{}, false
	}
	// Match the enclosing scope's declaration boundaries and imports.
	sub := calls.apply(collectOwnStmts([]ast.Vertex{e}, f.exclude))
	if bindingHead && len(sub.assigns) > 0 {
		// Directly nested lists supply their properties through the
		// binding graph. Their keys still come from ordinary reads.
		nested := map[*ast.ExprAssign]bool{}
		work := []ast.Vertex{e}
		for len(work) > 0 {
			n := work[len(work)-1]
			work = work[:len(work)-1]
			for _, a := range walkIterable(n, expressionValue, nil) {
				nested[a] = true
				work = append(work, a.Expr)
			}
		}
		sub.assigns = slices.DeleteFunc(sub.assigns, func(a *ast.ExprAssign) bool { return nested[a] })
	}
	return exprTaintFacts(sub, st, summaries, expressionValue)
}

func exprTaintFacts(sub *scopeFacts, st taintState, summaries summaryTables, kind readContext) (gradeSet, bool) {
	// A decoder raises confidence to Certain only for the origins that
	// passed through THAT decoder's own argument, not for anything else in
	// the same expression: f(base64_decode($clean), $tainted) must stay at
	// the source's own grade, because the decode never touched $tainted, and
	// in base64_decode(a()) . b() only a()'s proofs become Certain. The
	// upgrade changes confidence only: each source's basis still explains
	// how its content was acquired.
	reads := sub.readIndex(kind)
	decoderSpans, _ := sub.decoderSpans(reads)
	return activeTaint(sub, st, summaries, reads, sub.decoderIndex(decoderSpans, kind), kind)
}

// decoderInputs returns only arguments that carry data through the decoder,
// and nothing for a call that is not a decoder. pack takes a format first and
// any number of values after it, so every other argument is data.
func decoderInputs(call *ast.ExprFunctionCall) []ast.Vertex {
	name := calleeName(call.Function)
	param, ok := decoders[name]
	if !ok {
		return nil
	}
	if name != "pack" {
		inputs, _ := boundArg(call.Args, 0, param)
		return inputs
	}
	inputs := make([]ast.Vertex, 0, len(call.Args))
	for i, node := range call.Args {
		if arg, isArg := node.(*ast.Argument); isArg && (i > 0 || arg.VariadicTkn != nil) {
			inputs = append(inputs, arg.Expr)
		}
	}
	return inputs
}

// flowResult retains whether its already-bounded display evidence was
// shortened. Keeping this beside the Result until deduplication is complete
// lets Analyze report truncation only for evidence that actually survives to
// the returned result slice.
type flowResult struct {
	Result
	evidenceTruncated bool
}

// capturableNames expands a scope's taint keys into the binding names a
// capture can actually spell. Taint on a property is keyed by its whole access
// path ("o->body"), but a closure captures the base variable ($o) and receives
// the property along with it, so the base name has to be markable too or a
// genuinely dropped capture is never recorded.
func capturableNames(st taintState) map[string]bool {
	names := make(map[string]bool, len(st))
	for key := range st {
		names[key] = true
		if base, _, found := strings.Cut(key, "->"); found {
			names[base] = true
		}
	}
	return names
}

// hasDroppedCapture reports whether any closure or arrow function receives an
// outer binding that was tainted in the scope it captured from.
//
// A closure's body is analysed as its own scope, which is what stops an
// unrelated same-named outer variable from firing on clean code. The cost is
// that a value the closure genuinely does receive through use(), or that an
// arrow function picks up implicitly, stops being tracked at the boundary.
// This package's contract is that a reduction in coverage is recorded rather
// than passed over, so the drop is reported as precision loss.
//
// The check is deliberately gated on the captured value ACTUALLY being
// tainted. Capturing is ordinary PHP and appears in roughly one in seven of
// the files this analyzer examines, so a marker raised on the shape alone
// would be noise an operator cannot act on. Gated this way it means exactly
// one thing: taint was dropped here.
//
// Enclosing states are computed lazily and memoised, so a file with no
// capturing closure pays nothing and a scope with several capturing children
// is solved once. Nothing is seeded INTO a closure: taint deliberately does
// not cross the boundary, it is only reported as lost.
func hasDroppedCapture(
	ctx context.Context, all *scopeFacts, tree declTree,
	factsByScope map[ast.Vertex]*scopeFacts, summaries summaryTables,
) (bool, error) {
	if len(all.closures) == 0 && len(all.arrowFuncs) == 0 {
		return false, nil
	}

	// Record only declarations that actually capture a name. Building this
	// cheap structural index first preserves the important lazy path: a file
	// containing only non-capturing declarations never solves another taint
	// state merely to decide that there was no capture.
	captures := make(map[ast.Vertex]map[string]bool)
	for _, cl := range all.closures {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		names := closureCaptureNames(cl)
		// A non-static closure created in object context binds $this
		// implicitly, so it appears in no use() clause while still carrying
		// whatever the enclosing object holds.
		if body := factsByScope[cl]; cl.StaticTkn == nil && body != nil && body.vars["this"] {
			names["this"] = true
		}
		if len(names) > 0 {
			captures[cl] = names
		}
	}
	for _, af := range all.arrowFuncs {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		body := factsByScope[af]
		if body == nil {
			continue
		}
		if names := arrowCaptureNames(af, body); len(names) > 0 {
			captures[af] = names
		}
	}

	// $this is the exception to an ordinary closure being a hard capture
	// boundary. Every non-static closure created in object context is bound to
	// that object, even when only a declaration nested inside the closure reads
	// $this. The independently collected closure facts exclude that nested
	// declaration, so surface the implicit capture on every non-static
	// closure/arrow along the path. Static declarations and named lexical
	// scopes remain hard boundaries. Stopping at an already surfaced node keeps
	// the total walk linear when many captures share a deeply nested path.
	thisForwarded := make(map[ast.Vertex]bool)
	var thisSeeds []ast.Vertex
	for node, names := range captures {
		if names["this"] {
			thisSeeds = append(thisSeeds, node)
		}
	}
	for _, node := range thisSeeds {
		for scope := tree.parent[node]; scope != nil && !thisForwarded[scope]; scope = tree.parent[scope] {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			forwards := false
			switch declaration := scope.(type) {
			case *ast.ExprClosure:
				forwards = declaration.StaticTkn == nil
			case *ast.ExprArrowFunction:
				forwards = declaration.StaticTkn == nil
			}
			if !forwards {
				break
			}
			thisForwarded[scope] = true
			names := captures[scope]
			if names == nil {
				names = map[string]bool{}
				captures[scope] = names
			}
			names["this"] = true
		}
	}
	if len(captures) == 0 {
		return false, nil
	}

	// A capture nested directly in an arrow function also makes that arrow
	// capture the same binding implicitly. Mark every enclosing arrow on a
	// capture path, plus the first ordinary lexical scope that supplies the
	// value. Stopping when an already-marked scope is reached makes the total
	// walk linear in declaration count even for deeply nested arrow trees.
	needed := make(map[ast.Vertex]bool, len(captures)+1)
	for node := range captures {
		scope := tree.parent[node]
		for !needed[scope] {
			needed[scope] = true
			if _, arrow := scope.(*ast.ExprArrowFunction); !arrow {
				break
			}
			scope = tree.parent[scope]
		}
	}

	// Taint states remain lazy and are memoised by their lexical scope. A
	// class body can enclose a declaration but has no local variable facts of
	// its own, so its state is intentionally empty.
	states := make(map[ast.Vertex]taintState, len(needed))
	stateFor := func(scope ast.Vertex) (taintState, error) {
		if st, solved := states[scope]; solved {
			return st, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var st taintState
		if f := factsByScope[scope]; f != nil {
			st = taintedLocals(f, summaries.forScope(f))
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		states[scope] = st
		return st, nil
	}

	// active is a marker-only view of which tainted bindings are available at
	// the current declaration boundary. It is never passed to taintedLocals or
	// findFlows and therefore never seeds a closure or arrow body. Arrow scopes
	// inherit the view because PHP propagates captures through nested arrows;
	// every other declaration starts a new lexical variable scope. Boundary
	// IDs make those resets O(1), while per-name stacks make enter/leave O(1).
	type binding struct {
		boundary int
		tainted  bool
	}
	type frame struct {
		end              int
		previousBoundary int
		pushed           []string
	}
	active := make(map[string][]binding)
	boundary, nextBoundary := 0, 0
	push := func(name string, tainted bool, pushed *[]string) {
		active[name] = append(active[name], binding{boundary: boundary, tainted: tainted})
		*pushed = append(*pushed, name)
	}
	pop := func(f frame) {
		for i := len(f.pushed) - 1; i >= 0; i-- {
			name := f.pushed[i]
			stack := active[name]
			if len(stack) == 1 {
				delete(active, name)
			} else {
				active[name] = stack[:len(stack)-1]
			}
		}
		boundary = f.previousBoundary
	}
	capturesActive := func(names map[string]bool) bool {
		for name := range names {
			stack := active[name]
			if len(stack) == 0 {
				continue
			}
			value := stack[len(stack)-1]
			if value.boundary == boundary && value.tainted {
				return true
			}
		}
		return false
	}

	if needed[nil] {
		st, err := stateFor(nil)
		if err != nil {
			return false, err
		}
		for name := range capturableNames(st) {
			active[name] = []binding{{boundary: boundary, tainted: true}}
		}
	}

	frames := make([]frame, 0, 8)
	seen := make(map[ast.Vertex]bool, len(captures))
	for _, declaration := range tree.ordered {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		// Exclusive end position, matching declarationTree's sweep: a
		// declaration starting exactly where a frame ends is outside it.
		for len(frames) > 0 && frames[len(frames)-1].end <= declaration.start {
			pop(frames[len(frames)-1])
			frames = frames[:len(frames)-1]
		}

		if names := captures[declaration.node]; len(names) > 0 {
			seen[declaration.node] = true
			if capturesActive(names) {
				if err := ctx.Err(); err != nil {
					return false, err
				}
				return true, nil
			}
		}

		f := frame{end: declaration.end, previousBoundary: boundary}
		if needed[declaration.node] {
			if af, arrow := declaration.node.(*ast.ExprArrowFunction); arrow {
				// A static arrow still captures ordinary outer variables, but
				// it neither receives $this nor forwards it to a declaration
				// nested inside the arrow.
				if af.StaticTkn != nil {
					push("this", false, &f.pushed)
				}
				// Parameters are the arrow's own bindings and shadow an
				// identically named capture from any enclosing scope.
				for name := range paramNames(af.Params) {
					push(name, false, &f.pushed)
				}
			} else {
				nextBoundary++
				boundary = nextBoundary
			}
			st, err := stateFor(declaration.node)
			if err != nil {
				return false, err
			}
			for name := range capturableNames(st) {
				push(name, true, &f.pushed)
			}
		}
		frames = append(frames, f)
	}

	// Parser-produced declaration nodes always carry positions and therefore
	// appear in tree.ordered. Retain the conservative direct-scope behavior if
	// a future parser version emits an unpositioned capture node.
	for node, names := range captures {
		if seen[node] {
			continue
		}
		st, err := stateFor(tree.parent[node])
		if err != nil {
			return false, err
		}
		available := capturableNames(st)
		for name := range names {
			if available[name] {
				return true, nil
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return false, nil
}

// unresolvableAssignRHS returns the right-hand-side expression of every
// assignment (=, =&, .= and the like) in f whose target assignedTargetKey
// cannot resolve to a taint-state key: a method-call result mid-chain (`$a->b()->c = X`),
// a static property (`Foo::$cache = X`), or a variable-variable base. This is
// a purely structural scan (no taint fixpoint), used to cheaply decide whether hasUnresolvableTaintedTarget
// needs to do any further work at all.
func unresolvableAssignRHS(ctx context.Context, f *scopeFacts) ([]ast.Vertex, error) {
	var out []ast.Vertex
	for _, a := range f.assigns {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// What a list drops is known once its targets are solved.
		if !isList(a) && assignedTargetKey(a.Var) == "" {
			out = append(out, a.Expr)
		}
	}
	for _, a := range f.references {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if assignedTargetKey(a.Var) == "" {
			out = append(out, a.Expr)
		}
	}
	for _, a := range append(f.outputs(), f.compounds...) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if assignedTargetKey(a.target) == "" {
			out = append(out, a.expr)
		}
	}
	return out, nil
}

// hasUnresolvableTaintedTarget reports whether f contains an assignment
// whose target cannot be keyed (see unresolvableAssignRHS) AND whose
// right-hand side is actually tainted -- the only case that represents a
// real, silent loss of tracking. `list(Foo::$a) = ['x']` and
// `Foo::$cache = 'literal'` drop nothing at all and must not be flagged;
// `list(Foo::$a) = curl_exec($u)` and `Foo::$cache = curl_exec($u)`
// genuinely drop taint this package cannot track further and must be.
//
// An earlier version of this check fired on the unkeyable SHAPE alone,
// regardless of taint. Measured against the reference corpus that reported
// the marker on 38.75% of analyzed files -- overwhelmingly ordinary,
// completely benign idioms (list() destructuring, static properties used
// as singletons/caches) that were not dropping anything -- noise no
// operator could act on. Gating on the RHS's own taint is what makes the
// marker mean "we dropped taint here" instead of "this file uses PHP".
//
// The assignments of f are scanned for an unresolvable target
// FIRST (see unresolvableAssignRHS), before the per-scope taint fixpoint
// below runs at all, so the (relatively expensive) taintedLocals call is
// skipped entirely for the overwhelming majority of scopes that have no
// unresolvable target -- the same early-return findFlows already uses for
// f.sinks being empty. Active origins are then correlated against the RHS
// spans from f's existing facts. Besides avoiding a traversal per RHS, this
// preserves canonical names already resolved from `use function` aliases;
// recollecting an isolated RHS has no access to the enclosing alias imports.
func hasUnresolvableTaintedTarget(
	ctx context.Context, f *scopeFacts, summaries summaryTables,
) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	summaries = summaries.forScope(f)
	if f.canDropBoundValue() && solveLocals(f, summaries).dropped {
		return true, ctx.Err()
	}
	rhs, err := unresolvableAssignRHS(ctx, f)
	if err != nil {
		return false, err
	}
	if len(rhs) == 0 {
		return false, nil
	}

	rhsSpans := make([]nodeSpan, 0, len(rhs))
	var unpositioned []ast.Vertex
	for _, expr := range rhs {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if span, ok := spanOf(expr); ok {
			rhsSpans = append(rhsSpans, span)
		} else {
			unpositioned = append(unpositioned, expr)
		}
	}

	var rhsReads []namedNodeSpan
	if len(rhsSpans) > 0 {
		index := newSpanIndex(rhsSpans)
		// Only the unresolved assignments can lose a value here.
		regions := f.readRegions(expressionValue, len(rhsSpans))
		for _, span := range rhsSpans {
			regions = append(regions, region{span, false})
		}
		reads := indexRegions(regions)
		for _, call := range f.callNodes {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			span, positioned := spanOf(call)
			if positioned && index.contains(span) && reads.allows(call) {
				if _, source := f.sourceGrades(call); source {
					return true, nil
				}
			}
		}
		for _, call := range f.callSites {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			span, positioned := spanOf(call.node)
			if positioned && index.contains(span) && reads.allows(call.node) {
				if _, summarized := f.callGrades(call, summaries); summarized {
					return true, nil
				}
			}
		}
		for _, variable := range f.variableReads(reads) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			span, positioned := spanOf(variable.node)
			if positioned && index.contains(span) {
				rhsReads = append(rhsReads, variable)
			}
		}
	}

	// Literal RHS values and direct source/summary calls are already decided
	// above. Only variable-carried taint (or a synthetic positionless AST)
	// needs the full per-scope assignment fixpoint.
	if len(rhsReads) == 0 && len(unpositioned) == 0 {
		return false, nil
	}
	st := taintedLocals(f, summaries)
	if err := ctx.Err(); err != nil {
		return false, err
	}
	for _, variable := range rhsReads {
		if _, tainted := summaries.read(variable, st); tainted {
			return true, nil
		}
	}

	// Parser-produced nodes have positions. Keep the helper total for
	// synthetic or future positionless ASTs without turning shape alone into
	// a precision-loss marker.
	for _, expr := range unpositioned {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if _, tainted := f.exprTaint(expr, st, summaries); tainted {
			return true, nil
		}
	}
	return false, nil
}

// findFlows reports each sink in a scope that receives remote content.
// exclude names the declarations nested inside this scope. A sink's argument
// expression is collected WITHOUT it, so a call reached only through a closure
// there is still followed -- `include array_map(function(){ return fetch(); },
// $r)[0]` really does receive what that closure returns. Its variables are then
// filtered THROUGH it, because they are graded against this scope's taint
// state and a nested declaration's own parameter or local was never part of
// it. Same split, and same reason, as the return expressions in summaries.go.
// paths.calls is the resolved-call index built from the unfiltered whole-file
// facts: the enclosing f correctly excludes nested declarations, so an index
// rebuilt from f cannot resolve namespace-level aliases on the calls
// deliberately kept from those declarations.
func (paths *filePaths) findFlows(
	ctx context.Context, f *scopeFacts, summaries summaryTables,
	exclude *spanIndex,
) ([]flowResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(f.sinks) == 0 {
		return nil, nil
	}
	summaries = summaries.forScope(f)
	st := taintedLocals(f, summaries)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A path too deep to compare is reported beside the flows found without it.
	written, deep := paths.taintedWritePaths(f, st, summaries, exclude)
	out := make([]flowResult, 0, len(f.sinks))
	for _, s := range f.sinks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if f.saved.inert[s.expr] || !paths.canRead(s.expr) {
			continue
		}
		sub := paths.calls.apply(collectScope(s.expr)).withoutNestedDeclarationVars(exclude)
		set, tainted := exprTaintFacts(sub, st, summaries, expressionValue)
		if includeSink(s.kind) && set.entries[sharedRow] != [confidenceLevels]gradeEntry{} {
			// Code often reads the names of its own files from a local file
			// in one place and includes them in another.
			set.entries[sharedRow] = [confidenceLevels]gradeEntry{}
			tainted = !set.isEmpty()
			paths.lostPath = paths.lostPath || !tainted
		}
		c := set.strongest()
		// A file this scope wrote from remote content and now includes by the
		// same path expression executes that content just as a tainted variable
		// would: the file is the carrier.
		var file writtenEvidence
		carried := false
		if len(written) > 0 && includeSink(s.kind) {
			key, err := paths.pathExprKey(s.expr)
			if err != nil {
				deep = err
			} else {
				file, carried = written[key]
			}
		}
		if !tainted && !carried {
			continue
		}
		var source string
		var sourceTruncated bool
		if carried && (!tainted || file.value.conf > c.conf) {
			source, sourceTruncated, c = file.source, file.truncated, file.value
		} else {
			source, sourceTruncated = sourceLabel(sub, st, summaries)
		}
		identifiers, identifiersTruncated := identifiersFor(sub)
		out = append(out, flowResult{
			Result: Result{
				Source:           source,
				Identifiers:      identifiers,
				Sink:             s.kind,
				Confidence:       c.conf,
				Basis:            c.basis,
				ResolutionOffset: c.offset,
			},
			evidenceTruncated: sourceTruncated || identifiersTruncated,
		})
	}
	return out, deep
}

// sourceLabel names the acquiring construct for evidence. It prefers a
// directly visible source call, then a taint-returning callee, then the
// tainted variable that carried the value in. Resolution goes through
// callSites (rather than the bare f.calls name set) so a summarized method
// is matched via the same call-syntax-scoped lookup taintedLocals uses,
// instead of guessing across the function/method namespaces.
func sourceLabel(sub *scopeFacts, st taintState, summaries summaryTables) (string, bool) {
	// A path previously classified as local may now have proof. Prefer
	// existing evidence labels so the stronger proof keeps its identity.
	reads := sub.readIndex(expressionValue)
	var raised *ast.ExprFunctionCall
	for _, call := range sub.callNodes {
		if !reads.allows(call) {
			continue
		}
		if _, ok := sourceGrade(call); ok {
			return sanitize(calleeName(call.Function), maxSegmentBytes)
		}
		if span, ok := spanOf(call); ok && raised == nil {
			if _, found := sub.fetches[span]; found {
				raised = call
			}
		}
	}
	names := make([]string, 0, len(sub.callSites))
	for _, call := range sub.callSites {
		if !reads.allows(call.node) {
			continue
		}
		if _, ok := summaries.lookup(call); ok {
			names = append(names, call.name)
		}
	}
	sort.Strings(names)
	if len(names) > 0 {
		return sanitize(names[0], maxSegmentBytes)
	}
	vars := make([]string, 0, len(sub.vars)+len(sub.propNodes))
	included := false
	for _, read := range sub.variableReads(reads) {
		if _, ok := summaries.read(read, st); ok {
			if read.name == sub.saved.reads[read.node] {
				if call, ok := read.node.(*ast.ExprFunctionCall); ok {
					return sanitize(calleeName(call.Function), maxSegmentBytes)
				}
				included = true
				continue
			}
			name := strings.TrimSuffix(read.name, "->")
			if sub.shared[read.node] != nil {
				base, properties := accessPath(read.node)
				name = base + properties
			}
			vars = append(vars, strings.TrimPrefix(name, "$"))
		}
	}
	sort.Strings(vars)
	if len(vars) > 0 {
		return sanitize("$"+vars[0], maxSegmentBytes)
	}
	if included {
		return "include", false
	}
	if raised != nil {
		return sanitize(functionLabel(raised), maxSegmentBytes)
	}
	return "unknown", false
}

// identifiersFor renders the sanitized, bounded Identifiers list for
// evidence: every distinct variable and call name appearing anywhere in the
// sink's own expression, tainted or not. This is not a laundering path --
// there is no ordering or filtering by whether a name actually carried the
// tainted value, only alphabetical sort for deterministic output.
func identifiersFor(sub *scopeFacts) ([]string, bool) {
	segs := make([]string, 0, len(sub.vars)+len(sub.calls))
	for name := range sub.vars {
		if name != "" {
			segs = append(segs, "$"+name)
		}
	}
	for name := range sub.calls {
		segs = append(segs, name)
	}
	sort.Strings(segs)
	return truncateChain(segs)
}

// dedupeAndSort collapses flows that render the same display endpoint pair
// and orders results so repeated runs are byte-identical.
func dedupeAndSort(in []flowResult) []flowResult {
	seen := map[string]int{}
	out := make([]flowResult, 0, len(in))
	for _, r := range in {
		key := r.Source + "\x00" + r.Sink
		if idx, ok := seen[key]; ok {
			// The stronger flow replaces the whole grade, so a raised
			// confidence always carries its own basis and resolution point.
			cur := directGradeOf(out[idx].Result)
			if next := directGradeOf(r.Result); next.stronger(cur) {
				out[idx].Confidence = r.Confidence
				out[idx].Basis = r.Basis
				out[idx].ResolutionOffset = r.ResolutionOffset
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].Sink != out[j].Sink {
			return out[i].Sink < out[j].Sink
		}
		return strings.Join(out[i].Identifiers, ",") < strings.Join(out[j].Identifiers, ",")
	})
	return out
}

// retainStrongestEvidence applies the display cap without hiding the grade
// that downstream alerting must use. The input is endpoint-sorted, so when the
// first strongest flow falls beyond the cap, replacing the last retained flow
// with it keeps the returned evidence deterministic and sorted.
func retainStrongestEvidence(flows []flowResult) []flowResult {
	if len(flows) <= MaxEvidenceResults {
		return flows
	}
	strongest := 0
	for i := 1; i < len(flows); i++ {
		// Basis only explains a flow; it must not change the retained
		// endpoints (and therefore the finding's identity) on a confidence tie.
		if flows[i].Confidence > flows[strongest].Confidence {
			strongest = i
		}
	}
	retained := append([]flowResult(nil), flows[:MaxEvidenceResults]...)
	if strongest >= MaxEvidenceResults {
		retained[len(retained)-1] = flows[strongest]
	}
	return retained
}

// activeTaint joins the proofs of an already-collected subtree's source
// calls, summarized calls, and tainted variable reads. Each origin inside a
// decoder input span is upgraded on its own before the join, so correlation
// stays linearithmic rather than recursively recollecting every nested
// decoder argument, and a proof outside every decoder keeps its confidence.
// A variable name is looked up in a taintState in exactly five places in this
// package, and every one of them must be fed by facts collected WITH
// declaration exclusion, or a nested declaration's own parameter or local
// borrows an identically named outer variable's taint and reports a flow on
// clean code. Names like $data, $content and $url recur constantly in real
// PHP, so a bare collision is enough. The five, and what keeps each scoped:
//
//	solveAssignments             origins built from the scope's own facts
//	hasUnresolvableTaintedTarget the scope's own facts
//	sourceLabel                  a filtered sub (vars rebuilt to match)
//	stateFor                     taintedLocals over a per-scope facts value
//	activeTaint (below)          see the three feeders named next
//
// activeTaint is reached only through exprTaintFacts, which has three
// feeders: evalBodySummary and findFlows, both of which collect their
// expression WITHOUT exclusion so that a call reached only through a nested
// closure is still followed, and then filter its variable side back through
// the scope's exclusion index; and exprTaint, whose two callers are both
// reachable only for an AST node carrying no position, which this parser does
// not produce.
//
// Anything new that grades an expression against a scope's taint state joins
// this list and needs the same treatment. Fixing one instance at a time does
// not work here: this defect was found and fixed three separate times -- in
// the summaries path, in the sink path, and in the capture walk -- before the
// enumeration above made it possible to say the class was closed rather than
// merely that no more instances had turned up.
func activeTaint(sub *scopeFacts, st taintState, summaries summaryTables, reads, decoderArgs regionIndex, kind readContext) (gradeSet, bool) {
	var best gradeSet
	found := false
	join := func(set gradeSet, node ast.Vertex) {
		// An origin without a position cannot be placed inside a decoder
		// input, so it keeps its own grade.
		if span, ok := spanOf(node); ok && decoderArgs.at(span.start) {
			set = set.decoded()
		}
		best.add(set)
		found = true
	}
	if kind == generatorOutput {
		// Delegation always emits the inner stream. A surrounding yield
		// can also emit its final result, unless only a target consumes it.
		for _, d := range sub.delegates {
			if len(sub.yields) > 0 && d != sub.yields[0].Expr && reads.allows(d) {
				if c := summaries.delegatedReads[accessBase(d.Expr)]; !c.isEmpty() {
					join(c, d)
				}
			}
		}
		summaries.delegatedReads = nil
	}
	for _, call := range sub.callNodes {
		if !reads.allows(call) {
			continue
		}
		if c, ok := sub.sourceGrades(call); ok {
			join(c, call)
		}
	}
	for _, call := range sub.callSites {
		if !reads.allows(call.node) {
			continue
		}
		// The outermost yield emits its operand. What a caller sends
		// back to it goes to the surrounding expression.
		if kind == generatorOutput && call.node == sub.yields[0].Expr {
			continue
		}
		if c, ok := sub.callGrades(call, summaries); ok {
			join(c, call.node)
		}
	}
	for _, variable := range sub.variableReads(reads) {
		if c, ok := summaries.read(variable, st); ok {
			join(c, variable.node)
		}
	}
	return best, found
}

// writtenEvidence is what a tainted file write contributes to an include of
// the same path.
type writtenEvidence struct {
	source    string
	value     grade
	truncated bool
}

// taintedWritePaths maps the path key of every file this scope writes tainted
// data to, to the evidence of that taint. deep is set when some path was too
// deep to render.
func (paths *filePaths) taintedWritePaths(
	f *scopeFacts, st taintState, summaries summaryTables,
	exclude *spanIndex,
) (out map[string]writtenEvidence, deep error) {
	if len(f.fileWrites) == 0 {
		return nil, nil
	}
	includes := slices.ContainsFunc(f.sinks, func(s sinkSite) bool { return includeSink(s.kind) })
	out = make(map[string]writtenEvidence, len(f.fileWrites))
	record := func(to map[string]writtenEvidence, key string, value grade, label func() (string, bool)) {
		if prev, ok := to[key]; ok {
			if !value.stronger(prev.value) {
				return
			}
			if value.conf == prev.value.conf {
				// Keep the first strongest-confidence endpoint as before;
				// only its explanation changes when another basis wins.
				prev.value = value
				to[key] = prev
				return
			}
		}
		source, truncated := label()
		to[key] = writtenEvidence{source: source, value: value, truncated: truncated}
	}
	recordPath := func(path ast.Vertex, value grade, label func() (string, bool)) {
		key, err := "", error(nil)
		if path != nil {
			key, err = paths.pathExprKey(path)
		}
		switch {
		case err != nil:
			deep = err
		case key == "":
			paths.lostWrite = paths.lostWrite || includes
		default:
			record(out, key, value, label)
		}
	}
	handles := map[string]writtenEvidence{}
	for _, w := range f.fileWrites {
		if f.saved.writes[w.data[0]] != "" {
			continue // the include reads the value instead; see indexExports
		}
		// Every spread is a candidate for data. Select the evidence before
		// rendering and hashing the shared path, which can itself be large.
		var sub *scopeFacts
		var c grade
		for _, data := range w.data {
			if !paths.canRead(data) {
				continue
			}
			candidate := paths.calls.apply(collectScope(data)).withoutNestedDeclarationVars(exclude)
			set, tainted := exprTaintFacts(candidate, st, summaries, expressionValue)
			if !tainted {
				continue
			}
			next := set.strongest()
			if sub == nil || next.conf > c.conf {
				sub, c = candidate, next
			} else if next.stronger(c) {
				c = next
			}
		}
		if sub == nil {
			continue
		}
		label := func() (string, bool) { return sourceLabel(sub, st, summaries) }
		path := w.to
		if w.handle {
			if v, ok := unparenthesized(w.to).(*ast.ExprVariable); ok && varName(v.Name) != "" {
				record(handles, varName(v.Name), c, label)
				continue
			}
			path = paths.openedPath(w.to)
		}
		recordPath(path, c, label)
	}
	if len(handles) == 0 {
		return out, deep
	}
	// One handle can serve many writes and many files. Join its writes first
	// so the two are never multiplied.
	opened := map[string]bool{}
	for _, a := range f.assigns {
		v, ok := a.Var.(*ast.ExprVariable)
		if !ok {
			continue
		}
		name := varName(v.Name)
		content, written := handles[name]
		if !written {
			continue
		}
		if path := paths.openedPath(a.Expr); path != nil {
			opened[name] = true
			recordPath(path, content.value, func() (string, bool) { return content.source, content.truncated })
		}
	}
	paths.lostWrite = paths.lostWrite || includes && len(opened) < len(handles)
	return out, deep
}

// openedPath is the path of an fopen call that can write, or nil.
func (paths *filePaths) openedPath(expr ast.Vertex) ast.Vertex {
	for {
		quiet, ok := unparenthesized(expr).(*ast.ExprErrorSuppress)
		if !ok {
			break
		}
		expr = quiet.Expr
	}
	call, ok := unparenthesized(expr).(*ast.ExprFunctionCall)
	if !ok || calleeName(paths.calls.resolve(call).Function) != "fopen" {
		return nil
	}
	path, certain := boundArg(call.Args, 0, "filename")
	if !certain {
		return nil
	}
	if mode, known := boundArg(call.Args, 1, "mode"); known {
		if text, exact := literalText(mode[0]); exact && !strings.ContainsAny(text, "waxc+") {
			return nil
		}
	}
	return path[0]
}

func includeSink(kind string) bool {
	switch kind {
	case "include", "include_once", "require", "require_once":
		return true
	}
	return false
}

// pathExprKey renders a path expression into a canonical string so a write
// and an include of the same path match syntactically: literals, magic
// constants, constants, variables, joined or interpolated text and
// argument-less or keyable calls. Quoting and grouping do not change the
// key. Anything else (a property, an array element, an unresolved
// call) yields "" and never matches, so no guess can produce a flow. A path
// nested too deeply to render is an error: whoever wrote the file chose the
// depth, so it must not read as two different paths.
func (paths *filePaths) pathExprKey(n ast.Vertex) (string, error) {
	type part struct {
		node  ast.Vertex // nil at the end of an argument
		depth int
		quote byte // the string an interpolated text part belongs to
		raw   bool
	}
	var key strings.Builder
	var text []byte // literal text not written yet, joined over its parts
	// Lengths keep punctuation inside strings distinct from syntax. Call
	// arity and argument ends make the encoding unambiguous in one pass.
	put := func(kind byte, text string) {
		key.WriteByte(kind)
		key.WriteString(strconv.Itoa(len(text)))
		key.WriteByte(':')
		key.WriteString(text)
	}
	flush := func() {
		if len(text) > 0 {
			put('s', string(text))
			text = text[:0]
		}
	}
	field := func(kind byte, text string) {
		flush()
		put(kind, text)
	}
	work := []part{{node: n}}
	parts := func(nodes []ast.Vertex, depth int, quote byte, raw bool) {
		for i := len(nodes) - 1; i >= 0; i-- {
			work = append(work, part{nodes[i], depth, quote, raw})
		}
	}
	for len(work) > 0 {
		p := work[len(work)-1]
		work = work[:len(work)-1]
		if p.depth >= maxAnalysisDepth {
			return "", errLocalityDepth
		}
		switch v := p.node.(type) {
		case nil:
			flush()
			key.WriteByte(')')
		case *ast.ScalarString:
			literal, quote := quoted(v.Value)
			literal, ok := unescape(literal, quote)
			if !ok {
				return "", nil
			}
			text = append(text, literal...)
		case *ast.ScalarEncapsedStringPart:
			literal, ok := v.Value, true
			if !p.raw {
				literal, ok = unescape(literal, p.quote)
			}
			if !ok {
				return "", nil
			}
			text = append(text, literal...)
		case *ast.ScalarEncapsed:
			parts(v.Parts, p.depth+1, '"', false)
		case *ast.ScalarHeredoc:
			nowdoc := v.OpenHeredocTkn != nil && bytes.IndexByte(v.OpenHeredocTkn.Value, '\'') >= 0
			parts(heredocParts(v.Parts), p.depth+1, 0, nowdoc)
		case *ast.ScalarEncapsedStringBrackets:
			work = append(work, part{node: v.Var, depth: p.depth + 1})
		case *ast.ScalarEncapsedStringVar:
			name := varName(v.Name)
			if name == "" || v.Dim != nil {
				return "", nil
			}
			field('v', name)
		case *ast.ScalarMagicConstant:
			field('m', foldName(string(v.Value)))
		case *ast.ExprConstFetch:
			keys := paths.definitions().constantKeys(v)
			if len(keys) == 0 {
				return "", nil
			}
			// A bare name this file does not define in its namespace is
			// nearly always the global one, such as ABSPATH in a plugin.
			field('c', keys[len(keys)-1])
		case *ast.ExprVariable:
			name := varName(v.Name)
			if name == "" {
				return "", nil
			}
			field('v', name)
		case *ast.ExprBrackets:
			work = append(work, part{node: v.Expr, depth: p.depth + 1})
		case *ast.ExprBinaryConcat:
			work = append(work, part{node: v.Right, depth: p.depth + 1}, part{node: v.Left, depth: p.depth + 1})
		case *ast.ExprFunctionCall:
			name := calleeName(v.Function)
			if name == "" {
				return "", nil
			}
			field('f', name)
			field('n', strconv.Itoa(len(v.Args)))
			parts(v.Args, p.depth, 0, false)
		case *ast.Argument:
			if v.VariadicTkn != nil {
				key.WriteByte('*')
			}
			field('a', identifierText(v.Name))
			work = append(work, part{depth: p.depth}, part{node: v.Expr, depth: p.depth + 1})
		default:
			return "", nil
		}
	}
	flush()
	return key.String(), nil
}
