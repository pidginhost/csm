package phptaint

import (
	"context"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// resolvedPaths is what following fetch paths proved. returned holds for
// every scope. executed holds only for the sinks of the body a call is in:
// some caller passes it a remote address, and that says nothing about what
// the body returns to another caller.
type resolvedPaths struct {
	returned, executed fetchGrades
	loose, undecoded   bool
	targets            map[ast.Vertex]ast.Vertex
}

func (m fetchGrades) raise(span nodeSpan, g gradeSet) {
	cur := m[span]
	if cur.add(g) {
		m[span] = cur
	}
}

// route is one way a caller's arguments reach a fetch: the calls that lead to
// it, outermost first. target is the fetch or call whose content the body
// sees. Once that body executes the content, more callers only add arguments.
type route struct {
	calls        []int32
	fetch        int32
	target       nodeSpan
	executed     bool
	inner        int  // how many of calls return the content to the body that executes it
	decoded      bool // before the result reaches target
	decodeReturn bool // on the way from target to its caller
	path         int32
}

// resolveFetches follows the path argument of every undecided fetch through
// the file and grades the ones that can hold a remote or request-supplied
// address. It only ever raises a grade. A path that is provably local still
// names a file this very script may have downloaded, so a fetch is never
// dropped here.
func (p *filePaths) resolveFetches(ctx context.Context, all *scopeFacts) (resolvedPaths, error) {
	fetches := undecidedFetches(all)
	fetches = p.appendBufferedFetches(fetches, all)
	if len(fetches) == 0 {
		return resolvedPaths{}, nil
	}
	r := &routeFinder{
		pathGraph: newPathGraph(ctx, p.definitions(), p.tree, p.calls), paths: p,
		items: map[nodeSpan]bool{}, slices: map[ast.Vertex]*contentSlice{},
	}
	nodes := make([]ast.Vertex, len(fetches))
	for i, call := range fetches {
		nodes[i] = call
	}
	r.fetchScopes = p.tree.scopesOf(nodes)
	r.fetches = fetches
	r.arguments = make([]ast.Vertex, len(fetches))
	paths := make([]int32, len(fetches))
	for i, call := range fetches {
		path, _ := boundArg(call.Args, 0, "filename")
		r.arguments[i] = path[0]
		paths[i] = r.expr(path[0], r.unbound(r.fetchScopes[i]))
	}
	// Facts only grow. Keep proofs already established if unrelated work
	// exhausts the graph, but never use a partially qualified name.
	err := r.solve()
	if err != nil && err != errLocalityState {
		return resolvedPaths{}, err
	}
	out := resolvedPaths{returned: fetchGrades{}, executed: fetchGrades{}}
	var open []int32
	var decodedBody bool
	// A decoded fetch sent from the top level can leave the file scope
	// through a generator summary, which needs exact call targets too.
	hasSends := len(all.sends) > 0 && len(all.yields) > 0
	for i, call := range fetches {
		span, ok := spanOf(call)
		if !ok {
			continue
		}
		switch value := r.nodes[paths[i]]; {
		case r.relations.remote(value.relation) || r.relations.remote(r.plainOf(paths[i])):
			basis := BasisLiteral
			if !r.relations.remote(r.plainOf(paths[i])) {
				basis = BasisDecoded
				decodedBody = decodedBody || r.fetchScopes[i] != nil || hasSends
			}
			out.returned[span] = setOf(directGrade(ConfidenceHigh, basis))
			// A decoded proof is scoped to a declaration. Keep the independent
			// request proof for callers that only have a bare-name summary.
			if basis == BasisDecoded && (value.starts|value.plainStarts)&startsRequest != 0 {
				out.returned.raise(span, setOf(directGrade(ConfidenceHigh, BasisRequest)))
			}
		case (value.starts|value.plainStarts)&startsRequest != 0:
			out.returned[span] = setOf(directGrade(ConfidenceHigh, BasisRequest))
		case value.starts&startsParam != 0:
			open = append(open, int32(i)) // #nosec G115 -- bounded by maxCollectedNodes
			if calleeName(call.Function) != "readfile" {
				r.items[span] = true
			}
		}
	}
	if err == nil && (len(open) > 0 || decodedBody) {
		// Even a constant decoded address must only reach calls of its
		// own declaration, including qualified and imported calls.
		r.helpers = r.indexHelpers(all)
		err = r.err
		if err == nil && len(open) > 0 {
			err = r.followCallers(open, out)
		}
		out.targets = r.helpers.targets
		if err != nil && err != errLocalityState {
			return resolvedPaths{}, err
		}
	}
	out.loose, out.undecoded = r.loose, r.texts.undecoded
	if err == nil {
		err = r.texts.limit()
	}
	return out, err
}

type routeFinder struct {
	*pathGraph
	paths       *filePaths
	fetches     []*ast.ExprFunctionCall
	arguments   []ast.Vertex
	fetchScopes []ast.Vertex
	items       map[nodeSpan]bool // the fetches whose path depends on a parameter
	slices      map[ast.Vertex]*contentSlice
	repeatGap   bool
}

// followCallers resolves the fetches whose path depends on a parameter. It
// adds one caller at a time and stops as soon as the path is remote or no
// longer depends on a parameter, so each call is judged by its own arguments.
func (r *routeFinder) followCallers(open []int32, out resolvedPaths) error {
	var routes []route
	for _, i := range open {
		if !r.step() {
			return r.err
		}
		scope := r.fetchScopes[i]
		if len(r.helpers.callers[scope]) == 0 {
			continue
		}
		span, _ := spanOf(r.fetches[i])
		content := r.slice(scope)
		if r.err != nil {
			return r.err
		}
		start := route{fetch: i, target: span}
		if content.executed[span] != 0 && r.reserve(4) {
			start.executed = true
			routes = append(routes, start)
		}
		if reach := content.returned[span]; reach != 0 && r.reserve(4) {
			start.executed, start.decoded = false, reach&reachDecoded != 0
			routes = append(routes, start)
		}
	}
	for len(routes) > 0 && r.err == nil {
		routes = r.extend(routes)
		err := r.solve()
		if err != nil && err != errLocalityState {
			return err
		}
		next := routes[:0]
		for _, at := range routes {
			value := r.nodes[at.path]
			if !r.relations.remote(value.relation) && !r.relations.remote(r.plainOf(at.path)) && (value.starts|value.plainStarts)&startsRequest == 0 {
				if value.starts&startsParam != 0 {
					next = append(next, at)
				}
				continue
			}
			first := r.helpers.calls[at.calls[0]].span
			g := grade{conf: ConfidenceHigh, basis: BasisCallArgument, offset: first.start}
			if at.decoded {
				g.conf = ConfidenceCertain
			}
			if at.target == first {
				out.returned.raise(first, setOf(g))
			} else {
				out.executed.raise(at.target, setOf(g))
			}
		}
		routes = next
	}
	if r.err == nil && r.repeatGap {
		return errLocalityState
	}
	return r.err
}

// extend puts every caller that matters in front of each route.
func (r *routeFinder) extend(routes []route) []route {
	var out []route
	for _, at := range routes {
		scope := r.fetchScopes[at.fetch]
		if len(at.calls) > 0 {
			scope = r.helpers.calls[at.calls[0]].scope
		}
		for _, i := range r.helpers.callers[scope] {
			if !r.reserve(4 + len(at.calls)/4) {
				return out
			}
			call := &r.helpers.calls[i]
			// A helper's calls to itself are bound in its frame. A longer
			// cycle is followed once, which is recorded.
			if r.calledFrom(at.calls, call.scope) {
				r.loose = r.loose || call.scope != scope
				continue
			}
			next := at
			next.calls = append([]int32{i}, at.calls...)
			if at.executed {
				out = r.add(out, next)
				continue
			}
			next.target, next.inner = call.span, len(next.calls)
			next.decoded = at.decoded || at.decodeReturn
			next.decodeReturn = false
			content := r.slice(call.scope)
			if content == nil {
				// Inside a closure. It has no caller to follow, so all that
				// counts is what this call returns.
				next.executed = true
				out = r.add(out, next)
				continue
			}
			if content.executed[call.span] != 0 {
				next.executed = true
				out = r.add(out, next)
			}
			if reach := content.returned[call.span]; reach != 0 {
				next.executed = false
				next.decodeReturn = reach&reachDecoded != 0
				out = r.add(out, next)
			}
		}
	}
	return out
}

func (r *routeFinder) calledFrom(calls []int32, scope ast.Vertex) bool {
	for _, i := range calls {
		if r.helpers.calls[i].scope == scope {
			return true
		}
	}
	return false
}

func (r *routeFinder) add(routes []route, at route) []route {
	frames := []*frame{r.unbound(r.helpers.calls[at.calls[0]].scope)}
	for n, i := range at.calls {
		for j, outer := range frames {
			if !r.step() {
				return routes
			}
			frames[j] = r.enter(i, outer)
		}
		decl := r.helpers.calls[i].callee
		repeats := r.helpers.repeats[decl]
		if at.executed && n < len(at.calls)-at.inner {
			repeats = r.helpers.own[decl]
		}
		if len(repeats) > 0 {
			frames = r.recur(frames, repeats)
		}
		if r.err != nil {
			return routes
		}
	}
	path := r.arguments[at.fetch]
	at.path = r.expr(path, frames[0])
	// Only complete paths can be joined across invocations.
	if len(frames) > 1 {
		joined := r.unknownNode()
		r.link(at.path, pathLink{kind: linkCopy, to: joined})
		for _, f := range frames[1:] {
			if !r.step() {
				return routes
			}
			r.link(r.expr(path, f), pathLink{kind: linkCopy, to: joined})
		}
		at.path = joined
	}
	return append(routes, at)
}

// Visit calls to self until no call receives a new tuple of arguments.
func (r *routeFinder) recur(frames []*frame, repeats []int32) []*frame {
	seen, texts := map[uint64]bool{}, map[uint64]int{}
	for j := 0; j < len(frames); j++ {
		for _, repeat := range repeats {
			if !r.step() {
				return frames
			}
			f := r.enter(repeat, frames[j])
			if r.err != nil {
				return frames
			}
			key := r.repeatKey(f)
			if r.err == errLocalityDepth {
				// Only comparison ran out of depth. Finish solving the
				// frames already reached and any independent routes.
				r.repeatGap = true
				r.err = nil
				continue
			}
			if r.err != nil {
				return frames
			}
			if r.texts.on && !seen[key] {
				// A path that grows on every call is a new text each time.
				same := r.shapeKey(f)
				if texts[same]++; texts[same] > maxTextRepeats {
					r.texts.undecoded = true
					continue
				}
			}
			if !seen[key] {
				seen[key] = true
				frames = append(frames, f)
			}
		}
	}
	return frames
}

// contentSlice names the fetches and helper calls of one body whose content
// is returned or executed there.
type contentSlice struct {
	returned, executed map[nodeSpan]reach
}

type reach uint8

const (
	reachPlain reach = 1 << iota
	reachDecoded
)

// slice walks the taint pass's own assignments backwards, so it agrees with
// what that pass finds. It returns nil for a closure.
func (r *routeFinder) slice(scope ast.Vertex) *contentSlice {
	if known, ok := r.slices[scope]; ok {
		return known
	}
	r.slices[scope] = nil
	// Nested declarations and overlapping sinks can revisit the same
	// subtree. Charge the walk even for nodes excluded from the facts.
	root := scope
	if root == nil {
		root = r.paths.root
	}
	if span, ok := spanOf(root); ok && !r.work(1+(span.end-span.start)/4) {
		return nil
	}
	exclude := r.tree.exclusionFor(scope)
	switch scope.(type) {
	case nil, *ast.StmtFunction, *ast.StmtClassMethod:
	default:
		return nil
	}
	facts := r.paths.executionFacts(scope)
	if !r.reserve(3 * facts.visited) {
		return nil
	}
	var exports []sharedVar
	if flow := r.paths.shared; flow != nil {
		exports = flow.exports[scope]
	}
	out := &contentSlice{}
	r.slices[scope] = out
	items := &routeItems{finder: r}
	assignments, ok := compileOrigins(facts, items)
	if !ok {
		return out
	}
	writers := map[string][]int32{}
	for i, a := range assignments {
		if a.target == "" {
			continue
		}
		writers[a.target] = append(writers[a.target], int32(i)) // #nosec G115 -- bounded by maxCollectedNodes
	}
	var returned, executed []ast.Vertex
	for _, ret := range facts.results() {
		returned = append(returned, ret.Expr)
	}
	for _, s := range facts.sinks {
		executed = append(executed, s.expr)
	}
	for _, w := range facts.fileWrites {
		executed = append(executed, w.data...)
	}
	// Without a generator in the file, send() is an ordinary method.
	sends := len(r.paths.yields) > 0
	walk := func(roots []ast.Vertex, returns bool) map[nodeSpan]reach {
		w := sliceWalk{assignments: assignments, writers: writers, items: items, found: map[nodeSpan]reach{}, seen: map[sliceStep]bool{}}
		if !returns {
			for _, v := range exports {
				w.visit(taintOrigin{variable: v.name, assignment: -1}, false)
			}
		}
		for i, a := range assignments {
			if returns && a.yielded || !returns && (a.sent && sends || a.passed > 0 || a.computed) {
				w.visit(taintOrigin{assignment: i}, false)
			}
		}
		for _, root := range roots {
			if root == nil {
				continue
			}
			if span, ok := spanOf(root); ok && !r.work(1+(span.end-span.start)/4) {
				break
			}
			sub := collectScope(root)
			if !r.reserve(sub.visited) {
				break
			}
			sub = r.calls.apply(sub).withoutNestedDeclarationVars(&exclude)
			base := len(items.spans)
			kind := expressionValue
			if returns && len(facts.yields) > 0 {
				kind = generatorOutput
			}
			reads := sub.readIndex(kind)
			origins, positioned := sub.inputs(items, reads, sub.variableReads(reads))
			if positioned && sub.markDecoded(origins, kind, reads) {
				for _, o := range origins {
					w.visit(o.origin, false)
				}
			}
			items.spans = items.spans[:base]
		}
		w.run(r.pathGraph)
		r.paths.buffers.trace(scope, w.found)
		return w.found
	}
	out.returned, out.executed = walk(returned, true), walk(executed, false)
	if scope != nil {
		for _, i := range r.helpers.own[scope] {
			if out.returned[r.helpers.calls[i].span] != 0 {
				r.helpers.repeats[scope] = append(r.helpers.repeats[scope], i)
			}
		}
	}
	return out
}

// routeItems makes origins of the fetches and calls a route can go through.
type routeItems struct {
	finder *routeFinder
	spans  []nodeSpan
}

func (o *routeItems) ref(span nodeSpan) int32 {
	o.spans = append(o.spans, span)
	return int32(len(o.spans)) // #nosec G115 -- bounded by maxCollectedNodes
}

func (o *routeItems) read(v namedNodeSpan) (taintOrigin, bool) {
	return taintOrigin{variable: v.name}, true
}

func (o *routeItems) source(call *ast.ExprFunctionCall) int32 {
	if span, ok := spanOf(call); ok && (o.finder.items[span] || bufferReads[calleeName(call.Function)]) {
		return o.ref(span)
	}
	return 0
}

func (o *routeItems) summary(call callSite) int32 {
	if span, ok := spanOf(call.node); ok && o.finder.helpers.targets[call.node] != nil {
		return o.ref(span)
	}
	return 0
}

type sliceStep struct {
	variable   string
	assignment int32
	decoded    bool
}

type sliceWalk struct {
	assignments []taintAssignment
	writers     map[string][]int32
	items       *routeItems
	found       map[nodeSpan]reach
	seen        map[sliceStep]bool
	work        []sliceStep
}

func (w *sliceWalk) visit(o taintOrigin, decoded bool) {
	if !w.items.finder.step() {
		return
	}
	decoded = decoded || o.decoded
	if o.fixed > 0 {
		bit := reachPlain
		if decoded {
			bit = reachDecoded
		}
		w.found[w.items.spans[o.fixed-1]] |= bit
		return
	}
	step := sliceStep{variable: o.variable, assignment: int32(o.assignment), decoded: decoded} // #nosec G115 -- bounded by maxCollectedNodes
	if !w.seen[step] && w.items.finder.reserve(4) {
		w.seen[step] = true
		w.work = append(w.work, step)
	}
}

func (w *sliceWalk) run(g *pathGraph) {
	for len(w.work) > 0 && g.step() {
		step := w.work[len(w.work)-1]
		w.work = w.work[:len(w.work)-1]
		if step.assignment >= 0 {
			for _, o := range w.assignments[step.assignment].origins {
				w.visit(o, step.decoded)
			}
			continue
		}
		for _, i := range w.writers[step.variable] {
			w.visit(taintOrigin{assignment: int(i)}, step.decoded)
		}
	}
}
