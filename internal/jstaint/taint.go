package jstaint

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/tdewolff/parse/v2/js"
)

// maxASTNodes bounds the parser nodes the structural pass visits. It is a safety
// ceiling: exceeding it fails the whole analysis rather than returning a partial
// decision. Real minified bundles average 4-6 bytes per node, so the cap must
// admit about 2.6 bytes per node at the 2 MiB input limit or real files become
// permanent coverage gaps; it still rejects pathological synthetic nesting.
const maxASTNodes = 800_000

// taintChain is the last link of the shortest known list of via display names a
// captured value passed through to reach a program point. Chains share their
// beginning, so another name costs one link. It is nil without names.
type taintChain = *viaLink

type viaLink struct {
	prev taintChain
	name string
	len  int
}

// size is the length of the chain.
func (c *viaLink) size() int {
	if c == nil {
		return 0
	}
	return c.len
}

func (c *viaLink) names() []string {
	out := make([]string, c.size())
	for ; c != nil; c = c.prev {
		out[c.len-1] = c.name
	}
	return out
}

// taintSet maps a source to its shortest via chain. It keeps no more than
// maxValueSources, those with the lowest numbers.
type taintSet map[int]taintChain

// maxValueSources bounds the sources of one value. A script can add thousands of
// keys to a variable, and every version of it would list them all. One is enough
// to report a leak.
const maxValueSources = 64

// flowKey is the identity of one source-to-sink flow: which source occurrence,
// sink occurrence, sink kind, and argument. Multiple propagation routes to the
// same endpoints collapse to one result with the shortest chain.
type flowKey struct {
	source int
	sink   js.INode
	arg    int
	kind   string
}

type sourceOccurrence struct {
	id      int
	display string
}

// analysis holds the mutable state for one Analyze call.
type analysis struct {
	ctx         context.Context
	budget      *resourceBudget
	vars        *varNumbers
	sources     map[js.IExpr]sourceOccurrence
	sites       map[js.INode]int
	funcs       *funcTable
	reach       *reachability
	sharedVars  map[*js.Var]bool
	globals     map[string]*js.Var
	inProgress  map[*funcInfo]bool
	localCache  map[*js.BlockStmt]map[*js.Var]bool
	siteCache   map[*js.BlockStmt][]int
	restSites   map[restBinding]int
	flowExits   [][]flowExit
	stmtLabels  []string
	suspensions []*state
	display     map[int]string
	results     map[flowKey]Result
	loopDepth   int
	// within numbers the call being analyzed. See number.
	within  int
	numbers map[origin]int
	// parked counts the unfinished object literals in the state.
	parked     int
	nesting    int
	classDepth int
	// root is the callback being analyzed, or -1 at the top level, and run counts
	// all runs.
	root, run   int
	followed    map[callStep]stepRun
	stopAtAwait bool
	timers      *codeTimers
	// ranUnreadable is set once a timer started code that was not read.
	ranUnreadable bool
	// A conversion can read the first key through a captured event.
	// Until the first handler starts, there is no such event to find.
	eventBound bool
	// keyRead is set once any key was read. Until then nothing can carry one.
	keyRead bool
	// sockets is set once the file opens a WebSocket.
	sockets bool
	awaits  []flowExit
	// passed holds what calls inside called functions handed over.
	passed map[passing]bool
	// coldWork counts the work of running callbacks again that handled no key.
	coldWork int
	// keyLost is set once a key went to an unknown function or object.
	keyLost bool
	// names is set when names select functions and objects. See taintPass.
	names bool
	// byKey counts the calls being analyzed whose function was picked by the key.
	byKey int
	// unfollowed marks calls that matter for keys and could not be followed.
	unfollowed bool
	// lostSetup is set once something that a lost key could depend on was given to
	// too many functions to follow.
	lostSetup bool
	// lostGetter covers skipped getters, including during serialization.
	lostGetter bool
	// broken holds, for each block being analyzed whose exceptions are handled,
	// the states in which an exception may leave it. See beforeWrite.
	broken []*state
	// risks counts the operations that may have thrown, written holds the count
	// at the last write to a place, and handling the count when the innermost
	// catch or finally block began.
	risks       int
	written     map[place]int
	handling    int
	lateSources map[js.INode]int
	// eventVar is the global variable event, set only while a key is handled.
	eventVar *js.Var
	// funcHome is a variable that keeps the properties of functions in the state.
	funcHome *js.Var
	err      error
}

// taintPass is the production analysis pass wired into Analyze. It first enforces
// the structural depth, node, and cancellation limits with a bounded walk, then
// runs the taint analysis on the within-limit tree.
//
// The first pass follows event names to find handlers but leaves computed
// field names open. The second uses known names to narrow field accesses.
// Code can change a name in ways that are not seen, so a leak found only
// on the first pass does not make the file clean.
func taintPass(ctx context.Context, ast *js.AST, budget *resourceBudget) ([]Result, int, bool, error) {
	timers := expandCodeText(ast)
	lv := &limitVisitor{ctx: ctx, budget: budget}
	js.Walk(lv, ast)
	if lv.err != nil {
		return nil, 0, false, lv.err
	}

	_, total, _, err := analyzeFlows(ctx, ast, budget, timers, false)
	if total == 0 {
		return nil, 0, false, err
	}
	results, total, truncated, err := analyzeFlows(ctx, ast, &resourceBudget{}, timers, true)
	if total == 0 && err == nil {
		err = errUnclear
	}
	return results, total, truncated, err
}

func analyzeFlows(ctx context.Context, ast *js.AST, budget *resourceBudget, timers *codeTimers, names bool) ([]Result, int, bool, error) {
	a := newAnalysis(ctx, ast, budget)
	a.timers, a.names = timers, names
	roots := a.discoverReachableRoots(ast)
	eventVars := map[*js.Var]bool{}
	for _, r := range roots {
		if r.eventVar != nil {
			eventVars[r.eventVar] = true
		}
	}
	a.sources, a.display = numberSources(ast, eventVars)

	a.analyzeReachable(ast)
	// A leak stands, whatever is found in the rest.
	cut := !a.alive()
	if cut && (len(a.results) == 0 || ctx.Err() != nil) {
		return nil, 0, false, a.err
	}
	results, total, truncated := a.finalizeResults()
	truncated = truncated || cut
	if total == 0 && (a.unfollowed || a.lostSetup && a.keyLost || a.lostGetter && a.keyRead) {
		return nil, 0, false, errWorkLimit
	}
	if total == 0 && a.ranUnreadable {
		return nil, 0, false, errUnreadableCode
	}
	return results, total, truncated, nil
}

func newAnalysis(ctx context.Context, ast *js.AST, budget *resourceBudget) *analysis {
	sharedVars := map[*js.Var]bool{}
	for _, v := range ast.Declared {
		sharedVars[canonicalVar(v)] = true
	}
	addCapturedVars(ast, sharedVars)
	funcs := collectFunctions(ast)
	funcs.work = &budget.work
	for _, fn := range funcs.nodes {
		sharedVars[fn.this], sharedVars[fn.static], sharedVars[fn.result] = true, true, true
	}
	funcHome := &js.Var{Data: []byte("function"), Decl: js.VariableDecl}
	sharedVars[funcHome] = true
	a := &analysis{
		ctx:         ctx,
		budget:      budget,
		sites:       numberAllocSites(ast, funcs.async),
		funcs:       funcs,
		reach:       newReachability(),
		funcHome:    funcHome,
		followed:    map[callStep]stepRun{},
		passed:      map[passing]bool{},
		root:        -1,
		numbers:     map[origin]int{},
		written:     map[place]int{},
		timers:      &codeTimers{},
		lateSources: map[js.INode]int{},
		sharedVars:  sharedVars,
		globals:     collectGlobals(ast),
		inProgress:  map[*funcInfo]bool{},
		localCache:  map[*js.BlockStmt]map[*js.Var]bool{},
		siteCache:   map[*js.BlockStmt][]int{},
		restSites:   numberRestSites(ast),
		results:     map[flowKey]Result{},
	}
	if cv := a.globalVar("event"); cv.Decl == js.NoDecl {
		a.eventVar = cv
	}
	return a
}

// analyzeReachable runs the top level once, then every reachable callback root to
// a fixed point over the shared may-state that callbacks publish to and read
// from one another.
func (a *analysis) analyzeReachable(ast *js.AST) {
	// The top level runs once with a clean published state, so a request that runs
	// before any event cannot observe a taint a later handler produces.
	top := a.newState()
	a.suspensions = make([]*state, 0)
	a.flowExits = append(a.flowExits, nil)
	top = a.analyzeBlock(&ast.BlockStmt, top)
	// Callbacks registered before an uncaught throw still run.
	top = a.mergeExitStates(a.popFlowExits(top))
	if !a.alive() {
		return
	}
	global := a.sharedState(top)
	// A top-level promise callback can install a handler that captures
	// its argument. Only later callbacks see the deferred writes.
	for _, suspended := range a.suspensions {
		if !a.alive() {
			return
		}
		global = a.publishShared(global, suspended)
	}
	a.suspensions = nil
	// A socket that survives to file-scope state can be observed open by a later
	// callback, which is when a send on it becomes a network sink.
	a.exposeSockets(global)

	for a.alive() {
		ran := false
		for i := 0; i < len(a.reach.roots); i++ {
			root := &a.reach.roots[i]
			root.settled = root.settled || root.cold && a.coldDone()
			if root.settled {
				continue
			}
			ran = true
			cold, before := root.cold, a.budget.work
			if global = a.analyzeRoot(i, global); global == nil {
				return
			}
			if cold {
				a.coldWork += a.budget.work - before
			}
		}
		if !ran {
			// Nothing a callback reads has changed since it was analyzed.
			before := len(a.reach.roots)
			a.addUnfollowedRoots()
			if len(a.reach.roots) == before && (a.coldDone() || !a.reach.wake()) {
				return
			}
		}
		if !a.fact() {
			return
		}
	}
}

// coldDone reports whether callbacks that have handled no key run no more. That
// bounds the work of analyzing them again once a leak is known. Without a leak
// they all go on, because any of them can set up a key handler.
func (a *analysis) coldDone() bool {
	return a.coldWork > stateWorkLimit/10 && len(a.results) != 0
}

// analyzeRoot runs one callback on the shared state and returns the state with
// the callback's effects, or nil when the analysis has to stop.
func (a *analysis) analyzeRoot(index int, global *state) *state {
	started := &a.reach.roots[index]
	started.settled, started.waiting, started.cold = true, false, false
	root := *started // a copy, because the run can add roots
	a.root = index
	a.run++
	a.within = -a.run
	a.vars.reads = map[entryKey]struct{}{}
	st := global.clone()
	a.suspensions = make([]*state, 0)
	a.flowExits = append(a.flowExits, nil)
	a.reach.ran[root.fn] = true
	a.clearFunctionLocals(root.fn, st)
	a.bindRootParams(root, st)
	st = a.analyzeBlock(root.fn.body, st)
	exits := a.popFlowExits(st)
	a.reach.recordReads(index, a.vars.reads, global)
	a.budget.work += len(a.vars.reads)
	a.vars.reads = nil

	next := global
	for _, exit := range exits {
		if !a.alive() {
			return nil
		}
		if exit.kind == js.ReturnToken && a.carriesKey(exit.state, exit.result) {
			exit.state.setEnv(root.fn.result, exit.result)
		}
		next = a.publishShared(next, exit.state)
	}
	for _, suspended := range a.suspensions {
		if !a.alive() {
			return nil
		}
		next = a.publishShared(next, suspended)
	}
	a.suspensions = nil
	a.exposeSockets(next)
	if !a.alive() {
		return nil
	}
	a.reach.unsettle(global, next)
	return next
}

// newState returns an empty state whose copies count against the budget.
func (a *analysis) newState() *state {
	if a.vars == nil {
		a.vars = newVarNumbers()
	}
	return emptyState(&a.budget.work, a.vars)
}

// popFlowExits closes the current function-flow frame. Explicit return and throw
// states and the normal fallthrough state are separate execution alternatives;
// code after a return must not inherit writes from the returned path.
func (a *analysis) popFlowExits(normalExit *state) []flowExit {
	index := len(a.flowExits) - 1
	exits := a.flowExits[index]
	a.flowExits = a.flowExits[:index]
	if normalExit.continues {
		exits = append(exits, flowExit{state: normalExit})
	}
	return exits
}

// bindRootParams binds a callback's parameters before its body. The event of a
// keyboard handler is also the global variable event.
func (a *analysis) bindRootParams(r rootSite, st *state) {
	if r.key && !a.eventBound {
		a.eventBound = true
		a.reach.eventBound()
	}
	event := value{host: hostKeyEvent}
	if r.key && a.eventVar != nil {
		st.setEnv(a.eventVar, event)
	}
	for i := range r.fn.params.List {
		p := &r.fn.params.List[i]
		switch {
		case r.key && i == r.eventIndex:
			a.bindParamPattern(p.Binding, event, st)
		case i < r.argCount || r.key && i < r.eventIndex:
			a.bindParamPattern(p.Binding, value{}, st)
		default:
			a.analyzeBinding(p, st, true)
		}
	}
}

// sortedResults returns the recorded flows in deterministic content order.
func (a *analysis) sortedResults() []Result {
	out := make([]Result, 0, len(a.results))
	for _, r := range a.results {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return lessResult(out[i], out[j]) })
	return out
}

func lessResult(x, y Result) bool {
	if x.Source != y.Source {
		return x.Source < y.Source
	}
	if c := slices.Compare(x.Via, y.Via); c != 0 {
		return c < 0
	}
	return x.Sink < y.Sink
}

// record inserts a source-to-sink flow, keeping the shortest via chain when a
// route to the same endpoints already exists. Ties break lexicographically by
// the via names so output does not depend on map iteration order.
func (a *analysis) record(ts taintSet, sink js.INode, arg int, sinkText string) {
	if a.byKey != 0 {
		return
	}
	for source, chain := range ts {
		if !a.alive() {
			return
		}
		key := flowKey{source: source, sink: sink, arg: arg, kind: sinkText}
		// Each sink retains a separate copy of the path. Long chains can be
		// shared by thousands of sinks even in a short handler.
		a.budget.work += chain.size()
		cand := Result{Source: a.display[source], Via: chain.names(), Sink: sinkText}
		if ex, ok := a.results[key]; ok {
			if len(cand.Via) < len(ex.Via) || len(cand.Via) == len(ex.Via) && slices.Compare(cand.Via, ex.Via) < 0 {
				a.results[key] = cand
			}
			continue
		}
		if !a.fact() {
			return
		}
		a.vars.refs += 8 + len(cand.Via)
		a.results[key] = cand
	}
}

func shorterChain(cand, existing taintChain) bool {
	if cand.size() != existing.size() {
		return cand.size() < existing.size()
	}
	return compareChains(cand, existing) < 0
}

// compareChains compares chains of one length by their first different name.
func compareChains(a, b taintChain) int {
	order := 0
	for a != b {
		if c := strings.Compare(a.name, b.name); c != 0 {
			order = c
		}
		a, b = a.prev, b.prev
	}
	return order
}

func (a *analysis) fact() bool {
	if a.err != nil {
		return false
	}
	if err := a.budget.addFact(); err != nil {
		a.err = err
		return false
	}
	return true
}

func (a *analysis) alive() bool {
	if a.err != nil {
		return false
	}
	if err := a.ctx.Err(); err != nil {
		a.err = err
		return false
	}
	if a.budget.work > stateWorkLimit || a.vars != nil && a.vars.full() || a.funcs != nil && a.funcs.refs > maxKept {
		a.err = errWorkLimit
		return false
	}
	return true
}

// numberSources assigns a deterministic occurrence id to every keyboard-source
// read whose base resolves to a discovered event variable. The traversal order
// does not affect output because results are content-sorted; it only needs to be
// stable across identical inputs.
func numberSources(ast *js.AST, eventVars map[*js.Var]bool) (map[js.IExpr]sourceOccurrence, map[int]string) {
	n := &sourceNumberer{eventVars: eventVars, out: map[js.IExpr]sourceOccurrence{}, display: map[int]string{}}
	js.Walk(n, ast)
	return n.out, n.display
}

type sourceNumberer struct {
	eventVars map[*js.Var]bool
	out       map[js.IExpr]sourceOccurrence
	display   map[int]string
	next      int
}

func (n *sourceNumberer) Exit(js.INode) {}

func (n *sourceNumberer) Enter(node js.INode) js.IVisitor {
	if walkComputedClassName(n, node) {
		return n
	}
	expr, ok := node.(js.IExpr)
	if !ok {
		return n
	}
	name, base, ok := memberAccessBytes(expr)
	if !ok || !isKeyboardProp(name) || !n.resolves(base) {
		return n
	}
	disp := memberDisplay(expr)
	n.out[expr] = sourceOccurrence{id: n.next, display: disp}
	n.display[n.next] = disp
	n.next++
	return n
}

func (n *sourceNumberer) resolves(base js.IExpr) bool {
	v := eventBaseVar(base)
	return v != nil && n.eventVars[v]
}

// mergeTaint unions two taint sets, keeping the shortest chain per source.
func mergeTaint(a, b taintSet) taintSet {
	if sameMap(a, b) || len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	if len(a) == maxValueSources && a.covers(b) {
		return a
	}
	out := make(taintSet, min(maxValueSources, len(a)+len(b)))
	for source, ch := range a {
		out[source] = ch
	}
	out.include(b)
	return out
}

// covers reports whether adding more sources would leave a full set unchanged.
// In a loop the greatest retained source can only decrease.
func (a taintSet) covers(b taintSet) bool {
	last := 0
	for id := range a {
		last = max(last, id)
	}
	for id, ch := range b {
		if old, ok := a[id]; id <= last && (!ok || shorterChain(ch, old)) {
			return false
		}
	}
	return true
}

// include is only for fresh accumulators. Values in the heap may share maps.
func (out *taintSet) include(src taintSet) {
	if len(src) == 0 {
		return
	}
	if *out == nil {
		*out = make(taintSet, len(src))
	}
	for source, ch := range src {
		if ex, ok := (*out)[source]; !ok || shorterChain(ch, ex) {
			(*out)[source] = ch
		}
	}
	if len(*out) > maxValueSources {
		sources := make([]int, 0, 2*maxValueSources)
		for source := range *out {
			sources = append(sources, source)
		}
		slices.Sort(sources)
		for _, source := range sources[maxValueSources:] {
			delete(*out, source)
		}
	}
}

// appendVia extends every chain in ts with name, skipping a redundant repeat so
// loop fixed points do not grow chains without bound.
func appendVia(ts taintSet, name string) taintSet {
	if len(ts) == 0 {
		return nil
	}
	var out taintSet
	for source, ch := range ts {
		if ch == nil || ch.name != name {
			if out == nil {
				out = maps.Clone(ts)
			}
			ch = &viaLink{prev: ch, name: name, len: ch.size() + 1}
			out[source] = ch
		}
	}
	if out == nil {
		return ts
	}
	return out
}

func taintEqual(a, b taintSet) bool {
	if len(a) != len(b) {
		return false
	}
	if sameMap(a, b) {
		return true
	}
	for source, ca := range a {
		cb, ok := b[source]
		if !ok || ca.size() != cb.size() || compareChains(ca, cb) != 0 {
			return false
		}
	}
	return true
}
