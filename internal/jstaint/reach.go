package jstaint

import (
	"slices"

	"github.com/tdewolff/parse/v2/js"
)

// rootSite is a reachable execution root: a callback whose body is analyzed with
// callback-published shared state. A keyboard handler receives the event in the
// parameter eventIndex; eventVar is that parameter when it is a plain name.
type rootSite struct {
	fn         *funcInfo
	key        bool
	eventIndex int
	eventVar   *js.Var
	argCount   int
	// event marks a function that the browser starts, for an event or a timer.
	event bool
	// settled is set while nothing the callback read has changed.
	settled bool
	// hot is set once the callback handled a key or its event.
	hot bool
	// waiting is set when something the callback read has changed and it was not
	// analyzed again, because it has handled no key. cold is set when it is to run
	// again all the same.
	waiting, cold bool
}

// maxColdWork bounds the work of analyzing callbacks again that have handled no
// key. It does not apply once a key is kept or went to something unknown, which
// such a callback may explain, and is higher once a key handler was unknown.
// shortcut: a script can need more than the higher limit to set up its handler
// and is then taken as free of leaks. Report it once large bundles need less.
const maxColdWork = maxStateWork / 10

type reachableFunction struct {
	body         *js.BlockStmt
	params       *js.Params
	class        *js.ClassDecl
	scanBody     bool
	scanBindings bool
	defaultFrom  int
	defaultTo    int
}

// reachability collects the functions that can start running.
type reachability struct {
	roots []rootSite
	index map[*funcInfo]int
	// readers lists the roots that read an entry of the shared state.
	readers map[entryKey]map[int]struct{}
	// called holds functions that a call may start, with the fewest arguments. The
	// analysis follows most of these calls itself; ran records which. The rest
	// become roots at the end. dropped holds the ones known never to start.
	called  map[*funcInfo]int
	ran     map[*funcInfo]bool
	dropped map[*funcInfo]bool
	// keyKept is set once the shared state holds a key or its event.
	keyKept bool
	// namesCalled holds the property names whose functions are in called.
	namesCalled map[string]bool

	queue           []reachableFunction
	bodyScanned     map[*funcInfo]bool
	bindingsScanned map[*funcInfo]bool
	defaultFrom     map[*funcInfo]int
}

func newReachability() *reachability {
	return &reachability{
		index: map[*funcInfo]int{}, readers: map[entryKey]map[int]struct{}{}, called: map[*funcInfo]int{}, ran: map[*funcInfo]bool{}, dropped: map[*funcInfo]bool{}, namesCalled: map[string]bool{},
		bodyScanned: map[*funcInfo]bool{}, bindingsScanned: map[*funcInfo]bool{}, defaultFrom: map[*funcInfo]int{},
	}
}

// discoverReachableRoots returns the callback roots reachable from the module top
// level. Reachability follows callback registrations and same-file calls, but
// never descends into a nested function body until that function is itself
// registered or called. A function that is only declared is therefore not a root,
// so a sink reachable only inside it is never analyzed.
func (a *analysis) discoverReachableRoots(ast *js.AST) []rootSite {
	a.reach.queue = append(a.reach.queue, reachableFunction{body: &ast.BlockStmt, scanBody: true})
	a.scanReachable()
	return a.reach.roots
}

func (r *reachability) enqueue(fn *funcInfo, provided int) {
	if fn.generator || fn.body == nil && fn.class == nil {
		return
	}
	job := reachableFunction{body: fn.body, params: &fn.params, class: fn.class}
	if !r.bodyScanned[fn] {
		r.bodyScanned[fn] = true
		job.scanBody = true
	}
	if !r.bindingsScanned[fn] {
		r.bindingsScanned[fn] = true
		job.scanBindings = true
	}
	provided = min(max(provided, 0), len(fn.params.List))
	previous, ok := r.defaultFrom[fn]
	if !ok {
		previous = len(fn.params.List)
	}
	if provided < previous {
		job.defaultFrom = provided
		job.defaultTo = previous
		r.defaultFrom[fn] = provided
	}
	if job.scanBody || job.scanBindings || job.defaultFrom < job.defaultTo {
		r.queue = append(r.queue, job)
	}
}

func (a *analysis) scanReachable() {
	r := a.reach
	for len(r.queue) > 0 && a.alive() {
		current := r.queue[len(r.queue)-1]
		r.queue = r.queue[:len(r.queue)-1]
		a.scanFunctionLevel(current)
	}
}

// addRoot makes a function start on its own. A second registration can turn it
// into a keyboard handler or show that it gets fewer arguments.
func (a *analysis) addRoot(site rootSite) {
	fn, r := site.fn, a.reach
	if fn.generator || fn.body == nil {
		return
	}
	if site.key && site.eventVar == nil {
		site.eventVar = paramVar(fn.params, site.eventIndex)
	}
	if i, ok := r.index[fn]; ok {
		root := &r.roots[i]
		root.event = root.event || site.event
		if site.key && !root.key {
			root.key, root.eventIndex, root.eventVar = true, site.eventIndex, site.eventVar
			root.settled = false
		}
		if site.argCount < root.argCount {
			root.argCount, root.settled = site.argCount, false
		}
	} else {
		r.index[fn] = len(r.roots)
		r.roots = append(r.roots, site)
	}
	r.enqueue(fn, site.argCount)
	a.scanReachable()
}

// recordReads remembers which entries of the shared state a root read.
func (r *reachability) recordReads(root int, reads map[entryKey]struct{}, shared *state) {
	for key := range reads {
		switch key.tree {
		case envTree:
			if v, ok := shared.env.get(key.key); ok && v.hot() {
				r.roots[root].hot = true
			}
		case heapTree:
			if o, ok := shared.heap.get(key.key); ok && o.hot() {
				r.roots[root].hot = true
			}
		}
		roots := r.readers[key]
		if roots == nil {
			roots = map[int]struct{}{}
			r.readers[key] = roots
		}
		roots[root] = struct{}{}
	}
}

// unsettle marks the roots that read an entry in which the states differ. The
// second state has everything the first one has.
func (r *reachability) unsettle(before, after *state) {
	changed := func(tree entryTree, key uint32, hot bool) {
		r.keyKept = r.keyKept || hot
		for i := range r.readers[entryKey{tree, key}] {
			*after.work++
			root := &r.roots[i]
			root.hot = root.hot || hot
			if root.key || root.hot {
				root.settled, root.cold = false, false
			} else if root.settled {
				root.waiting = true
			}
		}
	}
	env := pmerge[*value]{work: after.work, both: func(key uint32, a, b *value) (*value, bool) {
		if !valueEqual(*a, *b) {
			changed(envTree, key, b.hot())
		}
		return b, true
	}, onlyB: func(key uint32, v *value) (*value, bool) {
		changed(envTree, key, v.hot())
		return v, true
	}}
	env.merge(before.env, after.env)
	heap := pmerge[*object]{work: after.work, both: func(key uint32, a, b *object) (*object, bool) {
		if !objectEqual(a, b) {
			changed(heapTree, key, b.hot())
		}
		return b, true
	}, onlyB: func(key uint32, o *object) (*object, bool) {
		changed(heapTree, key, o.hot())
		return o, true
	}}
	heap.merge(before.heap, after.heap)
	holders := pmerge[holderSet]{work: after.work, both: func(key uint32, a, b holderSet) (holderSet, bool) {
		if !pmapEqual(a, b, func(x, y *byte) bool { return true }, after.work) {
			changed(holderTree, key, false)
		}
		return b, true
	}, onlyB: func(key uint32, in holderSet) (holderSet, bool) {
		changed(holderTree, key, false)
		return in, true
	}}
	holders.merge(before.holders, after.holders)
}

// wake lets the waiting roots run again and reports whether there are any.
func (r *reachability) wake() bool {
	found := false
	for i := range r.roots {
		if root := &r.roots[i]; root.waiting {
			root.settled, root.cold, found = false, true, true
		}
	}
	return found
}

// markRun records that the analysis followed a call of fn.
func (a *analysis) markRun(fn *funcInfo, provided int) {
	a.reach.ran[fn] = true
	a.reach.enqueue(fn, provided)
	a.scanReachable()
}

// addCalled records that a call may start fn.
func (r *reachability) addCalled(fn *funcInfo, provided int) {
	if known, ok := r.called[fn]; !ok || provided < known {
		r.called[fn] = provided
	}
	r.enqueue(fn, provided)
}

// addUnfollowedRoots starts the called functions whose calls were not followed.
func (a *analysis) addUnfollowedRoots() {
	var fns funcSet
	for fn := range a.reach.called {
		if !a.reach.ran[fn] && !a.reach.dropped[fn] {
			fns = append(fns, fn)
		}
	}
	slices.SortFunc(fns, func(x, y *funcInfo) int { return x.id - y.id })
	for _, fn := range fns {
		a.addRoot(rootSite{fn: fn, argCount: a.reach.called[fn]})
	}
}

// scanFunctionLevel walks one function body's own code, collecting callback
// registrations and called same-file functions. It does not descend into nested
// function literals, whose bodies belong to their own reachability.
func (a *analysis) scanFunctionLevel(fn reachableFunction) {
	s := &funcLevelScanner{a: a}
	if fn.params != nil {
		if fn.scanBindings {
			s.scanParamBindings(fn.params)
		}
		for i := fn.defaultFrom; i < fn.defaultTo; i++ {
			js.Walk(s, fn.params.List[i].Default)
		}
	}
	if !fn.scanBody {
		return
	}
	if fn.class != nil {
		// Constructing an object initializes its fields and runs the parent.
		s.addNamed(fn.class.Extends, 0)
		for i := range fn.class.List {
			if item := &fn.class.List[i]; item.StaticBlock == nil && item.Method == nil && !item.Static {
				js.Walk(s, item.Init)
			}
		}
	}
	if fn.body != nil {
		for i := range fn.body.List {
			js.Walk(s, fn.body.List[i])
		}
	}
}

type funcLevelScanner struct{ a *analysis }

func (s *funcLevelScanner) Exit(js.INode) {}

func (s *funcLevelScanner) Enter(n js.INode) js.IVisitor {
	if !s.a.alive() {
		return nil
	}
	if walkComputedClassName(s, n) {
		return s
	}
	switch e := n.(type) {
	case *js.FuncDecl:
		// A nested function's body is reachable only when it is registered or
		// called, which is decided at this level, not by lexical nesting.
		return nil
	case *js.ArrowFunc:
		return nil
	case *js.MethodDecl:
		js.Walk(s, e.Name.Computed)
		return nil
	case *js.ClassDecl:
		s.scanClassDefinition(e)
		return nil
	case *js.BinaryExpr:
		if e.Op == js.EqToken {
			s.registerAssignment(e)
		}
	case *js.CallExpr:
		s.registerCall(e)
	case *js.NewExpr:
		var args []js.Arg
		if e.Args != nil {
			args = e.Args.List
		}
		s.addNamed(e.X, definiteArgCount(args))
		s.addArguments(args)
	case *js.Property:
		if e.Name != nil && !e.Name.IsComputed() && isReactHandlerProp(e.Name.String()) {
			s.addHandler(e.Value, true)
		}
	}
	return s
}

// scanParamBindings visits computed keys and nested defaults, which can execute
// even when the invocation supplied the containing top-level argument.
func (s *funcLevelScanner) scanParamBindings(params *js.Params) {
	for i := range params.List {
		s.scanParamBinding(params.List[i].Binding)
	}
	s.scanParamBinding(params.Rest)
}

func (s *funcLevelScanner) scanParamBinding(binding js.IBinding) {
	switch b := binding.(type) {
	case *js.BindingArray:
		for i := range b.List {
			element := &b.List[i]
			js.Walk(s, element.Default)
			s.scanParamBinding(element.Binding)
		}
		s.scanParamBinding(b.Rest)
	case *js.BindingObject:
		for i := range b.List {
			item := &b.List[i]
			if item.Key != nil {
				js.Walk(s, item.Key.Computed)
			}
			js.Walk(s, item.Value.Default)
			s.scanParamBinding(item.Value.Binding)
		}
		s.scanParamBinding(b.Rest)
	}
}

// scanClassDefinition visits only the expressions that run while a class is
// defined. Field initializers and method bodies run once an object is
// constructed or a method is called.
func (s *funcLevelScanner) scanClassDefinition(class *js.ClassDecl) {
	js.Walk(s, class.Extends)
	for i := range class.List {
		item := &class.List[i]
		if item.Method != nil {
			js.Walk(s, item.Method.Name.Computed)
		} else if item.StaticBlock == nil {
			js.Walk(s, item.Name.Computed)
		}
	}
	for i := range class.List {
		item := &class.List[i]
		if item.StaticBlock != nil {
			js.Walk(s, item.StaticBlock)
		} else if item.Method == nil && item.Static {
			js.Walk(s, item.Init)
		}
	}
}

// registerAssignment records a callback assigned to an event on-property.
func (s *funcLevelScanner) registerAssignment(e *js.BinaryExpr) {
	name, ok := assignedPropName(e.X)
	if !ok {
		return
	}
	switch {
	case isDOMHandlerProp(name):
		s.addHandler(e.Y, true)
	case isEventProp(name):
		s.addHandler(e.Y, false)
	}
}

func (s *funcLevelScanner) registerCall(call *js.CallExpr) {
	if name, fn, ok := addEventListenerHandler(call); ok {
		s.addHandler(fn, isDOMEventName(name))
		return
	}
	if fn, args, ok := scheduledCallback(call); ok {
		for _, fn := range s.a.funcs.resolve(fn) {
			s.a.addRoot(rootSite{fn: fn, event: true, argCount: args})
		}
		return
	}
	// A call to a same-file function makes that function reachable, so its own
	// registrations count. So do the functions it passes on.
	callee, provided := ungroupExpr(call.X), definiteArgCount(call.Args.List)
	if name, base, ok := memberAccess(callee); ok && (name == "call" || name == "apply") {
		s.addNamed(base, 0)
	}
	s.addNamed(callee, provided)
	s.addArguments(call.Args.List)
}

// addNamed records a call of the functions expr denotes or, when it reads a
// property, of every function given to a property of that name.
func (s *funcLevelScanner) addNamed(expr js.IExpr, provided int) {
	r := s.a.reach
	fns := s.a.funcs.resolve(expr)
	if len(fns) == 0 {
		name := handlerProperty(expr)
		if name == "" || r.namesCalled[name] {
			return
		}
		r.namesCalled[name] = true
		fns, provided = s.a.funcs.props[name], 0
	}
	s.a.budget.work += len(fns)
	for _, fn := range fns {
		r.addCalled(fn, provided)
	}
}

// handlerProperty returns the name of the property expr reads, also when bind is
// called on it.
func handlerProperty(expr js.IExpr) string {
	for {
		if call, ok := ungroupExpr(expr).(*js.CallExpr); ok {
			name, base, ok := memberAccess(call.X)
			if !ok || name != "bind" {
				return ""
			}
			expr = base
			continue
		}
		name, _, _ := memberAccess(expr)
		return name
	}
}

func (s *funcLevelScanner) addArguments(args []js.Arg) {
	for i := range args {
		s.addNamed(args[i].Value, 0)
	}
}

func definiteArgCount(args []js.Arg) int {
	for i := range args {
		if args[i].Rest {
			return 0
		}
	}
	return len(args)
}

// addHandler records the functions an event handler can be. key marks a keyboard
// handler. A property name that several functions share does not tell which one
// handles the event; the analysis then finds out from the object itself.
func (s *funcLevelScanner) addHandler(expr js.IExpr, key bool) {
	fns := s.a.funcs.resolve(expr)
	if len(fns) == 0 {
		name := handlerProperty(expr)
		if name == "" || len(s.a.funcs.props[name]) == 0 {
			// The listener may be an object.
			name = "handleEvent"
		}
		if fns = s.a.funcs.props[name]; len(fns) > 1 {
			s.addNamed(expr, 1)
			return
		}
	}
	s.a.budget.work += len(fns)
	for _, fn := range fns {
		s.a.addRoot(rootSite{fn: fn, key: key, event: true, eventIndex: boundArgCount(expr), argCount: 1})
	}
}

// boundArgCount returns how many arguments bind puts before those of the caller.
func boundArgCount(expr js.IExpr) int {
	count := 0
	for {
		call, ok := ungroupExpr(expr).(*js.CallExpr)
		if !ok {
			return count
		}
		name, base, ok := memberAccess(call.X)
		if !ok || name != "bind" {
			return count
		}
		count += max(len(call.Args.List)-1, 0)
		expr = base
	}
}

// isEventProp reports whether a property assignment can install an event
// callback, such as onload, onclick or a socket's onopen. The receiver is not
// checked: this only widens the reachable set, and findings still require a
// keystroke to reach a sink.
func isEventProp(name string) bool {
	return len(name) > 2 && name[:2] == "on" && name[2] >= 'a' && name[2] <= 'z'
}

// scheduledCallback returns the function scheduled by a timer or microtask
// registration whose first argument is a callback.
func scheduledCallback(call *js.CallExpr) (js.IExpr, int, bool) {
	name, ok := scheduledCallbackName(call.X)
	if !ok {
		return nil, 0, false
	}
	if len(call.Args.List) == 0 || call.Args.List[0].Rest {
		return nil, 0, false
	}
	provided := len(call.Args.List)
	if provided > 2 && definiteArgCount(call.Args.List[2:]) == 0 {
		provided = 2
	}
	return call.Args.List[0].Value, scheduledArgCount(name, provided), true
}

// scheduledArgCount returns how many arguments a callback gets from a timer
// called with args arguments.
func scheduledArgCount(name string, args int) int {
	switch name {
	case "requestAnimationFrame":
		return 1
	case "queueMicrotask":
		return 0
	default:
		return max(args-2, 0)
	}
}

func scheduledCallbackName(expr js.IExpr) (string, bool) {
	switch callee := ungroupExpr(expr).(type) {
	case *js.Var:
		name, ok := globalName(callee)
		return name, ok && isScheduledCallbackName(name)
	case *js.DotExpr, *js.IndexExpr:
		name, base, ok := memberAccess(expr)
		return name, ok && isGlobalObject(base) && isScheduledCallbackName(name)
	default:
		return "", false
	}
}

func isScheduledCallbackName(name string) bool {
	switch name {
	case "setTimeout", "setInterval", "queueMicrotask", "requestAnimationFrame":
		return true
	default:
		return false
	}
}
