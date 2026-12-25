package phptaint

import (
	"bytes"
	"context"
	"strconv"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// Resolving one file's fetch paths is bounded twice. maxLocalityState bounds
// memory: the values, the links between them and the arrays each can hold.
// maxLocalitySteps bounds time: every fact passed along a link counts. Only
// values a fetch path can depend on are ever created, and a path as long as
// the largest accepted file stays inside both.
const (
	maxLocalityState = 2_500_000
	maxLocalitySteps = 20_000_000
)

// fetchGrades holds the fetch calls whose path was resolved to a remote or
// request-supplied address, by source span.
type fetchGrades map[nodeSpan]grade

// undecidedFetches lists the fetches whose own argument neither proves a
// remote address nor is plain text, so following its parts can add something.
func undecidedFetches(all *scopeFacts) []*ast.ExprFunctionCall {
	if len(all.sinks) == 0 {
		return nil
	}
	var out []*ast.ExprFunctionCall
	for _, call := range all.callNodes {
		if !dualUse[calleeName(call.Function)] {
			continue
		}
		path, certain := boundArg(call.Args, 0, "filename")
		if !certain {
			continue
		}
		if _, plain := literalText(path[0]); plain || argLocality(path[0]) == localityRemote {
			continue
		}
		out = append(out, call)
	}
	return out
}

// resolveFetches follows the path argument of every undecided fetch through
// the file and grades the ones that can hold a remote or request-supplied
// address. It only ever raises a grade. A path that is provably local still
// names a file this very script may have downloaded, so a fetch is never
// dropped here.
func (p *filePaths) resolveFetches(ctx context.Context, all *scopeFacts) (fetchGrades, error) {
	fetches := undecidedFetches(all)
	if len(fetches) == 0 {
		return nil, nil
	}
	g := newPathGraph(ctx, p.definitions(), p.tree, p.calls)
	nodes := make([]ast.Vertex, len(fetches))
	for i, call := range fetches {
		nodes[i] = call
	}
	scopes := p.tree.scopesOf(nodes)
	paths := make([]int32, len(fetches))
	for i, call := range fetches {
		path, _ := boundArg(call.Args, 0, "filename")
		paths[i] = g.expr(path[0], scopes[i])
	}
	// Facts only grow. Keep proofs already established if unrelated work
	// exhausts the graph, but never use a partially qualified name.
	err := g.solve()
	if err != nil && err != errLocalityState {
		return nil, err
	}
	grades := fetchGrades{}
	for i, call := range fetches {
		span, ok := spanOf(call)
		if !ok {
			continue
		}
		switch value := g.nodes[paths[i]]; {
		case g.relations.remote(value.relation):
			grades[span] = directGrade(ConfidenceHigh, BasisLiteral)
		case value.starts&startsRequest != 0:
			grades[span] = directGrade(ConfidenceHigh, BasisRequest)
		}
	}
	return grades, err
}

// pathNode is one value: an expression, a variable of one scope, a constant or
// the elements of an array. Its facts only grow.
type pathNode struct {
	relation  int32
	firstLink int32 // 1-based index into links
	firstSite int32 // 1-based index into memberships
	starts    starts
	queued    bool
}

type linkKind uint8

const (
	linkCopy       linkKind = iota // to can be from
	linkLeft                       // to is from followed by other
	linkRight                      // to is other followed by from
	linkTransform                  // to is a path derived from from
	linkElement                    // to is from[key]
	linkAnyElement                 // to is some element of from
	linkSpread                     // to includes the elements of from, with numeric keys renumbered
)

// pathLink passes facts from the node that owns it.
type pathLink struct {
	to, other, next int32
	kind            linkKind
}

// membership says a value can be the array made at site.
type membership struct{ site, next int32 }

type nodeMember struct{ node, site int32 }

// arraySite is one place that makes an array. An element stored under a key
// that is not known statically can be read under any key, and a read with an
// unknown key can return any element.
type arraySite struct {
	any, unkeyed int32
	keyed        map[string]int32
	numeric      int32   // writes to an unknown nonnegative index, e.g. $a[]
	numbers      []int32 // numeric elements in literal insertion order
	unordered    bool    // the numeric order depends on prior writes or spreads
	projection   *spreadView
}

// Unpacking preserves string keys and renumbers integer keys in insertion
// order. Views share the original storage, including any late joins.
type spreadView struct {
	site, offset int32
}

type exprTask struct {
	expr, scope ast.Vertex
	node        int32
}

type siteKey struct {
	site int32
	key  arrayKey
}

type assignTask struct {
	target, scope ast.Vertex
	value         int32
}

// pathGraph resolves fetch paths. Values are created on demand, starting from
// the fetches, and joined to a fixpoint. Everything is driven by work lists:
// the depth of the parsed tree is chosen by whoever wrote the file.
type pathGraph struct {
	ctx       context.Context
	index     *definitionIndex
	tree      declTree
	calls     resolvedCallIndex
	relations *relationTable

	nodes              []pathNode
	links              []pathLink
	keys               []string // element keys, referenced by pathLink.other
	memberships        []membership
	members            map[nodeMember]bool
	sites              []arraySite
	spreads            map[spreadView]int32
	counts             map[*ast.ExprArray]int
	server, serverSite int32

	exprs        map[ast.Vertex]int32
	variables    map[varKey]int32
	writes       map[int32]int32 // explicit writes to references that can select multiple elements
	constants    map[string]int32
	classMembers map[classMember]int32
	owned        map[varKey]int32  // the array a variable's element writes go to
	nested       map[siteKey]int32 // the same for writes below an element
	defined      []bool            // definitions already scheduled
	definitions  []int32
	exprTasks    []exprTask
	assignTasks  []assignTask
	changed      []int32
	joined       []nodeMember

	unknown, request, requestArray int32

	state, maxState int
	steps, maxSteps int
	err             error
}

// classMember is a class constant read. override adds the values subclasses
// give it, which is what static:: can see.
type classMember struct {
	class    ast.Vertex
	name     string
	override bool
}

func newPathGraph(ctx context.Context, index *definitionIndex, tree declTree, calls resolvedCallIndex) *pathGraph {
	g := &pathGraph{
		ctx: ctx, index: index, tree: tree, calls: calls,
		relations: newRelationTable(),
		members:   map[nodeMember]bool{}, exprs: map[ast.Vertex]int32{},
		variables: map[varKey]int32{}, writes: map[int32]int32{}, constants: map[string]int32{},
		classMembers: map[classMember]int32{}, owned: map[varKey]int32{},
		nested: map[siteKey]int32{}, defined: make([]bool, len(index.definitions)),
		maxState: maxLocalityState, maxSteps: maxLocalitySteps,
	}
	g.relations.grow = g.grow
	g.spreads = map[spreadView]int32{}
	g.counts = map[*ast.ExprArray]int{}
	g.unknown = g.node(relUnknown, startsOther)
	g.request = g.node(relUnknown, startsRequest)
	g.requestArray = g.node(relUnknown, startsOther)
	// A request value can itself be an array of request values.
	site := g.site(g.request, g.request)
	g.member(g.request, site)
	g.member(g.requestArray, site)
	g.server = g.unknownNode()
	g.serverSite = g.site(0, 0)
	g.member(g.server, g.serverSite)
	return g
}

// step charges one unit of work. After a failure every operation is a no-op
// and solve reports the error.
func (g *pathGraph) step() bool { return g.work(1) }

// Shared names and keys can be hashed once per candidate class or array.
// Charge those bytes in blocks as well as charging the traversal itself.
func (g *pathGraph) work(units int) bool {
	if g.err != nil {
		return false
	}
	g.steps += units
	if g.steps > g.maxSteps {
		g.err = errLocalityState
		return false
	}
	if g.steps%4096 < units {
		g.err = g.ctx.Err()
	}
	return g.err == nil
}

// grow charges one stored value, link or membership.
func (g *pathGraph) grow() bool {
	if !g.step() {
		return false
	}
	g.state++
	if g.state > g.maxState {
		g.err = errLocalityState
	}
	return g.err == nil
}

func (g *pathGraph) node(relation int32, s starts) int32 {
	if !g.grow() {
		return 0
	}
	g.nodes = append(g.nodes, pathNode{relation: relation, starts: s})
	return int32(len(g.nodes) - 1) // #nosec G115 -- bounded by maxState
}

func (g *pathGraph) unknownNode() int32 { return g.node(relUnknown, startsOther) }

func (g *pathGraph) site(anyElement, unkeyed int32) int32 {
	if !g.grow() {
		return 0
	}
	g.sites = append(g.sites, arraySite{any: anyElement, unkeyed: unkeyed})
	return int32(len(g.sites) - 1) // #nosec G115 -- bounded by maxState
}

// newArray makes a value that is an array with its own elements.
func (g *pathGraph) newArray() (node, site int32) {
	node = g.unknownNode()
	site = g.site(g.node(relNone, 0), g.node(relNone, 0))
	g.member(node, site)
	return node, site
}

// store puts value into an array made at site.
func (g *pathGraph) store(site int32, key arrayKey, value int32) {
	g.link(value, pathLink{kind: linkCopy, to: g.sites[site].any})
	to := g.sites[site].unkeyed
	if key.known {
		_, exists := g.sites[site].keyed[key.text]
		to = g.element(site, key.text)
		if _, numeric := arrayIndex(key.text); numeric && !exists {
			g.sites[site].numbers = append(g.sites[site].numbers, to)
		}
	} else {
		g.sites[site].unordered = true
		if key.appended {
			if g.sites[site].numeric == 0 {
				g.sites[site].numeric = g.node(relNone, 0)
			}
			to = g.sites[site].numeric
		}
	}
	g.link(value, pathLink{kind: linkCopy, to: to})
}

func (g *pathGraph) element(site int32, key string) int32 {
	if n, ok := g.sites[site].keyed[key]; ok {
		return n
	}
	n := g.node(relNone, 0)
	if g.sites[site].keyed == nil {
		g.sites[site].keyed = map[string]int32{}
	}
	g.sites[site].keyed[key] = n
	return n
}

// link adds a link and passes on what its owner already holds.
func (g *pathGraph) link(from int32, l pathLink) {
	if !g.grow() {
		return
	}
	l.next = g.nodes[from].firstLink
	g.links = append(g.links, l)
	g.nodes[from].firstLink = int32(len(g.links)) // #nosec G115 -- bounded by maxState
	g.passFacts(from, l)
	for m := g.nodes[from].firstSite; m != 0 && g.step(); m = g.memberships[m-1].next {
		g.passSite(g.memberships[m-1].site, l)
	}
}

// join adds facts to a node.
func (g *pathGraph) join(node, relation int32, s starts) {
	if !g.step() {
		return
	}
	n := &g.nodes[node]
	united, err := g.relations.union(n.relation, relation)
	if err != nil {
		g.err = err
		return
	}
	if united == n.relation && n.starts|s == n.starts {
		return
	}
	n.relation, n.starts = united, n.starts|s
	if !n.queued {
		n.queued = true
		g.changed = append(g.changed, node)
	}
}

// member adds the array made at site to the values a node can hold.
func (g *pathGraph) member(node, site int32) {
	if !g.step() || g.members[nodeMember{node, site}] || !g.grow() {
		return
	}
	g.members[nodeMember{node, site}] = true
	g.joined = append(g.joined, nodeMember{node, site})
}

func (g *pathGraph) passFacts(from int32, l pathLink) {
	n := g.nodes[from]
	if n.relation == relNone || g.err != nil {
		return
	}
	switch l.kind {
	case linkCopy:
		g.join(l.to, n.relation, n.starts)
	case linkTransform:
		// The result is another path under the same scheme or request value.
		relation := relUnknown
		if g.relations.remote(n.relation) {
			relation = relRemote
		}
		g.join(l.to, relation, startsOther|n.starts&startsRequest)
	case linkLeft, linkRight:
		first, second := n, g.nodes[l.other]
		if l.kind == linkRight {
			first, second = second, first
		}
		if first.relation == relNone || second.relation == relNone {
			return
		}
		relation, err := g.relations.compose(first.relation, second.relation)
		if err != nil {
			g.err = err
			return
		}
		g.join(l.to, relation, first.starts.then(second.starts))
	}
}

func (g *pathGraph) passSite(site int32, l pathLink) {
	switch l.kind {
	case linkCopy:
		g.member(l.to, site)
	case linkSpread:
		g.spread(l.to, site, l.other)
	case linkAnyElement:
		if site != g.serverSite {
			g.link(g.sites[site].any, pathLink{kind: linkCopy, to: l.to})
		}
	case linkElement:
		g.passElement(site, g.keys[l.other], l.to)
	}
}

func (g *pathGraph) spread(to, site, offset int32) {
	if site == g.serverSite {
		g.member(to, site)
		return
	}
	if view := g.sites[site].projection; view != nil {
		site = view.site
		// A spread that began at zero keeps its numeric positions. A
		// preceding set of numeric keys may itself be renumbered.
		if view.offset != 0 {
			offset = -1
		}
	}
	key := spreadView{site, offset}
	id, ok := g.spreads[key]
	if !ok {
		id = g.site(g.sites[site].any, g.sites[site].unkeyed)
		if g.err != nil {
			return
		}
		g.sites[id].projection = &key
		g.spreads[key] = id
	}
	g.member(to, id)
}

func (g *pathGraph) passElement(site int32, key string, to int32) {
	if !g.work(1 + len(key)/64) {
		return
	}
	if site == g.serverSite {
		if requestServerKeys[key] || strings.HasPrefix(key, "HTTP_") && len(key) > 5 {
			g.join(to, relUnknown, startsRequest)
		}
		return
	}
	copyTo := func(from int32) { g.link(from, pathLink{kind: linkCopy, to: to}) }
	view := g.sites[site].projection
	if view != nil {
		site = view.site
	}
	a := g.sites[site]
	index, numeric := arrayIndex(key)
	if numeric && view != nil && index < int(view.offset) {
		return
	}
	copyTo(a.unkeyed)
	if numeric && index >= 0 && a.numeric != 0 {
		copyTo(a.numeric)
	}
	if numeric && view != nil {
		if index < 0 {
			return
		}
		if view.offset < 0 || a.unordered {
			for _, n := range a.numbers {
				if g.err != nil {
					return
				}
				copyTo(n)
			}
		} else if pos := index - int(view.offset); pos < len(a.numbers) {
			copyTo(a.numbers[pos])
		}
		return
	}
	if n, ok := a.keyed[key]; ok {
		copyTo(n)
	}
}

// solve runs every work list dry. All facts grow within a finite domain, so
// the result does not depend on the order.
func (g *pathGraph) solve() error {
	for g.err == nil {
		switch {
		case len(g.definitions) > 0:
			i := g.definitions[len(g.definitions)-1]
			g.definitions = g.definitions[:len(g.definitions)-1]
			g.define(g.index.definitions[i])
		case len(g.assignTasks) > 0:
			t := g.assignTasks[len(g.assignTasks)-1]
			g.assignTasks = g.assignTasks[:len(g.assignTasks)-1]
			g.assign(t.target, t.scope, t.value)
		case len(g.exprTasks) > 0:
			t := g.exprTasks[len(g.exprTasks)-1]
			g.exprTasks = g.exprTasks[:len(g.exprTasks)-1]
			g.build(t.expr, t.scope, t.node)
		case len(g.changed) > 0:
			node := g.changed[0]
			g.changed = g.changed[1:]
			g.nodes[node].queued = false
			for l := g.nodes[node].firstLink; l != 0 && g.step(); l = g.links[l-1].next {
				g.passFacts(node, g.links[l-1])
			}
		case len(g.joined) > 0:
			// Publish a membership only when we propagate it. A link added
			// earlier sees it here, and a later link sees it in link().
			m := g.joined[len(g.joined)-1]
			g.joined = g.joined[:len(g.joined)-1]
			g.memberships = append(g.memberships, membership{site: m.site, next: g.nodes[m.node].firstSite})
			g.nodes[m.node].firstSite = int32(len(g.memberships)) // #nosec G115 -- bounded by maxState
			for l := g.nodes[m.node].firstLink; l != 0 && g.step(); l = g.links[l-1].next {
				g.passSite(m.site, g.links[l-1])
			}
		case g.index.joiner.exhausted():
			// A failed lookup cannot invalidate unrelated proofs.
			// Finish propagating them before reporting the gap.
			g.err = errLocalityState
		default:
			return g.ctx.Err()
		}
	}
	if err := g.ctx.Err(); err != nil {
		return err
	}
	return g.err
}

// expr returns the node of an expression, scheduling its parts.
func (g *pathGraph) expr(e, scope ast.Vertex) int32 {
	var wrappers []ast.Vertex
	node := int32(-1)
	for node < 0 {
		if known, ok := g.exprs[e]; ok {
			node = known
			break
		}
		if !g.step() {
			return 0
		}
		var inner ast.Vertex
		switch v := e.(type) {
		case *ast.ExprBrackets:
			inner = v.Expr
		case *ast.ExprErrorSuppress:
			inner = v.Expr
		case *ast.ExprAssign:
			inner = v.Expr
		case *ast.ExprAssignReference:
			inner = v.Expr
		case *ast.ScalarEncapsedStringBrackets:
			inner = v.Var
		case *ast.ExprVariable:
			node = g.variable(scope, varName(v.Name))
		case *ast.ScalarString, *ast.ScalarEncapsedStringPart, *ast.ScalarEncapsed, *ast.ScalarHeredoc,
			*ast.ScalarEncapsedStringVar, *ast.ExprCastString, *ast.ExprBinaryConcat, *ast.ExprAssignConcat,
			*ast.ExprTernary, *ast.ExprBinaryCoalesce, *ast.ExprAssignCoalesce, *ast.ExprMatch:
			node = g.node(relNone, 0)
			g.exprTasks = append(g.exprTasks, exprTask{e, scope, node})
		case *ast.ExprArrayDimFetch, *ast.ExprArray, *ast.ExprConstFetch, *ast.ExprClassConstFetch, *ast.ExprFunctionCall:
			node = g.unknownNode()
			g.exprTasks = append(g.exprTasks, exprTask{e, scope, node})
		default:
			return g.finish(wrappers, g.unknown)
		}
		wrappers = append(wrappers, e)
		if inner != nil {
			if !g.grow() {
				return 0
			}
			e = inner
		}
	}
	return g.finish(wrappers, node)
}

// finish remembers the node of every expression that stands for it, so a
// chain of nested assignments is walked once and not once per assignment.
func (g *pathGraph) finish(wrappers []ast.Vertex, node int32) int32 {
	for _, e := range wrappers {
		g.exprs[e] = node
	}
	return node
}

// build links a scheduled expression to its parts.
func (g *pathGraph) build(e, scope ast.Vertex, node int32) {
	from := func(parts ...ast.Vertex) {
		for _, part := range parts {
			g.link(g.expr(part, scope), pathLink{kind: linkCopy, to: node})
		}
	}
	switch v := e.(type) {
	case *ast.ScalarString:
		text := v.Value
		if n := len(text); n >= 2 && text[0] == text[n-1] && (text[0] == '\'' || text[0] == '"') {
			text = text[1 : n-1]
		}
		g.text(node, text)
	case *ast.ScalarEncapsedStringPart:
		g.text(node, v.Value)
	case *ast.ScalarEncapsed:
		g.concat(node, v.Parts, scope)
	case *ast.ScalarHeredoc:
		g.concat(node, heredocParts(v.Parts), scope)
	case *ast.ScalarEncapsedStringVar:
		name := g.variable(scope, varName(v.Name))
		if v.Dim == nil {
			g.link(name, pathLink{kind: linkCopy, to: node})
			return
		}
		g.join(node, relUnknown, startsOther)
		g.linkKey(name, keyOf(v.Dim), node)
	case *ast.ExprCastString:
		g.pair(node, g.node(relIdentity, startsEmpty), g.expr(v.Expr, scope))
	case *ast.ExprBinaryConcat:
		g.pair(node, g.expr(v.Left, scope), g.expr(v.Right, scope))
	case *ast.ExprAssignConcat:
		g.pair(node, g.expr(v.Var, scope), g.expr(v.Expr, scope))
	case *ast.ExprTernary:
		if v.IfTrue == nil {
			from(v.Cond, v.IfFalse)
			return
		}
		from(v.IfTrue, v.IfFalse)
	case *ast.ExprBinaryCoalesce:
		from(v.Left, v.Right)
	case *ast.ExprAssignCoalesce:
		from(v.Var, v.Expr)
	case *ast.ExprMatch:
		for _, n := range v.Arms {
			if arm, ok := n.(*ast.MatchArm); ok {
				from(arm.ReturnExpr)
			}
		}
	case *ast.ExprArrayDimFetch:
		g.linkKey(g.expr(v.Var, scope), keyOf(v.Dim), node)
	case *ast.ExprArray:
		g.array(node, v.Items, scope)
	case *ast.ExprConstFetch:
		if g.index.incomplete {
			return
		}
		keys := g.index.constantKeys(v)
		if len(keys) == 1 && len(g.index.constants[keys[0]]) > 0 {
			g.link(g.constant(keys[0]), pathLink{kind: linkCopy, to: node})
		}
	case *ast.ExprClassConstFetch:
		g.classConstant(node, v, scope)
	case *ast.ExprFunctionCall:
		g.callResult(node, v, scope)
	}
}

func (g *pathGraph) text(node int32, text []byte) {
	if len(text) == 0 {
		g.join(node, relIdentity, startsEmpty)
		return
	}
	if !g.work(1 + len(text)/64) {
		return
	}
	relation, err := g.relations.literal(text)
	if err != nil {
		g.err = err
		return
	}
	g.join(node, relation, startsOther)
}

// pair makes node the text of first followed by the text of second.
func (g *pathGraph) pair(node, first, second int32) {
	g.link(first, pathLink{kind: linkLeft, to: node, other: second})
	g.link(second, pathLink{kind: linkRight, to: node, other: first})
}

func (g *pathGraph) concat(node int32, parts []ast.Vertex, scope ast.Vertex) {
	text := g.node(relIdentity, startsEmpty)
	for _, part := range parts {
		if g.err != nil {
			return
		}
		next := g.node(relNone, 0)
		g.pair(next, text, g.expr(part, scope))
		text = next
	}
	g.link(text, pathLink{kind: linkCopy, to: node})
}

// heredocParts removes what the closing marker of a heredoc cuts off: the
// last line break and the marker's own indentation. Only the first line needs
// the latter, since no scheme spans a line break.
func heredocParts(parts []ast.Vertex) []ast.Vertex {
	if len(parts) == 0 {
		return nil
	}
	last, ok := parts[len(parts)-1].(*ast.ScalarEncapsedStringPart)
	if !ok {
		return parts
	}
	cut := bytes.LastIndexByte(last.Value, '\n')
	indent := last.Value[cut+1:]
	out := append([]ast.Vertex(nil), parts...)
	for i, part := range parts {
		s, isText := part.(*ast.ScalarEncapsedStringPart)
		if !isText {
			continue
		}
		text := s.Value
		if i == len(parts)-1 {
			text = text[:max(cut, 0)]
			text = bytes.TrimSuffix(text, []byte("\r"))
		}
		if i == 0 {
			text = bytes.TrimPrefix(text, indent)
		}
		out[i] = &ast.ScalarEncapsedStringPart{Position: s.Position, Value: text}
	}
	return out
}

// requestGlobals hold values a requester chooses.
var requestGlobals = map[string]bool{"_GET": true, "_POST": true, "_REQUEST": true, "_COOKIE": true}

// variable returns the node of a variable in one scope and schedules every
// definition the scope has for it. Parameters, captures and names nothing
// here defines stay unknown.
func (g *pathGraph) variable(scope ast.Vertex, name string) int32 {
	if name == "_SERVER" {
		return g.server
	}
	if requestGlobals[name] {
		return g.requestArray
	}
	key := varKey{scope, name}
	if node, ok := g.variables[key]; ok {
		return node
	}
	node := g.unknownNode()
	g.variables[key] = node
	if g.index.elementRefs[key] {
		writes := g.unknownNode()
		g.writes[node] = writes
		g.link(writes, pathLink{kind: linkCopy, to: node})
	}
	for _, i := range g.index.variables[key] {
		if !g.step() {
			break
		}
		if !g.defined[i] {
			g.defined[i] = true
			g.definitions = append(g.definitions, i)
		}
	}
	return node
}

func (d definition) elementReference() string {
	_, element := d.expr.(*ast.ExprArrayDimFetch)
	if d.kind != defineForeachReference && (d.kind != defineReference || !element) {
		return ""
	}
	if v, ok := d.target.(*ast.ExprVariable); ok {
		if name := varName(v.Name); name != "_SERVER" && !requestGlobals[name] {
			return name
		}
	}
	return ""
}

func (g *pathGraph) destination(scope ast.Vertex, name string) int32 {
	node := g.variable(scope, name)
	if writes, ok := g.writes[node]; ok {
		return writes
	}
	return node
}

func (g *pathGraph) define(d definition) {
	value := func() int32 { return g.expr(d.expr, d.scope) }
	put := func(target ast.Vertex, value int32) {
		g.assignTasks = append(g.assignTasks, assignTask{target, d.scope, value})
	}
	// Reading through a reference does not write the value back. In
	// particular, foreach must not copy each element over every sibling.
	bind := func(from int32) int32 {
		target := g.expr(d.target, d.scope)
		if d.elementReference() != "" {
			g.link(from, pathLink{kind: linkCopy, to: target})
			return g.writes[target]
		}
		put(d.target, from)
		return target
	}
	switch d.kind {
	case defineAssign:
		put(d.target, value())
	case defineArrayReferences:
		put(d.target, value())
		g.reverseReferences(d.expr, g.expr(d.target, d.scope), d.scope, false)
	case defineListReferences:
		put(d.target, value())
		array, site := g.newArray()
		g.reverseReferences(d.target, site, d.scope, true)
		put(d.expr, array)
	case defineConcat:
		text := g.node(relNone, 0)
		g.pair(text, g.expr(d.target, d.scope), value())
		put(d.target, text)
	case defineReference:
		put(d.expr, bind(value()))
	case defineForeach, defineForeachReference:
		element := g.node(relUnknown, startsOther)
		g.link(value(), pathLink{kind: linkAnyElement, to: element})
		if d.kind == defineForeachReference {
			g.writeElement(d.expr, d.scope, arrayKey{}, bind(element))
		} else {
			put(d.target, element)
		}
	}
}

// assign gives a target a value.
func (g *pathGraph) assign(target, scope ast.Vertex, value int32) {
	switch v := target.(type) {
	case *ast.ExprVariable:
		if name := varName(v.Name); name != "" && !requestGlobals[name] && name != "_SERVER" {
			g.link(value, pathLink{kind: linkCopy, to: g.destination(scope, name)})
		}
	case *ast.ExprArrayDimFetch:
		g.writeElement(v.Var, scope, keyOf(v.Dim), value)
	case *ast.ExprList:
		g.destructure(v.Items, scope, value)
	case *ast.ExprArray:
		g.destructure(v.Items, scope, value)
	}
}

// writeElement stores value under key in base, a variable or an element of
// one. All such writes to a variable share one array of its own, so a copy
// made earlier or later keeps its own elements.
func (g *pathGraph) writeElement(base, scope ast.Vertex, key arrayKey, value int32) {
	keys := []arrayKey{key}
	for g.step() {
		dim, ok := base.(*ast.ExprArrayDimFetch)
		if !ok {
			break
		}
		keys = append(keys, keyOf(dim.Dim))
		base = dim.Var
	}
	v, ok := base.(*ast.ExprVariable)
	if !ok || varName(v.Name) == "" || requestGlobals[varName(v.Name)] || varName(v.Name) == "_SERVER" {
		return
	}
	owner := varKey{scope, varName(v.Name)}
	site, ok := g.owned[owner]
	if !ok {
		var array int32
		array, site = g.newArray()
		g.sites[site].unordered = true
		g.owned[owner] = site
		g.link(array, pathLink{kind: linkCopy, to: g.destination(scope, owner.name)})
	}
	for i := len(keys) - 1; i > 0 && g.step(); i-- {
		at := siteKey{site, keys[i]}
		nested, known := g.nested[at]
		if !known {
			var array int32
			array, nested = g.newArray()
			g.sites[nested].unordered = true
			g.nested[at] = nested
			g.store(site, keys[i], array)
		}
		site = nested
	}
	g.store(site, key, value)
}

func (g *pathGraph) destructure(items []ast.Vertex, scope ast.Vertex, value int32) {
	for i, n := range items {
		if !g.step() {
			return
		}
		item, ok := n.(*ast.ExprArrayItem)
		if !ok || item.Val == nil {
			continue
		}
		key := arrayKey{text: strconv.Itoa(i), known: true}
		if item.Key != nil {
			key = keyOf(item.Key)
		}
		element := g.unknownNode()
		g.linkKey(value, key, element)
		g.assignTasks = append(g.assignTasks, assignTask{item.Val, scope, element})
	}
}

func (g *pathGraph) linkKey(array int32, key arrayKey, to int32) {
	if !key.known {
		g.link(array, pathLink{kind: linkAnyElement, to: to})
		return
	}
	g.keys = append(g.keys, key.text)
	g.link(array, pathLink{kind: linkElement, to: to, other: int32(len(g.keys) - 1)}) // #nosec G115 -- one per link
}

// requestServerKeys are the server variables a requester controls from their
// first byte. Keys that start with HTTP_ are request headers.
var requestServerKeys = map[string]bool{
	"QUERY_STRING": true, "REQUEST_URI": true,
	"PHP_AUTH_USER": true, "PHP_AUTH_PW": true, "PHP_AUTH_DIGEST": true,
}

func (g *pathGraph) constant(key string) int32 {
	if node, ok := g.constants[key]; ok {
		return node
	}
	node := g.unknownNode()
	g.constants[key] = node
	g.constantValues(node, g.index.constants[key])
	return node
}

func (g *pathGraph) constantValues(node int32, defs []constantDef) {
	for _, def := range defs {
		if !g.step() {
			return
		}
		g.link(g.expr(def.expr, def.scope), pathLink{kind: linkCopy, to: node})
	}
}

func (g *pathGraph) classConstant(node int32, read *ast.ExprClassConstFetch, scope ast.Vertex) {
	member, form := nameOf(read.Const)
	names := g.index.contexts[read]
	if g.index.incomplete || form == nameNone || names == nil {
		return
	}
	var classes []ast.Vertex
	override := false
	switch keyword := calleeName(read.Class); keyword {
	case "self", "static", "parent":
		for scope != nil && g.index.classes[scope] == nil && g.step() {
			if _, function := scope.(*ast.StmtFunction); function {
				return
			}
			scope = g.tree.parent[scope]
		}
		class := g.index.classes[scope]
		if class == nil {
			return
		}
		override = keyword == "static"
		classes = []ast.Vertex{scope}
		if keyword == "parent" {
			if !g.work(1 + len(class.parent)/64) {
				return
			}
			classes = g.index.classNames[class.parent]
		}
	default:
		classes = g.index.classNames[names.className(read.Class)]
	}
	for _, class := range classes {
		if !g.work(1 + len(member)/64) {
			return
		}
		g.link(g.classMember(classMember{class, member, override}), pathLink{kind: linkCopy, to: node})
	}
}

// classMember returns the value of a class constant: the nearest definition
// up the class hierarchy and, with override, every definition below it.
func (g *pathGraph) classMember(key classMember) int32 {
	if node, ok := g.classMembers[key]; ok {
		return node
	}
	node := g.unknownNode()
	g.classMembers[key] = node
	g.eachClass(key.class, func(class *classDef) (names []string) {
		if !g.work(1 + len(key.name)/64) {
			return nil
		}
		defs := class.consts[key.name]
		g.constantValues(node, defs)
		if len(defs) > 0 {
			return nil
		}
		return class.parents
	}, g.index.classNames)
	if key.override {
		g.eachClass(key.class, func(class *classDef) []string {
			if !g.work(1 + len(key.name)/64) {
				return nil
			}
			g.constantValues(node, class.consts[key.name])
			if class.name == "" {
				return nil
			}
			return []string{class.name}
		}, g.index.subclasses)
	}
	return node
}

// eachClass visits a class and the classes reached from it. visit returns the
// names to go on to, which reached turns into classes. A file can declare one
// name many times and list it many times, so each name is followed once.
func (g *pathGraph) eachClass(from ast.Vertex, visit func(*classDef) []string, reached map[string][]ast.Vertex) {
	work := []ast.Vertex{from}
	followed := map[string]bool{}
	for len(work) > 0 && g.step() {
		class := g.index.classes[work[len(work)-1]]
		work = work[:len(work)-1]
		for _, name := range visit(class) {
			if !g.work(1 + len(name)/64) {
				return
			}
			if !followed[name] {
				followed[name] = true
				if !g.work(1 + len(reached[name])) {
					return
				}
				work = append(work, reached[name]...)
			}
		}
	}
}

// callResult models the few calls whose result names the same target as their
// input, or holds request values.
func (g *pathGraph) callResult(node int32, read *ast.ExprFunctionCall, scope ast.Vertex) {
	call := g.calls.resolve(read)
	name := calleeName(call.Function)
	if g.index.incomplete || g.index.shadowed(read, name) {
		return
	}
	switch {
	case name == "getallheaders" || name == "apache_request_headers":
		g.link(g.requestArray, pathLink{kind: linkCopy, to: node})
	case pathTransforms[name] != "":
		if path, certain := boundArg(call.Args, 0, pathTransforms[name]); certain {
			g.link(g.expr(path[0], scope), pathLink{kind: linkTransform, to: node})
		}
	}
}
