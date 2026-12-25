package phptaint

import (
	"bytes"
	"context"
	"hash/maphash"
	"math"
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

// fetchGrades holds the calls that return content from a path resolved to a
// remote or request-supplied address, by source span.
type fetchGrades map[nodeSpan]gradeSet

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
		if argLocality(path[0]) == localityRemote {
			continue
		}
		if text, plain := literalText(path[0]); plain && !hasRemoteScheme(text) {
			continue
		}
		out = append(out, call)
	}
	return out
}

// pathNode is one value: an expression, a variable of one scope, a constant or
// the elements of an array. Its facts only grow.
type pathNode struct {
	relation    int32
	firstLink   int32 // 1-based index into links
	firstSite   int32 // 1-based index into memberships
	starts      starts
	plainStarts starts // path beginnings without decoder results
	queued      bool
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
	linkBuilt                      // to can be from, which a function put together
	linkFold                       // from is argument other of the decoder call to
	linkImplode                    // from is the array of the implode call to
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
	plainOnly    bool    // reached through an intermediate or overwritten value
	unordered    bool    // the numeric order depends on prior writes or spreads
	projection   *spreadView
	unpacked     int32 // solved call arguments held by a variadic parameter
}

// Unpacking preserves string keys and renumbers integer keys in insertion
// order. Views share the original storage, including any late joins.
type spreadView struct {
	site   int32
	offset int
}

// Even the smallest integer key advances to at least MinInt+1.
const unknownOffset = math.MinInt

type exprTask struct {
	expr  ast.Vertex
	scope *frame
	node  int32
}

type siteKey struct {
	site int32
	key  arrayKey
}

type assignTask struct {
	target ast.Vertex
	scope  *frame
	value  int32
}

type defineTask struct {
	index int32
	scope *frame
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

	nodes []pathNode
	// plain holds the relation a value has without what escapes and decoders
	// add to it, where that differs.
	plain              map[int32]int32
	texts              textFacts
	links              []pathLink
	keys               []string // element keys, referenced by pathLink.other
	memberships        []membership
	members            map[nodeMember]bool
	sites              []arraySite
	spreads            map[spreadView]int32
	spreadSpecs        []spreadSpec
	counts             map[spreadSizeKey]int
	layouts            map[int32][]unpackPart
	server, serverSite int32

	helpers      *helperIndex
	frames       map[ast.Vertex]*frame // the unbound frame of each declaration
	bound        map[frameKey]*frame   // the frames of calls
	repeatSeed   maphash.Seed
	repeatSites  map[siteDepth]uint64
	parameters   map[ast.Vertex]map[string]parameter
	loose        bool                 // some call passes arguments that could not be matched
	exprs        map[ast.Vertex]int32 // expressions of unbound frames
	heredocs     map[*ast.ScalarHeredoc][]ast.Vertex
	writes       map[int32]int32 // explicit writes to references that can select multiple elements
	constants    map[string]int32
	classMembers map[classMember]int32
	nested       map[siteKey]int32 // the same for writes below an element
	defined      []bool            // definitions unbound frames have scheduled
	definitions  []defineTask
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
		frames: map[ast.Vertex]*frame{}, bound: map[frameKey]*frame{},
		repeatSeed: maphash.MakeSeed(), repeatSites: map[siteDepth]uint64{},
		parameters: map[ast.Vertex]map[string]parameter{}, writes: map[int32]int32{}, constants: map[string]int32{},
		classMembers: map[classMember]int32{},
		nested:       map[siteKey]int32{}, defined: make([]bool, len(index.definitions)),
		maxState: maxLocalityState, maxSteps: maxLocalitySteps,
	}
	g.relations.grow = g.grow
	g.plain = map[int32]int32{}
	g.texts = newTextFacts(calls)
	g.spreads = map[spreadView]int32{}
	g.layouts = map[int32][]unpackPart{}
	g.counts = map[spreadSizeKey]int{}
	g.heredocs = map[*ast.ScalarHeredoc][]ast.Vertex{}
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
	g.nodes = append(g.nodes, pathNode{relation: relation, starts: s, plainStarts: s})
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
	to := g.sites[site].unkeyed
	if key.known {
		_, exists := g.sites[site].keyed[key.text]
		to = g.element(site, key.text)
		// A dynamic read or foreach must see losses recorded on the
		// element after all writes to the same key have settled.
		if !exists {
			g.link(to, pathLink{kind: linkCopy, to: g.sites[site].any})
		}
		if _, numeric := arrayIndex(key.text); numeric && !exists {
			g.sites[site].numbers = append(g.sites[site].numbers, to)
		}
	} else {
		g.link(value, pathLink{kind: linkCopy, to: g.sites[site].any})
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
	g.eachText(from, func(text int32) {
		if g.step() {
			g.passText(from, text, l)
		}
	})
}

// join adds facts to a node.
func (g *pathGraph) join(node, relation int32, s starts) { g.joinPlain(node, relation, relation, s, s) }

func (g *pathGraph) plainOf(node int32) int32 {
	if plain, ok := g.plain[node]; ok {
		return plain
	}
	return g.nodes[node].relation
}

func (g *pathGraph) joinPlain(node, relation, plain int32, s, plainStarts starts) {
	if !g.step() {
		return
	}
	if g.texts.muted[node] {
		relation = relUnknown
		s = startsOther | s&startsParam
	}
	plainStarts &^= startsCut | startsGrown
	n := &g.nodes[node]
	united, err := g.relations.union(n.relation, relation)
	old := g.plainOf(node)
	merged := united
	if err == nil && (old != n.relation || plain != relation) {
		merged, err = g.relations.union(old, plain)
	}
	if err != nil {
		g.err = err
		return
	}
	if united == n.relation && merged == old && n.starts|s == n.starts && n.plainStarts|plainStarts == n.plainStarts {
		return
	}
	n.relation, n.starts = united, n.starts|s
	n.plainStarts |= plainStarts
	if merged != united {
		g.plain[node] = merged
	} else {
		delete(g.plain, node)
	}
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
		g.joinPlain(l.to, n.relation, g.plainOf(from), n.starts, n.plainStarts)
	case linkBuilt:
		g.foldInput(l.to, n.starts)
		g.joinPlain(l.to, n.relation, relUnknown, n.starts, startsOther)
	case linkFold:
		g.foldInput(g.texts.folds[l.to].out, n.starts)
	case linkImplode:
		g.foldInput(g.texts.implodes[l.to].out, n.starts&(startsParam|startsGrown))
	case linkTransform:
		// The result is another path under the same scheme or request value.
		derived := func(relation int32) int32 {
			if g.relations.remote(relation) {
				return relRemote
			}
			return relUnknown
		}
		g.joinPlain(l.to, derived(n.relation), derived(g.plainOf(from)), startsOther|n.starts&(startsRequest|startsParam), startsOther|n.plainStarts&(startsRequest|startsParam))
	case linkLeft, linkRight:
		first, second := n, g.nodes[l.other]
		plain, other := g.plainOf(from), g.plainOf(l.other)
		if l.kind == linkRight {
			first, second = second, first
			plain, other = other, plain
		}
		if first.relation == relNone || second.relation == relNone {
			return
		}
		relation, err := g.relations.compose(first.relation, second.relation)
		if err == nil && (plain != first.relation || other != second.relation) {
			plain, err = g.relations.compose(plain, other)
		} else {
			plain = relation
		}
		if err != nil {
			g.err = err
			return
		}
		g.joinPlain(l.to, relation, plain, first.starts.then(second.starts), first.plainStarts.then(second.plainStarts))
	default:
		// A parameter can be an array only the caller knows.
		if flags := n.starts & (startsParam | startsGrown); flags != 0 {
			g.join(l.to, relUnknown, startsOther|flags)
		}
	}
}

func (g *pathGraph) passSite(site int32, l pathLink) {
	// A variadic parameter keeps the original argument list. Only a
	// positional read needs to interpret its unpacking order.
	if args := g.sites[site].unpacked; args != 0 {
		switch l.kind {
		case linkElement:
			if index, ok := arrayIndex(g.keys[l.other]); ok && index >= 0 && index < MaxSourceBytes {
				g.readArgument(args, index, "", l.to)
				return
			}
			fallthrough
		case linkAnyElement, linkSpread:
			g.link(args, l)
			return
		}
	}
	switch l.kind {
	case linkCopy:
		g.member(l.to, site)
	case linkSpread:
		spec := g.spreadSpecs[l.other]
		g.spread(l.to, g.spreadSource(site, spec), spec.offset)
	case linkAnyElement:
		if !g.isServerSite(site) {
			g.link(g.sites[site].any, pathLink{kind: linkCopy, to: l.to})
		}
	case linkElement:
		g.passElement(site, g.keys[l.other], l.to)
	case linkImplode:
		g.implode(l.to, site)
	case linkFold, linkLeft, linkRight:
		// PHP writes an array inside a text as the word Array.
		if g.texts.on && !g.sites[site].plainOnly {
			g.texts.undecoded = true
		}
	}
}

func (g *pathGraph) isServerSite(site int32) bool {
	return site == g.serverSite || g.sites[site].plainOnly && site == g.texts.plainSites[g.serverSite]
}

func (g *pathGraph) spread(to, site int32, offset int) {
	if g.isServerSite(site) {
		g.member(to, site)
		return
	}
	if view := g.sites[site].projection; view != nil {
		site = view.site
		// A spread that began at zero keeps its numeric positions. A
		// preceding set of numeric keys may itself be renumbered.
		if view.offset != 0 {
			offset = unknownOffset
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
		g.sites[id].plainOnly = g.sites[site].plainOnly
		g.spreads[key] = id
	}
	g.member(to, id)
}

func (g *pathGraph) passElement(site int32, key string, to int32) {
	if !g.work(1 + len(key)/64) {
		return
	}
	if g.isServerSite(site) {
		if requestServerKeys[key] || strings.HasPrefix(key, "HTTP_") && len(key) > 5 {
			if g.sites[site].plainOnly {
				g.joinPlain(to, relUnknown, relUnknown, startsOther, startsRequest)
			} else {
				g.join(to, relUnknown, startsRequest)
			}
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
	if numeric && view != nil && index < view.offset {
		return
	}
	copyTo(a.unkeyed)
	if numeric && index >= 0 && a.numeric != 0 {
		copyTo(a.numeric)
	}
	if numeric && view != nil {
		if view.offset == unknownOffset && index < 0 {
			return
		}
		if view.offset == unknownOffset || a.unordered {
			for _, n := range a.numbers {
				if g.err != nil {
					return
				}
				copyTo(n)
			}
		} else if pos := index - view.offset; pos >= 0 && pos < len(a.numbers) {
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
			t := g.definitions[len(g.definitions)-1]
			g.definitions = g.definitions[:len(g.definitions)-1]
			g.define(g.index.definitions[t.index], t.scope)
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
			if g.texts.muted[m.node] {
				m.site = g.plainSite(m.site)
				if g.err != nil {
					return g.err
				}
			}
			g.memberships = append(g.memberships, membership{site: m.site, next: g.nodes[m.node].firstSite})
			g.nodes[m.node].firstSite = int32(len(g.memberships)) // #nosec G115 -- bounded by maxState
			for l := g.nodes[m.node].firstLink; l != 0 && g.step(); l = g.links[l-1].next {
				g.passSite(m.site, g.links[l-1])
			}
		case len(g.texts.queue) > 0:
			at := g.texts.queue[0]
			g.texts.queue = g.texts.queue[1:]
			g.publishText(at)
		case len(g.texts.withheld) > 0:
			// Wait for replacements and complete runs to settle. If no text
			// survived, signal the loss only to downstream decoders.
			for _, whole := range g.texts.withheld {
				if !g.step() {
					break
				}
				if g.texts.count[whole] == 0 && g.nodes[whole].starts&(startsCut|startsParam) == 0 {
					if _, count := g.actualArrays(whole); count == 0 {
						g.join(whole, relNone, startsGrown)
					}
				}
			}
			g.texts.withheld = nil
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
func (g *pathGraph) expr(e ast.Vertex, scope *frame) int32 {
	var wrappers []ast.Vertex
	node := int32(-1)
	for node < 0 {
		if known, ok := scope.exprs[e]; ok {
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
			if !g.chargeName(v.Name) || scope.args.scope != nil && !g.grow() {
				return 0
			}
			node = g.readVariable(scope, v, varName(v.Name))
		case *ast.ScalarString:
			// Literal bytes are independent of the invocation. Unescape
			// them once even if a large literal occurs in a shared helper.
			var known bool
			if node, known = g.exprs[e]; !known {
				node = g.node(relNone, 0)
				g.exprs[e] = node
				g.exprTasks = append(g.exprTasks, exprTask{e, scope, node})
			}
		case *ast.ScalarEncapsed, *ast.ScalarHeredoc,
			*ast.ScalarEncapsedStringVar, *ast.ExprCastString, *ast.ExprBinaryConcat, *ast.ExprAssignConcat,
			*ast.ExprTernary, *ast.ExprBinaryCoalesce, *ast.ExprAssignCoalesce, *ast.ExprMatch:
			node = g.node(relNone, 0)
			g.exprTasks = append(g.exprTasks, exprTask{e, scope, node})
		case *ast.ExprArrayDimFetch, *ast.ExprArray, *ast.ExprConstFetch, *ast.ExprClassConstFetch, *ast.ExprFunctionCall:
			node = g.unknownNode()
			g.exprTasks = append(g.exprTasks, exprTask{e, scope, node})
		default:
			return scope.finish(wrappers, g.unknown)
		}
		wrappers = append(wrappers, e)
		if inner != nil {
			if !g.grow() {
				return 0
			}
			e = inner
		}
	}
	return scope.finish(wrappers, node)
}

// finish remembers the node of every expression that stands for it, so a
// chain of nested assignments is walked once and not once per assignment.
func (f *frame) finish(wrappers []ast.Vertex, node int32) int32 {
	for _, e := range wrappers {
		f.exprs[e] = node
	}
	return node
}

// build links a scheduled expression to its parts.
func (g *pathGraph) build(e ast.Vertex, scope *frame, node int32) {
	from := func(parts ...ast.Vertex) {
		for _, part := range parts {
			g.link(g.expr(part, scope), pathLink{kind: linkCopy, to: node})
		}
	}
	switch v := e.(type) {
	case *ast.ScalarString:
		if text, quote := quoted(v.Value); quote != 0 {
			g.literal(node, text, quote, false)
		} else {
			g.text(node, text)
		}
	case *ast.ScalarEncapsed:
		g.concat(node, v.Parts, scope, '"', false)
	case *ast.ScalarHeredoc:
		parts, known := g.heredocs[v]
		if !known {
			if span, ok := spanOf(v); ok && !g.work(1+(span.end-span.start)/64) {
				return
			}
			parts = heredocParts(v.Parts)
			g.heredocs[v] = parts
		}
		nowdoc := v.OpenHeredocTkn != nil && bytes.IndexByte(v.OpenHeredocTkn.Value, '\'') >= 0
		g.concat(node, parts, scope, 0, nowdoc)
	case *ast.ScalarEncapsedStringVar:
		if !g.chargeName(v.Name) {
			return
		}
		name := g.readVariable(scope, v, varName(v.Name))
		if v.Dim == nil {
			g.link(name, pathLink{kind: linkCopy, to: node})
			return
		}
		g.join(node, relUnknown, startsOther)
		g.linkKey(name, g.keyOf(v.Dim), node)
	case *ast.ExprCastString:
		g.pair(node, g.emptyNode(), g.expr(v.Expr, scope))
	case *ast.ExprBinaryConcat:
		g.pair(node, g.expr(v.Left, scope), g.expr(v.Right, scope))
	case *ast.ExprAssignConcat:
		g.pair(node, g.expr(v.Var, scope), g.expr(v.Expr, scope))
		if g.setsFirst(v, scope) {
			g.pair(node, g.unsetStart(), g.expr(v.Expr, scope))
		}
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
			if !g.step() {
				return
			}
			if arm, ok := n.(*ast.MatchArm); ok {
				from(arm.ReturnExpr)
			}
		}
	case *ast.ExprArrayDimFetch:
		g.linkKey(g.expr(v.Var, scope), g.keyOf(v.Dim), node)
	case *ast.ExprArray:
		g.array(node, v.Items, scope)
	case *ast.ExprConstFetch:
		if g.index.incomplete || !g.chargeName(v.Const) {
			return
		}
		keys := g.index.constantKeys(v)
		if len(keys) == 1 && len(g.index.constants[keys[0]]) > 0 {
			g.link(g.constant(keys[0]), pathLink{kind: linkCopy, to: node})
		}
	case *ast.ExprClassConstFetch:
		if g.chargeName(v.Class) && g.chargeName(v.Const) {
			g.classConstant(node, v, scope)
		}
	case *ast.ExprFunctionCall:
		if g.chargeName(v.Function) && g.work(len(v.Args)+1) {
			g.callResult(node, v, scope)
		}
	}
}

// quoted removes the delimiters of a string literal, and returns which.
func quoted(text []byte) ([]byte, byte) {
	if len(text) >= 3 && lowerASCII(text[0]) == 'b' && (text[1] == '"' || text[1] == '\'') {
		text = text[1:]
	}
	if n := len(text); n >= 2 && text[0] == text[n-1] && (text[0] == '\'' || text[0] == '"') {
		return text[1 : n-1], text[0]
	}
	return text, 0
}

// pair makes node the text of first followed by the text of second.
func (g *pathGraph) pair(node, first, second int32) {
	g.link(first, pathLink{kind: linkLeft, to: node, other: second})
	g.link(second, pathLink{kind: linkRight, to: node, other: first})
}

// concat joins the parts of an interpolated string.
func (g *pathGraph) concat(node int32, parts []ast.Vertex, scope *frame, quote byte, raw bool) {
	text := int32(-1)
	if len(parts) < 2 {
		text = g.emptyNode()
	}
	for _, part := range parts {
		if g.err != nil {
			return
		}
		var value int32
		if s, ok := part.(*ast.ScalarEncapsedStringPart); ok {
			var known bool
			if value, known = g.exprs[part]; !known {
				value = g.node(relNone, 0)
				g.exprs[part] = value
				g.literal(value, s.Value, quote, raw)
			}
		} else {
			value = g.expr(part, scope)
		}
		if text < 0 {
			text = value
			continue
		}
		next := g.node(relNone, 0)
		g.pair(next, text, value)
		text = next
	}
	g.link(text, pathLink{kind: linkCopy, to: node})
}

// heredocParts removes what the closing marker of a heredoc cuts off: the
// last line break and the marker's own indentation on every line.
func heredocParts(parts []ast.Vertex) []ast.Vertex {
	if len(parts) == 0 {
		return nil
	}
	last, ok := parts[len(parts)-1].(*ast.ScalarEncapsedStringPart)
	if !ok {
		return parts
	}
	cut := bytes.LastIndexAny(last.Value, "\r\n")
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
		if len(indent) > 0 {
			text = stripHeredocIndent(text, indent, i == 0)
		}
		out[i] = &ast.ScalarEncapsedStringPart{Position: s.Position, Value: text}
	}
	return out
}

// Only the first part starts at a line boundary. PHP strips even a
// shorter prefix on a blank line and keeps any extra whitespace.
func stripHeredocIndent(text, indent []byte, first bool) []byte {
	out := make([]byte, 0, len(text))
	for len(text) > 0 {
		if first {
			for _, c := range indent {
				if len(text) == 0 || text[0] != c {
					break
				}
				text = text[1:]
			}
		}
		end := bytes.IndexAny(text, "\r\n")
		if end < 0 {
			return append(out, text...)
		}
		out = append(out, text[:end+1]...)
		text = text[end+1:]
		first = true
	}
	return out
}

// requestGlobals hold values a requester chooses.
var requestGlobals = map[string]bool{"_GET": true, "_POST": true, "_REQUEST": true, "_COOKIE": true}

// variable returns the node of a variable in one scope and schedules every
// definition the scope has for it. Captures and names nothing here defines
// stay unknown, and so does a parameter in an unbound frame.
func (g *pathGraph) variable(scope *frame, name string) int32 {
	if name == "_SERVER" {
		return g.server
	}
	if requestGlobals[name] {
		return g.requestArray
	}
	if node, ok := scope.variables[name]; ok {
		return node
	}
	node := g.unknownNode()
	scope.variables[name] = node
	key := varKey{scope.decl, name}
	if g.index.elementRefs[key] {
		writes := g.unknownNode()
		g.writes[node] = writes
		g.link(writes, pathLink{kind: linkCopy, to: node})
	}
	g.bindParameter(scope, name, node)
	for _, i := range g.index.variables[key] {
		if !g.step() {
			break
		}
		if !g.scheduled(scope, i) {
			g.definitions = append(g.definitions, defineTask{i, scope})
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

func (g *pathGraph) destination(scope *frame, name string) int32 {
	node := g.variable(scope, name)
	if writes, ok := g.writes[node]; ok {
		return writes
	}
	return node
}

func (g *pathGraph) define(d definition, scope *frame) {
	value := func() int32 { return g.expr(d.expr, scope) }
	put := func(target ast.Vertex, value int32) {
		g.assignTasks = append(g.assignTasks, assignTask{target, scope, value})
	}
	// Reading through a reference does not write the value back. In
	// particular, foreach must not copy each element over every sibling.
	bind := func(from int32) int32 {
		target := g.expr(d.target, scope)
		if d.elementReference() != "" {
			g.link(from, pathLink{kind: linkCopy, to: target})
			return g.writes[target]
		}
		put(d.target, from)
		return target
	}
	switch d.kind {
	case defineAssign:
		if parts := g.run(d.node, scope); g.texts.on && len(parts) > 0 {
			put(d.target, g.withoutText(value()))
			put(d.target, g.runText(scope, d.target, value(), parts[1:]))
		} else {
			put(d.target, value())
		}
	case defineArrayReferences:
		put(d.target, value())
		g.reverseReferences(d.expr, g.expr(d.target, scope), scope, false)
	case defineListReferences:
		put(d.target, value())
		array, site := g.newArray()
		g.reverseReferences(d.target, site, scope, true)
		put(d.expr, array)
	case defineConcat:
		if g.texts.on {
			first := g.index.appended[d.node]
			if parts := g.run(first, scope); len(parts) > 0 {
				// A run starting with an assignment is handled above.
				if first == d.node {
					put(d.target, g.runText(scope, d.target, g.unsetStart(), parts))
				}
				return
			}
		}
		text := g.node(relNone, 0)
		g.pair(text, g.expr(d.target, scope), value())
		put(d.target, text)
		if g.setsFirst(d.node, scope) {
			whole := g.node(relNone, 0)
			g.pair(whole, g.unsetStart(), value())
			put(d.target, whole)
		}
	case defineReference:
		put(d.expr, bind(value()))
	case defineForeach, defineForeachReference:
		element := g.node(relUnknown, startsOther)
		g.link(value(), pathLink{kind: linkAnyElement, to: element})
		if d.kind == defineForeachReference {
			g.writeElement(d.expr, scope, arrayKey{}, bind(element))
		} else {
			put(d.target, element)
		}
	}
}

// An unset variable adds no text. It may still come from an including
// file, so a request appended to it cannot prove the path starts there.
func (g *pathGraph) unsetStart() int32 {
	node := g.node(relIdentity, startsOther)
	g.addText(node, emptyText)
	return node
}

// A fetch or nested assignment can schedule a read before the run itself.
// Give that read a stable node and connect it when the prefix is ready.
func (g *pathGraph) readVariable(scope *frame, read ast.Vertex, name string) int32 {
	base := g.variable(scope, name)
	if !g.texts.on {
		return base
	}
	appendExpr := g.index.reads[read]
	if appendExpr == nil || len(g.run(g.index.appended[appendExpr], scope)) == 0 {
		return base
	}
	return g.prefixRead(scope, appendExpr.Expr, base)
}

// All reads in one append must pick the same prefix alternative.
func (g *pathGraph) prefixRead(scope *frame, part ast.Vertex, base int32) int32 {
	if node, ok := scope.prefixes[part]; ok {
		return node
	}
	if !g.grow() {
		return 0
	}
	if scope.prefixes == nil {
		scope.prefixes = map[ast.Vertex]int32{}
	}
	node := g.node(relNone, 0)
	scope.prefixes[part] = node
	g.link(g.withoutText(base), pathLink{kind: linkCopy, to: node})
	g.texts.withheld = append(g.texts.withheld, node)
	return node
}

// runText passes the whole run to decoders. Keep the existing unordered
// append relations separately so ordinary path proofs survive.
func (g *pathGraph) runText(scope *frame, target ast.Vertex, prefix int32, parts []ast.Vertex) int32 {
	base := g.expr(target, scope)
	for _, part := range parts {
		if g.err != nil {
			return 0
		}
		if g.index.selfRead[part] {
			read := g.prefixRead(scope, part, base)
			g.link(prefix, pathLink{kind: linkCopy, to: read})
			prefix = read
		}
		value := g.expr(part, scope)
		unordered := g.node(relNone, 0)
		g.texts.muted[unordered] = true
		g.pair(unordered, base, value)
		g.assignTasks = append(g.assignTasks, assignTask{target, scope, unordered})
		next := g.node(relNone, 0)
		g.pair(next, prefix, value)
		prefix = next
	}
	g.texts.withheld = append(g.texts.withheld, prefix)
	return prefix
}

// assign gives a target a value.
func (g *pathGraph) assign(target ast.Vertex, scope *frame, value int32) {
	switch v := target.(type) {
	case *ast.ExprVariable:
		if !g.chargeName(v.Name) {
			return
		}
		if name := varName(v.Name); name != "" && !requestGlobals[name] && name != "_SERVER" {
			g.link(value, pathLink{kind: linkCopy, to: g.destination(scope, name)})
		}
	case *ast.ExprArrayDimFetch:
		g.writeElement(v.Var, scope, g.keyOf(v.Dim), value)
	case *ast.ExprList:
		g.destructure(v.Items, scope, value)
	case *ast.ExprArray:
		g.destructure(v.Items, scope, value)
	}
}

// writeElement stores value under key in base, a variable or an element of
// one. All such writes to a variable share one array of its own, so a copy
// made earlier or later keeps its own elements.
func (g *pathGraph) writeElement(base ast.Vertex, scope *frame, key arrayKey, value int32) {
	keys := []arrayKey{key}
	for g.step() {
		dim, ok := base.(*ast.ExprArrayDimFetch)
		if !ok {
			break
		}
		keys = append(keys, g.keyOf(dim.Dim))
		base = dim.Var
	}
	v, ok := base.(*ast.ExprVariable)
	if !ok || !g.chargeName(v.Name) {
		return
	}
	owner := varName(v.Name)
	if owner == "" || requestGlobals[owner] || owner == "_SERVER" {
		return
	}
	site, ok := scope.owned[owner]
	if !ok {
		var array int32
		array, site = g.newArray()
		g.sites[site].unordered = true
		scope.owned[owner] = site
		g.link(array, pathLink{kind: linkCopy, to: g.destination(scope, owner)})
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

func (g *pathGraph) destructure(items []ast.Vertex, scope *frame, value int32) {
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
			key = g.keyOf(item.Key)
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
		g.link(g.expr(def.expr, g.unbound(def.scope)), pathLink{kind: linkCopy, to: node})
	}
}

func (g *pathGraph) classConstant(node int32, read *ast.ExprClassConstFetch, scope *frame) {
	member, form := nameOf(read.Const)
	names := g.index.contexts[read]
	if g.index.incomplete || form == nameNone || names == nil {
		return
	}
	var classes []ast.Vertex
	override := false
	switch keyword := calleeName(read.Class); keyword {
	case "self", "static", "parent":
		owner := g.enclosingClass(scope.decl)
		class := g.index.classes[owner]
		if class == nil {
			return
		}
		override = keyword == "static"
		classes = []ast.Vertex{owner}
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

// enclosingClass is the class-like declaration whose self:: a declaration sees,
// or nil.
func (g *pathGraph) enclosingClass(decl ast.Vertex) ast.Vertex {
	for decl != nil && g.index.classes[decl] == nil && g.step() {
		if _, function := decl.(*ast.StmtFunction); function {
			return nil
		}
		decl = g.tree.parent[decl]
	}
	return decl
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
func (g *pathGraph) callResult(node int32, read *ast.ExprFunctionCall, scope *frame) {
	// Use the canonical spelling already indexed for this call. One short
	// alias can expand to a long import in every invocation of a helper.
	span, _ := spanOf(read)
	name := g.calls.sites[span].name
	if g.index.incomplete || !g.work(1+len(name)/64) || g.index.shadowed(read, name) {
		return
	}
	switch {
	case name == "getallheaders" || name == "apache_request_headers":
		g.link(g.requestArray, pathLink{kind: linkCopy, to: node})
	case pathTransforms[name] != "":
		if path, certain := boundArg(read.Args, 0, pathTransforms[name]); certain {
			g.link(g.expr(path[0], scope), pathLink{kind: linkTransform, to: node})
		}
	default:
		g.decoderCall(node, name, read.Args, scope)
	}
}
