package phptaint

import (
	"sort"
	"strings"
	"sync/atomic"

	"github.com/VKCOM/php-parser/pkg/ast"
	"github.com/VKCOM/php-parser/pkg/visitor"
	"github.com/VKCOM/php-parser/pkg/visitor/traverser"
)

// callSinks are code-execution sinks that appear as ordinary function calls,
// mapped to the parameter that gets executed. assert() evaluates its first
// argument on PHP 7, which hosts still run; create_function() evaluates the
// code in its second argument.
var callSinks = map[string]struct {
	index int
	param string
}{"assert": {0, "assertion"}, "create_function": {1, "code"}}

// alwaysBoolPredicates are PHP builtins whose return type is bool for every
// input. A call to one cannot hand assert() a string to execute.
var alwaysBoolPredicates = map[string]bool{
	"is_array": true, "is_bool": true, "is_callable": true, "is_countable": true,
	"is_double": true, "is_float": true, "is_int": true, "is_integer": true,
	"is_iterable": true, "is_long": true, "is_null": true, "is_numeric": true,
	"is_object": true, "is_resource": true, "is_scalar": true, "is_string": true,
	"is_subclass_of": true, "is_a": true,
	"array_key_exists": true, "in_array": true, "property_exists": true,
	"method_exists": true, "function_exists": true, "class_exists": true,
	"interface_exists": true, "defined": true, "file_exists": true,
	"is_dir": true, "is_file": true, "is_readable": true, "is_writable": true,
	"str_contains": true, "str_starts_with": true, "str_ends_with": true,
	"ctype_digit": true, "ctype_alpha": true, "ctype_alnum": true,
}

// assertArgumentCouldBeString reports whether e's top-level shape permits a
// string value. This is exactly what decides whether assert(e) can execute
// code on any PHP version this analyzer targets: PHP 7 only ever evaluated a
// *string* argument as code, and PHP 8 removed the eval form entirely. A
// logical, comparison, identity, or instanceof expression can only ever
// produce a bool (or, for <=>, an int) -- never a string -- so it is not a
// code-execution sink regardless of what it compares.
//
// The check is shallow by design: only e's own node type is inspected, not
// its operands. assert($a && fetchCode()) must still be excluded, because
// the value actually passed to assert() is the bool && produces, not the
// string one of its operands would have produced on its own.
func assertArgumentCouldBeString(e ast.Vertex) bool {
	// A call to a predicate returns a bool whatever its argument was, so the
	// value assert() receives can never be a string. This stays shallow for
	// the same reason as the operator cases: only the outermost node decides
	// what assert() is actually handed.
	if call, ok := e.(*ast.ExprFunctionCall); ok {
		return !alwaysBoolPredicates[calleeName(call.Function)]
	}
	if _, ok := e.(*ast.ExprEmpty); ok {
		return false
	}
	if _, ok := e.(*ast.ExprIsset); ok {
		return false
	}
	switch e.(type) {
	case *ast.ExprBinaryBooleanAnd, *ast.ExprBinaryBooleanOr,
		*ast.ExprBinaryLogicalAnd, *ast.ExprBinaryLogicalOr, *ast.ExprBinaryLogicalXor,
		*ast.ExprBooleanNot,
		*ast.ExprBinaryEqual, *ast.ExprBinaryNotEqual,
		*ast.ExprBinaryIdentical, *ast.ExprBinaryNotIdentical,
		*ast.ExprBinaryGreater, *ast.ExprBinaryGreaterOrEqual,
		*ast.ExprBinarySmaller, *ast.ExprBinarySmallerOrEqual,
		*ast.ExprBinarySpaceship,
		*ast.ExprInstanceOf:
		return false
	}
	return true
}

// sinkSite is one code-execution construct and the expression it executes.
type sinkSite struct {
	kind string
	expr ast.Vertex
}

// assignSite is a construct other than = or =& that gives its target a value.
type assignSite struct{ node, target, expr ast.Vertex }

type callSite struct {
	name string
	node ast.Vertex
}

// scopeFacts is everything the taint pass needs from one lexical scope.
// Collection is one pass; the analysis reads it repeatedly.
type scopeFacts struct {
	exclude     *spanIndex // nested declarations excluded on both initial and fallback walks
	assigns     []*ast.ExprAssign
	references  []*ast.ExprAssignReference
	compounds   []assignSite // these also keep what the target held
	loops       []*ast.StmtForeach
	returns     []*ast.StmtReturn
	yields      []*ast.StmtReturn
	yieldValues []ast.Vertex
	delegates   []*ast.ExprYieldFrom
	sends       []sentValue
	funcs       []*ast.StmtFunction
	methods     []*ast.StmtClassMethod
	// closures and arrowFuncs hold every closure and arrow function found in
	// this scope. Both are declarations in the same sense funcs and methods
	// are: each gets its own entry in declarationTree (so its span is
	// excluded from the enclosing scope) and its own per-scope analysis in
	// analyze, exactly like a named function's body. Without both halves, a
	// closure parameter or local reassignment that merely shares a name with
	// an outer variable would either borrow that outer variable's taint (if
	// only excluded, never analysed) or stop being examined for its own
	// sinks (if only analysed, never excluded) -- see analyze's closure and
	// arrow-function loops for the second half.
	closures   []*ast.ExprClosure
	arrowFuncs []*ast.ExprArrowFunction
	// classLikes holds every class, interface, trait, and enum declaration
	// (named or anonymous) found in this scope. Their own contents are
	// never read from here directly -- methods are already tracked in
	// methods above -- this list exists only to supply declarationTree
	// with the position span of the class body itself.
	classLikes []ast.Vertex
	sinks      []sinkSite
	callNodes  []*ast.ExprFunctionCall
	callSites  []callSite
	calls      map[string]bool
	declared   map[string]bool // bare names of the functions of the whole file
	vars       map[string]bool
	varNodes   []*ast.ExprVariable
	// compared holds the reads StmtIf proved equal to a quoted string.
	// Shared by every scope, like fetches; see runsUnseenCode.
	compared map[*ast.ExprVariable]bool
	// propNodes holds every property-fetch node (both "->" and "?->") found
	// in this scope, whether it appears as a read or as an assignment
	// target. readVarNodes keys each one to the specific property it fetches
	// (see assignedTargetKey) so a write to one property never taints a read
	// of a different one or of the bare base object.
	propNodes  []ast.Vertex
	properties map[ast.Vertex]string
	// entries names the superglobal entry a variable node is used for.
	entries map[*ast.ExprVariable]superEntry
	created []*ast.ExprNew
	// shared, imports and passes connect this scope to the rest of the
	// file; see sharedFlow. shared covers the property accesses of all scopes.
	shared    map[ast.Vertex]*sharedRef
	imports   []sharedVar
	passes    []passedArg
	iterators map[*ast.StmtForeach]iteratorCall
	writes    []ast.Vertex
	choices   []ast.Vertex // see factVisitor.choice
	discarded []ast.Vertex // calls that are a whole statement
	// fetches grades the whole file's calls whose fetch path was resolved: the
	// fetch itself, or the call to a helper that returns the content. Shared
	// by every scope; see sourceGrades and callGrades.
	fetches       fetchGrades
	helperTargets map[ast.Vertex]ast.Vertex
	// fileWrites holds every call in this scope that writes data to a file.
	// It is the bridge the fetch-write-include dropper relies on:
	// remote content lands in a local file that an include then executes
	// by path, with no variable ever carrying the taint into the sink.
	fileWrites []fileWriteSite
	// saved names the variable that stands for the value in a file of inert
	// code, by the data of the write and the path of the include. Shared by
	// every scope; see indexExports.
	saved          map[ast.Vertex]string
	precisionLoss  map[string]bool
	visited        int
	budgetExceeded bool
	// declTreeCache memoizes declarationTree's result for this scopeFacts
	// instance. Safe to cache: a scopeFacts is fully populated by the
	// traversal in collectScope/collectAll/collectOwnStmts before any
	// caller can reach it and is never mutated afterward, and each
	// instance is freshly allocated per collection call, so nothing here
	// carries state across separate Analyze invocations. This is what lets
	// functionSummaries call f.declarationTree() again on the same f
	// analyze already indexed without repeating the O(D log D) build.
	declTreeCache *declTree
}

func newScopeFacts() *scopeFacts {
	return &scopeFacts{
		calls:         map[string]bool{},
		vars:          map[string]bool{},
		precisionLoss: map[string]bool{},
	}
}

// count enforces the collection budget. Once exceeded, collection stops
// recording so a hostile file cannot grow analysis state without bound.
func (f *scopeFacts) count() bool {
	if f.budgetExceeded {
		return false
	}
	f.visited++
	if f.visited > maxCollectedNodes {
		f.budgetExceeded = true
		return false
	}
	return true
}

// factVisitor implements only the node types the analysis needs; every other
// node type is a no-op inherited from visitor.Null.
type factVisitor struct {
	visitor.Null
	f               *scopeFacts
	functionAliases map[string]string
	fileHelpers     map[string]bool
	localFile       bool
	joinedNames     *nameJoiner
	innerFetch      *ast.ExprArrayDimFetch // see ExprArrayDimFetch
}

// excluded reports whether n's position falls inside a nested declaration
// this scope must not record facts from. A node without a determinable
// position is not excluded: parsed nodes normally always have positions,
// and failing open (keep, don't drop) matches the conservative choice
// already made in readVarNodes for the same edge case -- an unrecordable
// position must never cost the enclosing scope one of its own facts.
func (v *factVisitor) excluded(n ast.Vertex) bool {
	if v.f.exclude == nil {
		return false
	}
	span, ok := spanOf(n)
	if !ok {
		return false
	}
	return v.f.exclude.contains(span)
}

// PHP binds unconditional functions before the first call, including calls
// in another block of the same namespace. A nested declaration may never
// run. PHP 7 can also read an attributed declaration as a line comment.
func (v *factVisitor) Root(root *ast.Root) {
	var namespace string
	record := func(stmt ast.Vertex) {
		fn, ok := stmt.(*ast.StmtFunction)
		if !ok || namespace == "" || len(fn.AttrGroups) != 0 || calleeName(fn.Name) != "file" {
			return
		}
		if v.fileHelpers == nil {
			v.fileHelpers = make(map[string]bool)
		}
		v.fileHelpers[namespace] = true
		// Duplicate declarations must not rehash a long namespace.
		namespace = ""
	}
	for _, stmt := range root.Stmts {
		if ns, ok := stmt.(*ast.StmtNamespace); ok {
			namespace = foldName(identifierText(ns.Name))
			for _, child := range ns.Stmts {
				record(child)
			}
		} else {
			record(stmt)
		}
	}
}

func (v *factVisitor) StmtNamespace(ns *ast.StmtNamespace) {
	v.functionAliases = nil
	v.localFile = v.fileHelpers[foldName(identifierText(ns.Name))]
}

func (v *factVisitor) StmtUse(n *ast.StmtUseList) {
	for _, useNode := range n.Uses {
		use, ok := useNode.(*ast.StmtUse)
		if ok {
			v.addFunctionAlias(n.Type, "", use)
		}
	}
}

func (v *factVisitor) StmtGroupUse(n *ast.StmtGroupUseList) {
	prefix := foldName(identifierText(n.Prefix))
	for _, useNode := range n.Uses {
		use, ok := useNode.(*ast.StmtUse)
		if ok {
			v.addFunctionAlias(n.Type, prefix, use)
		}
	}
}

func (v *factVisitor) addFunctionAlias(listType ast.Vertex, prefix string, use *ast.StmtUse) {
	useType := listType
	if use.Type != nil {
		useType = use.Type
	}
	id, ok := useType.(*ast.Identifier)
	if !ok || !strings.EqualFold(string(id.Value), "function") {
		return
	}
	name, ok := use.Use.(*ast.Name)
	if !ok || len(name.Parts) == 0 {
		return
	}
	if v.joinedNames == nil {
		v.joinedNames = &nameJoiner{left: maxJoinedNameBytes}
	}
	target := v.joinedNames.join(prefix, joinNameParts(name.Parts))
	if v.joinedNames.exhausted() {
		v.f.precisionLoss[errLocalityState.Error()] = true
	}
	alias := ""
	if use.Alias != nil {
		alias = calleeName(use.Alias)
	} else if last, ok := name.Parts[len(name.Parts)-1].(*ast.NamePart); ok {
		alias = foldName(string(last.Value))
	}
	if alias == "" {
		return
	}
	if v.functionAliases == nil {
		v.functionAliases = map[string]string{}
	}
	v.functionAliases[alias] = target
}

func (v *factVisitor) ExprVariable(n *ast.ExprVariable) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	name := varName(n.Name)
	v.f.vars[name] = true
	v.f.varNodes = append(v.f.varNodes, n)
	if name == "" {
		v.f.precisionLoss["variable-variable"] = true
	}
}

// "${name}" has a node of its own. "${expression}" is a variable variable.
func (v *factVisitor) ScalarEncapsedStringVar(n *ast.ScalarEncapsedStringVar) {
	variable := &ast.ExprVariable{Position: n.Position, Name: n.Name}
	v.ExprVariable(variable)
	if superglobals[varName(n.Name)] && !v.excluded(n) {
		v.f.entry(variable, resolveEntry(varName(n.Name), []ast.Vertex{n.Dim}))
	}
}

// ExprPropertyFetch and ExprNullsafePropertyFetch record every "->"/"?->"
// property fetch this scope contains, whether it is a read or (for the
// non-nullsafe form; nullsafe cannot appear as a write target in valid PHP)
// an assignment target. The traverser still visits the embedded base
// variable (e.g. $this inside $this->body) as an ordinary ExprVariable
// regardless of this hook, which is what lets a genuinely whole-object
// taint keep reaching a property read -- see readVarNodes.
func (v *factVisitor) ExprPropertyFetch(n *ast.ExprPropertyFetch) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.propNodes = append(v.f.propNodes, n)
}

func (v *factVisitor) ExprNullsafePropertyFetch(n *ast.ExprNullsafePropertyFetch) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.propNodes = append(v.f.propNodes, n)
}

func (v *factVisitor) StmtExpression(n *ast.StmtExpression) {
	expr := unparenthesized(n.Expr)
	if quiet, ok := expr.(*ast.ExprErrorSuppress); ok {
		expr = unparenthesized(quiet.Expr)
	}
	if _, ok := expr.(*ast.ExprFunctionCall); ok && v.f.count() && !v.excluded(expr) {
		v.f.discarded = append(v.f.discarded, expr)
	}
}

func (v *factVisitor) ExprFunctionCall(n *ast.ExprFunctionCall) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	name, resolved := v.resolveFunctionAlias(n)
	v.f.calls[name] = true
	v.f.callNodes = append(v.f.callNodes, resolved)
	v.f.callSites = append(v.f.callSites, callSite{name: name, node: n})
	if name == "" {
		v.f.precisionLoss["dynamic-call"] = true
	}
	// assert() and create_function() are ordinary calls in the grammar, not
	// dedicated nodes, so they are recognised here rather than by node type.
	// The executed argument differs per sink (assert's is first,
	// create_function's is second), so the index is looked up rather than
	// assumed to be the last argument. assert() additionally requires its
	// argument to be capable of holding a string: see
	// assertArgumentCouldBeString for why a boolean-shaped argument (a
	// comparison, a logical operator, instanceof, ...) is not a
	// code-execution sink on any PHP version this analyzer targets.
	v.f.sinks = append(v.f.sinks, callSinkSites(name, n)...)
	v.f.fileWrites = append(v.f.fileWrites, callFileWriteSites(name, n)...)
}

// fileWriteSite is one call that writes data to a file.
type fileWriteSite struct {
	to     ast.Vertex
	handle bool // to is what fopen returned, not a path
	data   []ast.Vertex
	// replaces is set when data becomes the whole content of the file.
	replaces bool
}

// fileWriteCalls write their second argument to the file their first names.
var fileWriteCalls = map[string]string{"file_put_contents": "filename", "fwrite": "stream", "fputs": "stream"}

func callFileWriteSites(name string, node ast.Vertex) []fileWriteSite {
	call, ok := node.(*ast.ExprFunctionCall)
	if !ok || fileWriteCalls[name] == "" {
		return nil
	}
	to, certain := boundArg(call.Args, 0, fileWriteCalls[name])
	if !certain {
		return nil
	}
	data, known := boundArg(call.Args, 1, "data")
	if len(data) == 0 {
		return nil
	}
	handle := name != "file_put_contents"
	// Any further argument can be a flag that appends.
	return []fileWriteSite{{to: to[0], handle: handle, data: data, replaces: known && !handle && len(call.Args) == 2}}
}

func callSinkSites(name string, node ast.Vertex) []sinkSite {
	call, ok := node.(*ast.ExprFunctionCall)
	if !ok {
		return nil
	}
	executed, ok := callSinks[name]
	if !ok {
		return nil
	}
	var sites []sinkSite
	exprs, certain := boundArg(call.Args, executed.index, executed.param)
	for _, expr := range exprs {
		if certain && name == "assert" && !assertArgumentCouldBeString(expr) {
			continue
		}
		sites = append(sites, sinkSite{kind: name, expr: expr})
	}
	return sites
}

// resolveFunctionAlias resolves a call target through this scope's
// function-alias table (populated from `use function` imports) and reports
// the canonical name. When the call is aliased, it returns a detached copy
// of the call node whose Function names the canonical target, so downstream
// name lookups (sourceGrade, decoder checks) see the resolved name
// without the parsed tree itself ever being rewritten mid-traversal: the
// traverser reads call.Function right after visiting call, so mutating it in
// place would orphan the original alias-name subtree from the walk in
// progress. The copy shares Args and Position with the original node, so
// argument inspection and source-span correlation are unaffected.
func (v *factVisitor) resolveFunctionAlias(call *ast.ExprFunctionCall) (string, *ast.ExprFunctionCall) {
	name := functionLabel(call)
	plain, ok := call.Function.(*ast.Name)
	if !ok || len(plain.Parts) != 1 {
		return name, call
	}
	target, ok := v.functionAliases[name]
	if !ok {
		if name == "file" && v.localFile {
			// Keep the helper addressable without grading it as the global builtin.
			resolved := *call
			resolved.Function = &ast.NameRelative{Parts: plain.Parts}
			return name, &resolved
		}
		return name, call
	}
	// A long import can be used at every call. Once the name budget is
	// spent, keep its alias from falling back to an unrelated builtin.
	if len(target) > len(name) && !v.joinedNames.charge(len(target)) {
		v.f.precisionLoss[errLocalityState.Error()] = true
		target = ""
	}
	resolved := *call
	resolved.Function = &ast.NameFullyQualified{Parts: []ast.Vertex{&ast.NamePart{Value: []byte(target)}}}
	return target, &resolved
}

func (v *factVisitor) ExprMethodCall(n *ast.ExprMethodCall) {
	v.call(calleeName(n.Method), n)
	v.send(n, n.Method, n.Args)
}

func (v *factVisitor) ExprNullsafeMethodCall(n *ast.ExprNullsafeMethodCall) {
	v.call(calleeName(n.Method), n)
	v.send(n, n.Method, n.Args)
}

func (v *factVisitor) ExprStaticCall(n *ast.ExprStaticCall) {
	v.call(calleeName(n.Call), n)
}

func (v *factVisitor) call(name string, node ast.Vertex) {
	if !v.f.count() || v.excluded(node) {
		return
	}
	v.f.calls[name] = true
	v.f.callSites = append(v.f.callSites, callSite{name: name, node: node})
	if name == "" {
		v.f.precisionLoss["dynamic-call"] = true
	}
}

func (v *factVisitor) ExprAssign(n *ast.ExprAssign) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.assigns = append(v.f.assigns, n)
	v.f.writes = append(v.f.writes, n.Var)
}

func (v *factVisitor) ExprAssignReference(n *ast.ExprAssignReference) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.references = append(v.f.references, n)
	v.f.writes = append(v.f.writes, n.Var)
}

// + joins two arrays, and what it takes from the right keeps its text.
func (v *factVisitor) ExprAssignPlus(n *ast.ExprAssignPlus) {
	switch unparenthesized(n.Expr).(type) {
	case *ast.ExprCastInt, *ast.ExprCastDouble:
		return // a sum
	}
	v.compound(n, n.Var, n.Expr)
}

func (v *factVisitor) ExprAssignConcat(n *ast.ExprAssignConcat) { v.compound(n, n.Var, n.Expr) }

func (v *factVisitor) ExprAssignCoalesce(n *ast.ExprAssignCoalesce) { v.compound(n, n.Var, n.Expr) }

// On two strings the bitwise operators combine bytes, so a key can hide code.
func (v *factVisitor) ExprAssignBitwiseXor(n *ast.ExprAssignBitwiseXor) {
	v.compound(n, n.Var, n.Expr)
}

func (v *factVisitor) ExprAssignBitwiseOr(n *ast.ExprAssignBitwiseOr) {
	v.compound(n, n.Var, n.Expr)
}

func (v *factVisitor) ExprAssignBitwiseAnd(n *ast.ExprAssignBitwiseAnd) {
	v.compound(n, n.Var, n.Expr)
}

func (v *factVisitor) compound(n, target, expr ast.Vertex) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.compounds = append(v.f.compounds, assignSite{n, target, expr})
	// These read the previous contents. Indexes and dynamic names only
	// select the destination, even when a yield supplies the name.
	for {
		switch t := unparenthesized(target).(type) {
		case *ast.ExprArrayDimFetch:
			if t.Dim != nil {
				v.f.writes = append(v.f.writes, t.Dim)
			}
			target = t.Var
		case *ast.ExprPropertyFetch:
			if propertyName(t.Prop) == "" {
				v.f.writes = append(v.f.writes, t.Prop)
			}
			target = t.Var
		case *ast.ExprStaticPropertyFetch:
			v.f.writes = append(v.f.writes, t)
			return
		case *ast.ExprVariable:
			if varName(t.Name) == "" {
				v.f.writes = append(v.f.writes, t.Name)
			}
			return
		default:
			return
		}
	}
}

func (v *factVisitor) StmtReturn(n *ast.StmtReturn) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.returns = append(v.f.returns, n)
}

func (v *factVisitor) StmtFunction(n *ast.StmtFunction) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.funcs = append(v.f.funcs, n)
}

func (v *factVisitor) StmtClassMethod(n *ast.StmtClassMethod) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.methods = append(v.f.methods, n)
}

func (v *factVisitor) ExprClosure(n *ast.ExprClosure) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.closures = append(v.f.closures, n)
}

func (v *factVisitor) ExprArrowFunction(n *ast.ExprArrowFunction) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.arrowFuncs = append(v.f.arrowFuncs, n)
}

func (v *factVisitor) StmtClass(n *ast.StmtClass) { v.classLike(n) }

func (v *factVisitor) StmtInterface(n *ast.StmtInterface) { v.classLike(n) }

func (v *factVisitor) StmtTrait(n *ast.StmtTrait) { v.classLike(n) }

func (v *factVisitor) StmtEnum(n *ast.StmtEnum) { v.classLike(n) }

// classLike records a class, interface, trait, or enum declaration's span.
// n's Name is nil for an anonymous class (`new class { ... }`); the node
// itself still carries a real position, so anonymous classes are covered by
// the same declaration-span exclusion as named ones, with no separate case.
func (v *factVisitor) classLike(n ast.Vertex) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	v.f.classLikes = append(v.f.classLikes, n)
}

func (v *factVisitor) ExprEval(n *ast.ExprEval) { v.sink("eval", n.Expr) }

func (v *factVisitor) ExprInclude(n *ast.ExprInclude) { v.sink("include", n.Expr) }

func (v *factVisitor) ExprIncludeOnce(n *ast.ExprIncludeOnce) { v.sink("include_once", n.Expr) }

func (v *factVisitor) ExprRequire(n *ast.ExprRequire) { v.sink("require", n.Expr) }

func (v *factVisitor) ExprRequireOnce(n *ast.ExprRequireOnce) { v.sink("require_once", n.Expr) }

func (v *factVisitor) sink(kind string, expr ast.Vertex) {
	if !v.f.count() || v.excluded(expr) {
		return
	}
	v.f.sinks = append(v.f.sinks, sinkSite{kind: kind, expr: expr})
}

// collectScope gathers facts from one subtree using the parser library's own
// traverser. The library traverser cannot be stopped mid-walk, so it visits
// every node in the subtree regardless of budget; scopeFacts.count() bounds
// the actual cost by making every visitor method a no-op once the budget is
// exceeded, so an over-budget file does no further per-node work beyond the
// traversal dispatch itself. That traverser was measured surviving 2,000,000
// levels of nesting without a Go stack overflow, so a hand-rolled iterative
// walker is not needed to protect against attacker-controlled AST depth.
func collectScope(n ast.Vertex) *scopeFacts {
	f := newScopeFacts()
	if n == nil {
		return f
	}
	traverser.NewTraverser(&factVisitor{f: f}).Traverse(n)
	return f
}

// collectTopLevel gathers facts from the whole file, excluding anything
// positioned inside a declaration named in exclude. Folding a declaration's
// body into the flat top-level map lets a variable local to it taint an
// unrelated top-level variable that merely shares its name, which reports
// clean code as malicious: names like $data, $content and $tmp recur
// constantly in real PHP. exclude is normally built by
// declarationTree(...).exclusionFor(nil) over the whole file, so every
// declaration in the file is excluded (there is no declaration whose own
// statements this call needs to keep).
func collectTopLevel(root ast.Vertex, exclude *spanIndex) *scopeFacts {
	r, ok := root.(*ast.Root)
	if !ok {
		return collectScope(root)
	}
	return collectOwnStmts(r.Stmts, exclude)
}

// collectOwnStmts gathers facts from a statement list -- a function body, a
// method body, or the file's top-level statements -- excluding anything
// positioned inside a nested declaration named in exclude. This is the same
// cross-scope leak collectTopLevel guards against, one level deeper: a
// function can declare another function (or a class, including an
// anonymous one) in its own body, and that nested declaration gets its own
// entry in the whole-file funcs/methods inventory, analysed separately with
// its own taint state. Folding it into this scope's flat map too would let
// its local variables taint an identically-named local in the enclosing
// body.
//
// Filtering happens by position, not by skipping statements of a
// declaration type at the top of stmts, because the library traverser
// recurses unconditionally through control-flow wrappers: a function
// declared inside `if (!function_exists('f')) { function f() {...} }` --
// the standard WordPress conditional-declaration guard -- is not a direct
// member of stmts, so a type-based filter on stmts itself would miss it
// (and miss it again for every layer of if/while/switch/try/foreach it is
// wrapped in). Every statement is traversed unconditionally here; exclude,
// consulted per node inside factVisitor, is what actually drops facts whose
// position falls inside one of those nested declarations, regardless of
// how they are reached.
func collectOwnStmts(stmts []ast.Vertex, exclude *spanIndex) *scopeFacts {
	f := newScopeFacts()
	f.exclude = exclude
	t := traverser.NewTraverser(&factVisitor{f: f})
	for _, stmt := range stmts {
		if stmt != nil {
			t.Traverse(stmt)
		}
	}
	return f
}

// methodStmts unwraps a class method's single body vertex into a statement
// list, the shape collectOwnStmts and collectAll both expect. A braced
// method body is *ast.StmtStmtList; an abstract or interface method has a
// nil Stmt.
func methodStmts(stmt ast.Vertex) []ast.Vertex {
	switch v := stmt.(type) {
	case nil:
		return nil
	case *ast.StmtStmtList:
		return v.Stmts
	default:
		return []ast.Vertex{stmt}
	}
}

// arrowFunctionBody wraps an arrow function's single implicit-return
// expression into the one-element statement list collectOwnStmts expects,
// the same shape methodStmts gives a method body. Unlike a closure (whose
// Stmts is already a real statement list), `fn($x) => expr` has no braces or
// statements to unwrap -- expr itself is both the body and the return value.
func arrowFunctionBody(n *ast.ExprArrowFunction) []ast.Vertex {
	if n.Expr == nil {
		return nil
	}
	return []ast.Vertex{n.Expr}
}

// closureCaptureNames names the outer bindings a closure's use() clause
// receives. Only Uses is consulted, never Params: a parameter that happens to
// share an outer variable's name is the closure's own binding and receives
// nothing from the enclosing scope, which is the shadowing case that scoping a
// closure's body exists to keep clean.
func closureCaptureNames(cl *ast.ExprClosure) map[string]bool {
	names := make(map[string]bool, len(cl.Uses))
	for _, u := range cl.Uses {
		use, ok := u.(*ast.ExprClosureUse)
		if !ok {
			continue
		}
		v, ok := use.Var.(*ast.ExprVariable)
		if !ok {
			continue
		}
		if name := varName(v.Name); name != "" {
			names[name] = true
		}
	}
	return names
}

// paramNames names the plain-variable parameters of a parameter list. A
// parameter with any other shape is skipped rather than guessed at.
func paramNames(params []ast.Vertex) map[string]bool {
	names := make(map[string]bool, len(params))
	for _, p := range params {
		param, ok := p.(*ast.Parameter)
		if !ok {
			continue
		}
		v, ok := param.Var.(*ast.ExprVariable)
		if !ok {
			continue
		}
		if name := varName(v.Name); name != "" {
			names[name] = true
		}
	}
	return names
}

// arrowCaptureNames names the outer bindings an arrow function receives.
// Unlike a closure, which lists them in a use() clause, fn(...) => expr
// captures by value every enclosing variable its body mentions. body.vars
// already lists every variable name the body reads, so subtracting the arrow
// function's own parameters leaves exactly the names that must have come from
// outside. Static arrows are the one exception: they still capture ordinary
// variables, but PHP deliberately does not bind $this to them. Over-inclusive
// by design: a name that is not in fact tainted in the enclosing scope simply
// produces no marker.
func arrowCaptureNames(af *ast.ExprArrowFunction, body *scopeFacts) map[string]bool {
	params := paramNames(af.Params)
	names := make(map[string]bool, len(body.vars))
	for name := range body.vars {
		if name != "" && !params[name] && (name != "this" || af.StaticTkn == nil) {
			names[name] = true
		}
	}
	return names
}

type nodeSpan struct {
	start int
	end   int
}

type declarationSpan struct {
	nodeSpan
	node ast.Vertex
}

type namedNodeSpan struct {
	nodeSpan
	name string
	node ast.Vertex
}

// resolvedCallIndex restores the canonical call names from a whole-file
// collection to independently collected lexical scopes. Namespace-level
// `use function` imports are outside a function or method body, so collecting
// that body alone cannot resolve its aliases. Exact source spans join the two
// views without importing variables, assignments, or calls from another
// scope.
type resolvedCallIndex struct {
	functions     map[nodeSpan]*ast.ExprFunctionCall
	properties    map[ast.Vertex]string
	shared        map[ast.Vertex]*sharedRef
	iterators     map[*ast.StmtForeach]iteratorCall
	sites         map[nodeSpan]callSite
	fetches       fetchGrades
	helperTargets map[ast.Vertex]ast.Vertex
	compared      map[*ast.ExprVariable]bool
	declared      map[string]bool
	saved         map[ast.Vertex]string
}

// resolve returns the call under its canonical name.
func (index resolvedCallIndex) resolve(call *ast.ExprFunctionCall) *ast.ExprFunctionCall {
	if span, ok := spanOf(call); ok {
		if resolved, found := index.functions[span]; found {
			return resolved
		}
	}
	return call
}

func newResolvedCallIndex(f *scopeFacts) resolvedCallIndex {
	index := resolvedCallIndex{
		functions:     make(map[nodeSpan]*ast.ExprFunctionCall, len(f.callNodes)),
		properties:    f.propertyKeys(),
		shared:        f.shared,
		iterators:     f.iterators,
		sites:         make(map[nodeSpan]callSite, len(f.callSites)),
		fetches:       f.fetches,
		helperTargets: f.helperTargets,
		compared:      f.compared,
		declared:      f.declared,
		saved:         f.saved,
	}
	if index.declared == nil {
		index.declared = make(map[string]bool, len(f.funcs))
		for _, fn := range f.funcs {
			index.declared[calleeName(fn.Name)] = true
		}
	}
	for _, call := range f.callNodes {
		if span, ok := spanOf(call); ok {
			index.functions[span] = call
		}
	}
	for _, call := range f.callSites {
		if span, ok := spanOf(call.node); ok {
			index.sites[span] = call
		}
	}
	return index
}

func (index resolvedCallIndex) apply(f *scopeFacts) *scopeFacts {
	out := *f
	out.fetches = index.fetches
	out.properties = index.properties
	out.shared = index.shared
	out.compared = index.compared
	out.declared = index.declared
	out.saved = index.saved
	out.callNodes = append([]*ast.ExprFunctionCall(nil), f.callNodes...)
	for i, call := range out.callNodes {
		out.callNodes[i] = index.resolve(call)
	}
	out.callSites = append([]callSite(nil), f.callSites...)
	for i, call := range out.callSites {
		if span, ok := spanOf(call.node); ok {
			if resolved, found := index.sites[span]; found {
				out.callSites[i] = resolved
			}
		}
	}
	out.iterators = index.iterators
	if len(index.iterators) > 0 {
		for _, loop := range f.loops {
			if it, ok := index.iterators[loop]; ok {
				out.callSites = append(out.callSites, it.call)
			}
		}
	}
	out.calls = make(map[string]bool, len(out.callSites))
	for _, call := range out.callSites {
		out.calls[call.name] = true
	}
	out.fileWrites = nil
	out.sinks = make([]sinkSite, 0, len(f.sinks))
	for _, sink := range f.sinks {
		if _, callSink := callSinks[sink.kind]; !callSink {
			out.sinks = append(out.sinks, sink)
		}
	}
	for _, call := range out.callSites {
		out.sinks = append(out.sinks, callSinkSites(call.name, call.node)...)
		out.fileWrites = append(out.fileWrites, callFileWriteSites(call.name, call.node)...)
	}
	return &out
}

// declTree links each declaration in a whole-file collection to the
// position spans of its IMMEDIATE child declarations only, plus the total
// declaration count. Built once per file by declarationTree, it lets every
// scope's exclusion index be produced by a map lookup instead of scanning
// and re-sorting the whole file's declaration list once per declaration.
type declTree struct {
	// children maps a declaration node -- or nil, for the top-level scope --
	// to the spans of its immediate child declarations.
	children map[ast.Vertex][]nodeSpan
	// parent is the reverse: each indexed declaration to the declaration
	// immediately enclosing it, or the nil interface when the top-level
	// scope encloses it. Captured during the same sweep that builds
	// children, since the sweep already knows both ends of the edge. It
	// answers the question children cannot: given a closure, which scope did
	// it capture its outer bindings FROM.
	parent map[ast.Vertex]ast.Vertex
	// ordered holds the same declarations in source nesting order. Retaining
	// the already-sorted sweep input lets capture analysis walk lexical scopes
	// without rebuilding or re-sorting the attacker-controlled declaration
	// list.
	ordered []declarationSpan
	// count is the total number of declarations indexed, checked against
	// maxDeclarations before any per-scope work begins.
	count int
}

// declTreeBuilds counts how many times declarationTree has actually
// performed the O(D log D) sort-and-sweep build, as opposed to returning an
// already-cached result. It exists solely so a same-package white-box test
// can observe that this count stays a small constant as declaration count
// grows -- the structural invariant this whole file's design establishes --
// rather than asserting elapsed wall-clock time, which is flaky under
// shared CI load and, worse, would not fail reliably if a per-declaration
// rebuild were reintroduced at a scale too small to visibly stall a test
// run. It is read-only from every caller's perspective (nothing in this
// package branches on its value, and it never influences a Report), so it
// is test-only observation of internal behaviour, not the kind of mutable
// process-global configuration or cross-call state this package's purity
// contract forbids.
var declTreeBuilds atomic.Int64

// declarationTree indexes every declaration recorded in f: functions,
// methods, classes/interfaces/traits/enums (anonymous classes included, via
// classLikes), closures, and arrow functions. f must come from an
// unfiltered, whole-file collection (collectScope(root)) so every
// declaration in the file is present, regardless of how deeply any of them
// is nested inside another or wrapped in control flow. The result is cached
// on f (see scopeFacts.declTreeCache), so calling this more than once on the
// same f -- analyze and functionSummaries both do, independently -- costs
// one build, not two.
//
// Sorting happens ONCE, over all D declarations together, rather than once
// per declaration: a per-declaration rebuild-and-sort of the whole span
// list costs O(D) work times D declarations, O(D^2 log D) overall, which is
// a real CPU-exhaustion surface against attacker-controlled PHP source (a
// file of trivial one-line function declarations reaches tens of thousands
// of them well within MaxSourceBytes and maxCollectedNodes). Declarations in
// a legitimately parsed file nest properly -- one is either fully disjoint
// from another or fully contained inside it, never a partial overlap -- so
// a single stack sweep over the sorted spans (the same interval-stack
// technique distributeOrigins already uses in taint.go) assigns each
// declaration to its immediate parent in one pass: pop any open declaration
// that has already closed before this one starts, and whatever remains on
// top of the stack (if anything) is the immediate parent.
//
// Indexing only immediate children, not every descendant, is what keeps the
// total cost linearithmic in D: a fact positioned inside a deeper
// descendant is already covered by its immediate parent's span, so nothing
// beyond direct children is ever needed to exclude an arbitrarily deep
// nested declaration (see exclusionFor). Each declaration contributes to
// exactly one parent's child list, so those lists sum to D across the whole
// file, and sorting each of them once, at exclusionFor time, costs at most
// D log D in total across every scope in the file.
func (f *scopeFacts) declarationTree() declTree {
	if f.declTreeCache != nil {
		return *f.declTreeCache
	}
	declTreeBuilds.Add(1)

	nodes := make([]declarationSpan, 0, len(f.funcs)+len(f.methods)+len(f.classLikes)+len(f.closures)+len(f.arrowFuncs))
	add := func(n ast.Vertex) {
		if span, ok := spanOf(n); ok {
			// PHP evaluates anonymous constructor arguments in the caller.
			// Only the body introduces a scope, including for nested classes.
			if c, ok := n.(*ast.StmtClass); ok && len(c.Args) != 0 {
				span.start = c.OpenCurlyBracketTkn.Position.StartPos
			}
			nodes = append(nodes, declarationSpan{nodeSpan: span, node: n})
		}
	}
	for _, fn := range f.funcs {
		add(fn)
	}
	for _, m := range f.methods {
		add(m)
	}
	for _, c := range f.classLikes {
		add(c)
	}
	for _, cl := range f.closures {
		add(cl)
	}
	for _, af := range f.arrowFuncs {
		add(af)
	}

	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].start != nodes[j].start {
			return nodes[i].start < nodes[j].start
		}
		return nodes[i].end > nodes[j].end
	})

	tree := declTree{
		children: make(map[ast.Vertex][]nodeSpan, len(nodes)+1),
		parent:   make(map[ast.Vertex]ast.Vertex, len(nodes)),
		ordered:  nodes,
		count:    len(nodes),
	}
	stack := make([]int, 0, len(nodes))
	for i, n := range nodes {
		// A declaration's end position is EXCLUSIVE, so a declaration
		// starting exactly where the previous one ends is its sibling, not
		// its child. PHP allows `}function` with nothing between, and
		// minifiers emit it, so `<` here would silently reparent every such
		// pair and leak the second one's locals into the enclosing scope.
		for len(stack) > 0 && nodes[stack[len(stack)-1]].end <= n.start {
			stack = stack[:len(stack)-1]
		}
		var parent ast.Vertex // nil selects the top-level scope's own children
		if len(stack) > 0 {
			parent = nodes[stack[len(stack)-1]].node
		}
		tree.children[parent] = append(tree.children[parent], n.nodeSpan)
		tree.parent[n.node] = parent
		stack = append(stack, i)
	}
	f.declTreeCache = &tree
	return tree
}

// exclusionFor builds the spanIndex scope self must exclude from its own
// collection: the spans of self's immediate child declarations only (self
// nil selects the top-level scope's own children). See declarationTree for
// why immediate children alone are sufficient regardless of nesting depth.
func (t declTree) exclusionFor(self ast.Vertex) spanIndex {
	return newSpanIndex(t.children[self])
}

// withoutNestedDeclarationVars returns a view of f whose VARIABLE facts drop
// anything positioned inside one of the excluded declaration spans, leaving
// its CALL facts whole.
//
// A return expression is collected without excluding nested declarations, and
// deliberately so: that is what lets a callee invoked inside a closure within
// the return contribute a dependency edge and a summary. But the taint state
// that expression is graded against belongs to the ENCLOSING body, and a
// variable belonging to a nested declaration -- a closure's own local, an
// arrow function's parameter -- was never that state's variable. Names like
// $data and $content recur constantly in real PHP, so a bare name collision
// is otherwise enough to report a flow on a file where the two never meet.
//
// Nodes without position information are retained, matching the rest of this
// package: an unplaceable fact fails open, toward keeping a dependency rather
// than silently dropping one.
//
// This is a trade, not a pure win, and the losing side is worth naming. A
// closure that is immediately invoked really does yield what it captured, so
// `return (function() use ($tainted) { return $tainted; })();` stops being
// reported. Taint the closure PRODUCES by calling a source inside itself is
// still followed, because calls are not filtered; only taint carried IN by a
// capture is lost. Every such case still records closure-capture precision
// loss, so the reduction is reported rather than silent, and it buys the
// removal of a false positive that fires whenever a nested declaration's
// parameter merely shares a name with a tainted variable outside it.
func (f *scopeFacts) withoutNestedDeclarationVars(exclude *spanIndex) *scopeFacts {
	// Most functions have no nested declarations. Avoid copying three fact
	// slices on every return evaluation when the exclusion index cannot
	// possibly remove anything.
	if exclude == nil || len(exclude.spans) == 0 {
		return f
	}
	keep := func(n ast.Vertex) bool {
		span, ok := spanOf(n)
		return !ok || !exclude.contains(span)
	}
	out := *f
	out.varNodes = make([]*ast.ExprVariable, 0, len(f.varNodes))
	for _, n := range f.varNodes {
		if keep(n) {
			out.varNodes = append(out.varNodes, n)
		}
	}
	out.propNodes = make([]ast.Vertex, 0, len(f.propNodes))
	for _, n := range f.propNodes {
		if keep(n) {
			out.propNodes = append(out.propNodes, n)
		}
	}
	out.writes = make([]ast.Vertex, 0, len(f.writes))
	for _, n := range f.writes {
		if keep(n) {
			out.writes = append(out.writes, n)
		}
	}
	out.sinks = make([]sinkSite, 0, len(f.sinks))
	for _, s := range f.sinks {
		if keep(s.expr) {
			out.sinks = append(out.sinks, s)
		}
	}
	// vars feeds the evidence strings only, never a taint decision, but it is
	// rebuilt from the surviving nodes anyway so a report never names a
	// variable that belongs to a nested declaration and was excluded from the
	// grading that produced the report.
	out.vars = make(map[string]bool, len(out.varNodes))
	for _, n := range out.varNodes {
		if name := varName(n.Name); name != "" {
			out.vars[name] = true
		}
	}
	return &out
}

// readVarNodes returns variables whose value is read in this subtree. The
// parser visitor also visits assignment targets; those are writes, not
// inputs to the assignment expression, and must not borrow taint from an
// earlier assignment.
func (f *scopeFacts) readVarNodes() []namedNodeSpan {
	return f.variableReads(f.readIndex(generatorOutput))
}

func (f *scopeFacts) variableReads(index regionIndex) []namedNodeSpan {
	// A list expression returns its input array, including properties
	// exposed by an array cast. Only read groups for nodes that survived
	// declaration filtering. A trailing separator cannot name a property.
	var groups map[ast.Vertex]string
	for _, a := range f.assigns {
		if isList(a) {
			walkIterable(a.Expr, expressionValue, func(n ast.Vertex, key string) {
				if groups == nil {
					groups = map[ast.Vertex]string{}
				}
				groups[n] = key + "->"
			})
		}
	}
	return f.localReads(index, groups)
}

func (f *scopeFacts) localReads(index regionIndex, groups map[ast.Vertex]string) []namedNodeSpan {
	reads := make([]namedNodeSpan, 0, len(f.varNodes)+len(f.propNodes))
	add := func(n ast.Vertex, name string) {
		if name == "" {
			return
		}
		// Retain the conservative dependency for unpositioned nodes.
		span, ok := spanOf(n)
		if !ok || !index.at(span.start) {
			reads = append(reads, namedNodeSpan{nodeSpan: span, name: name, node: n})
		}
	}
	for _, n := range f.varNodes {
		name := varName(n.Name)
		if !f.compared[n] {
			add(n, name)
		}
		if superglobals[name] {
			add(n, f.entryOf(n).name())
		}
		add(n, groups[n])
	}
	// The embedded base variable already carries the dependency for
	// a property whose name is not statically known.
	keys := f.propertyKeys()
	for _, n := range f.propNodes {
		add(n, keys[n])
		add(n, groups[n])
		if ref := f.shared[n]; ref != nil {
			add(n, ref.name)
		}
	}
	if len(f.saved) > 0 {
		for _, s := range f.sinks {
			add(s.expr, f.saved[s.expr])
		}
	}
	if f.calls["func_get_args"] || f.calls["func_get_arg"] {
		for _, call := range f.callSites {
			if call.name == "func_get_args" || call.name == "func_get_arg" {
				add(call.node, allArguments)
			}
		}
	}
	return reads
}

func spanOf(n ast.Vertex) (nodeSpan, bool) {
	if n == nil || n.GetPosition() == nil {
		return nodeSpan{}, false
	}
	pos := n.GetPosition()
	if pos.StartPos < 0 || pos.EndPos < pos.StartPos {
		return nodeSpan{}, false
	}
	return nodeSpan{start: pos.StartPos, end: pos.EndPos}, true
}

// A namespace-relative call has a printable name even when it has no
// global builtin or bare-name summary.
func functionLabel(call *ast.ExprFunctionCall) string {
	if relative, ok := call.Function.(*ast.NameRelative); ok {
		return `namespace\` + joinNameParts(relative.Parts)
	}
	return calleeName(call.Function)
}

// calleeName renders a call target as a lowercase name. PHP function names
// are case-insensitive; variable and dynamic targets yield "".
//
// Multi-part names, including *ast.NameRelative (a "namespace\name" call),
// are never collapsed onto their last segment: PHP resolves an unqualified
// call in the current namespace before falling back to the global one, so
// treating "Foo\curl_exec" as global curl_exec would invent false
// positives. *ast.NameRelative is therefore left unhandled and yields "";
// missing an explicitly namespaced wrapper is the accepted trade.
func calleeName(n ast.Vertex) string {
	switch v := n.(type) {
	case *ast.Name:
		return joinNameParts(v.Parts)
	case *ast.NameFullyQualified:
		return joinNameParts(v.Parts)
	case *ast.Identifier:
		return foldName(string(v.Value))
	}
	return ""
}

func joinNameParts(parts []ast.Vertex) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if np, ok := p.(*ast.NamePart); ok {
			out = append(out, string(np.Value))
		}
	}
	return foldName(strings.Join(out, "\\"))
}

// varName renders a variable's name. The parser's T_VARIABLE token includes
// the leading '$' in Identifier.Value, so it is trimmed here to yield the
// bare name. Variable variables yield "" because their identity is not
// statically known.
func varName(n ast.Vertex) string {
	if id, ok := n.(*ast.Identifier); ok {
		return strings.TrimPrefix(string(id.Value), "$")
	}
	return ""
}
