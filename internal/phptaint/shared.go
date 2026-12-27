package phptaint

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// Content also moves between the bodies of one file without being returned:
// as an argument, in an object property or in a global. A cell stands for one
// such place. Each body is solved on its own; what it stores in a cell is an
// input of every body that reads that cell.
//
// The order of calls is not known, so a cell holds everything any body stores
// in it. Arguments reach only what the called body runs or stores. What it
// returns to one caller is judged by the arguments of that call alone.

// maxSharedWork bounds the facts read again while cells settle. The largest
// releases checked stay below a tenth of it.
const maxSharedWork = 2_000_000

var errSharedLimit = errors.New("shared-content-limit")

// globalVars is the array of the entries of $GLOBALS that are not superglobals.
// No variable can have this name.
const globalVars = "$GLOBALS"

// superglobals are visible in every body. Their entries are separate places.
// All others are entries of $GLOBALS. A key of it that can name any of them
// stands for $GLOBALS as a whole.
var superglobals = map[string]bool{
	"GLOBALS": true, globalVars: true, "_SESSION": true, "_SERVER": true, "_REQUEST": true, "_GET": true,
	"_POST": true, "_COOKIE": true, "_FILES": true, "_ENV": true,
}

var superglobalNames = strings.Join(slices.Sorted(maps.Keys(superglobals)), " ")

// superEntry is one entry of a superglobal. The key is empty with known false
// when the file does not spell it out.
type superEntry struct {
	array, key string
	known      bool
}

// name is the variable a read of the entry uses, and a write to a known one.
// A write with an unknown key uses the name of the array.
func (e superEntry) name() string { return e.array + "[" + e.key + "]" }

// readName is the variable to read back what target stands for.
func readName(target string) string {
	if superglobals[target] {
		return superEntry{array: target}.name()
	}
	return target
}

// arrayName is the variable an entry of a superglobal belongs to. Properties
// are kept by array: which object an entry holds is not known.
func arrayName(target string) string {
	name, _, _ := strings.Cut(target, "[")
	return name
}

// entryLinks connects the names one body uses for the same superglobal. What
// is stored with an unknown key is in every entry, and a read with an unknown
// key returns every entry.
func (f *scopeFacts) entryLinks(assignments []taintAssignment) []taintAssignment {
	seen := map[superEntry]bool{}
	link := func(from, to string) {
		assignments = append(assignments, taintAssignment{target: to, origins: []taintOrigin{{variable: from, assignment: -1}}})
	}
	add := func(e superEntry) {
		if seen[e] {
			return
		}
		seen[e] = true
		link(e.array, e.name())
		if e.known {
			link(e.name(), readName(e.array))
		} else if e.array != "GLOBALS" {
			link("GLOBALS", e.array)
			link(e.name(), readName("GLOBALS"))
		}
	}
	var arrays []string
	for _, v := range f.varNodes {
		if array := varName(v.Name); superglobals[array] {
			e := f.entryOf(v)
			add(e)
			add(superEntry{array: e.array})
			if !slices.Contains(arrays, e.array) {
				arrays = append(arrays, e.array)
			}
		}
	}
	for _, v := range f.imports {
		if global := (superEntry{globalVars, v.name, true}); v.ref.name == global.name() {
			add(global)
			add(superEntry{array: globalVars})
			link(v.name, global.name())
			link(global.name(), v.name)
		}
	}
	if !slices.Contains(arrays, "GLOBALS") {
		return assignments
	}
	// An object in $GLOBALS as a whole can be in any of the arrays.
	keys, shared := f.propertyKeys(), map[string]bool{}
	for _, n := range f.propNodes {
		array, path, _ := strings.Cut(keys[n], "->")
		if !superglobals[array] || shared[path] {
			continue
		}
		shared[path] = true
		for _, array := range arrays {
			if array != "GLOBALS" {
				link("GLOBALS->"+path, array+"->"+path)
				link(array+"->"+path, "GLOBALS->"+path)
			}
		}
	}
	return assignments
}

// entryOf returns the entry a variable node of a superglobal is used for.
func (f *scopeFacts) entryOf(v *ast.ExprVariable) superEntry {
	if entry, ok := f.entries[v]; ok {
		return entry
	}
	return superEntry{array: varName(v.Name)}
}

// superEntryOf resolves a chain of array accesses. It returns the variable the
// chain starts from, or nil, and the entry if that is a superglobal. Before PHP
// 8.1 $GLOBALS also holds itself, and it holds the other superglobals.
func superEntryOf(n ast.Vertex) (*ast.ExprVariable, superEntry) {
	var dims []ast.Vertex
	for {
		switch v := n.(type) {
		case *ast.ExprBrackets:
			n = v.Expr
		case *ast.ExprArrayDimFetch:
			dims, n = append(dims, v.Dim), v.Var
		case *ast.ExprVariable:
			return v, resolveEntry(varName(v.Name), dims)
		default:
			return nil, superEntry{}
		}
	}
}

// resolveEntry takes the keys from the last one to the first.
func resolveEntry(array string, dims []ast.Vertex) superEntry {
	for i := len(dims) - 1; i >= 0 && superglobals[array]; i-- {
		key, known := entryKey(dims[i])
		if array == "GLOBALS" {
			if superglobals[key] {
				array = key
				continue
			}
			if !known && canNameSuperglobal(dims[i]) {
				break
			}
			array = globalVars
		}
		return superEntry{array, key, known}
	}
	return superEntry{array: array}
}

// canNameSuperglobal reports whether a key that is not spelled out can be the
// name of a superglobal. Text the key is joined from has to be part of the name.
func canNameSuperglobal(dim ast.Vertex) bool {
	if dim == nil {
		return false // $GLOBALS[] = $x appends under a number
	}
	work := []ast.Vertex{dim}
	for len(work) > 0 {
		n := unparenthesized(work[len(work)-1])
		work = work[:len(work)-1]
		var text string
		var exact bool
		switch n := n.(type) {
		case *ast.ExprBinaryConcat:
			work = append(work, n.Left, n.Right)
		case *ast.ScalarEncapsed:
			work = append(work, n.Parts...)
		case *ast.ScalarString:
			text, exact = literalText(n)
		case *ast.ScalarEncapsedStringPart:
			var part []byte
			part, exact = unescape(n.Value, '"')
			text = string(part)
		}
		if exact && !strings.Contains(superglobalNames, text) {
			return false
		}
	}
	return true
}

// entryKey returns the key as PHP stores it, or known false. A key left
// unknown is only less exact, while two names for one key would lose content.
func entryKey(dim ast.Vertex) (key string, known bool) {
	switch dim := unparenthesized(dim).(type) {
	case *ast.ScalarString:
		text, exact := literalText(dim)
		// Inside quoted text the key is written without quotes of its own.
		_, quote := quoted(dim.Value)
		// The names of properties are joined to the name of the entry with "->".
		if (exact || quote == 0) && !strings.Contains(text, "->") {
			return text, true
		}
	case *ast.ScalarLnumber:
		// 0x1, 01 and 1 are one key, and quoted text takes 01 as text.
		text := string(dim.Value)
		if n, err := strconv.ParseInt(text, 10, 64); err == nil && strconv.FormatInt(n, 10) == text {
			return text, true
		}
	}
	return "", false
}

// accessRoot names the variable a chain of array accesses starts from: an
// entry of a superglobal counts as a variable of its own.
func accessRoot(n ast.Vertex) string {
	_, entry := superEntryOf(n)
	if entry.known {
		return entry.name()
	}
	return entry.array
}

func (v *factVisitor) ExprArrayDimFetch(n *ast.ExprArrayDimFetch) {
	// The traverser goes from an access straight to the one inside it, so the
	// outermost one resolves the whole chain once.
	inner := v.innerFetch == n
	v.innerFetch, _ = unparenthesized(n.Var).(*ast.ExprArrayDimFetch)
	if inner {
		return
	}
	base, entry := superEntryOf(n)
	if base == nil || !superglobals[entry.array] || !v.f.count() || v.excluded(n) {
		return
	}
	v.f.entry(base, entry)
}

func (f *scopeFacts) entry(base *ast.ExprVariable, entry superEntry) {
	if f.entries == nil {
		f.entries = map[*ast.ExprVariable]superEntry{}
	}
	f.entries[base] = entry
}

func (v *factVisitor) ExprNew(n *ast.ExprNew) {
	if v.f.count() && !v.excluded(n) {
		v.f.created = append(v.f.created, n)
	}
}

// sharedRef lists the cells one access reads from and writes to.
type sharedRef struct {
	name        string // the variable that brings the cells into a body
	read, write []int32
}

// sharedVar binds a variable of one body to cells.
type sharedVar struct {
	name string
	ref  *sharedRef
}

// passedArg is an argument of a call to a function or method of this file.
type passedArg struct {
	value ast.Vertex
	ref   *sharedRef
}

type sharedScope struct {
	facts    *scopeFacts
	exports  []sharedVar
	computes bool       // it has a property whose name is computed
	this     *sharedRef // where $this->$name = $x stores its content
}

// sharedFlow is the state of all cells of a file and the bodies that write
// them.
type sharedFlow struct {
	values    []gradeSet
	scopes    []sharedScope
	imports   map[ast.Vertex][]sharedVar // what a body reads apart from its arguments
	work      int
	grew      bool // since the last time this was cleared
	exhausted bool
	lost      bool // content went into a property when neither object nor name is known
}

func (s *sharedFlow) value(ref *sharedRef) gradeSet {
	var set gradeSet
	for _, cell := range ref.read {
		set.add(s.values[cell])
	}
	return set
}

// charge accounts for one more solution of a body.
func (s *sharedFlow) charge(f *scopeFacts) bool {
	s.work += 1 + len(f.varNodes) + len(f.propNodes) + len(f.callSites) + len(f.assigns) + len(f.imports)
	s.exhausted = s.exhausted || s.work > maxSharedWork
	return !s.exhausted
}

// store solves one body and returns the cells it raised.
func (s *sharedFlow) store(scope sharedScope, tables summaryTables) []int32 {
	if !s.charge(scope.facts) {
		return nil
	}
	solution := solveLocals(scope.facts, tables.forScope(scope.facts))
	var raised []int32
	put := func(ref *sharedRef, set gradeSet) {
		if set.isEmpty() {
			return
		}
		set = set.shared()
		for _, cell := range ref.write {
			if s.values[cell].add(set) {
				raised = append(raised, cell)
			}
		}
	}
	for _, v := range scope.exports {
		put(v.ref, solution.state[v.name])
	}
	for i, set := range solution.passed {
		put(scope.facts.passes[i].ref, set)
	}
	for target, set := range solution.computed {
		if target == "this" && scope.this != nil {
			put(scope.this, set)
		} else {
			s.lost = true
		}
	}
	s.grew = s.grew || len(raised) > 0
	return raised
}

type cellKind uint8

const (
	cellEntry     cellKind = iota // one entry of a superglobal, or a global
	cellEntries                   // an entry whose key is not known
	cellAnyEntry                  // every entry
	cellProperty                  // one property of the objects of a class
	cellComputed                  // a property of them whose name is not known
	cellAny                       // every property of them
	cellForeign                   // one property of an object of unknown class
	cellNamed                     // one property of any object
	cellForeigns                  // every property of objects of unknown class
	cellComputeds                 // properties of known objects whose name is not known
	cellArgument                  // one argument, by position
	cellNamedArg                  // one argument, by name
	cellRest                      // arguments past the last parameter
	cellSpread                    // unpacked arguments
	cellArguments                 // every argument
)

type cellKey struct {
	kind  cellKind
	owner ast.Vertex // a class, or the declaration that is called
	class string     // a class this file does not declare, or a superglobal
	name  string
	index int
}

// object is one class an object can have.
type object struct {
	class ast.Vertex
	name  string
}

// maxSharedClasses bounds the classes one method is taken to run on. Above
// it, the classes of the file share their properties.
const maxSharedClasses = 8

type receiverKey struct {
	class ast.Vertex
	name  string
	exact bool
}

type receiver struct{ objects []object }

type propertyKey struct {
	receiver *receiver
	name     string
}

type sharedBuilder struct {
	*pathGraph
	flow       *sharedFlow
	paths      *filePaths
	all        *scopeFacts
	cells      map[cellKey]int32
	receivers  map[receiverKey]*receiver
	locals     map[varKey]*receiver
	properties map[propertyKey]*sharedRef
	entries    map[superEntry]*sharedRef
	globals    map[ast.Vertex][]sharedVar
	this       map[ast.Vertex]ast.Vertex // the class $this belongs to, by body
	wide       bool
	groups     map[ast.Vertex]ast.Vertex // declarations one call can reach
	arity      map[ast.Vertex]int
	members    map[ast.Vertex]int
	arguments  map[cellKey]*sharedRef
}

// shareContent finds the cells of a file. It returns nil when no content can
// move through one. The facts of every body it collects are the ones the sinks
// are checked with.
func (p *filePaths) shareContent(ctx context.Context, all *scopeFacts) (*sharedFlow, error) {
	if len(all.sinks) == 0 || !all.hasSource() {
		return nil, nil
	}
	b := &sharedBuilder{
		pathGraph: newPathGraph(ctx, p.definitions(), p.tree, p.calls), paths: p, all: all,
		flow: &sharedFlow{imports: map[ast.Vertex][]sharedVar{}}, globals: map[ast.Vertex][]sharedVar{},
		cells: map[cellKey]int32{}, receivers: map[receiverKey]*receiver{}, locals: map[varKey]*receiver{},
		properties: map[propertyKey]*sharedRef{}, entries: map[superEntry]*sharedRef{},
		this: map[ast.Vertex]ast.Vertex{}, groups: map[ast.Vertex]ast.Vertex{},
		arity: map[ast.Vertex]int{}, members: map[ast.Vertex]int{}, arguments: map[cellKey]*sharedRef{},
	}
	b.findClasses()
	b.shareProperties()
	passes := b.passArguments()
	b.shareVariables()
	b.bindBodies(passes)
	if b.err == nil && b.index.incomplete {
		b.err = errLocalityState
	}
	b.flow.values = make([]gradeSet, len(b.cells))
	return b.flow, b.err
}

// hasSource reports whether any call of this scope acquires content.
func (f *scopeFacts) hasSource() bool {
	if len(f.fetches) > 0 {
		return true
	}
	for _, call := range f.callNodes {
		if _, ok := sourceGrade(call); ok {
			return true
		}
	}
	return false
}

func (b *sharedBuilder) cell(key cellKey) int32 {
	id, ok := b.cells[key]
	if !ok {
		id = int32(len(b.cells)) // #nosec G115 -- a few cells per collected node, and maxCollectedNodes bounds those
		b.cells[key] = id
	}
	return id
}

func (b *sharedBuilder) ref(read, write []cellKey) *sharedRef {
	ref := &sharedRef{read: make([]int32, len(read)), write: make([]int32, len(write))}
	for i, key := range read {
		ref.read[i] = b.cell(key)
	}
	for i, key := range write {
		ref.write[i] = b.cell(key)
	}
	return ref
}

// findClasses gives every body the class its $this belongs to, and checks
// whether methods can be told apart by the classes that run them.
func (b *sharedBuilder) findClasses() {
	for _, d := range b.tree.ordered {
		switch d.node.(type) {
		case *ast.StmtFunction:
		case *ast.StmtClass, *ast.StmtInterface, *ast.StmtTrait, *ast.StmtEnum:
			b.this[d.node] = d.node
		default:
			b.this[d.node] = b.this[b.tree.parent[d.node]]
		}
	}
	for class := range b.index.classes {
		if b.runsOn(class) == nil {
			b.wide = true
			return
		}
	}
}

// runsOn lists the classes whose objects run the methods of class: itself,
// the classes that extend it and, for a trait, the ones that use it. It
// returns nil when there are too many.
func (b *sharedBuilder) runsOn(class ast.Vertex) []object {
	out := []object{{class: class}}
	seen := map[ast.Vertex]bool{class: true}
	for i := 0; i < len(out) && b.step(); i++ {
		name := b.index.classes[out[i].class].name
		if name == "" {
			continue
		}
		for _, edges := range [][]ast.Vertex{b.index.subclasses[name], b.index.traitUsers[name]} {
			for _, next := range edges {
				if seen[next] {
					continue
				}
				if len(out) == maxSharedClasses {
					return nil
				}
				seen[next] = true
				out = append(out, object{class: next})
			}
		}
	}
	return out
}

// receiver interns the objects of a class. exact leaves out its subclasses.
func (b *sharedBuilder) receiver(key receiverKey) *receiver {
	if r, ok := b.receivers[key]; ok {
		return r
	}
	r := &receiver{}
	declared := []ast.Vertex{key.class}
	if key.class == nil {
		declared = b.index.classNames[key.name]
	}
	switch {
	case len(declared) == 0:
		r.objects = []object{{name: key.name}}
	case b.wide || len(declared) > maxSharedClasses:
		r.objects = []object{{}}
	case key.exact:
		for _, class := range declared {
			r.objects = append(r.objects, object{class: class})
		}
	default:
		r.objects = b.runsOn(key.class)
	}
	b.receivers[key] = r
	return r
}

// created returns the objects a new expression makes, or nil.
func (b *sharedBuilder) created(n *ast.ExprNew) *receiver {
	if class, ok := n.Class.(*ast.StmtClass); ok {
		return b.receiver(receiverKey{class: class, exact: true})
	}
	switch calleeName(n.Class) {
	case "self", "static", "parent":
		return nil
	}
	names := b.index.contexts[n]
	if names == nil {
		return nil
	}
	if name := names.className(n.Class); name != "" {
		return b.receiver(receiverKey{name: name, exact: true})
	}
	return nil
}

// receiverOf returns the objects an expression can be, or nil if unknown.
func (b *sharedBuilder) receiverOf(n, scope ast.Vertex) *receiver {
	switch v := unparenthesized(n).(type) {
	case *ast.ExprNew:
		return b.created(v)
	case *ast.ExprVariable:
		name := varName(v.Name)
		if name == "this" {
			if class := b.this[scope]; class != nil {
				return b.receiver(receiverKey{class: class})
			}
			return nil
		}
		key := varKey{scope, name}
		r, known := b.locals[key]
		if !known {
			r = b.localReceiver(key)
			b.locals[key] = r
		}
		return r
	}
	return nil
}

// localReceiver follows a variable that only ever holds one kind of new
// object. A parameter or a reference can hold any object.
func (b *sharedBuilder) localReceiver(key varKey) *receiver {
	if _, param := b.parametersOf(key.scope)[key.name]; param {
		return nil
	}
	var out *receiver
	for i, id := range b.index.variables[key] {
		d := b.index.definitions[id]
		_, plain := d.target.(*ast.ExprVariable)
		created, ok := unparenthesized(d.expr).(*ast.ExprNew)
		if !b.step() || !plain || !ok || d.kind != defineAssign {
			return nil
		}
		r := b.created(created)
		if r == nil || i > 0 && r != out {
			return nil
		}
		out = r
	}
	return out
}

func (b *sharedBuilder) shareProperties() {
	if len(b.all.propNodes) == 0 {
		return
	}
	b.all.shared = make(map[ast.Vertex]*sharedRef, len(b.all.propNodes))
	for i, scope := range b.tree.scopesOf(b.all.propNodes) {
		n := b.all.propNodes[i]
		base, prop, _ := propertyFetchParts(n)
		if ref := b.property(b.receiverOf(base, scope), propertyName(prop)); ref != nil {
			b.all.shared[n] = ref
		}
	}
	b.calls.shared = b.all.shared
	b.paths.calls.shared = b.all.shared
}

// property returns the cells of one property, or nil if neither the object nor
// the name is known: that access could be to anything.
func (b *sharedBuilder) property(r *receiver, name string) *sharedRef {
	if r == nil && name == "" || !b.step() {
		return nil
	}
	key := propertyKey{r, name}
	if ref, ok := b.properties[key]; ok {
		return ref
	}
	var read, write []cellKey
	if r == nil {
		read = []cellKey{{kind: cellNamed, name: name}, {kind: cellComputeds}}
		write = []cellKey{{kind: cellForeign, name: name}, {kind: cellNamed, name: name}, {kind: cellForeigns}}
	} else {
		at := func(kind cellKind, o object, name string) cellKey {
			return cellKey{kind: kind, owner: o.class, class: o.name, name: name}
		}
		for _, o := range r.objects {
			write = append(write, at(cellAny, o, ""))
			if name == "" {
				read = append(read, at(cellAny, o, ""))
				write = append(write, at(cellComputed, o, ""))
			} else {
				read = append(read, at(cellProperty, o, name), at(cellComputed, o, ""))
				write = append(write, at(cellProperty, o, name))
			}
		}
		if name == "" {
			read = append(read, cellKey{kind: cellForeigns})
			write = append(write, cellKey{kind: cellComputeds})
		} else {
			read = append(read, cellKey{kind: cellForeign, name: name})
			write = append(write, cellKey{kind: cellNamed, name: name})
		}
	}
	ref := b.ref(read, write)
	// No variable of the file can have this name.
	ref.name = "\x00" + strconv.Itoa(len(b.properties))
	b.properties[key] = ref
	return ref
}

func (b *sharedBuilder) superglobal(e superEntry) *sharedRef {
	if ref, ok := b.entries[e]; ok {
		return ref
	}
	one := cellKey{kind: cellEntry, class: e.array, name: e.key}
	unknown := cellKey{kind: cellEntries, class: e.array}
	anyEntry := cellKey{kind: cellAnyEntry, class: e.array}
	read, write := []cellKey{anyEntry}, []cellKey{unknown, anyEntry}
	if e.known {
		read, write = []cellKey{one, unknown}, []cellKey{one, anyEntry}
	}
	if e.array != "GLOBALS" {
		read = append(read, cellKey{kind: cellEntries, class: "GLOBALS"})
		write = append(write, cellKey{kind: cellAnyEntry, class: "GLOBALS"})
	}
	ref := b.ref(read, write)
	ref.name = e.name()
	b.entries[e] = ref
	return ref
}

// shareVariables binds the variables that a global statement or the top level
// shares with other bodies.
func (b *sharedBuilder) shareVariables() {
	global := false
	for _, v := range b.all.varNodes {
		global = global || varName(v.Name) == "GLOBALS"
	}
	bind := func(scope ast.Vertex, name string) {
		if name != "" && name != "this" && !superglobals[name] && b.step() {
			ref := b.superglobal(superEntry{globalVars, name, true})
			b.globals[scope] = append(b.globals[scope], sharedVar{name, ref})
		}
	}
	for _, d := range b.index.definitions {
		if _, ok := d.node.(*ast.StmtGlobal); ok {
			global = true
			if v, plain := d.target.(*ast.ExprVariable); plain && d.scope != nil {
				bind(d.scope, varName(v.Name))
			}
		}
	}
	if global {
		for _, name := range slices.Sorted(maps.Keys(b.paths.executionFacts(nil).vars)) {
			bind(nil, name)
		}
	}
}

// find returns the declaration that stands for all a call can reach.
func (b *sharedBuilder) find(decl ast.Vertex) ast.Vertex {
	for b.groups[decl] != nil && b.groups[decl] != decl {
		if next := b.groups[b.groups[decl]]; next != nil {
			b.groups[decl] = next
		}
		decl = b.groups[decl]
	}
	return decl
}

func (b *sharedBuilder) join(decls []ast.Vertex) {
	for _, decl := range decls {
		if b.groups[decl] == nil {
			b.groups[decl] = decl
		}
		b.groups[b.find(decl)] = b.find(decls[0])
	}
}

// constructors finds the constructor a new object runs.
type constructors struct {
	b     *sharedBuilder
	own   map[ast.Vertex]ast.Vertex // by class
	named map[string][]ast.Vertex   // by class name, one for each declaration
}

func (b *sharedBuilder) constructors() *constructors {
	c := &constructors{b: b, own: map[ast.Vertex]ast.Vertex{}, named: map[string][]ast.Vertex{}}
	for _, m := range b.all.methods {
		class := b.tree.parent[m]
		known := b.index.classes[class]
		if known == nil || !b.step() {
			continue
		}
		name := calleeName(m.Name)
		// PHP 7 also runs a method named after its class.
		if name == "__construct" || c.own[class] == nil && name == lastSegment(known.name) && known.name != "" {
			c.own[class] = m
		}
	}
	return c
}

func (c *constructors) find(classes []ast.Vertex) (decls []ast.Vertex) {
	for _, class := range classes {
		if decl := c.nearest(class); decl != nil {
			decls = append(decls, decl)
		}
	}
	return decls
}

// nearest returns the constructor one class runs, its own or an inherited one.
func (c *constructors) nearest(class ast.Vertex) ast.Vertex {
	work, seen := []ast.Vertex{class}, map[ast.Vertex]bool{}
	for len(work) > 0 && c.b.step() {
		class, work = work[0], work[1:]
		if seen[class] || c.b.index.classes[class] == nil {
			continue
		}
		seen[class] = true
		if own := c.own[class]; own != nil {
			return own
		}
		for _, name := range c.b.index.classes[class].methods {
			if !c.b.work(1 + len(name)/64 + len(c.b.index.classNames[name])) {
				return nil
			}
			work = append(work, c.b.index.classNames[name]...)
		}
	}
	return nil
}

// of returns the constructors a new expression can run and its arguments.
func (c *constructors) of(n *ast.ExprNew, scope ast.Vertex) (decls, args []ast.Vertex) {
	if class, ok := n.Class.(*ast.StmtClass); ok {
		return c.find([]ast.Vertex{class}), class.Args
	}
	switch calleeName(n.Class) {
	case "self", "static":
		return c.find([]ast.Vertex{c.b.this[scope]}), n.Args
	case "parent":
		return c.parent(scope), n.Args
	}
	if names := c.b.index.contexts[n]; names != nil {
		return c.byName(names.className(n.Class)), n.Args
	}
	return nil, nil
}

func (c *constructors) parent(scope ast.Vertex) []ast.Vertex {
	if class := c.b.index.classes[c.b.this[scope]]; class != nil {
		return c.byName(class.parent)
	}
	return nil
}

func (c *constructors) byName(name string) []ast.Vertex {
	decls, ok := c.named[name]
	if !ok {
		decls = c.find(c.b.index.classNames[name])
		c.named[name] = decls
	}
	return decls
}

func (b *sharedBuilder) argument(kind cellKind, decl ast.Vertex, index int, name string) *sharedRef {
	key := cellKey{kind: kind, owner: decl, index: index, name: name}
	ref, ok := b.arguments[key]
	if !ok {
		ref = b.ref(nil, []cellKey{key, {kind: cellArguments, owner: decl}})
		b.arguments[key] = ref
	}
	return ref
}

// passArguments gives every argument of a call into this file the cells of
// the parameters it can bind to.
func (b *sharedBuilder) passArguments() map[ast.Vertex][]passedArg {
	type target struct {
		decl  ast.Vertex
		args  []ast.Vertex
		scope ast.Vertex
	}
	var calls []target
	add := func(decls, args []ast.Vertex, scope ast.Vertex) {
		if len(decls) > 0 && len(args) > 0 {
			b.join(decls)
			calls = append(calls, target{decls[0], args, scope})
		}
	}
	helpers := b.indexHelpers(b.all)
	for _, fn := range b.all.funcs {
		if first := helpers.targets[fn]; first != nil {
			b.join([]ast.Vertex{first, fn})
		}
	}
	nodes := make([]ast.Vertex, 0, len(b.all.callSites)+len(b.all.created))
	for _, call := range b.all.callSites {
		nodes = append(nodes, call.node)
	}
	for _, n := range b.all.created {
		nodes = append(nodes, n)
	}
	scopes := b.tree.scopesOf(nodes)
	construct := b.constructors()
	for i, call := range b.all.callSites {
		if !b.step() {
			return nil
		}
		args := callArguments(call.node)
		if decl := helpers.targets[call.node]; decl != nil {
			add([]ast.Vertex{decl}, args, scopes[i])
		} else if static, ok := call.node.(*ast.ExprStaticCall); ok && call.name == "__construct" && calleeName(static.Class) == "parent" {
			add(construct.parent(scopes[i]), args, scopes[i])
		}
	}
	for i, n := range b.all.created {
		if !b.step() {
			return nil
		}
		scope := scopes[len(b.all.callSites)+i]
		decls, args := construct.of(n, scope)
		add(decls, args, scope)
	}
	for decl := range b.groups {
		root := b.find(decl)
		b.members[root]++
		b.arity[root] = max(b.arity[root], len(declaredParams(decl)))
	}

	passes := map[ast.Vertex][]passedArg{}
	for _, call := range calls {
		root := b.find(call.decl)
		spread := false
		for i, node := range call.args {
			arg, ok := node.(*ast.Argument)
			if !ok || !b.step() {
				continue
			}
			ref := (*sharedRef)(nil)
			name := identifierText(arg.Name)
			_, declared := b.parametersOf(root)[name]
			switch {
			case arg.VariadicTkn != nil || spread:
				spread = true
				ref = b.argument(cellSpread, root, 0, "")
			case arg.Name != nil && (declared || b.members[root] > 1):
				ref = b.argument(cellNamedArg, root, 0, name)
			case arg.Name == nil && i < b.arity[root]:
				ref = b.argument(cellArgument, root, i, "")
			default:
				ref = b.argument(cellRest, root, 0, "")
			}
			passes[call.scope] = append(passes[call.scope], passedArg{arg.Expr, ref})
		}
	}
	return passes
}

func callArguments(n ast.Vertex) []ast.Vertex {
	switch call := n.(type) {
	case *ast.ExprFunctionCall:
		return call.Args
	case *ast.ExprMethodCall:
		return call.Args
	case *ast.ExprNullsafeMethodCall:
		return call.Args
	case *ast.ExprStaticCall:
		return call.Args
	}
	return nil
}

// allArguments is the variable func_get_args reads from.
const allArguments = "func_get_args()"

// parameters binds what callers pass to the variables of a body.
func (b *sharedBuilder) parameters(decl ast.Vertex, facts *scopeFacts) []sharedVar {
	if b.groups[decl] == nil {
		return nil
	}
	root := b.find(decl)
	everything := cellKey{kind: cellArguments, owner: root}
	var out []sharedVar
	for name, p := range b.parametersOf(decl) {
		read := []cellKey{
			{kind: cellArgument, owner: root, index: p.index},
			{kind: cellNamedArg, owner: root, name: name},
			{kind: cellSpread, owner: root},
		}
		if p.variadic {
			read = append(read, cellKey{kind: cellRest, owner: root})
			if b.members[root] > 1 {
				read = []cellKey{everything}
			}
		}
		out = append(out, sharedVar{name, b.ref(read, nil)})
	}
	if facts.calls["func_get_args"] || facts.calls["func_get_arg"] {
		out = append(out, sharedVar{allArguments, b.ref([]cellKey{everything}, nil)})
	}
	return out
}

// promote stores what a constructor receives in the properties its parameters
// declare. PHP does that before the body runs, so a value the body gives the
// parameter later is not stored, unless the two are one reference.
func (b *sharedBuilder) promote(decl ast.Vertex, received *[]sharedVar, reads, writes *boundVars) {
	class := b.this[decl]
	if class == nil {
		return
	}
	properties := map[string]*sharedRef{}
	for name, p := range b.parametersOf(decl) {
		if !p.promoted {
			continue
		}
		ref := b.property(b.receiver(receiverKey{class: class}), name)
		if ref == nil {
			return
		}
		properties[name] = ref
		if p.reference {
			reads.add(name, ref)
			writes.add(name, ref)
		}
	}
	for _, v := range *received {
		if ref := properties[v.name]; ref != nil {
			// No variable of the file can have this name.
			stored := "\x00" + v.name
			*received = append(*received, sharedVar{stored, v.ref})
			writes.add(stored, ref)
		}
	}
}

// boundVars collects bindings without repeats.
type boundVars struct {
	list []sharedVar
	seen map[sharedVar]bool
}

func (v *boundVars) add(name string, ref *sharedRef) {
	at := sharedVar{name, ref}
	if name == "" || v.seen[at] {
		return
	}
	if v.seen == nil {
		v.seen = map[sharedVar]bool{}
	}
	v.seen[at] = true
	v.list = append(v.list, at)
}

// bindBodies connects the variables of every body to the cells, and leaves out
// the cells that nothing reads or nothing writes.
func (b *sharedBuilder) bindBodies(passes map[ast.Vertex][]passedArg) {
	decls := []ast.Vertex{nil}
	for _, d := range b.tree.ordered {
		decls = append(decls, d.node)
	}
	bodies := make([]sharedScope, len(decls))
	for i, decl := range decls {
		facts := b.paths.executionFacts(decl)
		if facts == nil || !b.step() {
			continue
		}
		var reads, writes boundVars
		for _, v := range b.globals[decl] {
			reads.add(v.name, v.ref)
			writes.add(v.name, v.ref)
		}
		for _, v := range facts.varNodes {
			if !superglobals[varName(v.Name)] {
				continue
			}
			entry := facts.entryOf(v)
			ref := b.superglobal(entry)
			reads.add(entry.name(), ref)
			if entry.known {
				writes.add(entry.name(), ref)
			} else {
				writes.add(entry.array, ref)
			}
		}
		body := sharedScope{facts: facts}
		for _, n := range facts.propNodes {
			if _, prop, _ := propertyFetchParts(n); propertyName(prop) == "" {
				body.computes = true
			}
			if ref := b.all.shared[n]; ref != nil {
				reads.add(ref.name, ref)
				writes.add(facts.properties[n], ref)
			}
		}
		if class := b.this[decl]; class != nil && body.computes {
			body.this = b.property(b.receiver(receiverKey{class: class}), "")
		}
		received := b.parameters(decl, facts)
		b.promote(decl, &received, &reads, &writes)
		b.flow.imports[decl] = reads.list
		facts.imports = append(slices.Clip(reads.list), received...)
		facts.passes, body.exports = passes[decl], writes.list
		bodies[i] = body
	}

	read, written := make([]bool, len(b.cells)), make([]bool, len(b.cells))
	mark := func(marks []bool, cells []int32) {
		for _, cell := range cells {
			marks[cell] = true
		}
	}
	used := func(marks []bool, cells []int32) bool {
		return slices.ContainsFunc(cells, func(cell int32) bool { return marks[cell] })
	}
	for _, body := range bodies {
		if body.facts == nil {
			continue
		}
		for _, v := range body.facts.imports {
			mark(read, v.ref.read)
		}
		for _, v := range body.exports {
			mark(written, v.ref.write)
		}
		for _, arg := range body.facts.passes {
			mark(written, arg.ref.write)
		}
		if body.this != nil {
			mark(written, body.this.write)
		}
	}
	unwritten := func(v sharedVar) bool { return !used(written, v.ref.read) }
	unread := func(v sharedVar) bool { return !used(read, v.ref.write) }
	for i, body := range bodies {
		if body.facts == nil {
			continue
		}
		b.flow.imports[decls[i]] = slices.DeleteFunc(slices.Clone(b.flow.imports[decls[i]]), unwritten)
		body.facts.imports = slices.DeleteFunc(body.facts.imports, unwritten)
		body.facts.passes = slices.DeleteFunc(body.facts.passes, func(arg passedArg) bool { return !used(read, arg.ref.write) })
		body.exports = slices.DeleteFunc(body.exports, unread)
		if len(body.exports) > 0 || len(body.facts.passes) > 0 || body.computes {
			b.flow.scopes = append(b.flow.scopes, body)
		}
	}
	for n, ref := range b.all.shared {
		if !used(written, ref.read) {
			delete(b.all.shared, n)
		}
	}
}
