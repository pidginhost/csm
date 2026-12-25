// Package cmsconfig reads the settings a CMS keeps in a PHP file the way PHP
// does, without running it.
//
// A site account owns these files, so a value may be planted for the reader:
// in a comment, in a branch that never runs, or in a definition PHP ignores
// because an earlier one holds. The package follows the subset of PHP that
// configuration files use. Where a file leaves that subset, what is already
// settled stays settled, since a PHP constant cannot change, and everything
// else is undecidable. It never guesses.
package cmsconfig

import (
	"errors"
	"io/fs"
	"maps"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// maxSteps bounds the work for one file and everything it includes.
	maxSteps = 200_000
	// maxIncludes bounds files that include each other.
	maxIncludes = 4
	// maxRounds bounds the search for what holds after any number of rounds.
	maxRounds = 8
	// includeCost keeps a file from being read again and again.
	includeCost = 2000
	// bytesPerStep charges for reading a file by its size.
	bytesPerStep = 64
)

var errLimit = errors.New("configuration exceeds the evaluation limit")

// Options describes how the CMS loads the file.
type Options struct {
	// Path is where the file is. PHP must reach it without links.
	Path string
	// Consts are the constants to report. Code that depends on any other
	// constant is undecidable: PHP and the CMS define some of their own.
	Consts []string
	// Preset holds constants the CMS defines first.
	Preset map[string]Value
	// Vars holds variables the CMS sets first. The zero Value stands for one
	// that is known to be unset.
	Vars map[string]Value
	// Class is the class whose properties are to be reported.
	Class string
	// Stop is the absolute path that consumes the settings, or its filename
	// when the CMS provides a folder whose location is unknown.
	Stop string
	// Read returns an included file, or fs.ErrNotExist only when PHP would not
	// find it either. Without Read no include is followed.
	Read func(path string) ([]byte, error)
}

// Result holds what the file settles.
type Result struct {
	final *ending
}

// Const returns a constant named in Options.Consts.
func (r *Result) Const(name string) Value {
	if r.final == nil {
		return unknownValue
	}
	c, ok := r.final.state.consts[name]
	if c.maybe || !ok && r.final.open {
		return unknownValue
	}
	return c.value
}

// Var returns a variable, or the element of it below keys.
func (r *Result) Var(name string, keys ...string) Value {
	if r.final == nil || r.final.open {
		return unknownValue
	}
	return r.final.state.vars[name].At(keys...)
}

// Returned returns the element below keys of the value the file returns.
func (r *Result) Returned(keys ...string) Value {
	if r.final == nil || r.final.open {
		return unknownValue
	}
	return r.final.value.At(keys...)
}

// Property returns a public property of a new Options.Class object.
func (r *Result) Property(name string) Value {
	if r.final == nil {
		return unknownValue
	}
	c := r.final.state.class
	switch {
	case c == nil && r.final.open, c != nil && c.opaque:
		return unknownValue
	case c == nil:
		return Value{}
	}
	return c.values[name]
}

type constant struct {
	value Value
	// maybe marks a constant that only some paths define.
	maybe bool
}

type classValues struct {
	opaque bool
	values map[string]Value
}

type state struct {
	consts map[string]constant
	vars   map[string]Value
	class  *classValues
}

// ending is one way the file can finish. open means that code not followed ran
// from this state on.
type ending struct {
	state *state
	value Value
	open  bool
}

type evaluator struct {
	opts      Options
	owned     map[string]bool
	functions map[string]bool
	included  map[string]bool
	file      *file
	depth     int
	steps     int
	writes    int // changes to variables or constants during an expression
	// ends are the ways in which the CMS gets its settings, exits those that
	// stop PHP before.
	ends, exits *ending
}

// flow is where a statement can lead. A nil state is a place never reached.
type flow struct {
	next, brk, again *state
	ret              *ending
}

// Eval reads src.
func Eval(src []byte, opts Options) (result *Result) {
	defer func() {
		if r := recover(); r != nil {
			if err, ok := r.(error); !ok || !errors.Is(err, errLimit) {
				panic(r)
			}
			result = &Result{}
		}
	}()
	e := &evaluator{
		opts:      opts,
		owned:     map[string]bool{},
		functions: map[string]bool{},
		included:  map[string]bool{path.Clean(opts.Path): true},
	}
	st := &state{consts: map[string]constant{}, vars: map[string]Value{}}
	for _, name := range opts.Consts {
		e.owned[name] = true
	}
	for name, v := range opts.Preset {
		e.owned[name] = true
		st.consts[name] = constant{value: v}
	}
	maps.Copy(st.vars, opts.Vars)
	e.charge(len(src) / bytesPerStep)
	f, err := parse(src, opts.Path, opts.Class)
	if err != nil {
		return &Result{}
	}
	out := e.run(f, st)
	if out.next != nil {
		e.end(ending{state: out.next})
	}
	if out.ret != nil {
		e.end(*out.ret)
	}
	if e.ends == nil {
		e.ends = e.exits
	}
	return &Result{final: e.ends}
}

func (e *evaluator) charge(n int) {
	if e.steps += n; e.steps > maxSteps {
		panic(errLimit)
	}
}

func (e *evaluator) end(end ending) { e.ends = e.mergeEndings(e.ends, &end) }

// lost ends a path in code that is not followed.
func (e *evaluator) lost(st **state) Value {
	e.end(ending{state: *st, open: true})
	*st = nil
	return unknownValue
}

func (e *evaluator) clone(s *state) *state {
	e.charge(1 + len(s.consts) + len(s.vars))
	c := *s
	c.consts, c.vars = maps.Clone(s.consts), maps.Clone(s.vars)
	return &c
}

func (e *evaluator) mergeEndings(a, b *ending) *ending {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	return &ending{state: e.merge(a.state, b.state), value: e.mergeValues(a.value, b.value), open: a.open || b.open}
}

// merge returns what holds whichever of two paths ran.
func (e *evaluator) merge(a, b *state) *state {
	switch {
	case a == nil:
		return b
	case b == nil || a == b:
		return a
	}
	e.charge(1 + len(a.vars) + len(b.vars) + len(a.consts) + len(b.consts))
	m := &state{consts: map[string]constant{}, vars: map[string]Value{}, class: a.class}
	for name, x := range a.consts {
		if y, ok := b.consts[name]; ok {
			m.consts[name] = constant{e.mergeValues(x.value, y.value), x.maybe || y.maybe}
		} else {
			m.consts[name] = constant{x.value, true}
		}
	}
	for name, y := range b.consts {
		if _, ok := a.consts[name]; !ok {
			m.consts[name] = constant{y.value, true}
		}
	}
	for name, x := range a.vars {
		if y, ok := b.vars[name]; ok {
			m.vars[name] = e.mergeValues(x, y)
		} else {
			m.vars[name] = unknownValue
		}
	}
	for name := range b.vars {
		if _, ok := a.vars[name]; !ok {
			m.vars[name] = unknownValue
		}
	}
	if a.class != b.class {
		m.class = &classValues{opaque: true}
	}
	return m
}

func (e *evaluator) mergeValues(a, b Value) Value {
	e.charge(1)
	if a == b {
		return a
	}
	if a.kind != array || b.kind != array {
		return unknownValue
	}
	e.charge(len(a.a.items) + len(b.a.items))
	m := &table{items: map[string]Value{}, next: a.a.next, open: a.a.open || b.a.open}
	m.noNext = a.a.noNext || b.a.noNext || a.a.next != b.a.next
	for key, x := range a.a.items {
		if y, ok := b.a.items[key]; ok {
			m.items[key] = e.mergeValues(x, y)
		} else {
			m.items[key] = unknownValue
		}
	}
	for key := range b.a.items {
		if _, ok := a.a.items[key]; !ok {
			m.items[key] = unknownValue
		}
	}
	return Value{kind: array, a: m}
}

func (e *evaluator) same(a, b Value) bool {
	e.charge(1)
	if a == b {
		return true
	}
	if a.kind != array || b.kind != array || a.a.next != b.a.next || a.a.noNext != b.a.noNext || a.a.open != b.a.open || len(a.a.items) != len(b.a.items) {
		return false
	}
	for key, x := range a.a.items {
		if y, ok := b.a.items[key]; !ok || !e.same(x, y) {
			return false
		}
	}
	return true
}

func (e *evaluator) sameState(a, b *state) bool {
	if a.class != b.class && (a.class == nil || b.class == nil || !a.class.opaque || !b.class.opaque) {
		return false
	}
	if len(a.consts) != len(b.consts) || len(a.vars) != len(b.vars) {
		return false
	}
	for name, x := range a.consts {
		if y, ok := b.consts[name]; !ok || x.maybe != y.maybe || !e.same(x.value, y.value) {
			return false
		}
	}
	for name, x := range a.vars {
		if y, ok := b.vars[name]; !ok || !e.same(x, y) {
			return false
		}
	}
	return true
}

// run evaluates a file in st.
func (e *evaluator) run(f *file, st *state) flow {
	outer := e.file
	e.file = f
	defer func() { e.file = outer }()
	maps.Copy(e.functions, f.functions)
	// PHP declares the classes at the top of a file before it runs any of it.
	for _, s := range f.list {
		if c, ok := s.(classStmt); ok {
			e.declare(c.class, st)
		}
	}
	return e.block(f.list, st)
}

func (e *evaluator) declare(c *class, st *state) {
	if st.class != nil {
		return
	}
	st.class = &classValues{opaque: c.opaque, values: map[string]Value{}}
	for _, p := range c.properties {
		v := Value{kind: null}
		if p.value != nil {
			scratch := e.clone(st)
			ends, exits := e.ends, e.exits
			if v = e.expr(p.value, &scratch); scratch == nil {
				v = unknownValue
			}
			e.ends, e.exits = ends, exits
		}
		st.class.values[p.name] = v
	}
}

func (e *evaluator) block(list []stmt, st *state) flow {
	out := flow{next: st}
	for _, s := range list {
		if out.next == nil {
			break
		}
		step := e.stmt(s, out.next)
		out = e.join(flow{brk: out.brk, again: out.again, ret: out.ret}, step)
	}
	return out
}

func (e *evaluator) join(a, b flow) flow {
	return flow{
		next: e.merge(a.next, b.next), brk: e.merge(a.brk, b.brk), again: e.merge(a.again, b.again),
		ret: e.mergeEndings(a.ret, b.ret),
	}
}

func (e *evaluator) list(xs []expr, st **state) Value {
	v := boolValue(true)
	for _, x := range xs {
		if v = e.expr(x, st); *st == nil {
			break
		}
	}
	return v
}

func (e *evaluator) stmt(s stmt, st *state) flow {
	e.charge(1)
	switch s := s.(type) {
	case exprStmt:
		e.list(s.list, &st)
	case blockStmt:
		return e.block(s.list, st)
	case ifStmt:
		return e.ifStmt(s, st)
	case loopStmt:
		return e.loop(s, st)
	case jumpStmt:
		if s.again {
			return flow{again: st}
		}
		return flow{brk: st}
	case returnStmt:
		v := Value{}
		if s.x != nil {
			v = e.expr(s.x, &st)
		}
		if st == nil {
			return flow{}
		}
		return flow{ret: &ending{state: st, value: v}}
	case constStmt:
		for i, name := range s.names {
			v := e.expr(s.values[i], &st)
			if st == nil {
				break
			}
			e.define(name, v, st)
		}
	case unsetStmt:
		e.writes++
		for _, x := range s.list {
			if v, ok := x.(varExpr); ok {
				st.vars[v.name] = Value{}
				continue
			}
			for {
				i, ok := x.(indexExpr)
				if !ok {
					break
				}
				x = i.base
			}
			st.vars[x.(varExpr).name] = unknownValue
		}
	case classStmt:
		e.declare(s.class, st)
	default:
		e.lost(&st)
	}
	return flow{next: st}
}

func (e *evaluator) ifStmt(s ifStmt, st *state) flow {
	var out flow
	for i, cond := range s.conds {
		holds, err := e.expr(cond, &st).Bool()
		if st == nil {
			return out
		}
		switch {
		case err != nil:
			out = e.join(out, e.stmt(s.bodies[i], e.clone(st)))
		case holds:
			return e.join(out, e.stmt(s.bodies[i], st))
		}
	}
	if s.rest != nil {
		return e.join(out, e.stmt(s.rest, st))
	}
	return e.join(out, flow{next: st})
}

// loop looks for a state that holds before every round.
func (e *evaluator) loop(s loopStmt, st *state) flow {
	if s.opaque {
		e.lost(&st)
		return flow{}
	}
	if s.each {
		e.expr(s.subject, &st)
	} else {
		e.list(s.init, &st)
	}
	var ret *ending
	for head, round := st, 0; head != nil; round++ {
		if round == maxRounds {
			e.lost(&head)
			break
		}
		var after *state
		at := e.clone(head)
		// test splits a state on the condition of the loop.
		test := func(st *state) (stay, leave *state) {
			v := unknownValue
			if !s.each {
				v = e.list(s.cond, &st)
			}
			if st == nil {
				return nil, nil
			}
			switch holds, err := v.Bool(); {
			case err != nil:
				return st, e.clone(st)
			case holds:
				return st, nil
			}
			return nil, st
		}
		if !s.conditionEnd {
			at, after = test(at)
		}
		if at != nil {
			for _, x := range s.targets {
				if e.store(x, unknownValue, &at); at == nil {
					break
				}
			}
		}
		if at != nil {
			body := e.stmt(s.body, at)
			ret = e.mergeEndings(ret, body.ret)
			after = e.merge(after, body.brk)
			if at = e.merge(body.next, body.again); at != nil {
				e.list(s.step, &at)
			}
			if at != nil && s.conditionEnd {
				var leave *state
				at, leave = test(at)
				after = e.merge(after, leave)
			}
		}
		next := e.merge(head, at)
		if e.sameState(next, head) {
			return flow{next: after, ret: ret}
		}
		head = next
	}
	return flow{ret: ret}
}

func (e *evaluator) define(name string, v Value, st *state) {
	if !e.owned[name] {
		return
	}
	e.writes++
	if v.kind == unset {
		v.kind = null
	}
	// PHP 5 refuses an array here.
	refusable := v.kind == array || v.kind == unknown
	if old, ok := st.consts[name]; !ok {
		st.consts[name] = constant{v, refusable}
	} else if old.maybe {
		st.consts[name] = constant{e.mergeValues(old.value, v), refusable}
	}
}

// PHP can populate superglobals and, before PHP 8, overwrite a local
// $php_errormsg on any warning when track_errors is enabled.
func implicitVariable(name string) bool {
	switch name {
	case "_SERVER", "_GET", "_POST", "_COOKIE", "_FILES", "_ENV", "_REQUEST", "_SESSION", "php_errormsg":
		return true
	}
	return false
}

// expr evaluates x. It sets *st to nil when the path ends inside x.
func (e *evaluator) expr(x expr, st **state) Value {
	e.charge(1)
	switch x := x.(type) {
	case Value:
		return x
	case varExpr:
		if v, ok := (*st).vars[x.name]; ok && !implicitVariable(x.name) {
			return v
		}
		return unknownValue
	case constExpr:
		return e.constant(x.name, *st)
	case hereExpr:
		if x.file {
			return Path(e.file.path)
		}
		return Path(path.Dir(e.file.path))
	case indexExpr:
		return e.index(x, st)
	case arrayExpr:
		return e.array(x, st)
	case callExpr:
		return e.call(x, st)
	case includeExpr:
		return e.include(x, st)
	case unaryExpr:
		return e.unary(x, st)
	case binaryExpr:
		return e.binary(x, st)
	case ternaryExpr:
		cond := e.expr(x.cond, st)
		if *st == nil {
			return unknownValue
		}
		holds, err := cond.Bool()
		yes := func(st **state) Value {
			if x.yes == nil {
				return cond
			}
			return e.expr(x.yes, st)
		}
		if err == nil {
			if holds {
				return yes(st)
			}
			return e.expr(x.no, st)
		}
		other := e.clone(*st)
		return e.either(st, yes(st), &other, func() Value { return e.expr(x.no, &other) })
	case assignExpr:
		return e.assign(x, st)
	case issetExpr:
		for _, arg := range x.args {
			v := e.expr(arg, st)
			if *st == nil || v.kind == unknown {
				return unknownValue
			}
			if !v.Set() {
				return boolValue(false)
			}
		}
		return boolValue(true)
	case emptyExpr:
		return not(e.expr(x.x, st))
	case exitExpr:
		if x.x != nil {
			if e.expr(x.x, st); *st == nil {
				return unknownValue
			}
		}
		e.exits = e.mergeEndings(e.exits, &ending{state: *st})
		*st = nil
		return unknownValue
	}
	return e.lost(st)
}

// either joins two ways of getting a value. b runs in other after a is known.
func (e *evaluator) either(st **state, a Value, other **state, b func() Value) Value {
	v := b()
	switch {
	case *st == nil:
		*st = *other
		return v
	case *other == nil:
		return a
	}
	*st = e.merge(*st, *other)
	return e.mergeValues(a, v)
}

func not(v Value) Value {
	b, err := v.Bool()
	if err != nil {
		return unknownValue
	}
	return boolValue(!b)
}

func (e *evaluator) constant(name string, st *state) Value {
	switch {
	case e.owned[name]:
		if c, ok := st.consts[name]; ok && !c.maybe {
			return c.value
		}
	case name == "DIRECTORY_SEPARATOR":
		return String("/")
	}
	return unknownValue
}

func (e *evaluator) index(x indexExpr, st **state) Value {
	base := e.expr(x.base, st)
	if *st == nil {
		return unknownValue
	}
	if x.key == nil {
		return e.lost(st)
	}
	key := e.expr(x.key, st)
	if *st == nil {
		return unknownValue
	}
	name, _, _, ok := arrayKey(key)
	if !ok {
		return unknownValue
	}
	return base.At(name)
}

func (e *evaluator) array(x arrayExpr, st **state) Value {
	t := &table{items: map[string]Value{}}
	settled := true
	for _, item := range x.items {
		var key *Value
		if item.key != nil {
			k := e.expr(item.key, st)
			if *st == nil {
				return unknownValue
			}
			key = &k
		}
		before := e.writes
		v := e.expr(item.value, st)
		if *st == nil {
			return unknownValue
		}
		settled = settled && (key == nil || before == e.writes) && t.put(key, v)
	}
	if !settled {
		return unknownValue
	}
	return Value{kind: array, a: t}
}

func (e *evaluator) concat(a, b Value) Value {
	if a.kind == location {
		if s, err := b.Text(); err == nil && len(a.s)+len(s) <= maxString {
			e.charge((len(a.s) + len(s)) / bytesPerStep)
			a.s += s
			return a
		}
		return unknownValue
	}
	x, errA := a.Text()
	y, errB := b.Text()
	if errA != nil || errB != nil || len(x)+len(y) > maxString {
		return unknownValue
	}
	e.charge((len(x) + len(y)) / bytesPerStep)
	return String(x + y)
}

func (e *evaluator) unary(x unaryExpr, st **state) Value {
	v := e.expr(x.x, st)
	if *st == nil {
		return unknownValue
	}
	switch x.op {
	case "@":
		return v
	case "!":
		return not(v)
	case "-":
		if v.kind == integer {
			return intValue(-v.n)
		}
	case "(string)":
		if v.kind == location {
			return v
		}
		return e.concat(v, String(""))
	case "(bool)", "(boolean)":
		return not(not(v))
	case "(int)", "(integer)":
		if v.kind == integer || v.kind == boolean {
			return intValue(v.n)
		}
	}
	return unknownValue
}

func (e *evaluator) binary(x binaryExpr, st **state) Value {
	l := e.expr(x.l, st)
	if *st == nil {
		return unknownValue
	}
	// These may not run their right side.
	switch x.op {
	case "&&", "and", "||", "or":
		stop := x.op == "||" || x.op == "or"
		holds, err := l.Bool()
		if err == nil && holds == stop {
			return boolValue(stop)
		}
		if err == nil {
			return not(not(e.expr(x.r, st)))
		}
		other := e.clone(*st)
		return e.either(st, boolValue(stop), &other, func() Value { return not(not(e.expr(x.r, &other))) })
	case "??":
		if l.kind != unknown {
			if l.Set() {
				return l
			}
			return e.expr(x.r, st)
		}
		other := e.clone(*st)
		return e.either(st, l, &other, func() Value { return e.expr(x.r, &other) })
	}
	// PHP can defer fetching a variable on the left until the right
	// operand has run. The two orders need not give the same value.
	before := e.writes
	r := e.expr(x.r, st)
	if *st == nil || before != e.writes {
		return unknownValue
	}
	result := func(b, settled bool) Value {
		if !settled {
			return unknownValue
		}
		return boolValue(b)
	}
	switch x.op {
	case ".":
		return e.concat(l, r)
	case "===":
		return result(equalStrict(l, r))
	case "!==":
		return not(result(equalStrict(l, r)))
	case "==":
		return result(equalLoose(l, r))
	case "!=", "<>":
		return not(result(equalLoose(l, r)))
	}
	return unknownValue
}

func (e *evaluator) assign(x assignExpr, st **state) Value {
	before := e.writes
	if x.op == "??=" {
		v := e.binary(binaryExpr{"??", x.target, x.value}, st)
		if *st == nil {
			return unknownValue
		}
		return e.storeResult(x.target, v, before, st)
	}
	var old Value
	if x.op != "=" {
		if old = e.expr(x.target, st); *st == nil {
			return unknownValue
		}
	}
	v := unknownValue
	if x.value != nil {
		if v = e.expr(x.value, st); *st == nil {
			return unknownValue
		}
	}
	switch x.op {
	case "=":
	case ".=":
		if before == e.writes {
			v = e.concat(old, v)
		} else {
			v = unknownValue
		}
	default:
		v = unknownValue
	}
	return e.storeResult(x.target, v, before, st)
}

func (e *evaluator) storeResult(target expr, v Value, before int, st **state) Value {
	_, indexed := target.(indexExpr)
	if indexed && before != e.writes {
		// The right side could have changed the base or an index.
		return e.lost(st)
	}
	e.store(target, v, st)
	if indexed {
		// An offset assignment to a string returns only the first byte.
		return unknownValue
	}
	return v
}

// store assigns v to a variable or an element of one.
func (e *evaluator) store(target expr, v Value, st **state) {
	e.writes++
	var keys []*Value
	for {
		i, ok := target.(indexExpr)
		if !ok {
			break
		}
		var key *Value
		if i.key != nil {
			k := e.expr(i.key, st)
			if *st == nil {
				return
			}
			key = &k
		}
		keys = append(keys, key)
		target = i.base
	}
	name := target.(varExpr).name
	if implicitVariable(name) {
		return
	}
	if v.kind == unset {
		v.kind = null
	}
	base, ok := (*st).vars[name]
	if !ok && len(keys) > 0 {
		// The CMS may have put other elements in it.
		base = Value{kind: array, a: &table{open: true}}
	}
	(*st).vars[name] = e.put(base, keys, v)
}

// put returns base with v stored below keys, the outermost key last.
func (e *evaluator) put(base Value, keys []*Value, v Value) Value {
	if len(keys) == 0 {
		return v
	}
	if !base.Set() {
		base = Value{kind: array, a: &table{}}
	}
	if base.kind != array {
		return unknownValue
	}
	e.charge(1 + len(base.a.items))
	last := len(keys) - 1
	key := keys[last]
	var inner Value
	if key != nil {
		name, _, _, ok := arrayKey(*key)
		if !ok {
			return unknownValue
		}
		if _, ok := base.a.items[name]; !ok && base.a.open {
			inner = Value{kind: array, a: &table{open: true}}
		} else {
			inner = base.At(name)
		}
	}
	t := base.a.clone()
	if !t.put(key, e.put(inner, keys[:last], v)) {
		return unknownValue
	}
	return Value{kind: array, a: t}
}

// include runs another file in the same state.
func (e *evaluator) include(x includeExpr, st **state) Value {
	arg := e.expr(x.arg, st)
	if *st == nil {
		return unknownValue
	}
	name, ok := filePath(arg)
	clean := path.Clean(name)
	// Cleaning a path drops a trailing slash or "/.", both of which
	// require a directory and cannot load a regular bootstrap file.
	stop := e.opts.Stop
	atStop := arg.kind == location && arg.base && strings.TrimPrefix(arg.s, "/") == stop
	if ok && stop != "" && clean == stop {
		if strings.Contains(name, "/../") {
			return e.lost(st)
		}
		atStop = strings.HasSuffix(name, "/"+path.Base(stop))
	}
	if stop != "" && atStop {
		e.end(ending{state: *st})
		*st = nil
		return unknownValue
	}
	if !ok || e.opts.Read == nil || e.depth == maxIncludes {
		return e.lost(st)
	}
	if x.once && e.included[clean] {
		// PHP may skip the file or not, by the path taken here.
		return e.lost(st)
	}
	e.charge(includeCost)
	src, err := e.opts.Read(name)
	switch {
	case errors.Is(err, fs.ErrNotExist) && x.require:
		return e.expr(exitExpr{}, st)
	case errors.Is(err, fs.ErrNotExist):
		return boolValue(false)
	case err != nil:
		return e.lost(st)
	case stop != "" && path.Base(clean) == stop:
		// With only a filename for Stop, this could be either the
		// bootstrap or an unrelated file. Only a proven miss is safe.
		return e.lost(st)
	}
	e.charge(len(src) / bytesPerStep)
	e.included[clean] = true
	// The reader needs the original path, but PHP sets __FILE__ to the
	// resolved name after opening the file.
	f, err := parse(src, clean, e.opts.Class)
	if err != nil {
		return e.lost(st)
	}
	e.depth++
	out := e.run(f, *st)
	e.depth--
	var v Value
	switch {
	case out.ret == nil:
		*st = out.next
		return intValue(1)
	case out.next == nil:
		*st, v = out.ret.state, out.ret.value
	default:
		*st, v = e.merge(out.next, out.ret.state), e.mergeValues(intValue(1), out.ret.value)
	}
	return v
}

// filePath returns the absolute path a value names. PHP looks for any other
// path in places that depend on the request and its settings.
func filePath(v Value) (string, bool) {
	if (v.kind == location && !v.base || v.kind == text) && strings.HasPrefix(v.s, "/") && len(v.s) < unix.PathMax {
		return v.s, true
	}
	return "", false
}
