package jstaint

import "github.com/tdewolff/parse/v2/js"

// maxClassDepth bounds the chain of parent classes that is followed.
const maxClassDepth = 16

// Every function is an object with properties of its own, among them the
// prototype that holds the methods of what it constructs. A function that is
// created again and again counts as one object, so writes never clear a property.
func (a *analysis) funcObject(fn *funcInfo) allocID {
	return allocID{site: len(a.sites) + 2*fn.id, summary: true}
}

func (a *analysis) prototype(fn *funcInfo) allocID {
	return allocID{site: len(a.sites) + 2*fn.id + 1, summary: true}
}

// tooMany reports whether an expression can be so many functions that following
// each of them costs too much. Those that the file assigns to one variable are
// still followed.
func (a *analysis) tooMany(fns funcSet) bool { return fns.large() && !a.funcs.listed(fns) }

// withFuncObjects adds to v the properties of the functions it may be.
func (a *analysis) withFuncObjects(st *state, v value) value {
	return v.orAllocs(a.ownObjects(st, v.fns, a.funcObject, false))
}

// writableFuncObjects is withFuncObjects for a write, which needs the objects to
// exist and to stay in the state.
func (a *analysis) writableFuncObjects(st *state, v value) value {
	return v.orAllocs(a.ownObjects(st, v.fns, a.funcObject, true))
}

// ownObjects returns the objects of the functions, given by objectOf. When these
// are too many, a write goes nowhere and a read covers only the objects that
// matter for keys. writeField reports a write that matters.
func (a *analysis) ownObjects(st *state, fns funcSet, objectOf func(*funcInfo) allocID, write bool) allocSet {
	many := a.tooMany(fns)
	if many && write {
		return nil
	}
	var own allocSet
	a.budget.work += len(fns)
	for _, fn := range fns {
		id := objectOf(fn)
		if write {
			a.keepObject(st, id)
		}
		if o := st.object(id); o != nil && (!many || a.relevant(o, st)) {
			own = own.with(id)
		}
	}
	return own
}

// with adds an object to a set that nothing else holds yet.
func (s allocSet) with(id allocID) allocSet {
	if s == nil {
		s = allocSet{}
	}
	s[allocRef{id: id}] = true
	return s
}

// orAllocs adds objects v may also be.
func (v value) orAllocs(own allocSet) value {
	if len(own) != 0 {
		v.allocs, v.allocOnly = mergeAllocs(v.allocs, own), false
	}
	return v
}

func (a *analysis) keepObject(st *state, id allocID) {
	if st.object(id) != nil {
		return
	}
	st.installObject(id, &object{})
	kept := st.getEnv(a.funcHome)
	kept.allocs = mergeAllocs(kept.allocs, allocSet{{id: id}: true})
	st.setEnv(a.funcHome, kept)
}

// prototypes returns the prototype objects of the functions.
func (a *analysis) prototypes(st *state, fns funcSet) value {
	many := a.tooMany(fns)
	a.lostSetup = a.lostSetup || many
	return value{allocs: a.ownObjects(st, fns, a.prototype, !many)}
}

// parentClasses returns what a class extends, when the file defines it.
func (a *analysis) parentClasses(class *funcInfo, st *state) funcSet {
	if class.class == nil || class.class.Extends == nil {
		return nil
	}
	return a.peek(class.class.Extends, st).fns
}

// protoField is the property that holds the object another one inherits from.
const protoField = "__proto__"

// inherited reads a property from the objects v inherits from.
func (a *analysis) inherited(st *state, v value, key fieldKey) (value, bool) {
	var out value
	have := false
	seen := map[allocRef]bool{}
	stack := []value{v}
	for len(stack) != 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		a.budget.work += len(next.allocs)
		for ref := range next.allocs {
			o := st.object(ref.id)
			if o == nil || seen[ref] {
				continue
			}
			seen[ref] = true
			*st.work++
			if key.kind == fieldWild {
				*st.work += o.union(st.work).size()
			}
			field, own := getField(o, key)
			if own || storable(field) {
				out, have = mergePresentValue(out, have, applyRefDepth(field, ref)), true
			}
			if !own {
				stack = append(stack, applyRefDepth(o.fields[protoField], ref))
			}
		}
	}
	out.allocOnly, out.scheme, out.known = false, schemeState{}, nameState{}
	return out, have
}

// prototypeOf returns what objects made by fn inherit from.
func (a *analysis) prototypeOf(st *state, fn *funcInfo) value {
	out := a.prototypes(st, funcSet{fn})
	if o := st.object(a.funcObject(fn)); o != nil {
		out.allocs = mergeAllocs(out.allocs, o.fields["prototype"].allocs)
	}
	return out
}

// defineClass gives the prototype of a class its methods and its parent.
func (a *analysis) defineClass(fn *funcInfo, st *state) {
	proto := a.prototypes(st, funcSet{fn})
	for _, parent := range a.parentClasses(fn, st) {
		a.writeField(st, proto, fieldKey{kind: fieldNamed, name: protoField}, a.prototypeOf(st, parent))
	}
	a.budget.work += len(fn.class.List)
	for i := range fn.class.List {
		method := fn.class.List[i].Method
		if method == nil || method.Get || method.Set || isConstructor(method) {
			continue
		}
		name, ok := className(&method.Name)
		if !ok {
			continue
		}
		owner := proto
		if method.Static {
			owner = a.writableFuncObjects(st, value{fns: funcSet{fn}})
		}
		a.writeField(st, owner, fieldKeyOfName(name), value{fns: funcSet{a.funcs.nodes[method]}})
	}
}

// construct makes a new object with these constructors and returns it. An object
// that a constructor returns itself is an alternative.
func (a *analysis) construct(x *js.NewExpr, fns funcSet, args []value, site int, st *state) value {
	var proto value
	for _, fn := range fns {
		proto = mergeValue(proto, a.prototypeOf(st, fn))
	}
	fresh := &object{}
	fresh.setNamed(protoField, proto, true)
	made := a.installLiteral(st, site, a.loopDepth > 0, fresh)
	st.setCapture(x, made)
	literal := functionLiteral(x.X) != nil
	for _, fn := range fns {
		ret := a.runConstructor(x, fn, made, args, literal, st, 0)
		made = st.captures[x]
		if len(ret.allocs) != 0 {
			made = mergeValue(made, ret)
			st.setCapture(x, made)
		}
	}
	st.delCapture(x)
	return made
}

// runConstructor initializes this as fn does.
func (a *analysis) runConstructor(site js.INode, fn *funcInfo, this value, args []value, literal bool, st *state, depth int) value {
	if depth >= maxClassDepth || !a.alive() {
		return value{}
	}
	if fn.class != nil {
		if fn.body == nil {
			for _, parent := range a.parentClasses(fn, st) {
				a.runConstructor(site, parent, this, args, literal, st, depth+1)
			}
		}
		a.initFields(fn, this, st)
	}
	if fn.body == nil {
		a.markRun(fn, len(args))
		return value{}
	}
	ret, _ := a.callFuncs(funcSet{fn}, invocation{this: this, hasThis: true, args: args, literal: literal, site: site}, st)
	return ret
}

func (a *analysis) initFields(fn *funcInfo, this value, st *state) {
	bound := false
	for i := range fn.class.List {
		item := &fn.class.List[i]
		if item.StaticBlock != nil || item.Method != nil || item.Static {
			continue
		}
		if !bound {
			a.rememberThis(funcSet{fn}, this, st)
			bound = true
		}
		a.initField(item, this, st)
	}
}

func (a *analysis) initField(item *js.ClassElement, this value, st *state) {
	v := a.evalExpr(item.Init, st)
	if name, ok := className(&item.Name); ok {
		a.writeField(st, this, fieldKeyOfName(name), v)
	} else {
		a.writeField(st, this, fieldKey{kind: fieldWild}, v)
	}
}
