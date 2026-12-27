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

// withFuncObjects adds to v the properties of the functions it may be.
func (a *analysis) withFuncObjects(st *state, v value) value {
	if v.fns.many() {
		return v
	}
	for _, fn := range v.fns {
		if id := a.funcObject(fn); st.object(id) != nil {
			v.allocs = mergeAllocs(v.allocs, allocSet{{id: id}: true})
			v.allocOnly = false
		}
	}
	return v
}

// writableFuncObjects is withFuncObjects for a write, which needs the objects to
// exist and to stay in the state.
func (a *analysis) writableFuncObjects(st *state, v value) value {
	if v.fns.many() {
		return v
	}
	for _, fn := range v.fns {
		id := a.funcObject(fn)
		a.keepObject(st, id)
		v.allocs = mergeAllocs(v.allocs, allocSet{{id: id}: true})
		v.allocOnly = false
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
	var out value
	if fns.many() {
		return out
	}
	for _, fn := range fns {
		id := a.prototype(fn)
		a.keepObject(st, id)
		out.allocs = mergeAllocs(out.allocs, allocSet{{id: id}: true})
	}
	return out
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

// inherited reads a named property from the objects v inherits from.
func (a *analysis) inherited(st *state, v value, name string) (value, bool) {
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
			field, own := o.fields[name]
			if own {
				out, have = mergePresentValue(out, have, applyRefDepth(field, ref)), true
			}
			if !o.must[name] {
				stack = append(stack, applyRefDepth(o.fields[protoField], ref))
			}
		}
	}
	out.allocOnly, out.scheme = false, schemeState{}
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
