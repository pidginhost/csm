package jstaint

import (
	"slices"

	"github.com/tdewolff/parse/v2/js"
)

// text returns the taint a value carries once JavaScript turns it into a
// string. An array joins its elements and a form object its entries; a plain
// object becomes a fixed text.
func (a *analysis) text(st *state, v value) taintSet {
	if len(v.allocs) == 0 {
		return v.scalar
	}
	return mergeTaint(v.scalar, a.serializeArray(st, v, false))
}

// asText is v converted to a string for an operand or an argument that takes one.
func (a *analysis) asText(st *state, v value) value {
	return value{scalar: a.text(st, v), scheme: v.scheme, known: v.known}
}

func (a *analysis) unionText(st *state, args []value) taintSet {
	var out taintSet
	for i := range args {
		out.include(a.text(st, args[i]))
	}
	return out
}

// isTextObject reports whether name constructs a platform object that is sent as
// the text put into it.
func isTextObject(name string) bool {
	switch name {
	case "FormData", "URLSearchParams", "URL", "Blob", "File", "Headers", "Request":
		return true
	default:
		return false
	}
}

// evalNewText constructs a form object from its arguments, which can be text,
// lists of pairs or plain objects.
func (a *analysis) evalNewText(x *js.NewExpr, ctor value, args []value, site int, st *state) (value, bool) {
	if !isTextObject(a.builtinName(x.X, ctor, st)) {
		return value{}, false
	}
	content := a.unionText(st, args)
	for i := range args {
		content = mergeTaint(content, a.serializeStringify(st, args[i]))
	}
	v := a.allocateKinded(st, site, kindText)
	a.addText(st, v, content)
	return v, true
}

// addText puts text into the form objects among v.
func (a *analysis) addText(st *state, v value, content taintSet) {
	if len(content) == 0 {
		return
	}
	for id := range v.allocs {
		if o := st.object(id); o != nil && o.kind == kindText {
			st.mutObject(id).weakElem(value{scalar: content}, false)
		}
	}
	a.fact()
}

// textMethod applies a method call on a form object. Every method that is not
// known to return something else may return its content.
func (a *analysis) textMethod(c *callTarget, args []value, st *state) (value, bool) {
	recv := c.recv
	if c.prop == "" || !holdsText(st, recv) {
		return value{}, false
	}
	switch c.prop {
	case "append", "set":
		a.addText(st, recv, a.unionText(st, args))
		return value{}, true
	case "has", "delete":
		return value{}, true
	}
	return value{scalar: a.text(st, recv)}, true
}

func holdsText(st *state, v value) bool {
	for ref := range v.allocs {
		if o := st.object(ref); o != nil && o.kind == kindText {
			return true
		}
	}
	return false
}

// allocatingMethod reports whether a call of a method with this name makes an
// array, or a promise, or an element in the case of createElement.
func allocatingMethod(name string) bool {
	switch name {
	case "createElement", "split", "match", "matchAll", "concat", "slice", "splice", "filter", "flat",
		"toReversed", "toSorted", "toSpliced", "with", "values", "entries", "from", "of",
		"map", "flatMap", "create", "parse", "call", "apply", "then", "catch", "finally", "resolve", "reject":
		return true
	default:
		return false
	}
}

// newArray returns a new array with the given elements in an unknown order.
func (a *analysis) newArray(st *state, call *js.CallExpr, elems value) value {
	site, ok := a.sites[call]
	if !ok {
		return value{}
	}
	// An element may be the array this call made before.
	h := st.hold(elems)
	st.promoteCurrent(site)
	fresh := &object{array: true}
	fresh.weakElem(st.release(h), false)
	return a.installLiteral(st, site, a.loopDepth > 0, fresh)
}

// listItems is what an array holds after the values are added to it, with the
// elements of an array among them in its place.
func (a *analysis) listItems(st *state, vals ...value) value {
	var out valueUnion
	for _, v := range vals {
		out.add(a.collectArrayElements(st, v))
		for ref := range v.allocs {
			if o := st.object(ref); o == nil || !o.array {
				out.add(value{allocs: allocSet{ref: true}})
			}
		}
	}
	return out.finish()
}

// stringMethod returns the text a string or number method makes from its
// receiver and arguments. Methods that only measure or test are left out.
func (a *analysis) stringMethod(st *state, prop string, recv value, args []value) (taintSet, bool) {
	switch prop {
	case "toString", "toLocaleString", "valueOf", "toFixed", "toPrecision", "toExponential",
		"trim", "trimStart", "trimEnd", "trimLeft", "trimRight", "normalize", "toWellFormed",
		"toUpperCase", "toLowerCase", "toLocaleUpperCase", "toLocaleLowerCase",
		"charAt", "charCodeAt", "codePointAt", "at", "slice", "substr", "substring", "repeat",
		"split", "match", "matchAll",
		"big", "blink", "bold", "fixed", "italics", "small", "strike", "sub", "sup":
		return recv.scalar, true
	case "anchor", "link", "fontcolor", "fontsize":
		return mergeTaint(recv.scalar, a.text(st, argValue(args, 0))), true
	case "join":
		// The receiver may be an array of the page.
		return a.text(st, argValue(args, 0)), true
	case "replace", "replaceAll", "padStart", "padEnd":
		return mergeTaint(recv.scalar, a.text(st, argValue(args, 1))), true
	default:
		return nil, false
	}
}

// arrayMethod applies an array method to the arrays among recv and returns its
// result.
func (a *analysis) arrayMethod(st *state, call *js.CallExpr, prop string, recv value, args []value) value {
	arrays := value{}
	for ref := range recv.allocs {
		if o := st.object(ref); o != nil && o.array {
			arrays.allocs = arrays.allocs.with(ref)
		}
	}
	if len(arrays.allocs) == 0 {
		return value{}
	}
	switch prop {
	case "push":
		a.arrayPush(st, recv, args)
	case "unshift":
		a.shuffleArrays(st, arrays)
		a.arrayPush(st, recv, args)
	case "fill":
		v := argValue(args, 0)
		all := len(args) <= 1 && !slices.ContainsFunc(call.Args.List, func(x js.Arg) bool { return x.Rest }) && recv.allocOnly && len(recv.allocs) == 1 && soleCurrent(recv.allocs)
		for id := range arrays.allocs {
			o := st.mutObject(id)
			st.note(objectHolder(id), v)
			o.updateIndexes(st, v, all)
			// A sparse array can contain holes even with no tracked elements.
			if all {
				o.elem, o.elemMay, o.all = v, true, nil
			} else {
				o.weakElem(v, false)
			}
		}
		return recv
	case "reverse", "sort", "copyWithin":
		a.shuffleArrays(st, arrays)
		return arrays
	case "pop", "shift", "at", "find", "findLast":
		result := a.collectArrayElements(st, arrays)
		if prop == "shift" {
			a.shuffleArrays(st, arrays)
		} else if prop == "pop" {
			// A pop leaves the other positions intact. Without an exact
			// length, no indexed text is still certain to be present.
			for id := range arrays.allocs {
				st.mutObject(id).updateIndexes(st, value{}, false)
			}
		}
		return result
	case "splice":
		removed := a.collectArrayElements(st, arrays)
		a.shuffleArrays(st, arrays)
		if len(args) > 2 {
			a.arrayPush(st, recv, args[2:])
		}
		return a.newArray(st, call, removed)
	case "slice", "filter", "flat", "toReversed", "toSorted", "values", "entries":
		elems := a.collectArrayElements(st, arrays)
		if prop == "flat" {
			elems = a.listItems(st, elems)
		}
		return a.newArray(st, call, elems)
	case "concat":
		return a.newArray(st, call, a.listItems(st, append([]value{arrays}, args...)...))
	case "toSpliced", "with":
		return a.newArray(st, call, a.listItems(st, arrays, value{scalar: unionArgScalars(args)}))
	case "join":
		result := value{scalar: mergeTaint(a.serializeArray(st, arrays, true), a.text(st, argValue(args, 0)))}
		if !slices.ContainsFunc(call.Args.List, func(arg js.Arg) bool { return arg.Rest }) {
			result.known = joinedName(st, recv, args)
		}
		return result
	case "toString", "toLocaleString":
		return value{scalar: a.serializeArray(st, arrays, false)}
	}
	return value{}
}

// shuffleArrays forgets which index each element has. A later write to a known
// index then does not clear the element that moved away from it.
func (a *analysis) shuffleArrays(st *state, v value) {
	for id := range v.allocs {
		o := st.mutObject(id)
		a.budget.work += o.size()
		var moved valueUnion
		for name, field := range o.fields.all {
			if isArrayIndexName(name) {
				moved.add(field.value)
				o.elemMust = o.elemMust || field.must
				o.fields.del(name)
			}
		}
		if moved.have {
			o.weakElem(moved.finish(), o.elemMust)
		}
	}
}

// Array.from and apply also read indexed properties of array-like objects.
func (a *analysis) arrayLikeElements(st *state, v value) value {
	seen := map[allocID]bool{}
	stack := []value{v}
	for len(stack) != 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		*st.work += len(next.allocs)
		for ref := range next.allocs {
			o := st.object(ref)
			if o == nil || seen[ref] {
				continue
			}
			seen[ref] = true
			if len(o.proto.allocs) != 0 {
				stack = append(stack, o.proto)
			}
			if len(o.union(st.vars, st.work).getters) == 0 {
				continue
			}
			for name, f := range o.fields.all {
				*st.work++
				if name == "length" || isArrayIndexName(name) {
					a.skipAccessors(st, f.value.getters)
				}
			}
			a.skipAccessors(st, o.wild.getters)
		}
	}
	return a.collectArrayElements(st, v)
}

// staticMethod returns the result of a function of Array or Object that copies
// values.
func (a *analysis) staticMethod(st *state, c *callTarget, args []value) (value, bool) {
	arg := argValue(args, 0)
	switch owner, prop := a.staticName(c, st); {
	case owner == "Array" && prop == "from":
		elems := a.arrayLikeElements(st, arg)
		if ret, ok := a.runCallback(st, c, args, 1, []value{elems, {}}); ok {
			elems = ret
		}
		return a.newArray(st, c.call, elems), true
	case owner == "Array" && prop == "of":
		var elems valueUnion
		for _, v := range args {
			elems.add(v)
		}
		return a.newArray(st, c.call, elems.finish()), true
	case owner == "Object" && (prop == "values" || prop == "entries"):
		elems := a.readField(st, arg, fieldKey{kind: fieldWild})
		a.skipAccessors(st, elems.getters)
		elems.getters = nil
		return a.newArray(st, c.call, elems), true
	case owner == "Object" && prop == "keys" && a.timers.bare:
		return value{host: hostText}, true
	case owner == "Object" && prop == "assign" && len(args) != 0:
		return a.objectAssign(st, args), true
	case owner == "Object" && prop == "create" && (len(arg.allocs) != 0 || nullPrototype(c)):
		site, ok := a.sites[c.call]
		if !ok {
			return value{}, false
		}
		h := st.hold(arg)
		st.promoteCurrent(site)
		fresh := &object{proto: value{allocs: st.release(h).allocs}}
		return a.installLiteral(st, site, a.loopDepth > 0, fresh), true
	case owner == "String" && (prop == "fromCharCode" || prop == "fromCodePoint"):
		return value{scalar: a.unionText(st, args)}, true
	case owner == "JSON" && prop == "stringify":
		out := value{scalar: a.serializeStringify(st, arg), host: a.storedMarks(st, arg)}
		if ret, ok := a.runCallback(st, c, args, 1, []value{{}, mergeValue(arg, a.readField(st, arg, fieldKey{kind: fieldWild}))}); ok {
			out.scalar = mergeTaint(out.scalar, a.serializeStringify(st, ret))
			out.host |= a.storedMarks(st, ret)
		}
		return out, true
	case owner == "JSON" && prop == "parse":
		out := a.parsedText(st, c.call, arg)
		if ret, ok := a.runCallback(st, c, args, 1, []value{{}, out}); ok {
			out = mergeValue(out, ret)
		}
		return out, true
	}
	return value{}, false
}

// A literal null creates an ordinary allocation with no inherited fields.
// Other untracked primitive arguments would throw.
func nullPrototype(c *callTarget) bool {
	if c.via != "" || len(c.call.Args.List) == 0 || c.call.Args.List[0].Rest {
		return false
	}
	lit, ok := ungroupExpr(c.call.Args.List[0].Value).(*js.LiteralExpr)
	return ok && lit.TokenType == js.NullToken
}

// storedMarks returns the kinds of text in the properties of v and of the objects
// it directly holds.
func (a *analysis) storedMarks(st *state, v value) hostKind {
	marks := v.host & hostTexts
	if !a.timers.open {
		return 0
	}
	for ref := range v.allocs {
		if o := st.object(ref); o != nil {
			marks |= o.union(a.vars, &a.budget.work).host & hostTexts
		}
	}
	return marks
}

// parsedText returns what JSON.parse makes of a text: a value, or an object with
// it in any property.
func (a *analysis) parsedText(st *state, call *js.CallExpr, text value) value {
	v := a.asText(st, text)
	v.scheme, v.known, v.host = schemeState{}, nameState{}, a.textMarks(st, text)
	site, ok := a.sites[call]
	if !ok || !storable(v) {
		return v
	}
	st.promoteCurrent(site)
	fresh := &object{array: true, wild: v, wildMay: true}
	return mergeValue(v, a.installLiteral(st, site, a.loopDepth > 0, fresh))
}

// runsCallback reports whether a method with this name calls its function before
// it returns, for each element or match.
func runsCallback(name string) bool {
	switch name {
	case "forEach", "map", "flatMap", "filter", "some", "every", "find", "findIndex", "findLast", "findLastIndex",
		"reduce", "reduceRight", "sort", "toSorted", "replace", "replaceAll":
		return true
	default:
		return false
	}
}

// runCallback runs the function that a built-in gets as the argument with this
// index and calls before it returns. It returns what the function returns, and
// renews the receiver and the arguments of the call.
func (a *analysis) runCallback(st *state, c *callTarget, args []value, index int, given []value) (value, bool) {
	fns := argValue(args, index).fns
	if len(fns) == 0 {
		return value{}, false
	}
	list := c.call.Args.List
	literal := c.via == "" && index < len(list) && functionLiteral(list[index].Value) != nil
	// The function may not run at all.
	outer := invocation{this: c.recv, args: args}
	h := st.holdCall(&outer)
	ran := st.clone()
	ret, ok := a.callFuncs(fns, &invocation{args: given, literal: literal, site: c.call}, ran)
	if ok {
		st.replaceWith(mergeState(st, ran))
	}
	st.releaseCall(&outer, h)
	c.recv = outer.this
	copy(args, outer.args)
	return ret, ok
}

// elementCallback runs the function that an array method calls for each element,
// or that replace calls for each match. It returns the result of the methods
// that build one from what the function returns.
func (a *analysis) elementCallback(st *state, c *callTarget, args []value) (value, bool) {
	index := 0
	if c.prop == "replace" || c.prop == "replaceAll" {
		index = 1
	}
	if len(argValue(args, index).fns) == 0 {
		return value{}, false
	}
	elem := value{scalar: c.recv.scalar}
	if index == 0 {
		elem = a.collectArrayElements(st, c.recv)
	}
	given := []value{elem, {}, c.recv}
	if c.prop == "reduce" || c.prop == "reduceRight" {
		given = []value{mergeValue(elem, argValue(args, 1)), elem}
	}
	if !storable(elem) && !runsCallback(c.prop) {
		return value{}, false
	}
	ret, ok := a.runCallback(st, c, args, index, given)
	if !ok {
		return value{}, false
	}
	switch c.prop {
	case "map", "flatMap":
		return a.newArray(st, c.call, a.settle(st, ret)), true
	case "reduce", "reduceRight":
		return mergeValue(ret, argValue(args, 1)), true
	case "replace", "replaceAll":
		return value{scalar: mergeTaint(c.recv.scalar, a.text(st, ret))}, true
	}
	return value{}, false
}

// objectAssign copies the properties of the later arguments into the first.
func (a *analysis) objectAssign(st *state, args []value) value {
	// A getter can allocate at the site of the target or of a later source.
	held := st.holdAll(args)
	for i := range held[1:] {
		copied := &object{}
		a.spreadInto(st, copied, st.now(held[i+1]))
		target := st.now(held[0])
		// A definite field already accounts for unknown writes in the
		// source, including ones it overwrote.
		if copied.elemMay {
			a.writeField(st, target, fieldKey{kind: fieldElem}, copied.elem)
		}
		if copied.wildMay {
			a.writeField(st, target, fieldKey{kind: fieldWild}, copied.wild)
		}
		for name, f := range copied.fields.all {
			recv := target
			recv.allocOnly = recv.allocOnly && f.must
			a.writeField(st, recv, fieldKeyOfName(name), f.value)
		}
	}
	return st.releaseAll(held)[0]
}

// storeEntries keeps references alive for the depth check even if a script
// adds a sender to an entry only after storing it. The analyzer cannot
// replay a lookup or iteration, so a transfer of key data is incomplete.
func (a *analysis) storeEntries(st *state, recv value, args []value) bool {
	stored := false
	for ref := range recv.allocs {
		if o := st.object(ref); o != nil && o.kind == kindCollection {
			stored = true
			o = st.mutObject(ref)
			for _, v := range args {
				st.note(objectHolder(ref), v)
				o.elem = joinValue(o.elem, v, st.vars, st.work)
			}
		}
	}
	if stored {
		a.unfollowed = a.unfollowed || a.transfersData(st, args)
	}
	return stored
}

// collectionMethod reports whether a mutator returns the collection.
// At a read, an entry may have changed through another reference.
func (a *analysis) collectionMethod(c *callTarget, args []value, st *state) bool {
	switch c.prop {
	case "add":
		return a.storeEntries(st, c.recv, args[:min(1, len(args))])
	case "set":
		return a.storeEntries(st, c.recv, args[:min(2, len(args))])
	case "get", "values", "entries", "keys", "forEach":
		for ref := range c.recv.allocs {
			if o := st.object(ref); o != nil && o.kind == kindCollection {
				a.unfollowed = a.unfollowed || a.transfersData(st, []value{o.elem})
			}
		}
	}
	return false
}
