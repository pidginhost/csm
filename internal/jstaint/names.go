package jstaint

import (
	"strconv"
	"strings"

	"github.com/tdewolff/parse/v2/js"
)

// nameState is what is definite about a value used as the name of a property. Like a
// URL scheme, it is lost when different values meet.
type nameState struct {
	// The first pass needs event names to find sources. Only the second
	// pass (hasText) can use other names to rule out possible flows.
	text      string
	hasText   bool
	eventPart bool
	// eventType is set for the type of a keyboard event.
	eventType bool
	// byKey is set for a function that the script picked by the key itself.
	byKey bool
}

// maxKnownText bounds the texts that are remembered. Names are short.
const maxKnownText = 64

func mergeKnown(a, b nameState) nameState {
	if a == b {
		return a
	}
	return nameState{}
}

func knownText(text []byte) nameState {
	if len(text) > maxKnownText {
		return nameState{}
	}
	return nameState{text: string(text), hasText: true}
}

// nameOf returns the text of a string or a template without values.
func (a *analysis) nameOf(expr js.IExpr) nameState {
	if a.names {
		return knownLiteral(expr)
	}
	if data, ok := staticBytesOrIdent(expr); ok && len(data) <= maxKnownText {
		return eventPart(string(unescape(data)))
	}
	return nameState{}
}

func eventPart(text string) nameState {
	// A known empty part leaves the other pieces unchanged.
	for _, event := range keyEventTypes {
		if strings.Contains("on"+event, text) {
			return nameState{text: text, eventPart: true}
		}
	}
	return nameState{}
}

func (a *analysis) templatePart(raw []byte) nameState {
	data := templateCooked(raw)
	if len(data) > maxKnownText {
		return nameState{}
	}
	data = unescape(data)
	if a.names {
		return knownText(data)
	}
	return eventPart(string(data))
}

func knownLiteral(expr js.IExpr) nameState {
	switch e := expr.(type) {
	case *js.LiteralExpr:
		if data, ok := literalBytes(e.TokenType, e.Data); ok && e.TokenType == js.StringToken {
			return knownText(unescape(data))
		}
	case *js.TemplateExpr:
		if e.Tag == nil && len(e.List) == 0 {
			return knownText(unescape(templateCooked(e.Tail)))
		}
	}
	return nameState{}
}

func joinKnown(a, b nameState) nameState {
	if a.eventPart && b.eventPart {
		return eventPart(a.text + b.text)
	}
	if !a.hasText || !b.hasText {
		return nameState{}
	}
	return knownText([]byte(a.text + b.text))
}

// A sparse index must not determine how much memory a name costs. Keep
// the same bound as for the text and require every position to be known.
func joinedName(st *state, array value, args []value) nameState {
	if !array.allocOnly || len(array.allocs) != 1 || len(args) != 1 {
		return nameState{}
	}
	if sep := args[0].known; (!sep.hasText && !sep.eventPart) || sep.text != "" {
		return nameState{}
	}
	var parts [maxKnownText]nameState
	length := 0
	for ref := range array.allocs {
		o := st.object(ref)
		if o == nil || !o.array || o.elemMay || o.wildMay {
			return nameState{}
		}
		for key, field := range o.fields.all {
			*st.work++
			if key == "length" || key == "join" {
				return nameState{}
			}
			if !isArrayIndexName(key) {
				continue
			}
			if !field.must {
				return nameState{}
			}
			index, err := strconv.Atoi(key)
			if err != nil || index >= len(parts) {
				return nameState{}
			}
			parts[index] = field.value.known
			length = max(length, index+1)
		}
	}
	if length == 0 {
		return nameState{}
	}
	name := parts[0]
	for _, part := range parts[1:length] {
		name = joinKnown(name, part)
	}
	return name
}

var keyEventTypes = [...]string{"keydown", "keypress", "keyup"}

// propertyKeys returns the properties that key, evaluated to v, can name.
func propertyKeys(key js.IExpr, v value) []fieldKey {
	static := fieldKeyOf(ungroupExpr(key))
	switch {
	case static.kind != fieldWild || len(v.scalar) != 0 || len(v.allocs) != 0 || len(v.fns) != 0:
		return []fieldKey{static}
	case v.known.hasText:
		return []fieldKey{fieldKeyOfName(v.known.text)}
	case v.known.eventType:
		keys := make([]fieldKey, len(keyEventTypes))
		for i, name := range keyEventTypes {
			keys[i] = fieldKeyOfName(name)
		}
		return keys
	}
	return []fieldKey{static}
}

// readIndexed reads the property of base that x names.
func (a *analysis) readIndexed(st *state, x *js.IndexExpr, base, key value) value {
	keys := propertyKeys(x.Y, key)
	v := a.readMember(st, x, base, keys[0])
	for _, other := range keys[1:] {
		v = mergeValue(v, a.readMember(st, x, base, other))
	}
	if keys[0].kind == fieldWild {
		v.known = a.pickedBy(key, v)
	}
	return v
}

// pickedBy is what is known about v, read under the unknown name key.
func (a *analysis) pickedBy(key, v value) nameState {
	return nameState{byKey: a.names && len(key.scalar) != 0 && len(v.fns) != 0}
}

// narrow drops from st what cannot be when cond is truth: the objects of a
// variable whose property has another text than the one it is compared with.
func (a *analysis) narrow(cond js.IExpr, truth bool, st *state) {
	if !a.names {
		return
	}
	switch e := ungroupExpr(cond).(type) {
	case *js.UnaryExpr:
		if e.Op == js.NotToken {
			a.narrow(e.X, !truth, st)
		}
	case *js.BinaryExpr:
		switch e.Op {
		case js.AndToken, js.OrToken:
			if truth == (e.Op == js.AndToken) {
				a.narrow(e.X, truth, st)
				a.narrow(e.Y, truth, st)
			}
		case js.EqEqToken, js.EqEqEqToken, js.NotEqToken, js.NotEqEqToken:
			same := truth == (e.Op == js.EqEqToken || e.Op == js.EqEqEqToken)
			if want := knownLiteral(ungroupExpr(e.Y)); want.hasText {
				a.narrowProperty(e.X, want, same, st)
			} else if want := knownLiteral(ungroupExpr(e.X)); want.hasText {
				a.narrowProperty(e.Y, want, same, st)
			}
		}
	}
}

func (a *analysis) narrowProperty(expr js.IExpr, want nameState, same bool, st *state) {
	name, base, ok := memberAccess(ungroupExpr(expr))
	if !ok {
		return
	}
	holder, ok := ungroupExpr(base).(*js.Var)
	if !ok {
		return
	}
	cv := canonicalVar(holder)
	v := st.getEnv(cv)
	left := make(allocSet, len(v.allocs))
	for ref := range v.allocs {
		a.budget.work++
		o := st.object(ref)
		if o != nil {
			if f := o.fields.get(name); f != nil && f.must && f.value.known.hasText && (f.value.known == want) != same {
				continue
			}
		}
		left[ref] = true
	}
	if len(left) != len(v.allocs) {
		v.allocs = left
		v.allocOnly = v.allocOnly && len(left) != 0
		st.setEnv(cv, v)
	}
}
