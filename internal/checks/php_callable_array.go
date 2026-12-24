package checks

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// phpNameArray holds the elements of one array variable. Replacing the whole
// array starts a new generation: older elements lose their text, and keep
// what they held, as scalars do.
type phpNameArray struct {
	elements            map[string]phpNameElement
	parent              *phpNameArray // frozen elements shared by a closure and its caller
	layers              int
	order               []string // keys of this generation
	generation          int
	any                 phpNameValue // held by any element
	dynamic             phpNameValue // held by elements whose key is not known
	kinds, dynamicKinds [4]int       // live decoders, evals, shell functions and chr values
	unknownKey          bool
	next                int
}

type phpNameElement struct {
	phpNameValue
	generation int
}

func (a *phpNameArray) element(key string) (phpNameElement, bool) {
	for ; a != nil; a = a.parent {
		if v, ok := a.elements[key]; ok {
			return v, true
		}
	}
	return phpNameElement{}, false
}

// Only the last plain name at each key counts for a runtime lookup.
func (v *phpNameValue) updateKinds(counts *[4]int, old, next phpNameValue) {
	v.keep(next)
	for i, kind := range [...]indirectFuncKind{indirectDecoder, indirectEval, indirectShell} {
		if old.kind&kind != 0 {
			counts[i]--
		}
		if next.kind&kind != 0 {
			counts[i]++
		}
		if counts[i] == 0 {
			v.kind &^= kind
		} else {
			v.kind |= kind
		}
	}
	if old.marks&markCharCodes != 0 {
		counts[3]--
	}
	if next.marks&markCharCodes != 0 {
		counts[3]++
	}
	if counts[3] == 0 {
		v.marks &^= markCharCodes
	} else {
		v.marks |= markCharCodes
	}
}

func (a *phpNameArray) put(index string, v phpNameValue) {
	if index == "[]" {
		index = "[" + strconv.Itoa(a.next) + "]"
	}
	old, exists := a.element(index)
	if !exists || old.generation != a.generation {
		if len(a.order) <= maxPHPNameText {
			a.order = append(a.order, index)
		}
		old.kind = 0
		old.marks &^= markCharCodes
	}
	v.keep(old.phpNameValue)
	a.any.updateKinds(&a.kinds, old.phpNameValue, v)
	if index == "" || index[0] == '$' {
		a.unknownKey = true
		a.dynamic.updateKinds(&a.dynamicKinds, old.phpNameValue, v)
	} else if i, err := strconv.ParseUint(index[1:len(index)-1], 10, 31); err == nil && int(i) >= a.next {
		a.next = int(i) + 1
	}
	if a.elements == nil {
		a.elements = make(map[string]phpNameElement)
	}
	a.elements[index] = phpNameElement{v, a.generation}
}

// Only bounded array literals are replayed here.
func (a *phpNameArray) replace(with *phpNameArray) {
	a.generation++
	a.order, a.next, a.unknownKey = a.order[:0], 0, false
	a.any.kind, a.dynamic.kind = 0, 0
	a.any.marks &^= markCharCodes
	a.dynamic.marks &^= markCharCodes
	a.kinds, a.dynamicKinds = [4]int{}, [4]int{}
	if with == nil {
		return
	}
	for _, key := range with.order {
		a.put(key, with.elements[key].phpNameValue)
	}
	a.any.marks |= with.any.marks
}

func (a *phpNameArray) lookup(index string) phpNameValue {
	if index == "" {
		return a.any
	}
	old, exists := a.element(index)
	v := old.phpNameValue
	possible := a.dynamic
	if index[0] == '$' {
		// Even a repeated variable index may now select another element.
		possible = a.any
	}
	v.keep(possible)
	if !exists || old.generation != a.generation {
		v.text, v.known, v.assembled = "", false, false
		v.kind = possible.kind
		v.marks = v.marks&^markCharCodes | possible.marks
	}
	return v
}

// Freeze large maps while a closure is scanned. Both sides can write,
// including through $GLOBALS, without copying unrelated keys.
func (a *phpNameArray) clone(scope *phpFunctionScope) *phpNameArray {
	if a == nil {
		return nil
	}
	c := *a
	if len(a.elements) > maxPHPNameCodes {
		if a.layers >= maxPHPNameParens {
			c.order, c.elements, c.parent = nil, nil, nil
			c.unknownKey, c.dynamic = true, a.any
			c.dynamicKinds = c.kinds
			return &c
		}
		a.parent = &phpNameArray{elements: a.elements, parent: a.parent}
		a.elements = nil
		a.layers++
		scope.shared = append(scope.shared, a)
		c = *a
	} else {
		c.elements = maps.Clone(a.elements)
	}
	if len(a.order) > maxPHPNameText {
		c.order, c.unknownKey = nil, true
	} else {
		c.order = slices.Clone(a.order)
	}
	return &c
}

func (a *phpNameArray) release() {
	maps.Copy(a.parent.elements, a.elements)
	a.elements, a.parent = a.parent.elements, a.parent.parent
	a.layers--
}

func phpBuiltinOpen(code string, pos int, name string) int {
	if pos < len(code) && code[pos] == '\\' {
		pos++
	}
	if len(code)-pos < len(name) || !strings.EqualFold(code[pos:pos+len(name)], name) {
		return -1
	}
	pos = skipPHPWhitespace(code, pos+len(name))
	if pos == len(code) || code[pos] != '(' {
		return -1
	}
	return pos
}

// arrayText reads a flat array literal. An unknown value does not invalidate
// its siblings. Limit lookahead even for empty elements and malformed input.
func (p phpIndirectScan) arrayText(pos, depth int) (*phpNameArray, int) {
	if pos >= len(p.code) || depth >= maxPHPNameParens {
		return nil, pos
	}
	p.code = p.code[:min(len(p.code), pos+maxPHPNameLiteral)]
	close := byte(']')
	if p.code[pos] != '[' {
		open := phpBuiltinOpen(p.code, pos, "array")
		if open < 0 {
			return nil, pos
		}
		pos, close = open, ')'
	}
	a := new(phpNameArray)

	for n := 0; n < maxPHPNameText; n++ {
		pos = skipPHPWhitespace(p.code, pos+1)
		if pos >= len(p.code) {
			break
		}
		if p.code[pos] == close {
			return a, pos + 1
		}
		key := strconv.Itoa(a.next)
		if isPHPQuote(p.code[pos]) || isPHPDecimalDigit(p.code[pos]) {
			end := pos
			known := true
			var index string
			if isPHPQuote(p.code[pos]) {
				index, _, end, known = p.literalText(pos)
			} else {
				for end < len(p.code) && isPHPDecimalDigit(p.code[end]) {
					end++
				}
				index = p.code[pos:end]
			}
			end = skipPHPWhitespace(p.code, end)
			if strings.HasPrefix(p.code[end:], "=>") {
				if !known {
					return nil, pos
				}
				key = index
				pos = skipPHPWhitespace(p.code, end+2)
			}
		}
		v, end, ok := p.constant(pos, depth+1)
		if !ok {
			if end >= len(p.code) || p.code[end] != ',' && p.code[end] != close {
				v = phpNameValue{}
			}
			if pos < len(p.code) && p.code[pos] == '$' {
				base, index, _, _ := p.phpVariableAt(p.code, pos)
				v.marks = p.lookup(base, index).marks
				if isRequestSuperglobalVariable(base) {
					v.marks |= markRequest
				}
			}
			end = p.arrayValueEnd(pos, close)
		} else {
			v.classify()
		}
		a.put("["+key+"]", v)
		if end >= len(p.code) {
			break
		}
		if p.code[end] == close {
			return a, end + 1
		}
		if p.code[end] != ',' {
			break
		}
		pos = end
	}
	return nil, pos
}

func (p *phpIndirectScan) arrayValueEnd(pos int, close byte) int {
	depth := 0
	for ; pos < len(p.code); pos++ {
		c := p.code[pos]
		if depth == 0 && (c == ',' || c == close || c == ';') {
			break
		}
		switch c {
		case '"', '\'', '`':
			pos = skipPHPString(p.code, pos)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
	}
	return pos
}

func (p phpIndirectScan) joinText(pos, depth int) (phpNameValue, int, bool) {
	if depth >= maxPHPNameParens {
		return phpNameValue{}, pos, false
	}
	p.code = p.code[:min(len(p.code), pos+maxPHPNameLiteral)]
	open := phpBuiltinOpen(p.code, pos, "implode")
	if open < 0 {
		open = phpBuiltinOpen(p.code, pos, "join")
	}
	if open < 0 {
		return phpNameValue{}, pos, false
	}
	at := skipPHPWhitespace(p.code, open+1)
	sep := ""
	if at < len(p.code) && isPHPQuote(p.code[at]) {
		s, _, end, ok := p.literalText(at)
		end = skipPHPWhitespace(p.code, end)
		if !ok || end >= len(p.code) || p.code[end] != ',' {
			return phpNameValue{}, pos, false
		}
		sep, at = s, skipPHPWhitespace(p.code, end+1)
	}
	var a *phpNameArray
	if at < len(p.code) && p.code[at] == '$' {
		name, end, _ := readPHPVariableName(p.code, at)
		a = p.lookup(name, name).array
		at = end
	} else {
		a, at = p.arrayText(at, depth+1)
	}
	at = skipPHPWhitespace(p.code, at)
	if a == nil || a.unknownKey || len(a.order) > maxPHPNameText || at >= len(p.code) || p.code[at] != ')' {
		return phpNameValue{}, pos, false
	}
	var text strings.Builder
	for i, k := range a.order {
		v, _ := a.element(k)
		if !v.known || text.Len()+len(v.text)+len(sep) > maxPHPNameText {
			return phpNameValue{}, pos, false
		}
		if i > 0 {
			text.WriteString(sep)
		}
		text.WriteString(v.text)
	}
	return phpNameValue{text: text.String(), assembled: true}, at + 1, true
}
