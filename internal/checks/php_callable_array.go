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
	elements   map[string]phpNameElement
	order      []string // keys of this generation
	generation int
	any        phpNameValue // held by any element
	dynamic    phpNameValue // held by elements whose key is not known
	unknownKey bool
	next       int
}

type phpNameElement struct {
	phpNameValue
	generation int
}

func (a *phpNameArray) put(index string, v phpNameValue) {
	if index == "[]" {
		index = "[" + strconv.Itoa(a.next) + "]"
	}
	a.any.keep(v)
	a.any.marks |= v.marks
	a.any.kind |= v.kind
	if index == "" || index[0] == '$' {
		a.unknownKey = true
		a.dynamic.keep(v)
		a.dynamic.marks |= v.marks
		a.dynamic.kind |= v.kind
		if index == "" {
			return
		}
	} else if i, err := strconv.ParseUint(index[1:len(index)-1], 10, 31); err == nil && int(i) >= a.next {
		a.next = int(i) + 1
	}
	if a.elements == nil {
		a.elements = make(map[string]phpNameElement)
	}
	old, exists := a.elements[index]
	if !exists || old.generation != a.generation {
		a.order = append(a.order, index)
	}
	v.keep(old.phpNameValue)
	a.elements[index] = phpNameElement{v, a.generation}
}

// replace assigns another array, or an unknown value when it is nil.
func (a *phpNameArray) replace(with *phpNameArray) {
	a.generation++
	a.order, a.next, a.unknownKey = a.order[:0], 0, false
	a.any.kind, a.dynamic.kind = 0, 0
	if with == nil {
		return
	}
	for _, key := range with.order {
		a.put(key, with.elements[key].phpNameValue)
	}
}

func (a *phpNameArray) lookup(index string) (phpNameValue, bool) {
	if index == "" {
		return a.any, true
	}
	old, exists := a.elements[index]
	v := old.phpNameValue
	if old.generation != a.generation {
		v.text, v.known, v.kind = "", false, 0
	}
	switch {
	case exists:
		// The element may since have been written through an unknown key.
		v.keep(a.dynamic)
		return v, true
	case index[0] == '$':
		return a.any, true
	case a.unknownKey:
		return a.dynamic, true
	}
	v.keep(a.dynamic)
	return v, v.hidden|v.digits != 0
}

// clone copies a small array for a closure. Of a larger one it keeps only
// what any element held, so capturing it repeatedly stays cheap.
func (a *phpNameArray) clone() *phpNameArray {
	if a == nil {
		return nil
	}
	c := *a
	if len(a.elements) > maxPHPNameCodes {
		c.order, c.elements = nil, nil
		c.unknownKey, c.dynamic = true, a.any
		return &c
	}
	c.order = slices.Clone(a.order)
	c.elements = maps.Clone(a.elements)
	return &c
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
			v = phpNameValue{}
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
		if v := p.vars[name]; v != nil {
			a = v.array
		}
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
		v := a.elements[k]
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
