package checks

import (
	"strconv"
	"strings"
)

// Keep array elements separate from scalar bindings. Replacing the whole
// array drops its keys together, without scanning the variable table.
type phpNameArray struct {
	elements   map[string]phpNameValue
	order      []string
	dynamic    indirectFuncKind
	unknownKey bool
	next       int
}

func (a *phpNameArray) put(index string, v phpNameValue) {
	if index == "[]" {
		index = "[" + strconv.Itoa(a.next) + "]"
	}
	if index == "" {
		a.unknownKey = true
		a.dynamic |= v.hidden
		return
	}
	if index[0] == '$' {
		a.unknownKey = true
	} else if i, err := strconv.ParseUint(index[1:len(index)-1], 10, 31); err == nil && int(i) >= a.next {
		a.next = int(i) + 1
	}
	if a.elements == nil {
		a.elements = make(map[string]phpNameValue)
	}
	if _, exists := a.elements[index]; !exists {
		a.order = append(a.order, index)
	}
	a.elements[index] = v
}

func (a *phpNameArray) lookup(index string) phpNameValue {
	if v, ok := a.elements[index]; ok {
		return v
	}
	dynamic := index == "" || index[0] == '$'
	if !dynamic && !a.unknownKey {
		return phpNameValue{}
	}
	v := phpNameValue{hidden: a.dynamic}
	for _, k := range a.order[:min(len(a.order), maxPHPNameText)] {
		if !dynamic && k[0] != '$' {
			continue
		}
		item := a.elements[k]
		v.hidden |= item.hidden
		v.kind |= item.kind
		v.marks |= item.marks
	}
	return v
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
