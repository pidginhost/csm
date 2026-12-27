package jstaint

import (
	"bytes"
	"regexp"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

const (
	// maxCodeTextNesting bounds code in a string inside code in a string.
	maxCodeTextNesting = 8
	// maxCodeTextBytes bounds the code in strings of one file. Every piece counts
	// for at least minCodeTextBytes.
	maxCodeTextBytes = MaxSourceBytes
	minCodeTextBytes = 64
)

// codeText turns the strings that timers run as code into functions, so the
// analysis reads them like any other callback. Parts that are only known at run
// time become arguments: setTimeout("f("+x+")",9) runs as
// setTimeout(function(a){f(a)},9,x).
type codeText struct {
	ast *js.AST
	// names are the variables of the page, which such code uses.
	names map[string]*js.Var
	// assigned lists the text assigned to a variable, props to a property of any
	// object.
	assigned map[*js.Var][]js.IExpr
	props    map[string][]js.IExpr
	out      *codeTimers
	depth    int
	size     int
	// mentions counts where a timer is named, and known the calls among them that
	// run a function or readable text.
	mentions, known int
}

// codeTimers is what is known about the strings that timers run.
type codeTimers struct {
	// unreadable holds the timers whose code could not be turned into a function.
	unreadable map[*js.CallExpr]bool
	// read holds the constant strings that were turned into functions.
	read map[js.IExpr]bool
	// joined holds the timers whose text has values joined with it, with the index
	// of the first argument that carries such a value.
	joined map[*js.CallExpr]int
	// open is set when a timer may run a value that is a string.
	open bool
}

func expandCodeText(ast *js.AST) *codeTimers {
	c := &codeText{
		ast: ast, names: map[string]*js.Var{},
		assigned: map[*js.Var][]js.IExpr{}, props: map[string][]js.IExpr{},
		out: &codeTimers{unreadable: map[*js.CallExpr]bool{}, read: map[js.IExpr]bool{}, joined: map[*js.CallExpr]int{}},
	}
	for _, vars := range []js.VarArray{ast.Undeclared, ast.Declared} {
		for _, v := range vars {
			cv := canonicalVar(v)
			c.names[string(cv.Name())] = cv
		}
	}
	js.Walk(&codeTextCollector{c}, ast)
	js.Walk(c, ast)
	c.out.open = c.out.open || c.mentions > c.known
	return c.out
}

// codeTextCollector finds the text assigned to variables and properties.
type codeTextCollector struct{ c *codeText }

func (v *codeTextCollector) Exit(js.INode) {}

func (v *codeTextCollector) Enter(n js.INode) js.IVisitor {
	if walkComputedClassName(v, n) {
		return v
	}
	switch e := n.(type) {
	case *js.VarDecl:
		for i := range e.List {
			if target, ok := e.List[i].Binding.(*js.Var); ok && isText(e.List[i].Default) {
				cv := canonicalVar(target)
				v.c.assigned[cv] = append(v.c.assigned[cv], e.List[i].Default)
			}
		}
	case *js.BinaryExpr:
		if e.Op != js.EqToken || !isText(e.Y) {
			break
		}
		if target, ok := e.X.(*js.Var); ok {
			cv := canonicalVar(target)
			v.c.assigned[cv] = append(v.c.assigned[cv], e.Y)
		} else if name, _, ok := memberAccess(e.X); ok {
			v.c.props[name] = append(v.c.props[name], e.Y)
		}
	case *js.Property:
		if name, ok := propertyName(e.Name); ok && isText(e.Value) {
			v.c.props[name] = append(v.c.props[name], e.Value)
		}
	}
	return v
}

func (c *codeText) Exit(js.INode) {}

func (c *codeText) Enter(n js.INode) js.IVisitor {
	if walkComputedClassName(c, n) {
		return c
	}
	switch e := n.(type) {
	case *js.CallExpr:
		if name, ok := scheduledCallbackName(e.X); ok && isTextTimer(name) && len(e.Args.List) != 0 {
			c.expand(e)
		}
	case *js.Var:
		if isTextTimer(string(e.Name())) {
			c.mentions++
		}
	case *js.DotExpr, *js.IndexExpr:
		if name, _, ok := memberAccess(n.(js.IExpr)); ok && isTextTimer(name) {
			c.mentions++
		}
	case *js.Property:
		if name, ok := propertyName(e.Name); ok && isTextTimer(name) {
			c.mentions++
		}
	case *js.BindingObject:
		for i := range e.List {
			if name, ok := propertyName(e.List[i].Key); ok && isTextTimer(name) {
				c.mentions++
			}
		}
	}
	return c
}

// isTextTimer reports whether name is a timer that runs strings as code.
func isTextTimer(name string) bool { return hostGlobal(name) == hostTimer }

func (c *codeText) expand(call *js.CallExpr) {
	args := call.Args.List
	code := args[0].Value
	if isText(code) {
		fn, values, ok := c.function(code, len(args)-min(2, len(args)))
		if !ok || len(values) != 0 && definiteArgCount(args) == 0 {
			c.out.unreadable[call] = true
			return
		}
		if len(args) == 1 && len(values) != 0 {
			args = append(args, js.Arg{Value: &js.LiteralExpr{TokenType: js.IntegerToken, Data: []byte("0")}})
		}
		if len(values) != 0 {
			c.out.joined[call], c.out.open = len(args), true
		}
		c.known++
		for _, value := range values {
			args = append(args, js.Arg{Value: value})
		}
		args[0].Value = fn
		call.Args.List = args
		return
	}
	if functionLiteral(code) != nil {
		c.known++
		return
	}
	// A variable or a property may hold a function as well as text.
	c.out.open = true
	var texts []js.IExpr
	if v, ok := ungroupExpr(code).(*js.Var); ok {
		texts = c.assigned[canonicalVar(v)]
	} else if name, _, ok := memberAccess(code); ok {
		texts = c.props[name]
	}
	for _, text := range texts {
		if c.size > maxCodeTextBytes {
			// The texts left over stay unread, which the timer reports.
			return
		}
		if fn, values, ok := c.function(text, 0); ok && len(values) == 0 {
			args[0].Value = &js.BinaryExpr{Op: js.OrToken, X: args[0].Value, Y: fn}
			c.markRead(text)
		}
	}
}

func (c *codeText) markRead(text js.IExpr) {
	text = ungroupExpr(text)
	if e, ok := text.(*js.BinaryExpr); ok {
		c.markRead(e.X)
		c.markRead(e.Y)
		return
	}
	c.out.read[text] = true
}

// function parses text as the body of a function. The values joined with the text
// are returned and become its parameters, after skip others.
func (c *codeText) function(text js.IExpr, skip int) (js.IExpr, []js.IExpr, bool) {
	if c.depth >= maxCodeTextNesting || c.size > maxCodeTextBytes {
		return nil, nil, false
	}
	src, values, ok := codeOf(textParts(text, nil))
	c.size += max(len(src), minCodeTextBytes)
	if !ok || c.size > maxCodeTextBytes {
		return nil, nil, false
	}
	ast, err := js.Parse(parse.NewInputBytes(src), js.Options{})
	if err != nil {
		return nil, nil, false
	}
	fn := &js.FuncDecl{Body: js.BlockStmt{List: ast.List}}
	params := map[string]*js.Var{}
	for i := range skip + len(values) {
		param := &js.Var{Data: []byte(valueName + strconv.Itoa(i-skip)), Decl: js.ArgumentDecl}
		fn.Params.List = append(fn.Params.List, js.BindingElement{Binding: param})
		fn.Body.Declared = append(fn.Body.Declared, param)
		params[string(param.Data)] = param
	}
	// Such code runs outside every function, so its names are those of the page.
	used := 0
	for _, v := range ast.Undeclared {
		if bytes.HasPrefix(canonicalVar(v).Name(), []byte(valueName)) {
			used++
		}
	}
	if used != len(values) {
		// A comment or a pattern hid where a string starts, so a value ended up
		// inside one.
		return nil, nil, false
	}
	for _, v := range ast.Undeclared {
		c.link(v, params, &c.ast.Undeclared)
	}
	for _, v := range ast.Declared {
		c.link(v, nil, &c.ast.Declared)
	}
	c.depth++
	js.Walk(&codeTextCollector{c}, fn)
	js.Walk(c, fn)
	c.depth--
	return fn, values, true
}

func (c *codeText) link(v *js.Var, params map[string]*js.Var, page *js.VarArray) {
	v = canonicalVar(v)
	name := string(v.Name())
	target := params[name]
	if target == nil {
		target = c.names[name]
	}
	switch {
	case target == nil:
		c.names[name] = v
		*page = append(*page, v)
	case target != v:
		v.Link = target
	}
}

// isText reports whether expr is a string, or strings joined with other values.
func isText(expr js.IExpr) bool {
	for {
		switch e := ungroupExpr(expr).(type) {
		case *js.LiteralExpr:
			return e.TokenType == js.StringToken
		case *js.TemplateExpr:
			return e.Tag == nil
		case *js.BinaryExpr:
			if e.Op != js.AddToken {
				return false
			}
			if isText(e.Y) {
				return true
			}
			expr = e.X
		default:
			return false
		}
	}
}

// textPart is a piece of code text: characters, or a value joined with them.
type textPart struct {
	chars []byte
	value js.IExpr
}

func textParts(expr js.IExpr, parts []textPart) []textPart {
	switch e := ungroupExpr(expr).(type) {
	case *js.BinaryExpr:
		if e.Op == js.AddToken {
			return textParts(e.Y, textParts(e.X, parts))
		}
	case *js.TemplateExpr:
		if e.Tag == nil {
			for i := range e.List {
				parts = append(parts, textPart{chars: unescape(templateCooked(e.List[i].Value))}, textPart{value: e.List[i].Expr})
			}
			return append(parts, textPart{chars: unescape(templateCooked(e.Tail))})
		}
	case *js.LiteralExpr:
		if data, ok := literalBytes(e.TokenType, e.Data); ok {
			return append(parts, textPart{chars: unescape(data)})
		}
	}
	return append(parts, textPart{value: expr})
}

// valueName starts the names of the parameters that stand for values.
const valueName = "csm$value"

// codeOf writes the parts as source code. A value inside a string of that code
// is joined to the string. A value that is only part of a name makes the code
// unknown.
func codeOf(parts []textPart) (src []byte, values []js.IExpr, ok bool) {
	q := quoteState{}
	afterValue := false
	for _, part := range parts {
		if part.value == nil {
			if len(part.chars) == 0 {
				continue
			}
			if bytes.Contains(part.chars, []byte(valueName)) {
				return nil, nil, false
			}
			if afterValue && !q.quoted() && isNameByte(part.chars[0]) {
				return nil, nil, false
			}
			q.advance(part.chars)
			src, afterValue = append(src, part.chars...), false
			continue
		}
		name := valueName + strconv.Itoa(len(values))
		values = append(values, part.value)
		switch {
		case q.escaped:
			return nil, nil, false
		case q.quote == '`':
			src = append(src, "${"+name+"}"...)
		case q.quoted():
			src = append(src, string(q.quote)+"+"+name+"+"+string(q.quote)...)
		case afterValue:
			src = append(src, "+"+name...)
		case len(src) != 0 && isNameByte(src[len(src)-1]):
			return nil, nil, false
		default:
			src = append(src, name...)
		}
		afterValue = true
	}
	return src, values, true
}

func isNameByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= utf8.RuneSelf
}

// quoteState tells whether a position in source code is inside a string.
type quoteState struct {
	quote   byte
	escaped bool
}

func (q *quoteState) quoted() bool { return q.quote != 0 }

func (q *quoteState) advance(chars []byte) {
	for _, c := range chars {
		switch {
		case q.escaped:
			q.escaped = false
		case q.quote == 0:
			if c == '\'' || c == '"' || c == '`' {
				q.quote = c
			}
		case c == '\\':
			q.escaped = true
		case c == q.quote:
			q.quote = 0
		}
	}
}

// unescape returns the characters that the escapes in a string or name stand
// for. Text with an invalid escape stays as it is.
func unescape(raw []byte) []byte {
	if bytes.IndexByte(raw, '\\') < 0 {
		return raw
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		c := raw[i]
		i++
		if c != '\\' || i == len(raw) {
			out = append(out, c)
			continue
		}
		c = raw[i]
		i++
		switch c {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'b':
			out = append(out, '\b')
		case 'v':
			out = append(out, '\v')
		case 'f':
			out = append(out, '\f')
		case '\r':
			if i < len(raw) && raw[i] == '\n' {
				i++
			}
		case '\n':
		case 'x', 'u':
			r, n := escapedRune(raw[i-1:])
			if n == 0 {
				return raw
			}
			i += n - 1
			if utf16.IsSurrogate(r) && i+1 < len(raw) && raw[i] == '\\' && raw[i+1] == 'u' {
				if low, m := escapedRune(raw[i+1:]); m != 0 && utf16.DecodeRune(r, low) != utf8.RuneError {
					r = utf16.DecodeRune(r, low)
					i += m + 1
				}
			}
			out = utf8.AppendRune(out, r)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			n := c - '0'
			for range 2 {
				if i < len(raw) && raw[i] >= '0' && raw[i] <= '7' && n < 32 {
					n = n*8 + raw[i] - '0'
					i++
				}
			}
			out = utf8.AppendRune(out, rune(n))
		default:
			if bytes.HasPrefix(raw[i-1:], []byte("\u2028")) || bytes.HasPrefix(raw[i-1:], []byte("\u2029")) {
				i += 2
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

// escapedRune reads x41, u0041 or u{41} and returns its length, or zero.
func escapedRune(s []byte) (rune, int) {
	from, to := 1, 3
	if s[0] == 'u' {
		to = 5
		if len(s) > 1 && s[1] == '{' {
			from, to = 2, bytes.IndexByte(s, '}')
		}
	}
	if to <= from || to > len(s) {
		return 0, 0
	}
	n, err := strconv.ParseUint(string(s[from:to]), 16, 32)
	if err != nil || n > utf8.MaxRune {
		return 0, 0
	}
	if from == 2 {
		to++
	}
	return rune(n), to
}

// codeChars are the characters without which text does nothing when it runs.
const codeChars = "(=`"

// looksLikeCode reports whether the text of a string can do something when it
// runs.
func looksLikeCode(raw []byte) bool {
	text := unescape(raw)
	return bytes.ContainsAny(text, codeChars) || newWord.Match(text)
}

// newWord finds a constructor that runs without brackets.
var newWord = regexp.MustCompile(`\bnew\b`)

func isGlobalNamed(expr js.IExpr, want string) bool {
	v, ok := ungroupExpr(expr).(*js.Var)
	if !ok {
		return false
	}
	name, ok := globalName(v)
	return ok && name == want
}

// makesText reports whether a call puts text together from other text.
func makesText(c *callTarget) bool {
	switch c.prop {
	case "join", "concat", "replace", "replaceAll", "slice", "substr", "substring", "toString", "trim",
		"trimStart", "trimEnd", "trimLeft", "trimRight", "repeat", "normalize", "padStart", "padEnd", "charAt",
		"toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase", "split", "match", "matchAll":
		return true
	case "parse", "stringify":
		return isGlobalNamed(c.base, "JSON")
	case "valueOf":
		return isText(c.base)
	case "":
		if v, ok := c.expr.(*js.Var); ok {
			name, _ := globalName(v)
			return name == "String"
		}
	}
	return false
}

// unreadText reports whether expr makes text that a timer may run and that was
// not turned into a function: a string that looks like code, or one that is
// decoded or loaded at run time.
func (t *codeTimers) unreadText(expr js.IExpr) bool {
	if !t.open {
		return false
	}
	expr = ungroupExpr(expr)
	if t.read[expr] {
		return false
	}
	switch e := expr.(type) {
	case *js.LiteralExpr:
		return e.TokenType == js.StringToken && looksLikeCode(e.Data)
	case *js.TemplateExpr:
		for i := range e.List {
			if looksLikeCode(templateCooked(e.List[i].Value)) {
				return true
			}
		}
		return e.Tag == nil && looksLikeCode(templateCooked(e.Tail))
	case *js.CallExpr:
		if v, ok := ungroupExpr(e.X).(*js.Var); ok {
			name, _ := globalName(v)
			return name == "atob" || name == "unescape" || name == "decodeURIComponent" || name == "decodeURI"
		}
		switch name, _, _ := memberAccess(e.X); name {
		case "atob", "unescape", "decodeURIComponent", "decodeURI", "fromCharCode", "fromCodePoint",
			"getItem", "getAttribute":
			return true
		}
	case *js.DotExpr, *js.IndexExpr:
		switch name, _, _ := memberAccess(e); name {
		case "responseText", "innerHTML", "innerText", "textContent":
			return true
		}
	}
	return false
}
