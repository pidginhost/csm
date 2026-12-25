package cmsconfig

import (
	"slices"
	"strings"
)

const (
	// maxNesting bounds blocks and expressions inside each other.
	maxNesting = 200
	// maxChain bounds operators in a row, which nest in the tree.
	maxChain = 2000
)

type (
	expr interface{}
	stmt interface{}

	varExpr   struct{ name string }
	constExpr struct{ name string }
	// indexExpr is base[key]; key is nil for base[].
	indexExpr struct{ base, key expr }
	arrayItem struct{ key, value expr }
	arrayExpr struct{ items []arrayItem }
	callExpr  struct {
		name string
		args []expr
	}
	includeExpr struct {
		arg           expr
		once, require bool
	}
	unaryExpr struct {
		op string
		x  expr
	}
	binaryExpr struct {
		op   string
		l, r expr
	}
	// ternaryExpr has no yes for the short form.
	ternaryExpr struct{ cond, yes, no expr }
	assignExpr  struct {
		op     string
		target expr
		value  expr
	}
	issetExpr struct{ args []expr }
	emptyExpr struct{ x expr }
	exitExpr  struct{ x expr }
	hereExpr  struct{ file bool }
	// opaqueExpr is code this package does not follow.
	opaqueExpr struct{}

	exprStmt  struct{ list []expr }
	unsetStmt struct{ list []expr }
	constStmt struct {
		names  []string
		values []expr
	}
	blockStmt struct{ list []stmt }
	ifStmt    struct {
		conds  []expr
		bodies []stmt
		rest   stmt
	}
	loopStmt struct {
		opaque       bool
		init         []expr
		cond         []expr
		step         []expr
		body         stmt
		each         bool
		subject      expr
		targets      []expr
		conditionEnd bool // do ... while
	}
	jumpStmt   struct{ again bool }
	returnStmt struct{ x expr }
	classStmt  struct{ class *class }
	opaqueStmt struct{}
)

type property struct {
	name  string
	value expr
}

// class is the declaration of the class the caller asked for.
type class struct {
	// opaque is set when creating an object can change its properties.
	opaque     bool
	properties []property
}

type file struct {
	path string
	list []stmt
	// functions names every function the file declares, in lower case.
	functions map[string]bool
}

type parser struct {
	tokens    []token
	pos       int
	depth     int
	loops     int
	className string
}

// notFollowed unwinds to the statement that holds an unsupported expression.
type notFollowed struct{}

func parse(src []byte, path, className string) (*file, error) {
	tokens, err := tokenize(string(src))
	if err != nil {
		return nil, err
	}
	f := &file{path: path, functions: map[string]bool{}}
	for i, t := range tokens {
		if !t.word("function") || i+1 == len(tokens) {
			continue
		}
		name := tokens[i+1]
		if name.is("&") && i+2 < len(tokens) {
			name = tokens[i+2]
		}
		if name.kind == identifier {
			// On older PHP versions even a class constant lookup can
			// invoke this user-defined function.
			if name.word("__autoload") {
				return nil, errUnsupported
			}
			f.functions[strings.ToLower(name.s)] = true
		}
	}
	p := &parser{tokens: tokens, className: className}
	for p.pos < len(tokens) {
		s, err := p.statement()
		if err != nil {
			return nil, err
		}
		f.list = append(f.list, s)
	}
	return f, nil
}

func (p *parser) peek() token { return p.at(0) }

func (p *parser) at(n int) token {
	if p.pos+n < len(p.tokens) {
		return p.tokens[p.pos+n]
	}
	return token{}
}

func (p *parser) take(op string) bool {
	if p.peek().is(op) {
		p.pos++
		return true
	}
	return false
}

func (p *parser) takeWord(name string) bool {
	if p.peek().word(name) {
		p.pos++
		return true
	}
	return false
}

func (p *parser) want(op string) {
	if !p.take(op) {
		panic(notFollowed{})
	}
}

// skipGroup moves past the bracket at the current position and its content.
func (p *parser) skipGroup(open string) error {
	if !p.peek().is(open) {
		return errUnsupported
	}
	var closers []string
	for p.pos < len(p.tokens) {
		t := p.tokens[p.pos]
		p.pos++
		if t.kind != operator {
			continue
		}
		switch t.s {
		case "(":
			closers = append(closers, ")")
		case "[":
			closers = append(closers, "]")
		case "{":
			closers = append(closers, "}")
		case ")", "]", "}":
			if closers[len(closers)-1] != t.s {
				return errUnsupported
			}
			if closers = closers[:len(closers)-1]; len(closers) == 0 {
				return nil
			}
		}
	}
	return errUnsupported
}

// skipStatement moves past the next semicolon outside brackets.
func (p *parser) skipStatement() error {
	for p.pos < len(p.tokens) {
		switch t := p.peek(); {
		case t.is(";"):
			p.pos++
			return nil
		case t.is("("), t.is("["), t.is("{"):
			if err := p.skipGroup(t.s); err != nil {
				return err
			}
		case t.is(")"), t.is("]"), t.is("}"):
			return errUnsupported
		default:
			p.pos++
		}
	}
	return errUnsupported
}

// try runs f, and reports false with the position restored when it meets an
// expression this package does not follow.
func (p *parser) try(f func()) (ok bool) {
	start, depth := p.pos, p.depth
	defer func() {
		switch r := recover(); r.(type) {
		case nil:
		case notFollowed:
			p.pos, p.depth, ok = start, depth, false
		default:
			panic(r)
		}
	}()
	f()
	return true
}

// simple parses a statement up to its semicolon.
func (p *parser) simple(f func() stmt) (stmt, error) {
	var s stmt
	if p.try(func() { s = f(); p.want(";") }) {
		return s, nil
	}
	return opaqueStmt{}, p.skipStatement()
}

// condition parses a parenthesized expression.
func (p *parser) condition() (expr, error) {
	var x expr
	if p.try(func() { p.want("("); x = p.expression(lowest); p.want(")") }) {
		return x, nil
	}
	return opaqueExpr{}, p.skipGroup("(")
}

func (p *parser) statement() (stmt, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxNesting {
		return nil, errUnsupported
	}
	t := p.peek()
	switch {
	case t.is(";"):
		p.pos++
		return blockStmt{}, nil
	case t.is("{"):
		p.pos++
		return p.block("}")
	case t.kind != identifier:
		return p.simple(func() stmt { return exprStmt{p.list()} })
	case p.at(1).is(":") && !p.at(1).is("::") && !t.word("else") && !t.word("default"):
		// A label. Every goto ends the reading, so the label itself is inert.
		p.pos += 2
		return blockStmt{}, nil
	}
	switch strings.ToLower(t.s) {
	case "echo", "print":
		if t.word("print") {
			break
		}
		p.pos++
		return p.simple(func() stmt { return exprStmt{p.list()} })
	case "if":
		return p.ifStatement()
	case "while", "for", "foreach", "do":
		return p.loop()
	case "break", "continue":
		return p.simple(func() stmt {
			p.pos++
			if p.loops == 0 || !p.peek().is(";") {
				panic(notFollowed{})
			}
			return jumpStmt{again: t.word("continue")}
		})
	case "return":
		return p.simple(func() stmt {
			p.pos++
			if p.peek().is(";") {
				return returnStmt{}
			}
			return returnStmt{p.expression(lowest)}
		})
	case "unset":
		return p.simple(func() stmt {
			p.pos++
			p.want("(")
			s := unsetStmt{p.args(")")}
			for _, x := range s.list {
				if !assignable(x) {
					panic(notFollowed{})
				}
			}
			return s
		})
	case "const":
		return p.simple(func() stmt {
			if p.depth != 1 {
				panic(notFollowed{})
			}
			p.pos++
			var s constStmt
			for {
				name := p.peek()
				if name.kind != identifier {
					panic(notFollowed{})
				}
				p.pos++
				p.want("=")
				s.names = append(s.names, name.s)
				s.values = append(s.values, p.expression(assignment))
				if !p.take(",") {
					return s
				}
			}
		})
	case "function":
		if p.at(1).kind == identifier || p.at(1).is("&") && p.at(2).kind == identifier {
			p.pos++
			return blockStmt{}, p.function()
		}
	case "abstract", "final", "class", "interface", "trait", "readonly", "enum":
		if s, ok, err := p.class(); ok || err != nil {
			return s, err
		}
	case "switch":
		p.pos++
		if err := p.skipGroup("("); err != nil {
			return nil, err
		}
		return opaqueStmt{}, p.skipGroup("{")
	case "try":
		p.pos++
		err := p.skipGroup("{")
		for err == nil && p.takeWord("catch") {
			if err = p.skipGroup("("); err == nil {
				err = p.skipGroup("{")
			}
		}
		if err == nil && p.takeWord("finally") {
			err = p.skipGroup("{")
		}
		return opaqueStmt{}, err
	case "declare":
		if p.at(1).is("(") && p.at(2).word("strict_types") && p.at(3).is("=") && p.at(4).kind == literal && p.at(5).is(")") && p.at(6).is(";") {
			p.pos += 7
			return blockStmt{}, nil
		}
		return nil, errUnsupported
	case "namespace", "use", "else", "elseif", "endif", "endwhile", "endfor", "endforeach", "endswitch", "case", "default", "catch", "finally":
		// Namespaces change what define and const mean.
		return nil, errUnsupported
	case "__halt_compiler":
		if p.depth != 1 {
			return nil, errUnsupported
		}
		p.pos++
		// The lexer stopped here. An include still falls through with 1.
		return blockStmt{}, nil
	}
	return p.simple(func() stmt { return exprStmt{p.list()} })
}

func (p *parser) list() []expr {
	out := []expr{p.expression(lowest)}
	for p.take(",") {
		out = append(out, p.expression(lowest))
	}
	return out
}

// block parses statements up to the closing brace, or up to one of the words
// that end an alternative-syntax body. The words are left in place.
func (p *parser) block(ends ...string) (stmt, error) {
	var b blockStmt
	for {
		t := p.peek()
		switch {
		case t.kind == endOfFile && p.pos >= len(p.tokens):
			return nil, errUnsupported
		case ends[0] == "}" && t.is("}"):
			p.pos++
			return b, nil
		case t.kind == identifier && slices.Contains(ends, strings.ToLower(t.s)):
			return b, nil
		}
		s, err := p.statement()
		if err != nil {
			return nil, err
		}
		b.list = append(b.list, s)
	}
}

func (p *parser) ifStatement() (stmt, error) {
	var s ifStmt
	p.pos++
	cond, err := p.condition()
	if err != nil {
		return nil, err
	}
	alternative := p.take(":")
	body := func() (stmt, error) {
		if alternative {
			return p.block("elseif", "else", "endif")
		}
		return p.statement()
	}
	for {
		b, err := body()
		if err != nil {
			return nil, err
		}
		s.conds, s.bodies = append(s.conds, cond), append(s.bodies, b)
		switch {
		case p.takeWord("elseif"):
		case !alternative && p.peek().word("else") && p.at(1).word("if"):
			p.pos += 2
		default:
			if p.takeWord("else") {
				if alternative && !p.take(":") {
					return nil, errUnsupported
				}
				if s.rest, err = body(); err != nil {
					return nil, err
				}
			}
			if alternative && (!p.takeWord("endif") || !p.take(";")) {
				return nil, errUnsupported
			}
			return s, nil
		}
		if cond, err = p.condition(); err != nil {
			return nil, err
		}
		if p.take(":") != alternative {
			return nil, errUnsupported
		}
	}
}

func (p *parser) loop() (stmt, error) {
	word := strings.ToLower(p.peek().s)
	p.pos++
	s := loopStmt{conditionEnd: word == "do", each: word == "foreach"}
	header := func() error {
		if !p.peek().is("(") {
			return errUnsupported
		}
		if p.try(func() {
			p.want("(")
			switch word {
			case "for":
				for i, part := range []*[]expr{&s.init, &s.cond, &s.step} {
					end := ";"
					if i == 2 {
						end = ")"
					}
					if !p.peek().is(end) {
						*part = p.list()
					}
					p.want(end)
				}
				return
			case "foreach":
				s.subject = p.expression(lowest)
				if !p.takeWord("as") {
					panic(notFollowed{})
				}
				s.targets = append(s.targets, p.expression(lowest))
				if p.take("=>") {
					s.targets = append(s.targets, p.expression(lowest))
				}
				for _, x := range s.targets {
					if !assignable(x) {
						panic(notFollowed{})
					}
				}
			default:
				s.cond = []expr{p.expression(lowest)}
			}
			p.want(")")
		}) {
			return nil
		}
		s.opaque = true
		return p.skipGroup("(")
	}
	var err error
	if !s.conditionEnd {
		if err = header(); err != nil {
			return nil, err
		}
	}
	p.loops++
	if !s.conditionEnd && p.take(":") {
		if s.body, err = p.block("end" + word); err == nil {
			p.pos++
			if !p.take(";") {
				err = errUnsupported
			}
		}
	} else {
		s.body, err = p.statement()
	}
	p.loops--
	if err == nil && s.conditionEnd {
		if !p.takeWord("while") {
			return nil, errUnsupported
		}
		if err = header(); err == nil && !p.take(";") {
			err = errUnsupported
		}
	}
	return s, err
}

// function skips a declaration from its name on. Only a call runs the body,
// and calls to such functions are not followed.
func (p *parser) function() error {
	p.take("&")
	p.pos++
	if err := p.skipGroup("("); err != nil {
		return err
	}
	for !p.peek().is("{") {
		if p.take(";") {
			return nil
		}
		if p.pos >= len(p.tokens) {
			return errUnsupported
		}
		p.pos++
	}
	return p.skipGroup("{")
}

// class skips a class-like declaration, or reads the one the caller wants.
func (p *parser) class() (stmt, bool, error) {
	n := 0
	for p.at(n).word("abstract") || p.at(n).word("final") || p.at(n).word("readonly") {
		n++
	}
	if p.at(n).kind != identifier || p.at(n+1).kind != identifier {
		return nil, false, nil
	}
	wanted := p.at(n).word("class") && p.className != "" && p.at(n+1).word(p.className)
	p.pos += n + 2
	c := &class{opaque: !p.peek().is("{")}
	for !p.peek().is("{") {
		if p.pos >= len(p.tokens) || p.peek().is(";") {
			return nil, true, errUnsupported
		}
		p.pos++
	}
	start := p.pos
	if err := p.skipGroup("{"); err != nil {
		return nil, true, err
	}
	if !wanted {
		return blockStmt{}, true, nil
	}
	end := p.pos
	p.pos = start + 1
	if !c.opaque && !p.try(func() { p.members(c, end-1) }) {
		c.opaque = true
	}
	p.pos = end
	return classStmt{c}, true, nil
}

func (p *parser) members(c *class, end int) {
	for p.pos < end {
		public, static := false, false
		for modifier := true; modifier; {
			switch t := p.peek(); {
			case t.word("public"), t.word("var"):
				public = true
			case t.word("static"):
				static = true
			case t.word("final"), t.word("abstract"), t.word("protected"), t.word("private"), t.word("readonly"):
			default:
				modifier = false
				continue
			}
			p.pos++
		}
		switch t := p.peek(); {
		case t.word("const"):
			if p.skipStatement() != nil {
				panic(notFollowed{})
			}
			continue
		case t.word("function"):
			p.pos++
			p.take("&")
			// These run when Joomla creates or reads the object.
			if name := p.peek(); name.kind != identifier || strings.HasPrefix(name.s, "__") || name.word(p.className) {
				panic(notFollowed{})
			}
			if p.function() != nil {
				panic(notFollowed{})
			}
			continue
		case t.word("use"):
			panic(notFollowed{})
		}
		// A type may stand before the name.
		for t := p.peek(); t.kind == identifier || t.is("?") || t.is("|"); t = p.peek() {
			p.pos++
		}
		for {
			name := p.peek()
			if name.kind != variable {
				panic(notFollowed{})
			}
			p.pos++
			var value expr
			if p.take("=") {
				value = p.expression(assignment)
			}
			if public && !static {
				c.properties = append(c.properties, property{name.s, value})
			}
			if !p.take(",") {
				break
			}
		}
		p.want(";")
	}
}

// Operator precedence, lowest first.
const (
	lowest     = 1
	assignment = 4
	ternary    = 5
	unary      = 19
)

var precedence = map[string]int{
	"or": 1, "xor": 2, "and": 3, "?": ternary, "??": 6, "||": 7, "&&": 8, "|": 9, "^": 10, "&": 11,
	"==": 12, "!=": 12, "<>": 12, "===": 12, "!==": 12, "<=>": 12,
	"<": 13, "<=": 13, ">": 13, ">=": 13, ".": 14, "<<": 15, ">>": 15, "+": 16, "-": 16, "*": 17, "/": 17, "%": 17, "**": 20,
}

func (p *parser) expression(min int) expr {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxNesting {
		panic(errLimit)
	}
	left := p.prefix()
	for n := 0; ; n++ {
		if n > maxChain {
			panic(errLimit)
		}
		t := p.peek()
		op := t.s
		if t.kind == identifier {
			op = strings.ToLower(op)
		} else if t.kind != operator {
			return left
		}
		level, ok := precedence[op]
		if !ok || level < min {
			return left
		}
		p.pos++
		switch op {
		case "?":
			var yes expr
			if !p.take(":") {
				yes = p.expression(lowest)
				p.want(":")
			}
			left = ternaryExpr{left, yes, p.expression(ternary + 1)}
			if p.peek().is("?") {
				// PHP 7 and PHP 8 group a second one differently.
				panic(notFollowed{})
			}
		case "??", "**":
			left = binaryExpr{op, left, p.expression(level)}
		default:
			left = binaryExpr{op, left, p.expression(level + 1)}
		}
	}
}

var casts = map[string]bool{
	"string": true, "int": true, "integer": true, "bool": true, "boolean": true, "float": true, "double": true, "array": true,
}

func (p *parser) prefix() expr {
	t := p.peek()
	p.pos++
	switch t.kind {
	case literal:
		return p.postfix(t.v)
	case cast:
		return unaryExpr{t.s, p.expression(unary)}
	case variable:
		if t.s == "GLOBALS" || t.s == "this" {
			panic(notFollowed{})
		}
		return p.assign(p.postfix(varExpr{t.s}))
	case identifier:
		return p.word(t)
	case operator:
		switch t.s {
		case "!":
			return unaryExpr{"!", p.expression(unary - 1)}
		case "@", "+", "-", "~":
			return unaryExpr{t.s, p.expression(unary)}
		case "[":
			return p.postfix(arrayExpr{p.items("]")})
		case "(":
			x := p.expression(lowest)
			p.want(")")
			return p.postfix(x)
		case "++", "--":
			if x := p.expression(unary); assignable(x) {
				return assignExpr{op: t.s, target: x}
			}
		}
	}
	panic(notFollowed{})
}

func (p *parser) postfix(x expr) expr {
	for n := 0; ; n++ {
		t := p.peek()
		if n > maxNesting {
			panic(errLimit)
		}
		switch {
		case t.is("["):
			p.pos++
			var key expr
			if !p.peek().is("]") {
				key = p.expression(lowest)
				// Reads can short-circuit in isset(), unset() discards the
				// key and compound writes revisit it. Only follow keys
				// whose evaluation cannot itself change the configuration.
				switch key.(type) {
				case Value, varExpr, constExpr, hereExpr:
				default:
					panic(notFollowed{})
				}
			}
			p.want("]")
			x = indexExpr{x, key}
		case t.is("("), t.is("->"), t.is("?->"), t.is("::"), t.is("{"):
			// Calls through a value, objects, and the old $s{0}.
			panic(notFollowed{})
		default:
			return x
		}
	}
}

func assignable(x expr) bool {
	for {
		switch v := x.(type) {
		case varExpr:
			return true
		case indexExpr:
			x = v.base
		default:
			return false
		}
	}
}

func (p *parser) assign(x expr) expr {
	t := p.peek()
	if t.kind != operator {
		return x
	}
	switch t.s {
	case "++", "--":
		p.pos++
		return assignExpr{op: t.s, target: x}
	case "=", ".=", "??=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", "**=":
		p.pos++
		return assignExpr{op: t.s, target: x, value: p.expression(assignment)}
	}
	return x
}

func (p *parser) items(end string) []arrayItem {
	var out []arrayItem
	for !p.take(end) {
		item := arrayItem{value: p.expression(lowest)}
		if p.take("=>") {
			item.key, item.value = item.value, p.expression(lowest)
		}
		out = append(out, item)
		if !p.take(",") {
			p.want(end)
			break
		}
	}
	return out
}

// args parses a list up to end, which follows the open bracket.
func (p *parser) args(end string) []expr {
	var out []expr
	for !p.take(end) {
		out = append(out, p.expression(lowest))
		if !p.take(",") {
			p.want(end)
			break
		}
	}
	return out
}

func (p *parser) word(t token) expr {
	name := strings.ToLower(strings.TrimPrefix(t.s, `\`))
	call := p.peek().is("(")
	if strings.HasPrefix(t.s, `\`) && !p.peek().is("::") {
		if !call {
			return p.postfix(constExpr{t.s[1:]})
		}
		p.pos++
		return p.postfix(callExpr{name, p.args(")")})
	}
	switch name {
	case "true", "false":
		if !call {
			return boolValue(name == "true")
		}
	case "null":
		if !call {
			return Value{kind: null}
		}
	case "__dir__", "__file__":
		return hereExpr{file: name == "__file__"}
	case "include", "include_once", "require", "require_once":
		return includeExpr{
			arg:  p.expression(lowest),
			once: strings.HasSuffix(name, "_once"), require: strings.HasPrefix(name, "require"),
		}
	case "print":
		return binaryExpr{"print", p.expression(assignment), Value{}}
	case "exit", "die":
		var x expr
		if p.take("(") && !p.take(")") {
			x = p.expression(lowest)
			p.want(")")
		}
		return exitExpr{x}
	case "isset":
		p.want("(")
		args := p.args(")")
		for _, x := range args {
			if !assignable(x) {
				panic(notFollowed{})
			}
		}
		return issetExpr{args}
	case "empty":
		p.want("(")
		x := p.expression(lowest)
		p.want(")")
		return emptyExpr{x}
	case "array":
		p.want("(")
		return p.postfix(arrayExpr{p.items(")")})
	case "new", "clone", "function", "fn", "static", "match", "yield", "throw", "eval", "list", "instanceof", "insteadof", "global", "goto", "abstract", "final", "class":
		panic(notFollowed{})
	}
	switch {
	case p.peek().is("::"):
		if p.at(1).kind != identifier || p.at(2).is("(") {
			panic(notFollowed{})
		}
		p.pos += 2
		return unknownValue
	case !call:
		return p.postfix(constExpr{strings.TrimPrefix(t.s, `\`)})
	case strings.Contains(name, `\`):
		panic(notFollowed{})
	}
	p.pos++
	return p.postfix(callExpr{name, p.args(")")})
}
