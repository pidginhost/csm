package checks

import (
	"strconv"
	"strings"
)

type indirectFuncKind uint8

const (
	indirectDecoder indirectFuncKind = 1 << iota
	indirectEval
	indirectShell
)

var indirectFuncKinds = map[string]indirectFuncKind{
	"base64_decode":    indirectDecoder,
	"gzinflate":        indirectDecoder,
	"gzuncompress":     indirectDecoder,
	"gzdecode":         indirectDecoder,
	"bzdecompress":     indirectDecoder,
	"str_rot13":        indirectDecoder,
	"rawurldecode":     indirectDecoder,
	"hex2bin":          indirectDecoder,
	"strrev":           indirectDecoder,
	"urldecode":        indirectDecoder,
	"convert_uudecode": indirectDecoder,
	"eval":             indirectEval,
	"assert":           indirectEval,
	"create_function":  indirectEval,
	"system":           indirectShell,
	"passthru":         indirectShell,
	"exec":             indirectShell,
	"shell_exec":       indirectShell,
	"popen":            indirectShell,
	"proc_open":        indirectShell,
	"pcntl_exec":       indirectShell,
}

// callbackLaterArgFuncs invoke a callback that is not always their first
// argument. callbackFirstArgFuncs covers the rest.
var callbackLaterArgFuncs = map[string]struct{}{
	"array_filter":          {},
	"array_reduce":          {},
	"array_walk":            {},
	"iterator_apply":        {},
	"preg_replace_callback": {},
	"uasort":                {},
	"uksort":                {},
	"usort":                 {},
}

const (
	indicatorIndirectCall  = "variable function name resolves to decoder or exec primitive"
	indicatorHiddenName    = "dangerous function name assembled at runtime"
	indicatorCharacterCode = "function name built from character codes called with request input"
)

const (
	// maxPHPNameText bounds a folded constant. A function name, an alphabet it
	// is picked from and a name written as digits all fit well inside it.
	maxPHPNameText = 256
	// maxPHPNameLiteral bounds the source of one literal, whose escapes take
	// several bytes per character.
	maxPHPNameLiteral = 8 * maxPHPNameText
	// maxPHPIndexText bounds how far a constant array index is looked for.
	maxPHPIndexText = 64
	// maxPHPNameParens bounds recursion on attacker-chosen nesting.
	maxPHPNameParens = 8
	// maxPHPNameCodes is longer than every name in indirectFuncKinds.
	maxPHPNameCodes = 32
)

// phpValueMark records where a value came from.
type phpValueMark uint8

const (
	markRequest phpValueMark = 1 << iota
	markDecoded
	markIndirectDecoded
	markHiddenDecoded
	markCharCodes
)

// phpNameValue is what the scan knows about one variable.
type phpNameValue struct {
	text      string // the folded constant, while known
	known     bool
	assembled bool             // text was put together from pieces
	kind      indirectFuncKind // named by the latest assignment
	// hidden, digits and marks collect what any assignment in this scope
	// held. Later ones do not clear them: whether an assignment runs cannot
	// be decided here, and a dead one must not hide the call.
	hidden indirectFuncKind // spelled in pieces
	digits indirectFuncKind // spelled in numbers
	marks  phpValueMark
	array  *phpNameArray
}

// keep carries what earlier assignments held into the new value.
func (v *phpNameValue) keep(old phpNameValue) {
	v.hidden |= old.hidden
	v.digits |= old.digits
	v.marks |= old.marks &^ markCharCodes
}

func (v *phpNameValue) classify() {
	v.known = true
	v.kind = indirectNameKind(v.text)
	if v.assembled {
		v.hidden |= v.kind
	}
	v.digits |= phpDigitNameKind(v.text)
}

// phpCallWindow gathers what one statement, or one line, does.
type phpCallWindow struct {
	calls     indirectFuncKind // called through a value
	hidden    indirectFuncKind // the subset of calls whose name was hidden
	direct    indirectFuncKind // called by their own name
	marks     phpValueMark     // carried by the values read
	codedCall bool             // a value built from character codes is called
}

type phpCallFrame struct {
	phpCallWindow
	callback  int  // argument number, counting down to the callback
	qualified bool // a leading slash forces the global callback handler
	start     int  // start of this argument, excluding whitespace
	brackets  int
}

type phpNameWrite struct {
	base, key string
	value     phpNameValue
}

type phpFunctionScope struct {
	outer       map[string]*phpNameValue
	shared      []*phpNameArray
	depth       int
	arrow, body bool
	brackets    int
	parens      []phpCallFrame
	targets     []phpNameWrite
	stmt        phpCallWindow
	carried     indirectFuncKind
}

// Replay the same scope transitions when looking up request values. A
// declaration suspends the enclosing bindings until its body ends.
type phpScopeEvent struct {
	at   int
	kind byte // '(' enters, ')' leaves, '>' starts an arrow body, '$' captures, 'g' binds a global
}

type phpResolvedCall struct {
	open int
	name string
}

type phpIndirectScan struct {
	code string
	vars map[string]*phpNameValue
	stmt phpCallWindow
	line phpCallWindow

	targets        []phpNameWrite   // variables the current statement assigns
	carried        indirectFuncKind // names the statement's values spell
	binding        bool             // between a foreach `as` and its closing paren
	foldedTo       int              // end of the last folded expression
	codes          []byte           // current run of comma-separated numbers
	callback       int
	callbackArg    int
	callbackGlobal bool
	parens         []phpCallFrame
	openings       map[int]phpCallWindow
	scopes         []phpFunctionScope
	depth          int
	function       bool
	arrow          bool
	captures       bool
	global         bool
	indirect       bool
	sameLine       bool
	hiddenName     bool
	charCodes      bool
	resolvedHidden bool // the current value itself spells a hidden execution function
	named          []phpResolvedCall
	decoders       map[int]bool // resolved decoder calls, keyed by opening parenthesis
	callbacks      map[int]bool // variables used as callbacks by a known handler
	redirects      *bool
	boundaries     []phpScopeEvent
}

// detectVarFuncDangerousAssignment reports whether content calls a decoder,
// eval or shell function through a value in a way that forms an execution sink.
// Decoder-only callbacks are not enough; direct base64_decode() calls are common
// in legitimate plugins, and indirect callbacks need the same restraint. Names
// that could not be resolved do not count: the answer supports quarantine.
func detectVarFuncDangerousAssignment(content string) bool {
	for _, indicator := range phpIndirectCallIndicators(content) {
		if indicator != indicatorCharacterCode {
			return true
		}
	}
	return false
}

// phpIndirectCallIndicators resolves the function names content calls through
// variables and expressions, including names put together from fragments,
// escapes, chr() or three-digit character codes. The work is linear in the size
// of content, whatever it holds.
func phpIndirectCallIndicators(content string) []string {
	p := scanPHPIndirectCalls(content)

	var indicators []string
	// Sharing a line proves less than sharing a statement: a minified file is
	// one line. It must not turn a hidden name into grounds for quarantine.
	if p.indirect || p.sameLine && !p.hiddenName {
		indicators = append(indicators, indicatorIndirectCall)
	}
	if p.hiddenName {
		indicators = append(indicators, indicatorHiddenName)
	} else if p.charCodes {
		indicators = append(indicators, indicatorCharacterCode)
	}
	return indicators
}

func scanPHPIndirectCalls(content string) *phpIndirectScan {
	p := &phpIndirectScan{
		code:     stripPHPCommentsFromCode(content),
		vars:     map[string]*phpNameValue{},
		callback: -1,
		openings: make(map[int]phpCallWindow),
	}
	for i := 0; i < len(p.code); {
		i = p.step(i)
	}
	p.endStatement()
	p.endLine()
	return p
}

// step consumes the token at i and returns the position after it.
func (p *phpIndirectScan) step(i int) int {
	c := p.code[i]
	if len(p.codes) > 0 && c != ',' && !isPHPDecimalDigit(c) && !isPHPSpace(c) {
		p.endCodes()
	}
	// An arrow body ends at its enclosing delimiter, without braces.
	for len(p.scopes) > 0 && len(p.parens) == 0 {
		scope := &p.scopes[len(p.scopes)-1]
		if !scope.arrow || p.depth != scope.depth {
			break
		}
		if !scope.body && strings.HasPrefix(p.code[i:], "=>") {
			p.endStatement()
			scope.body = true
			p.boundaries = append(p.boundaries, phpScopeEvent{i, '>'})
			return i + 2
		}
		if scope.brackets == 0 && strings.IndexByte(",;)]}", c) >= 0 {
			p.endStatement()
			p.leaveFunction(i)
			continue
		}
		switch c {
		case '[':
			scope.brackets++
		case ']':
			scope.brackets--
		}
		break
	}
	if label, body, ok := phpHeredocOpen(p.code, i); ok {
		p.fold(i)
		end := phpHeredocEnd(p.code, body, label)
		if !strings.Contains(p.code[i:body], "'") {
			p.readInterpolated(p.code[body:end])
		}
		return end
	}
	switch {
	case c == '\n' || c == '\r':
		p.endLine()
	case c == ';' || c == '{' || c == '}':
		p.endStatement()
		if c == '{' {
			p.depth++
		} else if c == '}' && p.depth > 0 {
			p.depth--
		}
		if n := len(p.scopes); n > 0 && p.scopes[n-1].depth > p.depth {
			p.leaveFunction(i)
		}
		p.function, p.arrow = false, false
		p.captures = false
		p.global = false
	case c == '(':
		// Defaults belong to the function. Suspend the enclosing expression
		// so use ($f) sees the value before $f = function ... completes.
		if p.function {
			p.boundaries = append(p.boundaries, phpScopeEvent{i, '('})
			p.endLine()
			depth := p.depth + 1
			if p.arrow {
				depth = p.depth
			}
			p.scopes = append(p.scopes, phpFunctionScope{
				outer: p.vars, depth: depth, arrow: p.arrow, parens: p.parens,
				targets: p.targets, stmt: p.stmt, carried: p.carried,
			})
			p.vars = make(map[string]*phpNameValue)
			p.parens, p.targets = nil, nil
			p.stmt, p.carried = phpCallWindow{}, 0
			p.binding = false
			p.function, p.arrow = false, false
		}
		if !p.opensArguments(i) {
			p.fold(i)
		}
		frame := phpCallFrame{phpCallWindow: p.openings[i], start: skipPHPWhitespace(p.code, i+1)}
		delete(p.openings, i)
		if p.callback == i {
			frame.callback = p.callbackArg
			frame.qualified = p.callbackGlobal
		}
		p.parens = append(p.parens, frame)
	case c == '[' || c == ']' || c == ',':
		if f := p.frame(); f != nil {
			switch {
			case c == '[':
				f.brackets++
			case c == ']':
				f.brackets--
			case f.brackets == 0:
				f.start = skipPHPWhitespace(p.code, i+1)
				if f.callback > 0 {
					f.callback--
				}
			}
		}
	case c == ')':
		p.closeParen(i)
	case c == '`':
		end := skipPHPString(p.code, i)
		p.readInterpolated(p.code[i : end+1])
		return end + 1
	case isPHPQuote(c):
		p.fold(i)
		return p.literal(i)
	case c == '$':
		return p.variable(i)
	case isPHPDecimalDigit(c):
		return p.number(i)
	case isPHPIdentifierStart(c):
		return p.identifier(i)
	}
	return i + 1
}

func (p *phpIndirectScan) leaveFunction(at int) {
	p.boundaries = append(p.boundaries, phpScopeEvent{at, ')'})
	n := len(p.scopes)
	scope := p.scopes[n-1]
	for _, a := range scope.shared {
		a.release()
	}
	p.vars = scope.outer
	p.parens, p.targets = scope.parens, scope.targets
	p.stmt, p.carried = scope.stmt, scope.carried
	p.scopes = p.scopes[:n-1]
	p.function, p.arrow, p.global, p.captures = false, false, false, false
	p.endLine()
}

func (p *phpIndirectScan) endStatement() {
	p.endCodes()
	marks := p.stmt.marks
	if (p.stmt.calls|p.stmt.direct)&indirectDecoder != 0 {
		marks |= markDecoded
	}
	if p.stmt.calls&indirectDecoder != 0 {
		marks |= markIndirectDecoded
	}
	if p.stmt.hidden&indirectDecoder != 0 {
		marks |= markHiddenDecoded
	}
	for _, write := range p.targets {
		v := write.value
		if v.array == nil {
			v.marks |= marks
		} else {
			v.array.any.marks |= marks
		}
		v.digits |= p.carried
		p.storeValue(write.base, write.key, v)
	}
	p.stmt = phpCallWindow{}
	p.targets = p.targets[:0]
	p.carried = 0
	p.binding = false
}

func (p *phpIndirectScan) endLine() {
	sink, _ := p.line.sink()
	p.sameLine = p.sameLine || sink
	p.line = phpCallWindow{}
}

// sink reports whether the calls of one window form an execution sink, and
// whether a hidden name is part of it.
func (w phpCallWindow) sink() (found, hidden bool) {
	var sinks indirectFuncKind
	if w.marks&markRequest != 0 {
		sinks |= w.calls & (indirectShell | indirectEval)
	}
	if w.marks&markDecoded != 0 || (w.calls|w.direct)&indirectDecoder != 0 {
		sinks |= w.calls & indirectEval
	}
	if (w.calls|w.direct)&indirectEval != 0 {
		sinks |= w.calls & indirectDecoder
	}
	decoded := (w.calls|w.direct)&indirectEval != 0 && w.marks&markIndirectDecoded != 0
	return sinks != 0 || decoded, sinks&w.hidden != 0 || decoded && w.marks&markHiddenDecoded != 0
}

// A literal $GLOBALS index aliases the top-level variable in both directions.
func (p *phpIndirectScan) bindings(base, key string) (map[string]*phpNameValue, string, string) {
	if base == "GLOBALS" && len(key) > 2 && key[0] == '[' && isPHPIdentifier(key[1:len(key)-1]) {
		name := key[1 : len(key)-1]
		if len(p.scopes) > 0 {
			return p.scopes[0].outer, name, name
		}
		return p.vars, name, name
	}
	return p.vars, base, key
}

// binding is the shared entry of a variable. A reference made before the
// first assignment sees that assignment too.
func binding(vars map[string]*phpNameValue, name string) *phpNameValue {
	if vars[name] == nil {
		vars[name] = &phpNameValue{}
	}
	return vars[name]
}

func (p *phpIndirectScan) storeValue(base, key string, v phpNameValue) {
	vars, base, key := p.bindings(base, key)
	b := binding(vars, base)
	if key == base {
		v.keep(*b)
		if b.array != nil {
			b.array.replace(v.array)
			v.array = b.array
		}
		*b = v
		return
	}
	if b.array == nil {
		b.array = new(phpNameArray)
	}
	b.array.put(key, v)
}

func (p *phpIndirectScan) frame() *phpCallFrame {
	if len(p.parens) == 0 {
		return nil
	}
	return &p.parens[len(p.parens)-1]
}

func (p *phpIndirectScan) mark(marks phpValueMark) {
	p.stmt.marks |= marks
	p.line.marks |= marks
	if f := p.frame(); f != nil {
		f.marks |= marks
	}
}

// Bind evidence to the argument list of the actual call. Other arguments
// of an enclosing expression must not turn a finding into a quarantine.
func (p *phpIndirectScan) call(open int, kind, hidden indirectFuncKind, coded bool) {
	if open >= 0 && phpCallableReferenceEnd(p.code, open) >= 0 {
		return
	}
	w := phpCallWindow{calls: kind | hidden, hidden: hidden, codedCall: coded}
	if open < 0 {
		f := p.frame()
		f.calls |= w.calls
		f.hidden |= hidden
		f.codedCall = f.codedCall || coded
	} else {
		p.openings[open] = w
	}
	p.line.calls |= w.calls
	p.stmt.calls |= w.calls
	p.stmt.hidden |= hidden
	if hidden&(indirectEval|indirectShell) != 0 {
		p.hiddenName = true
	}
}

func (p *phpIndirectScan) inCallback(i int) bool {
	f := p.frame()
	return f != nil && f.callback == 1 && f.start == i
}

func (p *phpIndirectScan) nextIs(pos int, c byte) bool {
	pos = skipPHPWhitespace(p.code, pos)
	return pos < len(p.code) && p.code[pos] == c
}

func (p *phpIndirectScan) closeParen(i int) {
	p.binding = false
	f := p.frame()
	if f == nil {
		return
	}
	p.parens = p.parens[:len(p.parens)-1]
	sink, hidden := f.sink()
	p.indirect = p.indirect || sink
	p.hiddenName = p.hiddenName || hidden
	p.charCodes = p.charCodes || f.codedCall && f.marks&markRequest != 0
	marks := f.marks
	if (f.calls|f.direct)&indirectDecoder != 0 {
		marks |= markDecoded
	}
	if f.calls&indirectDecoder != 0 {
		marks |= markIndirectDecoded
	}
	if f.hidden&indirectDecoder != 0 {
		marks |= markHiddenDecoded
	}
	p.mark(marks)
	if open := skipPHPWhitespace(p.code, i+1); open < len(p.code) && p.code[open] == '(' {
		if _, known := p.openings[open]; !known && (p.carried != 0 || f.marks&markCharCodes != 0) {
			p.call(open, 0, p.carried, p.carried == 0)
		}
	}
}

// fold resolves a constant expression used in place, such as
// ('ass'.'ert')($x) or call_user_func('ass'.'ert', $x). Each byte is folded
// once: tokens inside an expression already folded are skipped.
func (p *phpIndirectScan) fold(i int) {
	if i < p.foldedTo {
		return
	}
	v, end, ok := p.constant(i, 0)
	p.foldedTo = end
	if !ok && p.inCallback(i) && phpBuiltinOpen(p.code, i, "chr") >= 0 {
		p.call(-1, 0, 0, true)
	}
	kind := v.hidden | v.digits
	if v.assembled {
		kind |= indirectNameKind(v.text)
	}
	if !v.assembled && kind == 0 {
		return
	}
	switch {
	case end < len(p.code) && p.code[end] == '(':
		p.call(end, 0, kind, false)
		p.resolvedCall(end, v)
	case p.inCallback(i) && (p.nextIs(end, ',') || p.nextIs(end, ')')):
		p.call(-1, 0, kind, false)
		p.resolvedCall(-1, v)
	case kind != 0 && len(p.targets) > 0 && !p.follows(i, ".") && (p.follows(i, "?:") || end < len(p.code) && p.code[end] == '?'):
		// A dynamic alternative does not invalidate a complete constant arm.
		p.targets[len(p.targets)-1].value.hidden |= kind
	}
}

// follows reports whether the last byte of code before i is one of chars.
func (p *phpIndirectScan) follows(i int, chars string) bool {
	prev := skipPHPWhitespaceBack(p.code, 0, i)
	return prev > 0 && strings.IndexByte(chars, p.code[prev-1]) >= 0
}

// opensArguments reports whether the paren at i belongs to a call rather than
// grouping an expression.
func (p *phpIndirectScan) opensArguments(i int) bool {
	prev := skipPHPWhitespaceBack(p.code, 0, i)
	start := prev
	for start > 0 && isPHPIdentifierPart(p.code[start-1]) {
		start--
	}
	switch strings.ToLower(p.code[start:prev]) {
	case "return", "echo", "print", "yield", "throw", "php":
		return false
	}
	return start < prev || p.follows(i, ")]}")
}

// literal reads the quoted string at i for the values it carries.
func (p *phpIndirectScan) literal(i int) int {
	end := skipPHPString(p.code, i)
	if body := p.code[i+1 : max(end, i+1)]; p.code[i] == '"' {
		p.readInterpolated(body)
	}
	if end-i <= maxPHPNameLiteral {
		text := strings.ToLower(p.code[i+1 : max(end, i+1)])
		p.carried |= phpDigitNameKind(text)
		switch text {
		case "chr":
			p.mark(markCharCodes)
		case "php://input":
			p.mark(markRequest)
		}
	}
	return end + 1
}

func (p *phpIndirectScan) readInterpolated(body string) {
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' {
			i++
			continue
		}
		if body[i] != '$' {
			continue
		}
		start := i
		if i+1 < len(body) && body[i+1] == '{' {
			start = i + 1 // "${name}" reads $name
		}
		if name, next, ok := readPHPVariableName(body, start); ok {
			p.read(name)
			i = next - 1
		}
	}
}

func (p *phpIndirectScan) read(name string) {
	p.readValue(name, name)
}

// An arrow implicitly captures names read by a nested closure as well.
func (p *phpIndirectScan) inherited(base string, n int) *phpNameValue {
	for depth := 0; n > 0 && depth < maxPHPNameParens; n, depth = n-1, depth+1 {
		scope := &p.scopes[n-1]
		if !scope.arrow || !scope.body {
			break
		}
		if v := scope.outer[base]; v != nil {
			return v
		}
	}
	return nil
}

func (p *phpIndirectScan) lookup(base, key string) phpNameValue {
	global := base == "GLOBALS"
	vars, base, key := p.bindings(base, key)
	b := vars[base]
	if global && b == nil {
		return phpNameValue{}
	}
	// Arrow functions capture on read. Writes always use the local map.
	if b == nil {
		b = p.inherited(base, len(p.scopes))
	}
	if b == nil {
		return phpNameValue{}
	}
	if key == base {
		v := *b
		if b.array != nil {
			v.marks |= b.array.any.marks
		}
		return v
	}
	var v phpNameValue
	if b.array != nil {
		v = b.array.lookup(key)
	}
	v.marks |= b.marks
	return v
}

func (p *phpIndirectScan) readValue(base, key string) {
	if isRequestSuperglobalVariable(base) {
		p.mark(markRequest)
		return
	}
	v := p.lookup(base, key)
	p.mark(v.marks)
	p.carried |= v.digits
}

func (p *phpIndirectScan) member(i int) bool {
	end := skipPHPWhitespaceBack(p.code, 0, i)
	return strings.HasSuffix(p.code[:end], "->") || strings.HasSuffix(p.code[:end], "::")
}

func (p *phpIndirectScan) variable(i int) int {
	base, key, next, ok := p.phpVariableAt(p.code, i)
	if !ok {
		return i + 1
	}
	if n := len(p.scopes); n > 0 && p.scopes[n-1].arrow && !p.scopes[n-1].body {
		binding(p.vars, base)
	}
	if p.captures {
		p.boundaries = append(p.boundaries, phpScopeEvent{i, '$'})
		n := len(p.scopes) - 1
		scope := &p.scopes[n]
		if scope.outer[base] == nil {
			if outer := p.inherited(base, n); outer != nil {
				// Even a by-reference capture shares only the arrow's copy.
				local := *outer
				local.array = outer.array.clone(&p.scopes[n-1])
				scope.outer[base] = &local
			}
		}
		v := binding(scope.outer, base)
		if !p.follows(i, "&") {
			captured := *v
			captured.array = v.array.clone(scope)
			v = &captured
		}
		p.vars[base] = v
		return next
	}
	if p.global {
		p.boundaries = append(p.boundaries, phpScopeEvent{i, 'g'})
		p.vars[base] = binding(p.scopes[0].outer, base)
	}
	if p.member(i) {
		return i + 1 + len(base)
	}
	at := skipPHPWhitespace(p.code, next)
	if end := phpCallableReferenceEnd(p.code, at); end >= 0 {
		at = skipPHPWhitespace(p.code, end)
		switch {
		case at < len(p.code) && p.code[at] == '(' && StartsPHPFunctionCall(p.code, i):
			p.callVariable(base, key, at)
		case p.inCallback(i) && (p.nextIs(at, ',') || p.nextIs(at, ')')):
			p.callVariable(base, key, -1)
		}
		return end
	}
	if at < len(p.code) && p.code[at] == '(' {
		if StartsPHPFunctionCall(p.code, i) {
			p.callVariable(base, key, at)
		}
		return next
	}
	if op, direct, appended, assigns := phpAssignmentOperator(p.code, at); assigns {
		write := phpNameWrite{base: base, key: key}
		if direct || appended {
			write.value = p.assign(base, key, at+op, appended)
		}
		p.targets = append(p.targets, write)
		return at + op
	}

	p.fold(i)
	p.readValue(base, key)
	if p.binding {
		p.targets = append(p.targets, phpNameWrite{base: base, key: key})
	}
	if p.inCallback(i) && (p.nextIs(next, ',') || p.nextIs(next, ')')) {
		p.callVariable(base, key, -1)
	}
	return i + 1 + len(base)
}

func (p *phpIndirectScan) callVariable(base, key string, open int) {
	v := p.lookup(base, key)
	hidden := v.hidden | v.digits
	coded := v.kind|hidden == 0 && !v.known && v.marks&markCharCodes != 0
	p.call(open, v.kind, hidden, coded)
	if open < 0 && p.builtinHandler() {
		if p.callbacks == nil {
			p.callbacks = make(map[int]bool)
		}
		p.callbacks[p.frame().start] = true
	}
	if v.known {
		p.resolvedCall(open, v)
	}
}

func (p *phpIndirectScan) mayRedirect() bool {
	if p.redirects == nil {
		redirects := phpMayRedirectUnqualifiedBuiltin(p.code)
		p.redirects = &redirects
	}
	return *p.redirects
}

func (p *phpIndirectScan) builtinHandler() bool {
	return p.frame().qualified || !p.mayRedirect()
}

// Heuristic marks survive a reassignment and can describe any array element.
// Only the name actually resolved at the call is independent evidence.
func (p *phpIndirectScan) resolvedCall(open int, v phpNameValue) {
	if open >= 0 && phpCallableReferenceEnd(p.code, open) >= 0 {
		return
	}
	name := strings.ToLower(strings.TrimLeft(v.text, `\`))
	switch indirectFuncKinds[name] {
	case indirectDecoder:
		if open >= 0 {
			if p.decoders == nil {
				p.decoders = make(map[int]bool)
			}
			p.decoders[open] = true
		}
		return
	case indirectEval, indirectShell:
		if v.assembled && name != "assert" && name != "create_function" && (open >= 0 || p.builtinHandler()) {
			p.resolvedHidden = true
		}
	default:
		return
	}
	if open >= 0 {
		p.named = append(p.named, phpResolvedCall{open, name})
	}
}

// PHP 8.1's f(...) makes a callable without invoking it. An unpacked
// argument, f(...$args), still invokes it.
func phpCallableReferenceEnd(code string, open int) int {
	if open >= len(code) || code[open] != '(' {
		return -1
	}
	i := skipPHPWhitespace(code, open+1)
	if strings.HasPrefix(code[i:], "...") {
		i = skipPHPWhitespace(code, i+3)
		if i < len(code) && code[i] == ')' {
			return i + 1
		}
	}
	return -1
}

// Apply writes at the end of the statement so a read on the right hand
// side, including a call through the old binding, sees the previous value.
func (p *phpIndirectScan) assign(base, key string, pos int, appended bool) phpNameValue {
	pos = skipPHPWhitespace(p.code, pos)
	if pos < len(p.code) && p.code[pos] == '&' {
		pos = skipPHPWhitespace(p.code, pos+1)
	}
	prev := p.lookup(base, key)
	set, end, ok := p.constant(pos, 0)
	if ok {
		p.foldedTo = max(p.foldedTo, end)
	}
	if appended {
		if !ok || !prev.known || len(prev.text)+len(set.text) > maxPHPNameText {
			return phpNameValue{marks: prev.marks}
		}
		set = phpNameValue{text: prev.text + set.text, assembled: true, marks: prev.marks}
	}
	if ok {
		set.classify()
		if end < len(p.code) && p.code[end] == ')' && p.nextIs(end+1, '(') {
			open := skipPHPWhitespace(p.code, end+1)
			p.call(open, set.kind, set.hidden, false)
			p.resolvedCall(open, set)
		}
	} else {
		if end < len(p.code) && p.code[end] == '?' {
			set.classify()
			set.known = false
		} else if set.hidden|set.digits == 0 || p.nextIs(end, '(') {
			set = phpNameValue{}
			if !appended {
				set.array, _ = p.arrayText(pos, 0)
			}
		}
	}
	return set
}

func (p *phpIndirectScan) identifier(i int) int {
	end := i + 1
	for end < len(p.code) && isPHPIdentifierPart(p.code[end]) {
		end++
	}
	name := strings.ToLower(p.code[i:end])
	if (name == "function" || name == "fn") && !p.member(i) {
		p.function = true
		p.arrow = name == "fn"
	}
	if name == "use" && len(p.scopes) > 0 && p.scopes[len(p.scopes)-1].depth > p.depth && p.nextIs(end, '(') {
		p.captures = true
	}
	if name == "global" && len(p.scopes) > 0 && !p.member(i) {
		p.global = true
	}
	if name == "as" {
		p.binding = true
		return end
	}
	kind := indirectFuncKinds[name]
	_, first := callbackFirstArgFuncs[name]
	_, later := callbackLaterArgFuncs[name]
	if name != "join" && name != "implode" && name != "chr" && kind == 0 && !first && !later {
		return end
	}
	open := skipPHPWhitespace(p.code, end)
	start := i
	if start > 0 && p.code[start-1] == '\\' {
		start--
	}
	canStart := canStartPHPFunctionName(p.code, start) || strings.HasSuffix(p.code[:start], "=>")
	if open >= len(p.code) || p.code[open] != '(' || !canStart ||
		p.member(start) || precededByFunctionKeyword(p.code, i) {
		return end
	}
	switch {
	case name == "chr" || name == "implode" || name == "join":
		p.fold(start)
		if name == "chr" {
			p.mark(markCharCodes)
		}
	case kind != 0:
		p.openings[open] = phpCallWindow{direct: kind}
		p.stmt.direct |= kind
		p.line.direct |= kind
	default:
		p.callback = open
		p.callbackArg = 1
		p.callbackGlobal = start < i
		if later {
			p.callbackArg = 2
		}
	}
	return end
}

// number adds a character code to the current run, or reads a long number as a
// name written with three digits per character.
func (p *phpIndirectScan) number(i int) int {
	end := i
	for end < len(p.code) && isPHPIdentifierPart(p.code[end]) {
		end++
	}
	token := p.code[i:end]
	if len(token) > 3 {
		p.endCodes()
		if len(token) <= maxPHPNameText {
			p.carried |= phpDigitNameKind(token)
		}
		return end
	}
	code, err := strconv.ParseUint(token, 10, 8)
	if err != nil {
		p.endCodes()
		return end
	}
	// One past the limit is kept so a longer run cannot match by its prefix.
	if len(p.codes) <= maxPHPNameCodes {
		p.codes = append(p.codes, byte(code))
	}
	return end
}

func (p *phpIndirectScan) endCodes() {
	if len(p.codes) > 0 {
		p.carried |= indirectNameKind(string(p.codes))
		p.codes = p.codes[:0]
	}
}

// constant folds the expression at pos: literals, chr(), known variables and
// parentheses joined by dots. It returns the position it read up to, and false
// when the expression goes on with something that is not constant.
func (p *phpIndirectScan) constant(pos, depth int) (phpNameValue, int, bool) {
	var out phpNameValue
	for terms := 0; ; terms++ {
		pos = skipPHPWhitespace(p.code, pos)
		term, next, ok := p.operand(pos, depth)
		// A call binds more tightly than concatenation. The final
		// operand is the callee even after unrelated literal output.
		pos = skipPHPWhitespace(p.code, next)
		if (ok || term.hidden|term.digits != 0) && pos < len(p.code) && p.code[pos] == '(' {
			if end := phpCallableReferenceEnd(p.code, pos); end >= 0 && terms == 0 && ok {
				pos = skipPHPWhitespace(p.code, end)
				return term, pos, pos == len(p.code) || strings.IndexByte(";,)]}:", p.code[pos]) >= 0
			}
			return term, pos, false
		}
		// A copy keeps earlier names even when the latest text is unknown.
		// Concatenation makes a different name.
		if !ok && terms == 0 && (pos == len(p.code) || strings.IndexByte(";,)]}:", p.code[pos]) >= 0) {
			return term, pos, false
		}
		if !ok || len(out.text)+len(term.text) > maxPHPNameText {
			return phpNameValue{}, next, false
		}
		if terms == 0 {
			out = term
		} else {
			out = phpNameValue{text: out.text + term.text, assembled: true, marks: out.marks | term.marks}
		}
		if pos >= len(p.code) {
			return out, pos, true
		}
		if p.code[pos] != '.' {
			complete := strings.IndexByte(";,)]}:", p.code[pos]) >= 0
			if !complete && p.code[pos] != '?' {
				return phpNameValue{}, pos, false
			}
			return out, pos, complete
		}
		pos++
	}
}

func (p *phpIndirectScan) operand(pos, depth int) (phpNameValue, int, bool) {
	if pos >= len(p.code) {
		return phpNameValue{}, pos, false
	}
	switch c := p.code[pos]; {
	case c == '<':
		return p.heredocText(pos)
	case isPHPDecimalDigit(c):
		end := pos + 1
		for end < len(p.code) && isPHPIdentifierPart(p.code[end]) {
			end++
		}
		if end-pos > maxPHPNameText {
			return phpNameValue{}, end, false
		}
		n, err := strconv.ParseInt(p.code[pos:end], 0, 64)
		return phpNameValue{text: strconv.FormatInt(n, 10)}, end, err == nil
	case isPHPQuote(c):
		text, assembled, end, ok := p.literalText(pos)
		return phpNameValue{text: text, assembled: assembled}, end, ok
	case c == '(' && depth < maxPHPNameParens:
		v, end, ok := p.constant(pos+1, depth+1)
		if end >= len(p.code) || p.code[end] != ')' {
			return phpNameValue{}, end, false
		}
		return v, end + 1, ok
	case c == '$':
		return p.variableText(pos)
	case c == '\\' || c == 'c' || c == 'C':
		if phpBuiltinOpen(p.code, pos, "chr") >= 0 {
			return p.chrText(pos)
		}
		return p.joinText(pos, depth)
	case c == 'i' || c == 'I' || c == 'j' || c == 'J':
		return p.joinText(pos, depth)
	}
	return phpNameValue{}, pos, false
}

// variableText is the constant held by the variable at pos, or by one
// character of it: $alphabet[4].
func (p *phpIndirectScan) variableText(pos int) (phpNameValue, int, bool) {
	base, key, next, ok := p.phpVariableAt(p.code, pos)
	if !ok {
		return phpNameValue{}, pos + 1, false
	}
	value := p.lookup(base, key)
	value.array = nil
	if value.known {
		return value, next, true
	}
	if len(key) > 2 && key != base {
		v := p.lookup(base, base)
		if at, err := strconv.Atoi(key[1 : len(key)-1]); err == nil && v.known && at >= 0 && at < len(v.text) {
			value.text, value.assembled, value.known = v.text[at:at+1], true, true
			return value, next, true
		}
	}
	return value, next, false
}

func (p *phpIndirectScan) chrText(pos int) (phpNameValue, int, bool) {
	at := phpBuiltinOpen(p.code, pos, "chr") + 1
	bounded := *p
	bounded.code = p.code[:min(len(p.code), at+maxPHPNameText)]
	code, at, ok := bounded.codeInteger(at, 0, 0)
	if !ok || at >= len(bounded.code) || p.code[at] != ')' {
		return phpNameValue{}, pos, false
	}
	// PHP takes the code modulo 256.
	return phpNameValue{text: string([]byte{byte(code & 0xff)}), assembled: true}, at + 1, true
}

func (p *phpIndirectScan) heredocText(pos int) (phpNameValue, int, bool) {
	label, body, ok := phpHeredocOpen(p.code, pos)
	if !ok {
		return phpNameValue{}, pos, false
	}
	end := phpHeredocEnd(p.code, body, label)
	if end-body > maxPHPNameLiteral || end-body < len(label) || !strings.HasSuffix(p.code[body:end], label) {
		return phpNameValue{}, end, false
	}
	line := strings.LastIndexAny(p.code[body:end-len(label)], "\r\n") + 1
	indent := p.code[body+line : end-len(label)]
	if strings.Trim(indent, " \t") != "" {
		return phpNameValue{}, end, false
	}
	raw := p.code[body : body+line]
	raw = strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
	if !strings.HasPrefix(raw, indent) {
		return phpNameValue{}, end, false
	}
	raw = raw[len(indent):]
	if strings.Contains(p.code[pos:body], "'") {
		return phpNameValue{text: raw}, end, len(raw) <= maxPHPNameText
	}
	text, assembled, _, ok := p.doubleQuotedText(raw, end)
	return phpNameValue{text: text, assembled: assembled}, end, ok
}

// literalText is the runtime text of the quoted string at pos. assembled
// reports that escapes or interpolation spell it differently from the source.
func (p *phpIndirectScan) literalText(pos int) (text string, assembled bool, next int, ok bool) {
	end := skipPHPString(p.code, pos)
	if end <= pos || p.code[end] != p.code[pos] || end-pos > maxPHPNameLiteral {
		return "", false, end + 1, false
	}
	raw := p.code[pos+1 : end]
	if p.code[pos] == '\'' {
		text = phpStringLiteralValue(p.code, pos, end)
		return text, false, end + 1, len(text) <= maxPHPNameText
	}
	return p.doubleQuotedText(raw, end+1)
}

func (p *phpIndirectScan) doubleQuotedText(raw string, next int) (text string, assembled bool, _ int, ok bool) {
	if !strings.Contains(raw, "$") {
		text = phpStringLiteralValue(`"`+raw, 0, len(raw)+1)
		return text, text != strings.ReplaceAll(raw, `\\`, `\`), next, len(text) <= maxPHPNameText
	}
	from := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' {
			i++
			continue
		}
		if raw[i] != '$' || i+1 >= len(raw) || (raw[i+1] != '{' && !isPHPIdentifierStart(raw[i+1])) {
			continue
		}
		start, name, braced := i, i, raw[i+1] == '{'
		if braced {
			name++ // "${name}"
		} else if i > from && raw[i-1] == '{' {
			start, braced = i-1, true // "{$name}"
		}
		inner := *p
		inner.code = raw
		v, after, found := inner.variableText(name)
		if !found || (braced && (after >= len(raw) || raw[after] != '}')) {
			return "", false, next, false
		}
		text += phpStringLiteralValue(`"`+raw[from:start], 0, start-from+1) + v.text
		if len(text) > maxPHPNameText {
			return "", false, next, false
		}
		if braced {
			after++
		}
		from, i = after, after-1
	}
	text += phpStringLiteralValue(`"`+raw[from:], 0, len(raw)-from+1)
	return text, true, next, len(text) <= maxPHPNameText
}

// phpVariableAt reads the variable at dollar with its constant indexes. key
// names the element, or is empty when an index is only known at runtime. next
// is the position after the indexes that could be read.
func (p *phpIndirectScan) phpVariableAt(code string, dollar int) (base, key string, next int, ok bool) {
	base, next, ok = readPHPVariableName(code, dollar)
	if !ok {
		return "", "", next, false
	}
	key = ""
	indexed := false
	for {
		index, end, constant := p.phpIndexAt(code, next)
		if end == 0 {
			if !indexed {
				key = base
			}
			return base, key, next, true
		}
		// Keep a single unresolved variable index distinct from literal keys
		// so a later write through the same expression replaces the old value.
		switch {
		case !indexed && !constant && strings.HasPrefix(index, "$") && isPHPIdentifier(index[1:]):
			key = index
		case !constant || indexed && (key == "" || key[0] == '$') || len(key) > maxPHPNameText:
			key = ""
		default:
			key += "[" + index + "]"
		}
		indexed = true
		next = end
	}
}

// phpIndexAt reads [index] or the older {index} at open. end is 0 when there
// is no index there, or one too long or nested to be worth following.
func (p *phpIndirectScan) phpIndexAt(code string, open int) (index string, end int, constant bool) {
	open = skipPHPWhitespace(code, open)
	if open >= len(code) || (code[open] != '[' && code[open] != '{') {
		return "", 0, false
	}
	closing := byte(']')
	if code[open] == '{' {
		closing = '}'
	}
	for i := open + 1; i < len(code) && i <= open+maxPHPIndexText; i++ {
		switch code[i] {
		case closing:
			index = strings.TrimSpace(code[open+1 : i])
			if index == "" && closing == ']' {
				return "", i + 1, true
			}
			if closing == ']' && strings.HasPrefix(index, "$") {
				if v := p.lookup(index[1:], index[1:]); v.known {
					return v.text, i + 1, true
				}
			}
			_, err := strconv.ParseUint(index, 10, 32)
			if closing == '}' && err != nil {
				return "", 0, false
			}
			if len(index) >= 2 && isPHPQuote(index[0]) && index[len(index)-1] == index[0] {
				return phpStringLiteralValue(index, 0, len(index)-1), i + 1, true
			}
			return index, i + 1, err == nil
		case '[', '(', '{', ';':
			return "", 0, false
		}
	}
	return "", 0, false
}

func indirectNameKind(text string) indirectFuncKind {
	return indirectFuncKinds[strings.ToLower(strings.TrimLeft(text, `\`))]
}

// phpDigitNameKind decodes text as decimal character codes, three digits each
// or separated by one other character, and classifies the name they spell.
func phpDigitNameKind(text string) indirectFuncKind {
	if len(text) < 3 || len(text) > maxPHPNameText || !isPHPDecimalDigit(text[0]) {
		return 0
	}
	var name []byte
	for len(text) > 0 && len(name) <= maxPHPNameCodes {
		width := 0
		for width < len(text) && width < 3 && isPHPDecimalDigit(text[width]) {
			width++
		}
		code, err := strconv.ParseUint(text[:width], 10, 8)
		if err != nil {
			return 0
		}
		name = append(name, byte(code))
		text = text[width:]
		if text != "" && !isPHPDecimalDigit(text[0]) {
			text = text[1:]
		} else if width < 3 && text != "" {
			return 0
		}
	}
	return indirectNameKind(string(name))
}

func lineContainsRequestVar(line string) bool {
	return containsRequestSuperglobal(stripPHPStringsFromCode(line))
}

func stripPHPCommentsFromCode(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for i := 0; i < len(code); i++ {
		// Heredoc/nowdoc bodies are string literals, not code. Copy them
		// verbatim so a '#', '//', or '/*' inside the body is not mistaken
		// for a comment (which would corrupt the surrounding code).
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			end := phpHeredocEnd(code, bodyStart, label)
			b.WriteString(code[i:end])
			i = end - 1
			continue
		}
		if isPHPQuote(code[i]) || code[i] == '`' {
			i = copyPHPString(&b, code, i)
			continue
		}
		if code[i] == '/' && i+1 < len(code) && code[i+1] == '*' {
			b.WriteString("  ")
			i += 2
			for i < len(code) {
				if code[i] == '*' && i+1 < len(code) && code[i+1] == '/' {
					b.WriteString("  ")
					i++
					break
				}
				writeCommentReplacementByte(&b, code[i])
				i++
			}
			continue
		}
		// "#[" opens a PHP 8 attribute, which can precede a statement on the
		// same line; only other "#" forms are comments. A line comment also
		// ends at "?>", and the code after that tag runs.
		if isPHPLineCommentStart(code, i) {
			end := skipPHPLineComment(code, i)
			for ; i < end; i++ {
				b.WriteByte(' ')
			}
			i--
			continue
		}
		b.WriteByte(code[i])
	}
	return b.String()
}

func stripPHPStringsFromCode(code string) string {
	return stripPHPStringsKeeping(code, nil)
}

// stripPHPStringsKeeping blanks string literals like stripPHPStringsFromCode,
// except quoted literals for which keep reports true.
func stripPHPStringsKeeping(code string, keep func(token string) bool) string {
	var b strings.Builder
	b.Grow(len(code))
	for i := 0; i < len(code); i++ {
		// Blank heredoc/nowdoc bodies (and their opener/closing label) the same
		// way single/double-quoted strings are blanked, so their contents are
		// not analysed as code and a quote inside the body cannot desync the
		// scanner and swallow real code that follows the heredoc.
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			end := phpHeredocEnd(code, bodyStart, label)
			for k := i; k < end; k++ {
				if code[k] == '\n' || code[k] == '\r' {
					b.WriteByte(code[k])
				} else {
					b.WriteByte(' ')
				}
			}
			i = end - 1
			continue
		}
		// Backtick bodies use shell syntax. Their quotes must not expose
		// literals to keep or consume the PHP code after the closing backtick.
		if isPHPQuote(code[i]) || code[i] == '`' {
			if end := skipPHPString(code, i); keep != nil && end < len(code) && keep(code[i:end+1]) {
				b.WriteString(code[i : end+1])
				i = end
				continue
			}
			i = replacePHPString(&b, code, i)
			continue
		}
		b.WriteByte(code[i])
	}
	return b.String()
}

// phpHeredocOpen reports whether code[i:] opens a heredoc or nowdoc. On success
// it returns the label and the byte index where the body begins (just past the
// opening line's newline). It recognises `<<<LABEL`, `<<<"LABEL"` (heredoc) and
// `<<<'LABEL'` (nowdoc), with optional spaces/tabs after `<<<`.
func phpHeredocOpen(code string, i int) (label string, bodyStart int, ok bool) {
	if i+3 > len(code) || code[i] != '<' || code[i+1] != '<' || code[i+2] != '<' {
		return "", 0, false
	}
	// PHP reads a longer run of "<" as shifts first: only "<<" can stand before.
	if i > 0 && code[i-1] == '<' && (i == 1 || code[i-2] != '<' || i > 2 && code[i-3] == '<') {
		return "", 0, false
	}
	j := i + 3
	for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
		j++
	}
	var quote byte
	if j < len(code) && (code[j] == '\'' || code[j] == '"') {
		quote = code[j]
		j++
	}
	start := j
	for j < len(code) && isPHPNameByte(code[j]) {
		j++
	}
	if j == start || isPHPDecimalDigit(code[start]) {
		return "", 0, false
	}
	label = code[start:j]
	if quote != 0 {
		if j >= len(code) || code[j] != quote {
			return "", 0, false
		}
		j++
	}
	for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
		j++
	}
	if j >= len(code) || (code[j] != '\n' && code[j] != '\r') {
		return "", 0, false
	}
	if code[j] == '\r' && j+1 < len(code) && code[j+1] == '\n' {
		j++
	}
	return label, j + 1, true
}

// phpHeredocEnd returns the byte index just past the closing label of a heredoc
// whose body begins at bodyStart. An unterminated heredoc consumes the rest of
// the input.
func phpHeredocEnd(code string, bodyStart int, label string) int {
	if !strings.HasSuffix(strings.TrimRight(code[:bodyStart], " \t\r\n"), "'") {
		return skipPHPNested(code, phpModeHeredoc, phpOpenHeredoc{label, bodyStart}, nil) + 1
	}
	for i := bodyStart; i < len(code); i++ {
		if end := phpHeredocClose(code, i, label); end >= 0 {
			return end
		}
		for i < len(code) && code[i] != '\n' && code[i] != '\r' {
			i++
		}
	}
	return len(code)
}

// phpHeredocClose returns the byte index just past the closing label on the
// line that starts at i, or -1. PHP 7.3+ permits the label to be indented; a
// byte that cannot continue it must follow.
func phpHeredocClose(code string, i int, label string) int {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t') {
		i++
	}
	end := i + len(label)
	if !strings.HasPrefix(code[i:], label) || end < len(code) && isPHPNameByte(code[end]) {
		return -1
	}
	return end
}

func copyPHPString(b *strings.Builder, code string, start int) int {
	end := skipPHPString(code, start)
	b.WriteString(code[start : end+1])
	return end
}

func replacePHPString(b *strings.Builder, code string, start int) int {
	end := skipPHPString(code, start)
	for i := start; i <= end; i++ {
		writeCommentReplacementByte(b, code[i])
	}
	return end
}

func writeCommentReplacementByte(b *strings.Builder, c byte) {
	if c == '\n' || c == '\r' {
		b.WriteByte(c)
		return
	}
	b.WriteByte(' ')
}

func readPHPVariableName(code string, dollar int) (string, int, bool) {
	if dollar+1 >= len(code) || !isPHPIdentifierStart(code[dollar+1]) {
		return "", dollar + 1, false
	}
	i := dollar + 2
	for i < len(code) && isPHPIdentifierPart(code[i]) {
		i++
	}
	return code[dollar+1 : i], i, true
}

func readPHPFunctionString(code string, start int) (string, bool) {
	quote := code[start]
	var b strings.Builder
	for i := start + 1; i < len(code); i++ {
		if code[i] == '\\' && i+1 < len(code) {
			if code[i+1] == quote || code[i+1] == '\\' {
				i++
				b.WriteByte(code[i])
				continue
			}
			b.WriteByte(code[i])
			continue
		}
		if code[i] == quote {
			return normalizeIndirectFunctionName(b.String())
		}
		b.WriteByte(code[i])
	}
	return "", false
}

func normalizeIndirectFunctionName(value string) (string, bool) {
	value = strings.TrimLeft(value, "\\")
	if !isPHPIdentifier(value) {
		return "", false
	}
	return strings.ToLower(value), true
}

func skipPHPString(code string, start int) int {
	return skipPHPNested(code, code[start], phpOpenHeredoc{body: start + 1}, nil)
}

type phpOpenHeredoc struct {
	label string
	body  int
}

// skipPHPNested returns the offset of the byte that closes first, whose text
// begins at open.body, or the last offset. It adds the end of each heredoc it
// reads to ends, by the start of its body.
func skipPHPNested(code string, first byte, open phpOpenHeredoc, ends map[int]int) int {
	// Complex interpolation enters PHP mode, where array keys and nested
	// expressions can use the enclosing quote or heredoc label. Track those
	// modes iteratively so they cannot end the outer text or exhaust the stack.
	modes := []byte{first}
	var heredocs []phpOpenHeredoc
	if first == phpModeHeredoc {
		heredocs = append(heredocs, open)
	}
	lineStart := true
	for i := open.body; i < len(code); i++ {
		mode := modes[len(modes)-1]
		if mode != phpModeBrace && mode != phpModeCode {
			end := -1
			switch {
			case mode != phpModeHeredoc:
				if code[i] == mode {
					end = i + 1
				}
			case lineStart:
				last := heredocs[len(heredocs)-1]
				if end = phpHeredocClose(code, i, last.label); end >= 0 {
					heredocs = heredocs[:len(heredocs)-1]
					if ends != nil {
						ends[last.body] = end
					}
				}
			}
			lineStart = false
			if end >= 0 {
				i = end - 1
				modes = modes[:len(modes)-1]
				if len(modes) == 0 {
					return i
				}
				continue
			}
			if mode == phpModeHeredoc && (code[i] == '\n' || code[i] == '\r') {
				lineStart = true
				continue
			}
			if code[i] == '\\' {
				// A line break behind a backslash still starts a heredoc line.
				if i+1 < len(code) && (mode != phpModeHeredoc || code[i+1] != '\n' && code[i+1] != '\r') {
					i++
				}
				continue
			}
			if mode != '\'' && i+1 < len(code) {
				if code[i] == '{' && code[i+1] == '$' {
					modes = append(modes, phpModeBrace)
				} else if code[i] == '$' && code[i+1] == '{' {
					modes = append(modes, phpModeBrace)
					i++
				}
			}
			continue
		}
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			if strings.Contains(code[i:bodyStart], "'") {
				end := phpHeredocEnd(code, bodyStart, label)
				if ends != nil {
					ends[bodyStart] = end
				}
				i = end - 1
				continue
			}
			modes = append(modes, phpModeHeredoc)
			heredocs = append(heredocs, phpOpenHeredoc{label, bodyStart})
			lineStart = true
			i = bodyStart - 1
			continue
		}
		if isPHPLineCommentStart(code, i) {
			i = skipPHPLineComment(code, i) - 1
			continue
		}
		if code[i] == '/' && i+1 < len(code) && code[i+1] == '*' {
			end := strings.Index(code[i+2:], "*/")
			if end < 0 {
				return len(code) - 1
			}
			i += end + 3
			continue
		}
		switch code[i] {
		case '\'', '"', '`', '{':
			modes = append(modes, code[i])
		case '}':
			if mode == phpModeBrace {
				modes = modes[:len(modes)-1]
			}
		}
	}
	return len(code) - 1
}

func skipPHPWhitespace(code string, start int) int {
	for start < len(code) {
		switch code[start] {
		case ' ', '\t', '\n', '\r', '\f', '\v':
			start++
		default:
			return start
		}
	}
	return start
}

func isPHPQuote(c byte) bool {
	return c == '\'' || c == '"'
}

func isPHPIdentifier(value string) bool {
	if value == "" || !isPHPIdentifierStart(value[0]) {
		return false
	}
	for i := 1; i < len(value); i++ {
		if !isPHPIdentifierPart(value[i]) {
			return false
		}
	}
	return true
}

func isPHPIdentifierStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isPHPIdentifierPart(c byte) bool {
	return isPHPIdentifierStart(c) || (c >= '0' && c <= '9')
}
