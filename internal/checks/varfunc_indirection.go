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
	"base64_decode":   indirectDecoder,
	"gzinflate":       indirectDecoder,
	"gzuncompress":    indirectDecoder,
	"gzdecode":        indirectDecoder,
	"bzdecompress":    indirectDecoder,
	"str_rot13":       indirectDecoder,
	"rawurldecode":    indirectDecoder,
	"eval":            indirectEval,
	"assert":          indirectEval,
	"create_function": indirectEval,
	"system":          indirectShell,
	"passthru":        indirectShell,
	"exec":            indirectShell,
	"shell_exec":      indirectShell,
	"popen":           indirectShell,
	"proc_open":       indirectShell,
	"pcntl_exec":      indirectShell,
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
	// hidden is named by any assignment that spelled it in pieces or numbers.
	// Later assignments do not clear it, so a dead decoy cannot.
	hidden indirectFuncKind
	marks  phpValueMark
}

// phpCallWindow gathers what one statement, or one line, does.
type phpCallWindow struct {
	calls     indirectFuncKind // called through a value
	hidden    indirectFuncKind // the subset of calls whose name was hidden
	direct    indirectFuncKind // called by their own name
	marks     phpValueMark     // carried by the values read
	codedCall bool             // a value built from character codes is called
}

// phpIndirectScan walks code once. Variables are not scoped to functions:
// `global`, captures and includes all cross them, and a name has to resolve to
// a dangerous function before a collision matters.
type phpIndirectScan struct {
	code string
	vars map[string]*phpNameValue
	stmt phpCallWindow
	line phpCallWindow

	targets    []string         // variables the current statement assigns
	carried    indirectFuncKind // names the statement's values spell
	binding    bool             // between a foreach `as` and its closing paren
	foldedTo   int              // end of the last folded expression
	codes      []byte           // current run of comma-separated numbers
	callback   int              // open paren of the latest callback function
	parens     []bool           // open parens; true when it takes a callback
	indirect   bool
	sameLine   bool
	hiddenName bool
	charCodes  bool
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
	p := phpIndirectScan{
		code:     stripPHPCommentsFromCode(content),
		vars:     map[string]*phpNameValue{},
		callback: -1,
	}
	for i := 0; i < len(p.code); {
		i = p.step(i)
	}
	p.endStatement()
	p.endLine()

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

// step consumes the token at i and returns the position after it.
func (p *phpIndirectScan) step(i int) int {
	c := p.code[i]
	if len(p.codes) > 0 && c != ',' && !isPHPDecimalDigit(c) && !isPHPSpace(c) {
		p.endCodes()
	}
	if label, body, ok := phpHeredocOpen(p.code, i); ok {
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
	case c == '(':
		if !p.opensArguments(i) {
			p.fold(i)
		}
		p.parens = append(p.parens, p.callback == i)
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
	for _, name := range p.targets {
		v := p.value(name)
		v.marks |= marks
		v.hidden |= p.carried
	}
	sink, hidden := p.stmt.sink()
	p.indirect = p.indirect || sink
	p.hiddenName = p.hiddenName || hidden
	p.charCodes = p.charCodes || p.stmt.codedCall && p.stmt.marks&markRequest != 0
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
	decoded := w.direct&indirectEval != 0 && w.marks&markIndirectDecoded != 0
	return sinks != 0 || decoded, sinks&w.hidden != 0 || decoded && w.marks&markHiddenDecoded != 0
}

func (p *phpIndirectScan) value(name string) *phpNameValue {
	v := p.vars[name]
	if v == nil {
		v = &phpNameValue{}
		p.vars[name] = v
	}
	return v
}

func (p *phpIndirectScan) mark(marks phpValueMark) {
	p.stmt.marks |= marks
	p.line.marks |= marks
}

func (p *phpIndirectScan) call(kind, hidden indirectFuncKind, coded bool) {
	for _, w := range []*phpCallWindow{&p.stmt, &p.line} {
		w.calls |= kind | hidden
		w.hidden |= hidden
		w.codedCall = w.codedCall || coded
	}
	// Decoders are left out: plugins split base64_decode to pass marketplace
	// validators, and decoding alone runs nothing.
	if hidden&(indirectEval|indirectShell) != 0 {
		p.hiddenName = true
	}
}

func (p *phpIndirectScan) inCallback() bool {
	return len(p.parens) > 0 && p.parens[len(p.parens)-1]
}

func (p *phpIndirectScan) nextIs(pos int, c byte) bool {
	pos = skipPHPWhitespace(p.code, pos)
	return pos < len(p.code) && p.code[pos] == c
}

func (p *phpIndirectScan) closeParen(i int) {
	p.binding = false
	if len(p.parens) > 0 {
		p.parens = p.parens[:len(p.parens)-1]
	}
	// The result of an expression that spells a name is called in place.
	if (p.carried != 0 || p.stmt.marks&markCharCodes != 0) && p.nextIs(i+1, '(') {
		p.call(0, p.carried, p.carried == 0)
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
	kind := indirectNameKind(v.text)
	if kind == 0 || !v.assembled || p.follows(i, ".") {
		return
	}
	called := end < len(p.code) &&
		(p.code[end] == '(' || p.code[end] == ')' && p.nextIs(end+1, '('))
	if called || ok && p.inCallback() {
		p.call(0, kind, false)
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
	return prev > 0 && (isPHPIdentifierPart(p.code[prev-1]) || p.follows(i, ")]}"))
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
			p.stmt.marks |= markCharCodes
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
	if isRequestSuperglobalVariable(name) {
		p.mark(markRequest)
		return
	}
	if v := p.vars[name]; v != nil {
		p.mark(v.marks)
		p.carried |= v.hidden
	}
}

func (p *phpIndirectScan) variable(i int) int {
	base, key, next, ok := phpVariableAt(p.code, i)
	if !ok {
		return i + 1
	}
	at := skipPHPWhitespace(p.code, next)
	if at < len(p.code) && p.code[at] == '(' {
		p.callVariable(base, key)
		return next
	}
	if op, direct, appended, assigns := phpAssignmentOperator(p.code, at); assigns {
		p.targets = append(p.targets, base)
		if direct || appended {
			p.assign(base, key, at+op, appended)
		}
		return at + op
	}

	p.fold(i)
	p.read(base)
	if p.binding {
		p.targets = append(p.targets, base)
	}
	if v := p.vars[key]; v != nil && p.inCallback() && (p.nextIs(next, ',') || p.nextIs(next, ')')) {
		p.call(v.kind, v.hidden, false)
	}
	// Resume inside an index, whose own reads count too.
	return i + 1 + len(base)
}

func (p *phpIndirectScan) callVariable(base, key string) {
	b := p.vars[base]
	if b == nil {
		return
	}
	if key == "" {
		// An index known only at runtime can pick any element.
		p.call(0, b.hidden, false)
		return
	}
	v := p.vars[key]
	if v == nil {
		v = b
	}
	coded := v.kind|v.hidden == 0 && !v.known && b.marks&markCharCodes != 0
	p.call(v.kind, v.hidden, coded)
}

func (p *phpIndirectScan) assign(base, key string, pos int, appended bool) {
	pos = skipPHPWhitespace(p.code, pos)
	if pos < len(p.code) && p.code[pos] == '&' {
		pos++
	}
	set, end, ok := p.constant(pos, 0)
	if ok {
		p.foldedTo = max(p.foldedTo, end)
	}
	if key == "" {
		if ok && set.assembled {
			p.value(base).hidden |= indirectNameKind(set.text)
		}
		return
	}
	v := p.value(key)
	if appended {
		if !ok || !v.known || len(v.text)+len(set.text) > maxPHPNameText {
			v.known = false
			return
		}
		set.text, set.assembled = v.text+set.text, true
	} else {
		v.marks &^= markCharCodes
	}
	v.text, v.known, v.assembled = set.text, ok, set.assembled
	v.kind = 0
	if ok {
		v.kind = indirectNameKind(set.text)
		if set.assembled {
			v.hidden |= v.kind
		}
		v.hidden |= phpDigitNameKind(set.text)
	} else if pos < len(p.code) && isPHPQuote(p.code[pos]) {
		// The rest of the expression is unknown; the name in front still counts.
		if text, _, _, literal := p.literalText(pos); literal {
			v.kind = indirectNameKind(text)
		}
	}
	if key != base {
		p.value(base).hidden |= v.hidden
	}
}

func (p *phpIndirectScan) identifier(i int) int {
	end := i + 1
	for end < len(p.code) && isPHPIdentifierPart(p.code[end]) {
		end++
	}
	name := strings.ToLower(p.code[i:end])
	if name == "as" {
		p.binding = true
		return end
	}
	kind := indirectFuncKinds[name]
	_, first := callbackFirstArgFuncs[name]
	_, later := callbackLaterArgFuncs[name]
	if name != "chr" && kind == 0 && !first && !later {
		return end
	}
	open := skipPHPWhitespace(p.code, end)
	start := i
	if start > 0 && p.code[start-1] == '\\' {
		start--
	}
	if open >= len(p.code) || p.code[open] != '(' || !canStartPHPFunctionName(p.code, start) ||
		precededByFunctionKeyword(p.code, i) {
		return end
	}
	switch {
	case name == "chr":
		p.fold(i)
		p.stmt.marks |= markCharCodes
	case kind != 0:
		p.stmt.direct |= kind
		p.line.direct |= kind
	default:
		p.callback = open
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
		if !ok || len(out.text)+len(term.text) > maxPHPNameText {
			return phpNameValue{}, next, false
		}
		out.text += term.text
		out.assembled = terms > 0 || term.assembled
		pos = skipPHPWhitespace(p.code, next)
		if pos >= len(p.code) {
			return out, pos, true
		}
		if p.code[pos] != '.' {
			return out, pos, strings.IndexByte(";,)]}:", p.code[pos]) >= 0
		}
		pos++
	}
}

func (p *phpIndirectScan) operand(pos, depth int) (phpNameValue, int, bool) {
	if pos >= len(p.code) {
		return phpNameValue{}, pos, false
	}
	switch c := p.code[pos]; {
	case isPHPQuote(c):
		text, assembled, end, ok := p.literalText(pos)
		return phpNameValue{text: text, assembled: assembled}, end, ok
	case c == '(' && depth < maxPHPNameParens:
		v, end, ok := p.constant(pos+1, depth+1)
		if !ok || end >= len(p.code) || p.code[end] != ')' {
			return phpNameValue{}, end, false
		}
		return v, end + 1, true
	case c == '$':
		return p.variableText(pos)
	case c == '\\' || c == 'c' || c == 'C':
		return p.chrText(pos)
	}
	return phpNameValue{}, pos, false
}

// variableText is the constant held by the variable at pos, or by one
// character of it: $alphabet[4].
func (p *phpIndirectScan) variableText(pos int) (phpNameValue, int, bool) {
	base, key, next, ok := phpVariableAt(p.code, pos)
	if !ok || key == "" {
		return phpNameValue{}, pos + 1, false
	}
	if v := p.vars[key]; v != nil && v.known {
		return phpNameValue{text: v.text, assembled: v.assembled}, next, true
	}
	if v := p.vars[base]; v != nil && v.known && len(key) > len(base)+2 {
		if at, err := strconv.Atoi(key[len(base)+1 : len(key)-1]); err == nil && at >= 0 && at < len(v.text) {
			return phpNameValue{text: v.text[at : at+1], assembled: true}, next, true
		}
	}
	return phpNameValue{}, next, false
}

func (p *phpIndirectScan) chrText(pos int) (phpNameValue, int, bool) {
	at := pos
	if p.code[at] == '\\' {
		at++
	}
	if len(p.code)-at < 3 || !strings.EqualFold(p.code[at:at+3], "chr") {
		return phpNameValue{}, pos, false
	}
	at = skipPHPWhitespace(p.code, at+3)
	if at >= len(p.code) || p.code[at] != '(' {
		return phpNameValue{}, pos, false
	}
	at = skipPHPWhitespace(p.code, at+1)
	if at >= len(p.code) {
		return phpNameValue{}, pos, false
	}
	token, base := "", 0
	if isPHPQuote(p.code[at]) {
		text, _, end, ok := p.literalText(at)
		if !ok {
			return phpNameValue{}, pos, false
		}
		token, base, at = text, 10, end
	} else {
		end := at
		for end < len(p.code) && isPHPIdentifierPart(p.code[end]) {
			end++
		}
		token, at = p.code[at:end], end
	}
	code, err := strconv.ParseInt(token, base, 32)
	at = skipPHPWhitespace(p.code, at)
	if err != nil || at >= len(p.code) || p.code[at] != ')' {
		return phpNameValue{}, pos, false
	}
	// PHP takes the code modulo 256.
	return phpNameValue{text: string([]byte{byte(code & 0xff)}), assembled: true}, at + 1, true
}

// literalText is the runtime text of the quoted string at pos. assembled
// reports that escapes or interpolation spell it differently from the source.
func (p *phpIndirectScan) literalText(pos int) (text string, assembled bool, next int, ok bool) {
	end := skipPHPString(p.code, pos)
	if end <= pos || p.code[end] != p.code[pos] || end-pos > maxPHPNameLiteral {
		return "", false, end + 1, false
	}
	raw := p.code[pos+1 : end]
	if p.code[pos] == '\'' || !strings.Contains(raw, "$") {
		text = phpStringLiteralValue(p.code, pos, end)
		return text, text != strings.ReplaceAll(raw, `\\`, `\`), end + 1, len(text) <= maxPHPNameText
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
		_, key, after, found := phpVariableAt(raw, name)
		v := p.vars[key]
		if !found || v == nil || !v.known || (braced && (after >= len(raw) || raw[after] != '}')) {
			return "", false, end + 1, false
		}
		text += phpStringLiteralValue(`"`+raw[from:start], 0, start-from+1) + v.text
		if len(text) > maxPHPNameText {
			return "", false, end + 1, false
		}
		if braced {
			after++
		}
		from, i = after, after-1
	}
	text += phpStringLiteralValue(`"`+raw[from:], 0, len(raw)-from+1)
	return text, true, end + 1, len(text) <= maxPHPNameText
}

// phpVariableAt reads the variable at dollar with its constant indexes. key
// names the element, or is empty when an index is only known at runtime. next
// is the position after the indexes that could be read.
func phpVariableAt(code string, dollar int) (base, key string, next int, ok bool) {
	base, next, ok = readPHPVariableName(code, dollar)
	if !ok {
		return "", "", next, false
	}
	key = base
	for {
		index, end, constant := phpIndexAt(code, next)
		if end == 0 {
			return base, key, next, true
		}
		if !constant || key == "" || len(key) > maxPHPNameText {
			key = ""
		} else {
			key += "[" + index + "]"
		}
		next = end
	}
}

// phpIndexAt reads [index] or the older {index} at open. end is 0 when there
// is no index there, or one too long or nested to be worth following.
func phpIndexAt(code string, open int) (index string, end int, constant bool) {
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
			_, err := strconv.ParseUint(index, 10, 32)
			if closing == '}' && err != nil {
				return "", 0, false
			}
			if len(index) >= 2 && isPHPQuote(index[0]) && index[len(index)-1] == index[0] {
				return index[1 : len(index)-1], i + 1, true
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
	if i > 0 && code[i-1] == '<' {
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
	if j >= len(code) || !isPHPIdentifierStart(code[j]) {
		return "", 0, false
	}
	start := j
	j++
	for j < len(code) && isPHPIdentifierPart(code[j]) {
		j++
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
// whose body begins at bodyStart. PHP 7.3+ permits the closing label to be
// indented; the label must appear at the start of a line (after optional
// spaces/tabs) and be followed by a non-identifier byte. An unterminated
// heredoc consumes the rest of the input.
func phpHeredocEnd(code string, bodyStart int, label string) int {
	i := bodyStart
	for i < len(code) {
		lineEnd := i
		for lineEnd < len(code) && code[lineEnd] != '\n' && code[lineEnd] != '\r' {
			lineEnd++
		}
		k := i
		for k < lineEnd && (code[k] == ' ' || code[k] == '\t') {
			k++
		}
		if k+len(label) <= lineEnd && code[k:k+len(label)] == label {
			after := k + len(label)
			if after >= len(code) || !isPHPIdentifierPart(code[after]) {
				return after
			}
		}
		if lineEnd >= len(code) {
			break
		}
		i = lineEnd + 1
	}
	return len(code)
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
	// Complex interpolation enters PHP mode, where array keys and nested
	// expressions can use the enclosing quote. Track those modes iteratively
	// so their quotes cannot end the outer string or exhaust the call stack.
	modes := []byte{code[start]}
	for i := start + 1; i < len(code); i++ {
		mode := modes[len(modes)-1]
		if mode != '{' {
			if code[i] == '\\' && i+1 < len(code) {
				i++
				continue
			}
			if code[i] == mode {
				modes = modes[:len(modes)-1]
				if len(modes) == 0 {
					return i
				}
				continue
			}
			if mode != '\'' && i+1 < len(code) {
				if code[i] == '{' && code[i+1] == '$' {
					modes = append(modes, '{')
				} else if code[i] == '$' && code[i+1] == '{' {
					modes = append(modes, '{')
					i++
				}
			}
			continue
		}
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			i = phpHeredocEnd(code, bodyStart, label) - 1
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
			modes = modes[:len(modes)-1]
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
