package checks

import (
	"slices"
	"strings"
)

// PHPRequestCode reports request input that a script runs as code without
// naming an execution function: input that names the function called with other
// input, and a variable with input that runs in backticks.
type PHPRequestCode struct {
	Call  bool // $_GET['a']($_GET['b']), also through a variable or a callback
	Shell bool // `$cmd`
	// Proven also requires that the request alone picks what runs. A script
	// that asks whether the function exists, or adds input to a command of its
	// own, may only be careless.
	Proven bool
}

// Found reports whether the script runs request input at all.
func (r PHPRequestCode) Found() bool { return r.Call || r.Shell }

const (
	// maxPHPRequestDepth bounds recursion on attacker-chosen nesting.
	maxPHPRequestDepth = 4
	// maxPHPRequestTokens bounds how far one expression is read ahead. Blank
	// space does not count, so padding cannot hide the rest.
	maxPHPRequestTokens = 128
	// maxPHPRequestKey bounds the text kept of an array index.
	maxPHPRequestKey = 256
	// maxPHPRequestInputs bounds the inputs kept for one value.
	maxPHPRequestInputs = 4
)

// phpRequestInput is one value of the request. Every variable that holds it
// shares it, so a check on any copy counts for all of them.
type phpRequestInput struct {
	checked   bool             // compared, looked up in a list or handed to code of the script
	uncertain bool             // probed as a function name or passed through a possible local filter
	written   bool             // a check of the old value need not cover its replacement
	array     *phpRequestInput // array behind a foreach value
	server    bool             // $_SERVER or an entry that only the script can fill with input
}

func (in *phpRequestInput) merge(other phpRequestInput) {
	in.checked = in.checked || other.checked
	in.uncertain = in.uncertain || other.uncertain
	in.written = in.written || other.written
}

func (in *phpRequestInput) mayChange() bool { return in != nil && (in.written || in.uncertain) }

func (in *phpRequestInput) reportable() bool {
	return !in.checked || in.written || in.array.mayChange()
}

// phpRequestVar is what the scan knows about one value.
type phpRequestVar struct {
	inputs []*phpRequestInput
	name   *phpRequestInput // the value is exactly this input
	leads  *phpRequestInput // the value starts with this input
	array  string           // the request array the value is a copy of
	ref    *phpRequestInput // writes go to this input even if the value changes
	block  int              // where it was assigned
}

type phpRequestWrite struct {
	base, index      string
	value            phpRequestVar
	direct, appended bool
	sure             bool // a statement of its own, not one side of a condition
}

// A definite overwrite in a conditional block hides the old value there.
// The path around that block still has it, including any old array entries.
type phpRequestRestore struct {
	base, index string
	value       phpRequestVar
	items       map[string]phpRequestVar
	local       bool // otherwise a read falls back to the array or enclosing scope
}

// A whole-array write drops the old elements in one operation. An arrow
// function reads its enclosing variables except where a parameter shadows one.
type phpRequestScope struct {
	values   map[string]phpRequestVar
	items    map[string]map[string]phpRequestVar
	outer    *phpRequestScope
	captures map[string]bool // names in a use list, true for capture by reference
}

// A binding can hold a whole request in an array element. Return the
// remaining indexes and whether the binding matched the complete variable.
func (s *phpRequestScope) get(base, index string) (phpRequestVar, string, bool) {
	byRef := true
	for depth := 0; s != nil && depth <= maxPHPRequestDepth; depth++ {
		if index != "" {
			items := s.items[base]
			// index is bounded by maxPHPRequestKey.
			for n := len(index); n > 0 && len(items) != 0; n = strings.LastIndexByte(index[:n], '[') {
				if v, ok := items[index[:n]]; ok {
					return v, index[n:], n == len(index)
				}
			}
		}
		if v, ok := s.values[base]; ok {
			// Capturing by value copies the variable, even if it is
			// a reference. References inside a copied array survive.
			if !byRef {
				v.ref = nil
			}
			return v, index, index == ""
		}
		if s.outer == nil {
			break
		}
		ref, captured := s.captures[base]
		if s.captures != nil && !captured {
			break
		}
		byRef = byRef && ref // arrow functions always capture by value
		s = s.outer
	}
	return phpRequestVar{}, index, false
}

func (s *phpRequestScope) set(base, index string, v phpRequestVar) {
	if index == "" {
		s.values[base] = v
		delete(s.items, base)
		return
	}
	if s.items == nil {
		s.items = make(map[string]map[string]phpRequestVar)
	}
	if s.items[base] == nil {
		s.items[base] = make(map[string]phpRequestVar)
		if _, _, ok := s.get(base, ""); !ok {
			s.values[base] = phpRequestVar{block: v.block}
		}
	}
	s.items[base][index] = v
}

func (s *phpRequestScope) save(base, index string) phpRequestRestore {
	r := phpRequestRestore{base: base, index: index}
	if index == "" {
		r.value, r.local = s.values[base]
		r.items = s.items[base]
	} else {
		r.value, r.local = s.items[base][index]
	}
	return r
}

func (s *phpRequestScope) restore(r phpRequestRestore) {
	switch {
	case r.local:
		s.set(r.base, r.index, r.value)
	case r.index == "":
		delete(s.values, r.base)
		delete(s.items, r.base)
	default:
		delete(s.items[r.base], r.index)
	}
	if r.items != nil {
		s.items[r.base] = r.items
	}
}

// phpRequestFrame is an open bracket: '(' for a call or a group, '[' for an
// index or an array, '"' for an expression in a string, 'a' for an arrow
// function body and '{' for a block.
type phpRequestFrame struct {
	kind   byte
	start  int // of the expression the brackets end, or -1
	word   string
	array  string // a whole request array in the argument list or group
	inputs []*phpRequestInput
	writes []phpRequestWrite
	saved  []phpRequestRestore

	call          *phpRequestInput // names the function
	callback, arg int              // the argument that names it, 0 if it stands before the bracket and -1 if none
	fed           bool             // another argument reads input
	unsure        bool             // a probe or a call the script may answer itself
	each          *phpRequestInput // foreach goes over this input
	eachRef       *phpRequestInput // target of a write via foreach by reference
	binding       bool             // past the "as" of a foreach
	capture       bool             // closure captures
	limited       bool             // what stands inside gets checked
	number        bool             // yields no text
	index         bool
	shell         bool

	vars      *phpRequestScope // of the code around a block
	block     int
	listStart int // first possible write in a short list
}

func (f *phpRequestFrame) group() bool {
	return f.kind == '(' && f.word == "" && f.start >= 0
}

// A scan window can hold a bracket at every byte. Empty frames can
// recover their name from the source instead of saving the entire frame.
type phpRequestParent struct {
	kind    byte // zero for a full frame
	limited bool
	index   bool
	number  bool
	start   int
}

type phpRequestCall struct {
	name   *phpRequestInput
	unsure bool
}

type phpRequestShell struct {
	inputs  []*phpRequestInput
	command *phpRequestInput // picks the program, not only an argument
}

// phpInterpolation is a variable at at in a string, or the brace of "{$...}".
type phpInterpolation struct {
	at           int
	brace, shell bool
}

type phpRequestScan struct {
	code      string // comments blanked
	structure string // strings blanked too, at the same offsets
	strings   []phpInterpolation
	quoteEnds map[int]int // end of each double-quoted string starting with a variable
	stringEnd int         // end of the last variable read in a string
	brace     phpInterpolation

	inputs  map[string]*phpRequestInput
	vars    *phpRequestScope
	frame   phpRequestFrame
	parents []phpRequestParent
	frames  []phpRequestFrame
	targets []*phpRequestInput // possible writes while a short list is open
	block   int
	blocks  int

	callee    *phpRequestInput // names the call whose bracket is at calleeAt
	calleeAt  int
	headerEnd int  // closing bracket of the last if, while or loop header
	cast      bool // the next value becomes a number
	function  bool // between "function" and its body
	captures  map[string]bool
	redirects *bool
	resolved  map[int]bool // known execution calls cannot be validators

	calls  []phpRequestCall
	shells []phpRequestShell
}

// JudgePHPRequestCode takes the PHPExecutableCode and PHPRequestFlowStructure
// of one source, not lowered. The work is linear in its size.
//
// shortcut: values are followed inside one function, not through properties,
// parameters, list() or extract(); use the taint analysis if shells do that.
func JudgePHPRequestCode(code, structure string) PHPRequestCode {
	if len(code) != len(structure) || !strings.Contains(code, "$_") && !phpRequestBodyRE.MatchString(structure) {
		return PHPRequestCode{}
	}
	end := phpCompiledEnd(structure)
	return scanPHPRequest(code[:end], structure[:end], nil).verdict()
}

func scanPHPRequest(code, structure string, indirect *phpIndirectScan) *phpRequestScan {
	p := &phpRequestScan{
		code: code, structure: structure,
		inputs:    map[string]*phpRequestInput{},
		quoteEnds: make(map[int]int),
		vars:      &phpRequestScope{values: map[string]phpRequestVar{}},
		frame:     phpRequestFrame{kind: '{', start: -1, callback: -1, arg: 1},
		brace:     phpInterpolation{at: -1},
		calleeAt:  -1, headerEnd: -1,
	}
	if indirect != nil {
		p.redirects = indirect.redirects
		p.resolved = make(map[int]bool, len(indirect.named))
		for _, call := range indirect.named {
			p.resolved[call.open] = true
		}
	}
	walkPHPInterpolations(code, nil, p.quoteEnds, func(at int, context byte, shell bool) {
		switch {
		case context == 0:
		case context != '{':
			p.strings = append(p.strings, phpInterpolation{at: at, shell: shell})
		case code[at-1] == '{':
			p.strings = append(p.strings, phpInterpolation{at: at - 1, brace: true, shell: shell})
		}
	})
	for i := 0; i < len(structure); {
		p.readStrings(i)
		i = p.step(i)
	}
	p.readStrings(len(structure))
	p.shareChecks()
	return p
}

// A write can change the name or an argument, including through a computed
// key. A function given the entire array can check any of its fields. Neither
// proves the call harmless, but the request may no longer control it.
func (p *phpRequestScan) uncertainRequest() bool {
	for key, in := range p.inputs {
		if in.written || (in.checked || in.uncertain) && isPHPRequestArray(key) {
			return true
		}
	}
	return false
}

// A check through $_REQUEST can cover a GET, POST or cookie value,
// and vice versa. GET and POST do not check each other.
func (p *phpRequestScan) shareChecks() {
	// A replacement of the array or an unknown key can invalidate a
	// check on any of its fields, including a field read from a copy.
	for key, in := range p.inputs {
		base, index, field := strings.Cut(key, "[")
		if !field {
			continue
		}
		if p.inputs[base].mayChange() {
			in.written = true
		}
		if first, _, nested := strings.Cut(index, "["); nested {
			if parent := p.inputs[base+"["+first]; parent != nil && parent.written {
				in.written = true
			}
		}
	}
	for key, request := range p.inputs {
		index, ok := strings.CutPrefix(key, "_REQUEST[")
		if !ok {
			continue
		}
		original := *request
		for _, prefix := range []string{"_GET[", "_POST[", "_COOKIE["} {
			if in := p.inputs[prefix+index]; in != nil {
				request.merge(*in)
				in.merge(original)
			}
		}
	}
}

// verdict waits for the end of the source: a method that checks the input can
// stand below the one that uses it.
func (p *phpRequestScan) verdict() PHPRequestCode {
	var out PHPRequestCode
	for _, call := range p.calls {
		if call.name.reportable() {
			out.Call = true
			out.Proven = out.Proven || !call.unsure && !call.name.uncertain
		}
	}
	for _, shell := range p.shells {
		if slices.ContainsFunc(shell.inputs, (*phpRequestInput).reportable) {
			out.Shell = true
			out.Proven = out.Proven || shell.command != nil && !shell.command.checked && !shell.command.uncertain
		}
	}
	out.Proven = out.Proven && !p.uncertainRequest()
	return out
}

func (p *phpRequestScan) push(next phpRequestFrame) {
	f := &p.frame
	var parent phpRequestParent
	if len(f.inputs) == 0 && len(f.writes) == 0 && len(f.saved) == 0 {
		switch {
		case f.kind == '[' && !f.index:
			parent = phpRequestParent{kind: '[', limited: f.limited, start: f.listStart}
		// A call can be restored once per argument. Keep long names
		// in a full frame so the cost of each restore stays bounded.
		case f.kind == '[', f.kind == '(' && len(f.word) <= 16 && f.callback < 0 && f.vars == nil && !f.capture &&
			!f.binding && f.each == nil && f.eachRef == nil && !f.unsure && !f.fed && f.array == "":
			parent = phpRequestParent{kind: f.kind, limited: f.limited, number: f.number, index: f.index, start: f.start}
		case f.kind == '{' && f.vars == p.vars:
			parent = phpRequestParent{kind: '{', start: f.block}
		}
	}
	if parent.kind == 0 {
		p.frames = append(p.frames, *f)
	}
	p.parents = append(p.parents, parent)
	p.frame = next
}

// Restore the enclosing scope before popping a block or arrow.
func (p *phpRequestScan) pop() {
	i := len(p.parents) - 1
	parent := p.parents[i]
	p.parents = p.parents[:i]
	if parent.kind == 0 {
		j := len(p.frames) - 1
		p.frame = p.frames[j]
		p.frames = p.frames[:j]
		return
	}
	p.frame = phpRequestFrame{
		kind: parent.kind, limited: parent.limited, number: parent.number, index: parent.index,
		start: parent.start, callback: -1, arg: 1,
	}
	switch {
	case parent.kind == '(' && parent.start >= 0 && isPHPNameByte(p.structure[parent.start]):
		end := parent.start + 1
		for end < len(p.structure) && isPHPNameByte(p.structure[end]) {
			end++
		}
		p.frame.word = lowerASCII(p.structure[parent.start:end])
	case parent.kind == '[' && !parent.index:
		p.frame.start, p.frame.listStart = -1, parent.start
	case parent.kind == '{':
		p.frame.start, p.frame.block, p.frame.vars = -1, parent.start, p.vars
	}
}

// step consumes the token at i and returns the position after it.
func (p *phpRequestScan) step(i int) int {
	c := p.structure[i]
	for p.frame.kind == 'a' && strings.IndexByte(",;)]}", c) >= 0 {
		p.vars = p.frame.vars
		p.pop()
	}
	switch {
	case isPHPSpace(c):
		return i + 1
	case c == '$':
		return p.variable(i)
	case isPHPNameByte(c):
		return p.name(i)
	case c == '(':
		if word, end := phpCastAt(p.structure, i); end > 0 {
			p.cast = p.cast || phpNumberCasts[word]
			return end
		}
		p.openParen(i)
	case c == '[':
		p.openIndex(i)
	case c == '{':
		p.openBrace(i)
	case c == ')':
		p.close(i, '(')
	case c == ']':
		return p.closeIndex(i)
	case c == '}':
		p.closeBrace(i)
	case c == ',':
		f := &p.frame
		if f.word != "unset" {
			p.store(f)
		}
		if f.kind == '(' {
			f.arg++
			p.nameCallback(f, i+1)
		}
	case c == ';':
		p.endStatement()
		p.function = false
	case c == '?':
		rest := p.structure[i:]
		if strings.HasPrefix(rest, "??") {
			return i + 2
		}
		if !strings.HasPrefix(rest, "?:") && !strings.HasPrefix(rest, "?->") {
			// Input that picks one of two values is not the value.
			p.frame.inputs = nil
		}
	case isPHPQuote(c):
		// The structure keeps no other string than the request body.
		p.read([]*phpRequestInput{p.input("php://input")}, "")
		p.cast = false
		return i + len(`'php://input'`)
	}
	if strings.IndexByte("@-+&\\", c) < 0 {
		p.cast = false
	}
	return i + 1
}

func (p *phpRequestScan) endStatement() {
	f := &p.frame
	p.store(f)
	if f.kind == '{' {
		f.inputs = nil
	}
}

func (p *phpRequestScan) input(key string) *phpRequestInput {
	if p.inputs[key] == nil {
		base, index, _ := strings.Cut(key, "[")
		p.inputs[key] = &phpRequestInput{server: base == "_SERVER" && !isAttackerControlledServerKey(index)}
	}
	return p.inputs[key]
}

func isPHPRequestArray(name string) bool {
	switch name {
	case "_GET", "_POST", "_REQUEST", "_COOKIE", "_SERVER":
		return true
	}
	return false
}

func (p *phpRequestScan) lookup(base, index string) phpRequestVar {
	direct := isPHPRequestArray(base)
	if !direct {
		v, rest, ok := p.vars.get(base, index)
		if ok || index == "" {
			return v
		}
		if v.array == "" {
			v.name, v.leads = nil, nil
			return v
		}
		base, index, direct = v.array, rest, v.ref != nil
	}
	if index == "" {
		v := phpRequestVar{array: base, ref: p.input(base)}
		if base != "_SERVER" {
			v.inputs = []*phpRequestInput{v.ref}
		}
		return v
	}
	if base == "_SERVER" && !isAttackerControlledServerKey(index[1:]) {
		// Only what the script itself stored there can be input.
		v, rest, ok := p.vars.get(base, index)
		if !ok && v.array != "" && v.array != base {
			return p.lookup(v.array, rest)
		}
		return v
	}
	in := p.input(base + index)
	v := phpRequestVar{inputs: []*phpRequestInput{in}, name: in, leads: in}
	if direct {
		v.ref = in
	}
	return v
}

// phpRequestVariable reads the variable at dollar with its indexes. src is the
// structure, or the code for a variable in a string. The index of an ordinary
// variable is read only if it is constant. index keeps an opening bracket for
// each level, so it cannot be mistaken for a part of the name.
func (p *phpRequestScan) phpRequestVariable(src string, dollar int) (base, index string, end int) {
	end = dollar + 1
	if end >= len(src) || !isPHPNameByte(src[end]) || isPHPDecimalDigit(src[end]) {
		return "", "", end
	}
	for end < len(src) && isPHPNameByte(src[end]) {
		end++
	}
	base = src[dollar+1 : end]
	request := isPHPRequestArray(base)
	for {
		open := skipPHPWhitespace(src, end)
		if open >= len(src) || src[open] != '[' {
			return base, index, end
		}
		last := phpRequestIndexEnd(src, open)
		if last < 0 {
			return base, index, end
		}
		text := strings.TrimSpace(p.code[open+1 : last])
		if !request && (text == "" || strings.ContainsAny(src[open+1:last], "$(") ||
			text[0] == '"' && strings.Contains(text, "$")) {
			if !p.tracksIndexes(base, index) {
				return base, index, end
			}
			request = true
		}
		// Quotes within the delimiters belong to the key.
		if len(text) >= 2 && isPHPQuote(text[0]) && text[len(text)-1] == text[0] {
			if strings.Contains(text, "\\") {
				text = phpStringLiteralValue(text, 0, len(text)-1)
			} else {
				text = text[1 : len(text)-1]
			}
		}
		index = phpRequestIndex(index, text)
		end = last + 1
	}
}

func (p *phpRequestScan) tracksIndexes(base, index string) bool {
	if isPHPRequestArray(base) {
		return true
	}
	v, _, _ := p.vars.get(base, index)
	return v.array != "" || v.ref != nil
}

// Keep the same bounded field name for both the request and YARA scans.
func phpRequestIndex(index, key string) string {
	if len(index)+1+len(key) <= maxPHPRequestKey {
		return index + "[" + key
	}
	if index == "" {
		return "["
	}
	return index
}

// phpRequestIndexEnd returns the bracket that closes the one at open, or -1.
func phpRequestIndexEnd(src string, open int) int {
	depth := 0
	for i, n := open, 0; i < len(src) && n < maxPHPRequestTokens; i, n = i+1, n+1 {
		switch src[i] {
		case '[', '(', '{':
			depth++
		case ']', ')', '}':
			if depth--; depth == 0 {
				return i
			}
		case ';':
			return -1
		case ' ', '\t', '\r', '\n':
			i = skipPHPWhitespace(src, i) - 1
		}
	}
	return -1
}

// read adds input that the code at this place reads.
func (p *phpRequestScan) read(inputs []*phpRequestInput, array string) {
	f := &p.frame
	if array != "" && f.kind == '(' {
		f.array = array
		if f.arg >= f.callback && f.takesRequest() {
			p.input(array).uncertain = true
		}
	}
	if len(inputs) == 0 {
		return
	}
	// A dispatcher hands a function the whole array. Commands need one value.
	if f.arg != f.callback && (array == "" || f.word != "" && f.word != "call_user_func") {
		f.fed = true
	}
	for _, in := range inputs {
		in.checked = in.checked || f.limited
		in.uncertain = in.uncertain || f.unsure && f.callback < 0
		if len(f.inputs) < maxPHPRequestInputs && !slices.Contains(f.inputs, in) {
			f.inputs = append(f.inputs, in)
		}
	}
}

func checkPHPRequestInputs(inputs []*phpRequestInput) {
	for _, in := range inputs {
		in.checked = true
	}
}

// readStrings reads the variables that strings before end hold.
func (p *phpRequestScan) readStrings(end int) {
	for len(p.strings) > 0 && p.strings[0].at <= end {
		s := p.strings[0]
		p.strings = p.strings[1:]
		if s.brace {
			p.brace = s
			continue
		}
		if s.at < p.stringEnd {
			continue // the index of the variable before it
		}
		var v phpRequestVar
		if strings.HasPrefix(p.code[s.at:], "${") {
			last := s.at + 2
			for last < len(p.code) && isPHPNameByte(p.code[last]) {
				last++
			}
			if last >= len(p.code) || p.code[last] != '}' {
				continue
			}
			p.stringEnd = last
			v = p.lookup(p.code[s.at+2:last], "")
		} else {
			base, index, last := p.phpRequestVariable(p.code, s.at)
			if base == "" {
				continue
			}
			v = p.lookup(base, index)
			if last < len(p.code) && p.code[last] == '[' {
				if closing := phpRequestIndexEnd(p.code, last); closing > 0 {
					last = closing + 1
				}
				v.name, v.leads = nil, nil
			}
			p.stringEnd = last
		}
		if s.shell {
			p.runShell(v, s.at)
		} else {
			p.read(v.inputs, "")
		}
	}
}

// runShell records a value that backticks hold at at.
func (p *phpRequestScan) runShell(v phpRequestVar, at int) {
	if len(v.inputs) == 0 {
		return
	}
	run := phpRequestShell{inputs: v.inputs}
	end := at
	for end > 0 && strings.IndexByte(" \t\"'\\", p.code[end-1]) >= 0 {
		end--
	}
	if end > 0 && strings.IndexByte("`;|&(\n", p.code[end-1]) >= 0 || strings.HasSuffix(p.code[:end], "sh -c") {
		run.command = v.leads
	}
	p.shells = append(p.shells, run)
}

func (p *phpRequestScan) variable(i int) int {
	base, index, end := p.phpRequestVariable(p.structure, i)
	if base == "" {
		return end
	}
	nameEnd := i + len(base) + 1
	next := skipPHPWhitespace(p.structure, end)
	if next < len(p.structure) && p.structure[next] == '[' && p.tracksIndexes(base, index) ||
		end > nameEnd && strings.ContainsAny(p.structure[nameEnd:end], "$(") {
		// An index is executable too. Visit it before judging the enclosing
		// read or write, even if it exceeds the lookahead for a key.
		p.push(phpRequestFrame{kind: '[', index: true, start: i, callback: -1, arg: 1, number: p.cast})
		p.cast = false
		return skipPHPWhitespace(p.structure, nameEnd) + 1
	}
	return p.useVariable(i, base, index, end)
}

func (p *phpRequestScan) closeIndex(i int) int {
	if p.frame.kind != '[' || p.frame.start < 0 {
		p.close(i, '[')
		return i + 1
	}
	p.store(&p.frame)
	if next := skipPHPWhitespace(p.structure, i+1); next < len(p.structure) && p.structure[next] == '[' {
		return next + 1
	}
	start, number := p.frame.start, p.frame.number
	p.pop()
	p.cast = number
	base, index, end := p.phpRequestVariable(p.structure, start)
	if end != i+1 {
		// Keep any prefix that names the array holding the request.
		index = phpRequestIndex(index, "")
	}
	return p.useVariable(start, base, index, i+1)
}

func (p *phpRequestScan) useVariable(i int, base, index string, end int) int {
	last, word := phpTokenBefore(p.structure, i)
	before := p.structure[:last+1]
	v := p.lookup(base, index)
	// "A::$f" and "$$f" are other variables.
	other := strings.HasSuffix(before, "::") || strings.HasSuffix(before, "$")
	if other {
		v = phpRequestVar{}
	}
	f := &p.frame
	if f.word == "fn" && f.vars != nil {
		p.vars.set(base, "", phpRequestVar{})
		return end
	}
	if f.capture {
		// Broken code can open another function inside the list.
		if p.captures == nil {
			p.captures = map[string]bool{}
		}
		p.captures[base] = strings.HasSuffix(before, "&")
		return end
	}
	next := skipPHPWhitespace(p.structure, end)
	after := p.structure[next:]
	if f.binding {
		if target := p.requestTarget(base, index); target != nil {
			target.written = true
		} else if index == "" {
			item := phpRequestVar{inputs: slices.Clone(f.inputs), name: f.each, leads: f.each, block: p.block}
			if f.each != nil && strings.HasPrefix(after, "=>") {
				// Checking an iteration's key says nothing about its value.
				key := &phpRequestInput{}
				item.inputs, item.name, item.leads = []*phpRequestInput{key}, key, key
			} else if strings.HasSuffix(before, "&") {
				item.ref = f.eachRef
			}
			p.vars.set(base, "", item)
		}
		return end
	}
	if !other && f.word == "unset" && !f.limited && p.localBinding(base, index) {
		// Unsetting a local reference removes the binding, not its target.
		f.writes = append(f.writes, phpRequestWrite{base: base, index: index, direct: true, sure: true})
		return end
	}
	// In a keyed list only the value is assigned.
	destination := len(after) > 0 && strings.IndexByte(",])", after[0]) >= 0
	if !other && f.kind == '[' && !f.index && destination {
		if target := p.requestTarget(base, index); target != nil {
			p.targets = append(p.targets, target)
		}
	}
	if !other && (f.word == "unset" || f.word == "list" && destination ||
		strings.HasSuffix(before, "++") || strings.HasSuffix(before, "--") ||
		strings.HasPrefix(after, "++") || strings.HasPrefix(after, "--")) {
		if target := p.requestTarget(base, index); target != nil {
			target.written = true
		}
	}
	if ref := phpCallableReferenceEnd(p.code, next); ref >= 0 {
		end, next = ref, skipPHPWhitespace(p.structure, ref)
	}
	if next < len(p.structure) && p.structure[next] == '(' {
		p.calleeAt, p.callee = next, v.name
		if word == "new" || strings.HasSuffix(before, "->") {
			p.callee = nil // a class or a method
		}
		return next
	}
	if op, direct, appended, ok := phpAssignmentOperator(p.structure, next); ok && !other {
		statement := f.kind == '{' && (last < 0 || strings.IndexByte(";{}", p.structure[last]) >= 0)
		arrowLocal := p.vars.outer != nil && p.vars.captures == nil && f.kind == '(' && f.start == last
		p.assign(next+op, base, index, phpRequestWrite{
			direct:   direct || p.structure[next] == '?',
			appended: appended,
			sure:     direct && (statement || arrowLocal),
		})
		return next + op
	}
	if p.cast {
		p.cast = false
		return end
	}
	if rest := p.structure[next:]; strings.HasPrefix(rest, "->") || strings.HasPrefix(rest, "?->") {
		return end
	}
	if p.compared(i, end) {
		checkPHPRequestInputs(v.inputs)
	}
	if strings.HasSuffix(before, "...") {
		v.array = "" // argument unpacking supplies the entries, not the array
	}
	p.read(v.inputs, v.array)
	return end
}

func (p *phpRequestScan) localBinding(base, index string) bool {
	if isPHPRequestArray(base) {
		return false
	}
	_, _, exact := p.vars.get(base, index)
	return exact
}

// A dispatcher using the request as the argument list of the very call we
// are judging supplies input to that call. It is not a separate check.
func (f *phpRequestFrame) takesRequest() bool {
	switch f.word {
	case "":
		return f.start < 0
	case "if", "elseif", "while", "for", "foreach", "isset", "empty", "array", "return", "echo", "print":
		return false
	case "call_user_func", "register_shutdown_function", "register_tick_function":
		return true
	case "array_walk", "array_reduce":
		// The third argument reaches the callback intact.
		return f.arg == 3 || f.call == nil
	}
	return f.callback < 0 || f.call == nil
}

// A local copy can shadow individual elements. Only a reference writes
// through to the original request.
func (p *phpRequestScan) requestTarget(base, index string) *phpRequestInput {
	if !isPHPRequestArray(base) {
		dst, rest, exact := p.vars.get(base, index)
		if exact || dst.ref == nil || dst.array == "" {
			return dst.ref
		}
		base, index = dst.array, rest
	}
	// A computed key can name any field. A nested write also changes
	// the value stored at its first key.
	if index != "" {
		first, _, _ := strings.Cut(index[1:], "[")
		if first == "" || strings.ContainsAny(first, "$(") {
			return p.input(base)
		}
		index = "[" + first
	}
	return p.input(base + index)
}

func (p *phpRequestScan) assign(value int, base, index string, w phpRequestWrite) {
	at := skipPHPWhitespace(p.structure, value)
	byRef := w.direct && at < len(p.structure) && p.structure[at] == '&'
	if target := p.requestTarget(base, index); target != nil && (!byRef || !p.localBinding(base, index)) {
		target.written = true
		if !target.server {
			return
		}
	}
	w.base, w.index = base, index
	if w.direct {
		w.value, _ = p.expression(value, 0)
		w.value.ref = nil
		if byRef {
			if at = skipPHPWhitespace(p.structure, at+1); at < len(p.structure) && p.structure[at] == '$' {
				source, key, _ := p.phpRequestVariable(p.structure, at)
				w.value.ref = p.requestTarget(source, key)
			}
		}
		if w.value.leads == nil {
			w.value.leads = p.leading(value)
		}
	}
	f := &p.frame
	if len(f.writes) == 0 {
		f.inputs = nil
	}
	f.writes = append(f.writes, w)
}

// leading returns the input that the text of the expression at i starts with.
func (p *phpRequestScan) leading(i int) *phpRequestInput {
	at := skipPHPWhitespace(p.code, i)
	if at >= len(p.code) || p.code[at] != '"' {
		if v, end := p.operand(i, 0); p.endsText(end) {
			return v.leads
		}
		return nil
	}
	// Later interpolations are visible in structure. Use the end recorded
	// by the lexical walk so nested assignments never rescan their strings.
	if end, ok := p.quoteEnds[at]; !ok || !p.endsText(end) {
		return nil
	}
	src, at := p.code, at+1
	braced := strings.HasPrefix(src[at:], "{$")
	if braced {
		src, at = p.structure, at+1
	}
	if at >= len(src) || src[at] != '$' {
		return nil
	}
	base, index, end := p.phpRequestVariable(src, at)
	if braced {
		end = skipPHPWhitespace(src, end)
		if end >= len(src) || src[end] != '}' {
			return nil
		}
	}
	return p.lookup(base, index).leads
}

// endsText reports whether the text that ends at end is the whole value, or
// more text follows. A condition or a sum of it is another value.
func (p *phpRequestScan) endsText(end int) bool {
	if end < 0 {
		return false
	}
	end = skipPHPWhitespace(p.structure, end)
	return p.endsExpression(end) || p.structure[end] == '.'
}

// store gives the variables a statement assigns their new values at its end,
// so its right side still reads the old ones.
func (p *phpRequestScan) store(f *phpRequestFrame) {
	for _, w := range f.writes {
		v := w.value
		v.inputs, v.block = slices.Clone(f.inputs), p.block
		old, _, had := p.vars.get(w.base, w.index)
		switch {
		case w.appended:
			v = old
			v.name, v.array = nil, ""
			for _, in := range f.inputs {
				if len(v.inputs) < maxPHPRequestInputs && !slices.Contains(v.inputs, in) {
					v.inputs = append(slices.Clone(v.inputs), in)
				}
			}
		case !w.direct:
			continue // arithmetic
		case w.sure:
			if (had || old.array != "") && old.block < p.block && v.name == nil && v.array == "" && v.leads == nil {
				f.saved = append(f.saved, p.vars.save(w.base, w.index))
			}
		case len(v.inputs) == 0 && v.array == "":
			continue // a branch that may not run hides nothing
		case had:
			if v.name == nil {
				v.name = old.name
			}
			if v.leads == nil {
				v.leads = old.leads
			}
		}
		p.vars.set(w.base, w.index, v)
	}
	f.writes = nil
}

func (p *phpRequestScan) name(i int) int {
	end := i
	for end < len(p.structure) && isPHPNameByte(p.structure[end]) {
		end++
	}
	if next := skipPHPWhitespace(p.structure, end); next >= len(p.structure) || p.structure[next] != '(' {
		p.cast = false
	}
	if before := p.structure[:i]; strings.HasSuffix(before, "->") || strings.HasSuffix(before, "::") {
		return end // a member
	}
	switch strings.ToLower(p.structure[i:end]) {
	case "function":
		p.function, p.captures = true, nil
	case "as":
		f := &p.frame
		f.binding = f.word == "foreach"
	case "and", "or", "xor":
		p.store(&p.frame)
	}
	return end
}

func (p *phpRequestScan) openParen(i int) {
	f := phpRequestFrame{kind: '(', start: i, callback: -1, arg: 1, limited: p.frame.limited, number: p.cast}
	p.cast = false
	last, word := phpTokenBefore(p.structure, i)
	if last >= 0 && p.structure[last] == '&' {
		if prev, name := phpTokenBefore(p.structure, last); name == "fn" {
			last, word = prev, name // arrow returning by reference
		}
	}
	switch {
	case p.calleeAt == i && p.callee != nil:
		f.start, f.callback, f.call, f.limited = -1, 0, p.callee, false
	case p.calleeAt == i:
		f.start, f.limited = -1, !p.resolved[i]
	case word != "":
		p.openCall(&f, last+1-len(word), word, i)
	case last >= 0 && last != p.headerEnd && strings.IndexByte(")]", p.structure[last]) >= 0:
		f.start = -1 // the result of an expression is called
	}
	p.push(f)
}

func (p *phpRequestScan) mayRedirect(start int) bool {
	if start > 0 && p.structure[start-1] == '\\' {
		return false
	}
	if p.redirects == nil {
		redirects := phpMayRedirectUnqualifiedBuiltin(p.code)
		p.redirects = &redirects
	}
	return *p.redirects
}

func (p *phpRequestScan) openCall(f *phpRequestFrame, start int, word string, open int) {
	f.start, f.word = start, word
	if _, number := phpNonStringReturnBuiltins[word]; number {
		f.number = true
	}
	global := StartsPHPFunctionCall(p.structure, start)
	if word == "fn" && global {
		f.vars = p.vars
		p.vars = &phpRequestScope{values: map[string]phpRequestVar{}, outer: p.vars}
		return
	}
	_, first := callbackFirstArgFuncs[word]
	_, later := callbackLaterArgFuncs[word]
	if global && (first || later) {
		f.callback, f.limited = 1, false
		if later {
			f.callback = 2
		}
		f.unsure = p.mayRedirect(start)
		p.nameCallback(f, open+1)
		return
	}
	if p.function {
		// Parameters, or the variables a closure captures.
		f.capture = word == "use"
		if f.capture && p.captures == nil {
			p.captures = map[string]bool{}
		}
		return
	}
	switch word {
	case "function_exists", "is_callable":
		f.unsure = true
	case "foreach":
		v, _ := p.expression(open+1, 0)
		f.eachRef = v.ref
		if v.name != nil {
			f.each = v.name
		} else if v.array != "" && len(v.inputs) > 0 {
			// A check on the whole array is not a check on a particular
			// iteration's key or value. A check in the loop still counts.
			f.each = &phpRequestInput{array: v.ref}
			f.inputs = []*phpRequestInput{f.each}
		}
	default:
		if phpTextFilters[word] || indirectFuncKinds[word] == indirectDecoder || word == "file_get_contents" {
			f.unsure = p.mayRedirect(start)
		}
	}
	if _, unlimited := phpUnlimitedCalls[word]; !unlimited || !global {
		f.limited = true
	}
}

// nameCallback reads the callback if it is the argument at i.
func (p *phpRequestScan) nameCallback(f *phpRequestFrame, i int) {
	if f.arg != f.callback {
		return
	}
	v, end := p.expression(i, 0)
	if end < 0 {
		return
	}
	if end = skipPHPWhitespace(p.structure, end); end < len(p.structure) && (p.structure[end] == ',' || p.structure[end] == ')') {
		f.call = v.name
	}
}

func (p *phpRequestScan) openIndex(i int) {
	f := phpRequestFrame{kind: '[', start: -1, callback: -1, arg: 1, limited: p.frame.limited, listStart: len(p.targets)}
	last, word := phpTokenBefore(p.structure, i)
	if word != "" {
		last -= len(word)
		f.index = last >= 0 && strings.IndexByte("$>:", p.structure[last]) >= 0
	} else {
		f.index = last >= 0 && strings.IndexByte(")]", p.structure[last]) >= 0
	}
	// Input that picks an entry of a list is not the entry.
	f.limited = f.limited || f.index
	p.push(f)
}

func (p *phpRequestScan) openBrace(i int) {
	last, _ := phpTokenBefore(p.structure, i)
	before := p.structure[:last+1]
	if p.brace.at == i || strings.HasSuffix(before, "$") || strings.HasSuffix(before, "->") {
		shell := p.brace.at == i && p.brace.shell
		p.push(phpRequestFrame{
			kind: '"', start: i, callback: -1, arg: 1, shell: shell, limited: p.frame.limited && !shell,
		})
		return
	}
	// A closure reads the old bindings until its own assignment completes.
	// Keep them available for lookup without copying each captured array.
	if !p.function {
		p.endStatement()
	}
	p.push(phpRequestFrame{
		kind: '{', start: -1, callback: -1, arg: 1, vars: p.vars, block: p.block,
	})
	p.blocks++
	p.block = p.blocks
	if p.function {
		local := &phpRequestScope{values: map[string]phpRequestVar{}, captures: p.captures}
		if local.captures != nil {
			local.outer = p.vars
		}
		p.vars = local
		p.function, p.captures = false, nil
	}
}

func (p *phpRequestScan) closeBrace(i int) {
	if p.frame.kind == '"' {
		p.close(i, '"')
		return
	}
	for len(p.parents) > 0 {
		f := p.frame
		p.store(&f)
		if f.kind != '{' {
			// A partial arrow can end without closing its parameter list.
			if f.vars != nil {
				p.vars = f.vars
			}
			p.pop()
			continue
		}
		for j := len(f.saved) - 1; j >= 0; j-- {
			p.vars.restore(f.saved[j])
		}
		p.vars, p.block = f.vars, f.block
		p.pop()
		break
	}
	p.endStatement()
}

func (p *phpRequestScan) close(i int, kind byte) {
	if len(p.parents) == 0 || p.frame.kind != kind {
		return
	}
	f := p.frame
	if f.word == "unset" && len(f.writes) > 0 && !f.limited {
		p.pop()
		// Apply the unsets in the enclosing block so a path around
		// that block still sees the original bindings.
		last, _ := phpTokenBefore(p.structure, f.start)
		if p.frame.kind == '{' && (last < 0 || strings.IndexByte(";{}", p.structure[last]) >= 0) {
			p.frame.writes = append(p.frame.writes, f.writes...)
		}
		return
	}
	p.store(&f)
	if f.word == "fn" && f.vars != nil {
		p.frame = phpRequestFrame{kind: 'a', start: -1, callback: -1, vars: f.vars}
		return
	}
	p.pop()
	// array_filter and similar handlers can take the array before
	// the callback. Only now do we know whether the request named it.
	if f.array != "" && f.callback > 1 && f.call == nil {
		p.input(f.array).uncertain = true
	}
	switch {
	case f.shell:
		v, _ := p.operand(f.start+1, 0)
		v.inputs = f.inputs
		p.runShell(v, f.start)
		return
	case f.callback >= 0:
		// What a function returns is not the input it got.
		if f.call != nil && f.fed {
			p.calls = append(p.calls, phpRequestCall{f.call, f.unsure})
		}
		return
	case f.index:
		return
	}
	if kind == '[' {
		// Only the left side of an assignment or a foreach binding is
		// a list of targets. Nested lists share the outer decision.
		_, direct, _, _ := phpAssignmentOperator(p.structure, skipPHPWhitespace(p.structure, i+1))
		if direct || p.frame.binding {
			for _, in := range p.targets[f.listStart:] {
				in.written = true
			}
			p.targets = p.targets[:f.listStart]
			return
		}
		if p.frame.kind != '[' || p.frame.index {
			p.targets = p.targets[:f.listStart]
		}
	}
	if f.start >= 0 && p.compared(f.start, i+1) {
		checkPHPRequestInputs(f.inputs)
	}
	if !f.number {
		if !f.group() || f.fed || f.array != "" && strings.HasSuffix(p.structure[:skipPHPWhitespaceBack(p.structure, 0, f.start)], "...") {
			f.array = ""
		}
		p.read(f.inputs, f.array)
	}
	switch f.word {
	case "if", "elseif", "while", "for", "foreach":
		p.headerEnd = i
		return
	}
	if kind != '(' || f.start < 0 {
		return
	}
	// ($_GET['a'])(...)
	if next := skipPHPWhitespace(p.structure, i+1); next < len(p.structure) && p.structure[next] == '(' {
		if _, word := phpTokenBefore(p.structure, f.start); word == "new" {
			return
		}
		if v, end := p.operand(f.start, 0); end == i+1 && v.name != nil {
			p.calleeAt, p.callee = next, v.name
		}
	}
}

// compared reports whether the code compares structure[from:to] with a value
// other than an empty one. A test for missing input limits nothing.
func (p *phpRequestScan) compared(from, to int) bool {
	next := skipPHPWhitespace(p.structure, to)
	rest := p.structure[next:]
	if strings.HasPrefix(rest, "==") || strings.HasPrefix(rest, "!=") || strings.HasPrefix(rest, "<>") {
		for next < len(p.structure) && strings.IndexByte("=!<>", p.structure[next]) >= 0 {
			next++
		}
		next = skipPHPWhitespace(p.code, next)
		if next < len(p.code) && isPHPQuote(p.code[next]) {
			return next+1 < len(p.code) && p.code[next+1] != p.code[next]
		}
		end := next
		for end < len(p.code) && isPHPNameByte(p.code[end]) {
			end++
		}
		return !isPHPEmptyConstant(p.code[next:end])
	}
	end := skipPHPWhitespaceBack(p.structure, 0, from)
	before := p.structure[:end]
	if !strings.HasSuffix(before, "==") && !strings.HasSuffix(before, "!=") && !strings.HasSuffix(before, "<>") {
		return false
	}
	for end > 0 && strings.IndexByte("=!<>", p.structure[end-1]) >= 0 {
		end--
	}
	end = skipPHPWhitespaceBack(p.code, 0, end)
	if end > 1 && isPHPQuote(p.code[end-1]) {
		return p.code[end-2] != p.code[end-1]
	}
	_, word := phpTokenBefore(p.code, end)
	return !isPHPEmptyConstant(word)
}

func isPHPEmptyConstant(word string) bool {
	switch strings.ToLower(word) {
	case "null", "false", "true":
		return true
	}
	return false
}

// expression returns the value the expression at i has if it passes request
// input on unchanged, and where it ends. end is -1 if it could not be read.
func (p *phpRequestScan) expression(i, depth int) (v phpRequestVar, end int) {
	if depth > maxPHPRequestDepth {
		return phpRequestVar{}, -1
	}
	if v, end = p.operand(i, depth); end >= 0 {
		next := skipPHPWhitespace(p.structure, end)
		if p.endsExpression(next) {
			return v, end
		}
		if strings.HasPrefix(p.structure[next:], "??") {
			other, last := p.expression(next+2, depth+1)
			if v.name == nil && v.array == "" {
				v = other
			}
			return v, last
		}
	}
	// One branch that passes the input on is enough.
	question := p.question(i)
	if question < 0 {
		return phpRequestVar{}, -1
	}
	v, end = p.expression(question+1, depth+1)
	colon := skipPHPWhitespace(p.structure, max(end, question+1))
	if end < 0 || colon >= len(p.structure) || p.structure[colon] != ':' {
		return phpRequestVar{}, -1
	}
	if colon == skipPHPWhitespace(p.structure, question+1) && p.structure[question+1] == ':' {
		v, _ = p.operand(i, depth) // "a ?: b"
	}
	other, last := p.expression(colon+1, depth+1)
	if v.name == nil && v.array == "" {
		v = other
	}
	return v, last
}

func (p *phpRequestScan) endsExpression(i int) bool {
	if i >= len(p.structure) || strings.IndexByte(";,)]}", p.structure[i]) >= 0 {
		return true
	}
	if p.structure[i] == ':' {
		return !strings.HasPrefix(p.structure[i:], "::")
	}
	for _, word := range []string{"as", "and", "or", "xor"} {
		if _, ok := phpKeywordAt(p.structure, i, word); ok {
			return true
		}
	}
	return false
}

// question finds the "?" of a conditional expression that starts at i.
func (p *phpRequestScan) question(i int) int {
	depth := 0
	for n := 0; i < len(p.structure) && n < maxPHPRequestTokens; i, n = i+1, n+1 {
		switch p.structure[i] {
		case '(', '[':
			depth++
		case ')', ']':
			if depth--; depth < 0 {
				return -1
			}
		case '{', '}', ';':
			return -1
		case ',':
			if depth == 0 {
				return -1
			}
		case ' ', '\t', '\r', '\n':
			i = skipPHPWhitespace(p.structure, i) - 1
		case '?':
			rest := p.structure[i:]
			if strings.HasPrefix(rest, "??") {
				i++
			} else if depth == 0 && !strings.HasPrefix(rest, "?->") {
				return i
			}
		}
	}
	return -1
}

// operand reads one operand. A string is blank here, so the token after it
// ends the operand at once, without a value.
func (p *phpRequestScan) operand(i, depth int) (phpRequestVar, int) {
	i = skipPHPWhitespace(p.structure, i)
	for i < len(p.structure) && strings.IndexByte("@&\\", p.structure[i]) >= 0 {
		i = skipPHPWhitespace(p.structure, i+1)
	}
	if depth > maxPHPRequestDepth {
		return phpRequestVar{}, -1
	}
	if p.endsExpression(i) {
		return phpRequestVar{}, i
	}
	switch c := p.structure[i]; {
	case c == '(':
		if word, end := phpCastAt(p.structure, i); end > 0 {
			if phpNumberCasts[word] {
				return phpRequestVar{}, -1
			}
			return p.operand(end, depth+1)
		}
		v, end := p.expression(i+1, depth+1)
		return v, p.closedAt(end)
	case c == '$':
		base, index, end := p.phpRequestVariable(p.structure, i)
		if base == "" {
			return phpRequestVar{}, -1
		}
		next := skipPHPWhitespace(p.structure, end)
		if _, direct, _, _ := phpAssignmentOperator(p.structure, next); direct {
			return p.expression(next+1, depth+1)
		}
		v := p.lookup(base, index)
		if ref := phpCallableReferenceEnd(p.code, next); ref >= 0 {
			// A callable can carry the function name, never a command string.
			v.leads, v.array = nil, ""
			return v, ref
		}
		return v, end
	case isPHPNameByte(c):
		end := i
		for end < len(p.structure) && isPHPNameByte(p.structure[end]) {
			end++
		}
		next := skipPHPWhitespace(p.structure, end)
		if next >= len(p.structure) || p.structure[next] != '(' {
			return phpRequestVar{}, end
		}
		word := strings.ToLower(p.structure[i:end])
		if body := skipPHPWhitespace(p.structure, next+1); word == "file_get_contents" && body < len(p.structure) && isPHPQuote(p.structure[body]) {
			in := p.input("php://input")
			return phpRequestVar{name: in, leads: in}, p.closedAt(body + len(`'php://input'`))
		}
		if !phpTextFilters[word] && indirectFuncKinds[word] != indirectDecoder || !StartsPHPFunctionCall(p.structure, i) {
			return phpRequestVar{}, -1
		}
		v, last := p.expression(next+1, depth+1)
		v.array = ""
		return v, p.closedAt(last)
	}
	return phpRequestVar{}, -1
}

// closedAt returns the position after the ")" that follows end, or -1.
func (p *phpRequestScan) closedAt(end int) int {
	if end < 0 {
		return -1
	}
	if end = skipPHPWhitespace(p.structure, end); end >= len(p.structure) || p.structure[end] != ')' {
		return -1
	}
	return end + 1
}

// phpCastAt reads a type cast such as "(int)" at open. end is 0 without one.
func phpCastAt(structure string, open int) (word string, end int) {
	start := skipPHPWhitespace(structure, open+1)
	end = start
	for end < len(structure) && isPHPNameByte(structure[end]) {
		end++
	}
	word = strings.ToLower(structure[start:end])
	if _, cast := phpNumberCasts[word]; !cast {
		return "", 0
	}
	if end = skipPHPWhitespace(structure, end); end >= len(structure) || structure[end] != ')' {
		return "", 0
	}
	return word, end + 1
}

// phpNumberCasts lists the type casts. The true ones leave no text.
var phpNumberCasts = map[string]bool{
	"int": true, "integer": true, "float": true, "double": true, "real": true,
	"bool": true, "boolean": true, "unset": true,
	"string": false, "binary": false, "array": false, "object": false,
}

// phpTextFilters return the name in their argument. The decoders do too.
var phpTextFilters = map[string]bool{
	"trim": true, "ltrim": true, "rtrim": true, "strtolower": true, "stripslashes": true, "strval": true,
}

// phpUnlimitedCalls put no limit on the input they get. Any other call may:
// it can be a check of the script or a filter this scan does not know.
var phpUnlimitedCalls = map[string]struct{}{
	"if": {}, "elseif": {}, "while": {}, "for": {}, "foreach": {}, "return": {},
	"echo": {}, "print": {}, "exit": {}, "die": {}, "isset": {}, "empty": {},
	"unset": {}, "array": {}, "list": {}, "and": {}, "or": {}, "xor": {},
	"include": {}, "include_once": {}, "require": {}, "require_once": {},
	"fn": {}, "else": {}, "do": {}, "yield": {}, "throw": {}, "clone": {},
	"function_exists": {}, "is_callable": {}, "is_string": {}, "is_array": {},
	"is_null": {}, "strlen": {}, "count": {}, "trim": {}, "ltrim": {},
	"rtrim": {}, "strtolower": {}, "strtoupper": {}, "stripslashes": {},
	"addslashes": {}, "strval": {}, "base64_decode": {}, "hex2bin": {},
	"str_rot13": {}, "strrev": {}, "gzinflate": {}, "gzuncompress": {},
	"gzdecode": {}, "bzdecompress": {}, "urldecode": {}, "rawurldecode": {},
	"convert_uudecode": {}, "base64_encode": {}, "urlencode": {},
	"rawurlencode": {}, "md5": {}, "sha1": {}, "crc32": {}, "sprintf": {},
	"printf": {}, "implode": {}, "join": {}, "explode": {}, "json_decode": {},
	"json_encode": {}, "serialize": {}, "unserialize": {}, "var_dump": {},
	"print_r": {}, "var_export": {}, "error_log": {}, "file_get_contents": {},
	"eval": {}, "assert": {}, "system": {}, "exec": {}, "shell_exec": {},
	"passthru": {}, "popen": {}, "proc_open": {}, "pcntl_exec": {},
}
