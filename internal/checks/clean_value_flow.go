package checks

import (
	"regexp"
	"strings"
)

// phpValueFlow follows a value that nobody can read in the source, such as
// decoded data or a chain of chr() calls, through one file. The value is harmless only while the file
// stores it and hands it to calls whose result does not carry it. Everything
// this cannot follow counts as harmful.
type phpValueFlow struct {
	view    string  // the file, as phpShortTagViews returns it
	source  string  // its executable code
	code    string  // source without the contents of strings
	owner   []int32 // for each byte, the function whose body holds it, 0 for none
	headers []string
	seen    map[phpTarget]bool
	steps   int // work left, so hostile code cannot keep the cleaner busy
	opaque  bool
}

// phpTarget is what an assignment writes: a variable of one function or a
// property. key is set when it writes one array element with a literal key.
type phpTarget struct {
	name, key string
	property  bool
	owner     int32
}

const (
	phpDecoderNames = `base64_decode|convert_uudecode|gzdecode|gzinflate|gzuncompress|hex2bin|openssl_decrypt|openssl_encrypt` +
		`|rawurldecode|str_rot13|strrev|urldecode|zlib_decode`
	// The arguments, as bits, whose value does not reach the result.
	anyArgument, firstArgument, secondArgument = 0xff, 1, 2
)

var (
	phpDecoderRe = regexp.MustCompile(`(?i)` + phpNotAFunction + `(?:` + phpDecoderNames + `)\s*\(`)
	// A decoder that a hook gets by name, or that reads a literal.
	phpNamedDecoderRe = regexp.MustCompile(`(?i)['"]\\?(?:` + phpDecoderNames + `)['"]|\b(?:` + phpDecoderNames + `)\s*\(\s*['"]`)

	// Access to variables and properties that no search for their name finds.
	phpDynamicNameRe = regexp.MustCompile(`\$\s*[${]|->\s*[${]|\$GLOBALS\b|\|>|(?i:\b(?:compact|get_defined_vars)\s*\()`)
	phpNamespaceRe   = regexp.MustCompile(`(?i)\bnamespace\b`)
	phpFuncHeaderRe  = regexp.MustCompile(`(?i)^function\s*&?\s*(?:` + phpName + `)?\s*\(`)
	phpParameterRe   = regexp.MustCompile(`(?i)\bfunction\s*&?\s*(?:` + phpName + `)?\s*\([^(){};]*$`)
	phpNamedArgRe    = regexp.MustCompile(`[(,]\s*` + phpName + `\s*$`)
	// Words that pass on a value which the same expression also assigns.
	phpGivesAwayRe = regexp.MustCompile(`(?i)\b(?:echo|print|return|yield|throw|exit|die|include|include_once|require|require_once|fn|new|clone)\b`)

	phpTargetRe = regexp.MustCompile(`(?:(\$this\s*->\s*|::\s*\$)|\$)(` + phpName + `)((?:\s*->\s*` + phpName + `|\s*\[[^\[\]]*\])*)\s*$`)
	phpAssignRe = regexp.MustCompile(`^(?:\s*->\s*` + phpName + `|\s*\[[^\[\]]*\])*\s*(?:[.+*/%|&^-]|\*\*|\?\?)?=(?:[^=>]|$)`)
	phpKeyRe    = regexp.MustCompile(`^\s*\[\s*(?:'([\w-]+)'|"([\w-]+)")\s*\]`)

	phpThisRe      = regexp.MustCompile(`\$this\b`)
	phpPlainThisRe = regexp.MustCompile(`(?i)\$this\s*->|(?:\barray\s*\(|\[)\s*&?\s*\$this\s*,|\breturn\s+\$this\s*;`)
	phpDumpRe      = regexp.MustCompile(`(?i)\b(?:debug_zval_refcount|maybe_serialize|print_r|serialize|var_dump|var_export)\s*\(|\(\s*(?:array|object)\s*\)|\bReflection\w+`)

	phpAbsorbingCalls = map[string]int{
		"count": anyArgument, "elseif": anyArgument, "empty": anyArgument, "hash": anyArgument, "hash_equals": anyArgument,
		"hash_hmac": anyArgument, "if": anyArgument, "in_array": anyArgument, "is_array": anyArgument, "is_string": anyArgument,
		"isset": anyArgument, "ltrim": secondArgument, "md5": anyArgument, "rtrim": secondArgument, "sha1": anyArgument,
		"str_ireplace": firstArgument, "str_replace": firstArgument, "strlen": anyArgument, "strpos": firstArgument,
		"strtr": secondArgument, "trim": secondArgument, "unset": anyArgument, "while": anyArgument,
	}
	// Calls whose result is followed in place of their argument.
	phpCarryingCallRe = regexp.MustCompile(`(?i)^(?:` + phpDecoderNames + `|absint|array|explode|implode|intval|json_decode|ltrim|rtrim|strval|substr|trim)$`)
)

func newPHPValueFlow(view, source string) *phpValueFlow {
	f := &phpValueFlow{view: view, source: source, code: stripPHPStringsFromCode(source), seen: map[phpTarget]bool{}, steps: 1 << 22}
	f.owner, f.headers = phpFunctionBodies(f.code)
	f.opaque = phpDynamicNameRe.MatchString(f.code) || strings.Contains(source, "${")
	if phpNamespaceRe.MatchString(f.code) {
		// The namespace's own function runs in place of the built-in one.
		for _, m := range phpFunctionRe.FindAllStringSubmatch(f.code, -1) {
			name := strings.ToLower(m[1])
			f.opaque = f.opaque || phpAbsorbingCalls[name] != 0 || phpCarryingCallRe.MatchString(name)
		}
	}
	return f
}

// phpFunctionBodies returns, for each byte of code, which function body holds
// it, counted from 1, and what stands before each body.
func phpFunctionBodies(code string) (owner []int32, headers []string) {
	owner = make([]int32, len(code))
	var open []int32
	var current int32
	header := -1
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case 'f', 'F':
			if header < 0 && (i == 0 || !isPHPNameByte(code[i-1])) && strings.IndexByte("$>:", lastPHPByte(code, i)) < 0 &&
				phpFuncHeaderRe.MatchString(code[i:min(i+256, len(code))]) {
				header = i
			}
		case ';':
			header = -1
		case '{':
			open = append(open, current)
			if header >= 0 {
				headers = append(headers, code[header:i])
				current = int32(len(headers)) // #nosec G115 -- the caller bounds the file size
				header = -1
			}
		case '}':
			if len(open) > 0 {
				current = open[len(open)-1]
				open = open[:len(open)-1]
			}
		}
		owner[i] = current
	}
	return owner, headers
}

func isPHPNameByte(c byte) bool { return c >= 0x80 || isPHPIdentifierPart(c) }

// phpNameBefore returns where the name that ends at end starts, or end.
func phpNameBefore(code string, end int) int {
	for end > 0 && isPHPNameByte(code[end-1]) {
		end--
	}
	return end
}

// phpCallName returns the lower-case name before the parenthesis at open, and
// where it starts.
func phpCallName(code string, open int) (string, int) {
	end := len(strings.TrimRight(code[:open], " \t\r\n\f\v"))
	at := phpNameBefore(code, end)
	return strings.ToLower(code[at:end]), at
}

// phpAbsorbs reports whether the result of the named call does not carry the
// value of that argument, counted from 0.
func phpAbsorbs(name string, argument int) bool {
	return argument < 8 && phpAbsorbingCalls[name]>>argument&1 == 1
}

// lastPHPByte returns the last byte before end that is not blank, or 0.
func lastPHPByte(code string, end int) byte {
	if text := strings.TrimRight(code[max(0, end-256):end], " \t\r\n\f\v"); text != "" {
		return text[len(text)-1]
	}
	if end > 256 {
		return '$' // Too far away to read, so take the unsafe case.
	}
	return 0
}

// harmless reports whether the value of the expression at pos stays unseen.
func (f *phpValueFlow) harmless(pos int) bool {
	if f.opaque {
		return false
	}
	var targets []phpTarget
	argument, depth, start := 0, 0, 0
	absorbed := false
outward:
	for i := pos - 1; i >= 0; i-- {
		if f.steps--; f.steps < 0 {
			return false
		}
		c := f.code[i]
		if depth > 0 {
			switch c {
			case ')', ']':
				depth++
			case '(', '[':
				depth--
			}
			continue
		}
		switch c {
		case ')', ']':
			depth++
		case ',':
			argument++
		case '.':
			if i >= 2 && f.code[i-2:i+1] == "..." {
				return false
			}
		case ':':
			f.steps -= 256
			if i > 0 && f.code[i-1] != ':' && f.code[i+1] != ':' && phpNamedArgRe.MatchString(f.code[max(0, i-256):i]) {
				return false
			}
		case ';', '{', '}':
			start = i + 1
			// More of the same expression can follow a closure body.
			if next := skipPHPWhitespace(f.code, start); c == '}' && next < pos && !isPHPNameByte(f.code[next]) && strings.IndexByte(`$@(\`, f.code[next]) < 0 {
				return false
			}
			break outward
		case '=':
			if strings.IndexByte("=>", f.code[i+1]) >= 0 || i > 0 && strings.IndexByte("=!<>", f.code[i-1]) >= 0 {
				continue
			}
			f.steps -= 512
			target, at, ok := f.targetBefore(i)
			if !ok {
				return false
			}
			targets = append(targets, target)
			i = at
		case '[':
			// An index selects another value. A list keeps this one.
			if last := lastPHPByte(f.source, i); isPHPNameByte(last) || strings.IndexByte("$)]}'\"`", last) >= 0 {
				return false
			}
			argument = 0
		case '(':
			name, at := phpCallName(f.code, i)
			if name == "" {
				if strings.IndexByte("$)]}'\"`", lastPHPByte(f.source, i)) >= 0 {
					return false
				}
				argument = 0
				continue
			}
			if !f.callsBuiltin(at) {
				return false
			}
			if phpAbsorbs(name, argument) {
				start, absorbed = at, true
				break outward
			}
			if !phpCarryingCallRe.MatchString(name) {
				return false
			}
			i, argument = at, 0
		}
	}
	if depth > 0 || phpGivesAwayRe.MatchString(f.code[start:pos]) || strings.Contains(f.view[start:pos], "<?=") {
		return false
	}
	for _, target := range targets {
		if !f.targetHarmless(target) {
			return false
		}
	}
	return absorbed || len(targets) > 0
}

// callsBuiltin reports whether the name at at is neither a method, a class, a
// declaration nor a function of some namespace.
func (f *phpValueFlow) callsBuiltin(at int) bool {
	before := strings.TrimRight(f.code[max(0, at-256):at], " \t\r\n\f\v")
	if root := strings.TrimSuffix(before, `\`); root != before {
		return root == "" || !isPHPNameByte(root[len(root)-1])
	}
	if before == "" {
		return at <= 256
	}
	word := before[phpNameBefore(before, len(before)):]
	return strings.IndexByte("$>:&", before[len(before)-1]) < 0 && !strings.EqualFold(word, "new") && !strings.EqualFold(word, "function")
}

// targetBefore reads what the assignment whose "=" is at end writes, and
// returns where that starts.
func (f *phpValueFlow) targetBefore(end int) (phpTarget, int, bool) {
	for end > 0 && strings.IndexByte(".?+*/%|&^-", f.code[end-1]) >= 0 {
		end--
	}
	from := max(0, end-512)
	m := phpTargetRe.FindStringSubmatchIndex(f.code[from:end])
	if m == nil {
		return phpTarget{}, 0, false
	}
	target := phpTarget{name: f.code[from+m[4] : from+m[5]], property: m[2] >= 0}
	if !target.property {
		target.owner = f.owner[from+m[0]]
	}
	// A deeper element is found as a part of this one.
	target.key = phpLiteralKey(f.source[from+m[6] : from+m[7]])
	return target, from + m[0], true
}

func phpLiteralKey(code string) string {
	m := phpKeyRe.FindStringSubmatch(code)
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

// targetHarmless reports whether no use of target in the file lets its value
// out.
func (f *phpValueFlow) targetHarmless(target phpTarget) bool {
	if f.seen[target] {
		return true
	}
	f.seen[target] = true
	if target.property {
		if !f.propertyHidden(target.name) {
			return false
		}
	} else if target.owner > 0 && phpByReference(f.headers[target.owner-1], target.name) {
		return false
	}
	for from := 0; ; {
		at := strings.Index(f.source[from:], target.name)
		if at < 0 {
			return true
		}
		if f.steps -= at/16 + 256; f.steps < 0 {
			return false
		}
		at += from
		from = at + len(target.name)
		if at == 0 || isPHPNameByte(f.source[at-1]) || from < len(f.source) && isPHPNameByte(f.source[from]) {
			continue
		}
		before := strings.TrimRight(f.source[max(0, at-64):at], " \t\r\n\f\v")
		if target.property {
			if !strings.HasSuffix(before, "->") && !strings.HasSuffix(before, "::$") {
				continue
			}
		} else if !strings.HasSuffix(before, "$") || strings.HasSuffix(before, "::$") {
			continue
		}
		if !target.property && f.owner[at] != target.owner {
			statement := f.code[max(0, at-4096):at]
			statement = statement[strings.LastIndexAny(statement, ";{}")+1:]
			f.steps -= len(statement)
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(statement)), "global") || len(statement) == 4096 {
				return false
			}
			continue
		}
		if f.code[at] == ' ' {
			return false // The string may pass it to a call this cannot see.
		}
		rest := f.source[from:min(from+256, len(f.source))]
		if strings.HasPrefix(strings.TrimSpace(rest), "::") {
			return false
		}
		if key := phpLiteralKey(rest); target.key != "" && key != "" && key != target.key {
			continue
		}
		if phpAssignRe.MatchString(f.code[from:min(from+256, len(f.code))]) ||
			!target.property && phpParameterRe.MatchString(f.code[max(0, at-512):at]) {
			continue
		}
		if !f.harmless(at) {
			return false
		}
	}
}

// propertyHidden reports whether only code that names the property can read it.
func (f *phpValueFlow) propertyHidden(name string) bool {
	f.steps -= len(f.code) / 4
	hidden := regexp.MustCompile(`(?i:\b(?:private|protected)\b)[^;(){}=]*\$` + regexp.QuoteMeta(name) + `(?:\s*[;,=)]|$)`)
	return hidden.MatchString(f.code) && !phpDumpRe.MatchString(f.code) &&
		len(phpThisRe.FindAllStringIndex(f.code, -1)) == len(phpPlainThisRe.FindAllStringIndex(f.code, -1))
}

// phpByReference reports whether a function header shares the variable name
// with the caller.
func phpByReference(header, name string) bool {
	for from := 0; ; {
		at := strings.Index(header[from:], "$"+name)
		if at < 0 {
			return false
		}
		at += from
		from = at + 1 + len(name)
		variable := strings.TrimRight(header[:at], " \t\r\n\f\v.")
		if (from == len(header) || !isPHPNameByte(header[from])) && strings.HasSuffix(variable, "&") {
			return true
		}
	}
}
