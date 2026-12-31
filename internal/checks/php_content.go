package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/state"
)

// nestedEvalDecodeRe matches the PHP token sequence
// `<eval|assert> [ws] ( [ws] [@] [\] <ident> [ws] (`, with DOTALL so the
// source can have line breaks inside the whitespace gaps. Attackers wedge
// comments or common call modifiers between the sink and decoder; comments and
// strings are stripped before matching so only executable token structure is
// evaluated.
var nestedEvalDecodeRe = regexp.MustCompile(`(?is)\b(eval|assert)\s*\(\s*(?:(?:"\s*"|'\s*')?\s*\.\s*)*@?\s*\\?\s*(\w+)\s*\(`)

// reEvalRequestInput matches eval/assert applied to request input with no
// decoder at all (`eval($_POST['c'])`), the simplest possible shell. Strings
// are stripped before matching, so the superglobal name is what remains.
var reEvalRequestInput = regexp.MustCompile(`(?is)\b(eval|assert)\s*\(\s*(?:(?:"\s*"|'\s*')?\s*\.\s*)*@?\s*\$_(?:post|get|request|cookie)\b`)

// reEvalVarCallee matches eval wrapping a variable function call,
// e.g. `eval($f(...))`. The literal-callee form above cannot capture a
// `$var` callee, yet eval'ing the result of a dynamic function call is a
// near-certain dropper signal in user web directories.
var reEvalVarCallee = regexp.MustCompile(`(?is)\beval\s*\(\s*@?\s*\$\w+\s*\(`)

// evalExecWrapInner lists code-construction primitives that, when wrapped
// directly by eval, indicate dynamic code execution rather than the
// decoder/decompressor chain nestedEvalDecodeRe already covers.
var evalExecWrapInner = map[string]struct{}{
	"create_function":      {},
	"call_user_func":       {},
	"call_user_func_array": {},
}

var callbackFirstArgFuncs = map[string]struct{}{
	"array_map":                  {},
	"call_user_func":             {},
	"call_user_func_array":       {},
	"register_shutdown_function": {},
	"register_tick_function":     {},
}

// callbackExecNames are names that execute code when used as a callback. They
// are RCE regardless of where the call's arguments come from, so they flag
// unconditionally.
var callbackExecNames = map[string]struct{}{
	"assert":          {},
	"call_user_func":  {},
	"create_function": {},
	"eval":            {},
	"exec":            {},
	"passthru":        {},
	"popen":           {},
	"proc_open":       {},
	"shell_exec":      {},
	"system":          {},
}

// callbackDecoderNames are decode/decompress primitives. As a callback they
// only transform data (array_map('base64_decode', $data) returns decoded
// bytes, it executes nothing), so legitimate plugins use them constantly. They
// only signal a dropper when the same call is fed request input; the
// decode-then-eval shape is covered separately by the eval-chain detectors.
var callbackDecoderNames = map[string]struct{}{
	"base64_decode": {},
	"gzinflate":     {},
	"gzuncompress":  {},
	"str_rot13":     {},
}

// reVarVarCall matches a variable-variable or dynamic-expression function
// invocation, e.g. `$$h(...)` or `${$x}(...)`. On its own this shows up in
// some dispatcher code, so it is only treated as an indicator when the same
// line also carries a request superglobal (the RCE shape).
var reVarVarCall = regexp.MustCompile(`(?:\$\$\w+|\$\{[^}]{1,64}\})\s*\(`)

// Goto-obfuscation discrimination. A label an obfuscator generates carries no
// meaning: it is short, or it is a stem plus a counter. A hand-written state
// machine names its labels after what they mean, which is why WordPress core's
// HTML5 insertion-mode labels must not count.
var reGotoLabel = regexp.MustCompile(`(?i)\bgoto\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s*;`)

// reGotoExecSink is the evidence half of the goto heuristic, kept in step with
// the php_goto_obfuscation signature in configs/. call_user_func is absent on
// purpose: plugin loaders dispatch their own callables through it.
var reGotoExecSink = regexp.MustCompile(`(?i)\b(?:eval|assert|create_function|system|exec|passthru|shell_exec|proc_open|popen|pcntl_exec|base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode)(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\r\n]*[\r\n]|#[^\r\n]*[\r\n])*\(` +
	`|(?-i:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b)` +
	`|\$[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]\r\n]+\])*(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\r\n]*[\r\n]|#[^\r\n]*[\r\n])*(?:\)(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\r\n]*[\r\n]|#[^\r\n]*[\r\n])*)?\(` +
	`|\b(?:include|require)(?:_once)?\b(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\r\n]*[\r\n]|#[^\r\n]*[\r\n])*(?:\(\s*)?\$`)

// gotoLabelIsGenerated reports whether a goto label looks machine-generated.
// Digits are the strongest tell (lbl0, x9k, a1); anything shorter than four
// characters cannot carry meaning either.
func gotoLabelIsGenerated(label string) bool {
	if len(label) < 4 {
		return true
	}
	return strings.ContainsAny(label, "0123456789")
}

// includeDangerWrappers are stream wrappers / remote schemes that, as an
// include/require target, mean remote-file inclusion or php://input code
// execution. Matched on the comment-stripped (strings preserved) source.
var includeDangerWrappers = []string{"data://", "php://", "phar://", "http://", "https://", "ftp://"}

var includeKeywords = []string{"include_once", "require_once", "include", "require"}

var (
	pregReplaceCallName        = map[string]struct{}{"preg_replace": {}}
	codeEvalPrimitiveCallNames = map[string]struct{}{"assert": {}, "create_function": {}}
	callUserFuncCallNames      = map[string]struct{}{"call_user_func": {}, "call_user_func_array": {}}
)

// phpContentReadSize bounds the head window read from a PHP file for content
// analysis. Most real PHP is far smaller; the window is large enough that an
// attacker cannot cheaply hide a payload by prepending benign padding.
const phpContentReadSize = 1 << 20 // 1 MiB head window

// phpContentTailSize is also scanned for files larger than the head window so
// a payload appended after >1 MiB of padding is still seen. The two windows
// are scanned together; bounded total memory is head+tail.
const phpContentTailSize = 64 << 10 // 64 KiB tail window

// readPHPContentWindows returns the bytes to analyse for a PHP file: the
// first phpContentReadSize bytes, plus the last phpContentTailSize bytes when
// the file is larger than the head window. tailOffset is -1 when tail is empty.
// EOF before a known size means the file changed during the scan.
func readPHPContentWindows(f io.ReaderAt, size int64) (head, tail []byte, tailOffset int64, readOK bool) {
	tailOffset = -1
	headLen := int64(phpContentReadSize)
	if size >= 0 && size < headLen {
		headLen = size
	}
	headBuf := make([]byte, headLen)
	n, err := f.ReadAt(headBuf, 0)
	if size >= 0 && n != len(headBuf) || err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, -1, false
	}
	head = headBuf[:n]

	if size > int64(phpContentReadSize) {
		tailLen := int64(phpContentTailSize)
		off := size - tailLen
		if off < int64(phpContentReadSize) {
			// Overlap into the head window is fine; it only re-scans bytes.
			off = int64(phpContentReadSize)
			tailLen = size - off
		}
		if tailLen > 0 {
			tailBuf := make([]byte, tailLen)
			tn, terr := f.ReadAt(tailBuf, off)
			if tn != len(tailBuf) || terr != nil && !errors.Is(terr, io.EOF) {
				return nil, nil, -1, false
			}
			tail = tailBuf[:tn]
			tailOffset = off
		}
	}
	return head, tail, tailOffset, true
}

func combinePHPContentWindows(head, tail []byte) []byte {
	if len(tail) == 0 {
		return head
	}
	capacity := len(head) + len(tail)
	raw := make([]byte, 0, capacity)
	raw = append(raw, head...)
	raw = append(raw, tail...)
	return raw
}

func phpCodeOnlyWindows(head, tail []byte) string {
	return phpCodeOnly(string(combinePHPContentWindows(head, tail)))
}

func hasBacktickSuperglobal(code string) bool {
	for i := 0; i < len(code); i++ {
		if code[i] != '`' {
			if end := phpStringEnd(code, i); end > i {
				i = end - 1
			}
			continue
		}

		end := i + 1
		for end < len(code) {
			if code[end] == '\\' && end+1 < len(code) {
				end += 2
				continue
			}
			if code[end] == '`' {
				break
			}
			end++
		}
		if end >= len(code) {
			break
		}
		if containsRequestSuperglobal(code[i+1 : end]) {
			return true
		}
		i = end
	}
	return false
}

// phpNestedScanBudget bounds the bytes one detector reads again for calls
// nested in each other. Ordinary code stays far below it. Past it a detector
// judges the rest of the code as one argument list, which can only report
// more.
const phpNestedScanBudget = 32 << 20

func hasCallbackExecName(code, lower string) bool {
	scanned, noRequestAhead := 0, false
	for i := 0; i < len(lower); {
		if !isPHPNameByte(lower[i]) {
			i++
			continue
		}
		nameStart := i
		for i < len(lower) && isPHPNameByte(lower[i]) {
			i++
		}
		if _, ok := callbackFirstArgFuncs[lower[nameStart:i]]; !ok || !StartsPHPFunctionCall(lower, nameStart) {
			continue
		}
		openParen := skipPHPWhitespace(code, i)
		if openParen >= len(code) || code[openParen] != '(' {
			continue
		}
		firstArg := skipPHPWhitespace(code, openParen+1)
		if firstArg >= len(code) || !isPHPQuote(code[firstArg]) {
			continue
		}
		callbackName, ok := readPHPFunctionString(code, firstArg)
		if !ok {
			continue
		}
		if _, dangerous := callbackExecNames[callbackName]; dangerous {
			return true
		}
		if _, decoder := callbackDecoderNames[callbackName]; decoder && !noRequestAhead {
			closeParen := len(code)
			if scanned < phpNestedScanBudget {
				closeParen = matchingParen(code, openParen)
			}
			if containsRequestSuperglobalExpression(code[openParen:closeParen]) {
				return true
			}
			noRequestAhead = closeParen == len(code)
			scanned += closeParen - openParen
		}
	}
	return false
}

// matchingParen returns the index of the close paren matching the open paren
// at openParen, or len(code) if unbalanced. Quoted strings are skipped so
// parens inside string literals do not throw off the depth count.
func matchingParen(code string, openParen int) int {
	depth := 0
	for i := openParen; i < len(code); i++ {
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			i = phpHeredocEnd(code, bodyStart, label) - 1
			continue
		}
		if isPHPQuote(code[i]) {
			i = skipPHPString(code, i)
			continue
		}
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(code)
}

// Find calls in executable syntax, including interpolated expressions, then
// read their arguments at the same offsets in the original PHP. Literal
// arguments can matter even when the text in them is not itself a call.
type phpExpressions struct {
	code, structure string
}

func phpExpressionsIn(code string) phpExpressions {
	return phpExpressions{code, exposePHPInterpolations(stripPHPStringsKeeping(code, isPHPRequestBodyLiteral), code)}
}

// hasDangerousInclude reports an include/require whose target is request
// input or a remote/stream wrapper -- the LFI/RFI and php://input code-exec
// shapes. Scans the include expression, not the whole line, so unrelated
// request reads or URLs after a static include do not trip the detector.
func (p phpExpressions) hasDangerousInclude() bool {
	searchFrom := 0
	for {
		exprStart, exprEnd, ok := p.nextIncludeExpression(searchFrom)
		if !ok {
			break
		}
		expr := p.code[exprStart:exprEnd]
		if containsIncludeTargetExpression(expr) {
			return true
		}
		exprLower := strings.ToLower(expr)
		for _, w := range includeDangerWrappers {
			if strings.Contains(exprLower, w) {
				return true
			}
		}
		searchFrom = exprEnd
		if searchFrom >= len(p.code) {
			break
		}
	}
	return false
}

// hasCodeEvalPrimitiveWithRequest reports assert()/create_function() fed
// request input. create_function() evals its body argument, so any request
// superglobal inside the call is a code-eval sink. assert() (pre-8.0) only
// evaluates its first argument as PHP when that argument is a string, so the
// argument expression is classified first: expressions that provably yield a
// non-string value (boolean/comparison operators, negation, builtins that
// never return strings) are not code-eval sinks. Anything not provably
// non-string stays flagged, fail closed.
func (p phpExpressions) hasCodeEvalPrimitiveWithRequest() bool {
	code := p.code
	// Whether an unqualified builtin name can be trusted is only consulted on
	// the assert()-with-request-argument path, which almost no file hits.
	// phpMayRedirectUnqualifiedBuiltin tokenizes the whole scan window, so
	// defer that pass until the first time it is actually needed, then cache.
	trustComputed := false
	trustUnqualified := false
	resolveTrust := func() bool {
		if !trustComputed {
			trustUnqualified = !phpMayRedirectUnqualifiedBuiltin(code)
			trustComputed = true
		}
		return trustUnqualified
	}
	searchFrom := 0
	for {
		callStart, openParen, closeParen, ok := nextStandalonePHPCall(p.structure, searchFrom, codeEvalPrimitiveCallNames)
		if !ok {
			break
		}
		name := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(code[callStart:openParen]), `\`))
		exprEnd := closeParen
		if exprEnd < len(code) {
			exprEnd++
		}
		if containsRequestSuperglobal(code[openParen:exprEnd]) {
			if name != "assert" {
				return true
			}
			if closeParen >= len(code) {
				// The call is unbalanced in the scan window, so the
				// argument cannot be classified. Fail closed.
				return true
			}
			args := phpCallArguments(code, openParen+1, closeParen)
			if len(args) > 0 && containsRequestSuperglobal(args[0]) &&
				!phpExpressionYieldsNonString(args[0], resolveTrust()) {
				return true
			}
		}
		searchFrom = nextSearchOffset(closeParen, len(code))
		if searchFrom >= len(code) {
			break
		}
	}
	return false
}

// Precedence ranks for depth-0 binary operators inside an assert() argument,
// lowest precedence first. The lowest-precedence operator present produces
// the expression's final value, so it alone decides whether the result can
// be a string.
const (
	phpRankWordLogical    = 1   // and / or / xor -- boolean result
	phpRankAssign         = 2   // = and compound assignments -- value passes through
	phpRankTernary        = 3   // ?: / ?? / ?-> -- string-capable value
	phpRankLogicalOr      = 4   // || -- boolean result
	phpRankLogicalAnd     = 5   // && -- boolean result
	phpRankBitwiseOr      = 6   // | -- string-capable when both operands are strings
	phpRankBitwiseXor     = 7   // ^ -- string-capable when both operands are strings
	phpRankBitwiseAnd     = 8   // & -- string-capable when both operands are strings
	phpRankComparison     = 9   // == != === !== <> <=> < > <= >= instanceof -- non-string
	phpRankShift          = 10  // << >> -- integer result; tied with . for PHP 7/8 precedence drift
	phpRankConcat         = 10  // . -- string result
	phpRankAdditive       = 12  // + - -- numeric/array result, never string
	phpRankMultiplicative = 13  // * / % -- numeric result
	phpRankPower          = 14  // ** -- numeric result
	phpRankNone           = 100 // no depth-0 binary operator: single atom
)

type phpOperatorValue int

const (
	phpOperatorNone phpOperatorValue = iota
	phpOperatorNonString
	phpOperatorStringCapable
)

// phpExpressionYieldsNonString reports whether a PHP expression provably
// evaluates to a non-string value, so assert() cannot treat it as code.
// trustUnqualified is false when the file declares a namespace or imports a
// function alias, because then an unqualified builtin name can resolve to
// attacker-defined code. Anything unrecognized counts as string-capable.
//
// Wrapping parentheses are peeled in one parser pass so a payload with tens of
// thousands of nested parens cannot exhaust the stack or trigger quadratic
// rescans.
func phpExpressionYieldsNonString(expr string, trustUnqualified bool) bool {
	expr = peelPHPAssertionExpression(expr)
	if expr == "" {
		return false
	}
	switch phpTopLevelOperatorValue(expr) {
	case phpOperatorNonString:
		return true
	case phpOperatorStringCapable:
		return false
	}
	if expr[0] == '!' {
		// Negation of a whole atom is always boolean. Operators inside the
		// negated expression would have been classified above, so this point
		// is only reached for a single negated atom.
		return true
	}
	return phpIsNonStringBuiltinCall(expr, trustUnqualified)
}

func peelPHPAssertionExpression(expr string) string {
	start, end := trimPHPExpressionBounds(expr, 0, len(expr))
	if start >= end || expr[start] != '(' {
		return expr[start:end]
	}

	prefixOpens := phpLeadingParenPositions(expr, start, end)
	if len(prefixOpens) == 0 {
		return expr[start:end]
	}
	matches, ok := phpMatchPrefixParens(expr, start, end, prefixOpens)
	if !ok {
		return expr[start:end]
	}

	innerStart, innerEnd := start, end
	for idx, open := range prefixOpens {
		if open != skipPHPWhitespaceUntil(expr, innerStart, innerEnd) {
			break
		}
		close := matches[idx]
		if close != skipPHPWhitespaceBack(expr, innerStart, innerEnd)-1 {
			break
		}
		innerStart = open + 1
		innerEnd = close
	}
	start, end = trimPHPExpressionBounds(expr, innerStart, innerEnd)
	return expr[start:end]
}

func phpLeadingParenPositions(expr string, start, end int) []int {
	var positions []int
	for {
		start = skipPHPWhitespaceUntil(expr, start, end)
		if start >= end || expr[start] != '(' {
			return positions
		}
		positions = append(positions, start)
		start++
	}
}

func phpMatchPrefixParens(expr string, start, end int, prefixOpens []int) ([]int, bool) {
	matches := make([]int, len(prefixOpens))
	for i := range matches {
		matches[i] = -1
	}

	depth := 0
	for i := start; i < end; i++ {
		if label, bodyStart, ok := phpHeredocOpen(expr, i); ok {
			i = phpHeredocEnd(expr, bodyStart, label) - 1
			continue
		}
		if isPHPQuote(expr[i]) {
			i = skipPHPString(expr, i)
			continue
		}
		switch expr[i] {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return nil, false
			}
			depth--
			if depth < len(matches) && matches[depth] == -1 {
				matches[depth] = i
			}
		}
	}
	if depth != 0 {
		return nil, false
	}
	for _, match := range matches {
		if match == -1 {
			return nil, false
		}
	}
	return matches, true
}

func trimPHPExpressionBounds(expr string, start, end int) (int, int) {
	if start < 0 {
		start = 0
	}
	if end > len(expr) {
		end = len(expr)
	}
	start = skipPHPWhitespaceUntil(expr, start, end)
	end = skipPHPWhitespaceBack(expr, start, end)
	return start, end
}

func skipPHPWhitespaceUntil(expr string, start, end int) int {
	for start < end && isPHPSpace(expr[start]) {
		start++
	}
	return start
}

func skipPHPWhitespaceBack(expr string, start, end int) int {
	for end > start && isPHPSpace(expr[end-1]) {
		end--
	}
	return end
}

// phpTopLevelOperatorValue scans expr outside string literals at paren depth 0
// and returns whether the lowest-precedence operator found has a provably
// non-string result. String-capable operators win ties to keep the classifier
// fail-closed across PHP version precedence differences.
func phpTopLevelOperatorValue(expr string) phpOperatorValue {
	rank := phpRankNone
	value := phpOperatorNone
	observe := func(opRank int, opValue phpOperatorValue) {
		if opRank < rank || (opRank == rank && opValue == phpOperatorStringCapable) {
			rank = opRank
			value = opValue
		}
	}

	depth := 0
	prev := byte(0) // last significant byte
	i := 0
	for i < len(expr) {
		c := expr[i]
		if label, bodyStart, ok := phpHeredocOpen(expr, i); ok {
			observe(phpRankNone, phpOperatorStringCapable)
			i = phpHeredocEnd(expr, bodyStart, label)
			prev = '"'
			continue
		}
		if isPHPQuote(c) {
			i = skipPHPString(expr, i) + 1
			prev = '"'
			continue
		}
		if isPHPSpace(c) {
			i++
			continue
		}
		switch c {
		case '(', '[', '{':
			depth++
			prev = c
			i++
			continue
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
			prev = c
			i++
			continue
		}
		if depth > 0 {
			prev = c
			i++
			continue
		}
		if isPHPIdentifierStart(c) {
			start := i
			for i < len(expr) && isPHPIdentifierPart(expr[i]) {
				i++
			}
			// A word preceded by $, ->, ::, or \ is a variable, member, or
			// namespaced name, never the operator keyword.
			if !isPHPIdentifierPart(prev) && prev != '$' && prev != '>' && prev != ':' && prev != '\\' {
				switch strings.ToLower(expr[start:i]) {
				case "and", "or", "xor":
					observe(phpRankWordLogical, phpOperatorNonString)
				case "instanceof":
					observe(phpRankComparison, phpOperatorNonString)
				}
			}
			prev = expr[i-1]
			continue
		}
		next := byte(0)
		if i+1 < len(expr) {
			next = expr[i+1]
		}
		consumed := 1
		switch c {
		case '=':
			switch next {
			case '=':
				observe(phpRankComparison, phpOperatorNonString)
				consumed = 2
				if i+2 < len(expr) && expr[i+2] == '=' {
					consumed = 3
				}
			case '>':
				// A stray => at depth 0 is not valid expression syntax;
				// treat it like an assignment and fail closed.
				observe(phpRankAssign, phpOperatorStringCapable)
				consumed = 2
			default:
				observe(phpRankAssign, phpOperatorStringCapable)
			}
		case '!':
			if next == '=' {
				observe(phpRankComparison, phpOperatorNonString)
				consumed = 2
				if i+2 < len(expr) && expr[i+2] == '=' {
					consumed = 3
				}
			}
		case '?':
			observe(phpRankTernary, phpOperatorStringCapable)
			if next == '?' {
				consumed = 2
			} else if next == '-' && i+2 < len(expr) && expr[i+2] == '>' {
				consumed = 3
			}
		case '<':
			switch {
			case next == '<':
				observe(phpRankShift, phpOperatorNonString)
				consumed = 2
			case next == '=' && i+2 < len(expr) && expr[i+2] == '>':
				observe(phpRankComparison, phpOperatorNonString)
				consumed = 3
			default:
				observe(phpRankComparison, phpOperatorNonString)
				if next == '=' || next == '>' {
					consumed = 2
				}
			}
		case '>':
			switch next {
			case '>':
				observe(phpRankShift, phpOperatorNonString)
				consumed = 2
			case '=':
				observe(phpRankComparison, phpOperatorNonString)
				consumed = 2
			default:
				observe(phpRankComparison, phpOperatorNonString)
			}
		case '-':
			switch next {
			case '>':
				consumed = 2 // property or method access, not an operator
			case '-':
				consumed = 2 // string increment/decrement is string-capable; fail closed as an atom
			default:
				observe(phpRankAdditive, phpOperatorNonString)
			}
		case '+':
			if next == '+' {
				consumed = 2 // string increment is string-capable; fail closed as an atom
			} else {
				observe(phpRankAdditive, phpOperatorNonString)
			}
		case '|':
			if next == '|' {
				observe(phpRankLogicalOr, phpOperatorNonString)
				consumed = 2
			} else {
				observe(phpRankBitwiseOr, phpOperatorStringCapable)
			}
		case '&':
			if next == '&' {
				observe(phpRankLogicalAnd, phpOperatorNonString)
				consumed = 2
			} else {
				observe(phpRankBitwiseAnd, phpOperatorStringCapable)
			}
		case '^':
			observe(phpRankBitwiseXor, phpOperatorStringCapable)
		case '.':
			if !phpDotBelongsToNumberLiteral(expr, i) {
				observe(phpRankConcat, phpOperatorStringCapable)
			}
		case '*':
			if next == '*' {
				observe(phpRankPower, phpOperatorNonString)
				consumed = 2
			} else {
				observe(phpRankMultiplicative, phpOperatorNonString)
			}
		case '/', '%':
			observe(phpRankMultiplicative, phpOperatorNonString)
		}
		prev = expr[i+consumed-1]
		i += consumed
	}
	return value
}

func phpDotBelongsToNumberLiteral(expr string, dot int) bool {
	if dot > 0 && isPHPDecimalDigit(expr[dot-1]) {
		return phpDotContinuesDecimalLiteral(expr, dot)
	}
	if dot+1 >= len(expr) || !isPHPDecimalDigit(expr[dot+1]) {
		return false
	}
	for i := dot - 1; i >= 0; i-- {
		if isPHPSpace(expr[i]) {
			continue
		}
		switch expr[i] {
		case '(', '[', '{', ',', '?', ':', '=', '!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^', '~':
			return true
		default:
			return false
		}
	}
	return true
}

func phpDotContinuesDecimalLiteral(expr string, dot int) bool {
	for i := dot - 1; i >= 0; i-- {
		if isPHPDecimalDigit(expr[i]) || expr[i] == '_' {
			continue
		}
		switch expr[i] {
		case '.', 'e', 'E', 'x', 'X', 'b', 'B', 'o', 'O':
			return false
		case '+', '-':
			return i == 0 || (expr[i-1] != 'e' && expr[i-1] != 'E')
		default:
			return !isPHPIdentifierPart(expr[i]) && expr[i] != '$' && expr[i] != '\\'
		}
	}
	return true
}

func isPHPDecimalDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

// phpNonStringReturnBuiltins lists PHP builtins (plus the isset/empty
// language constructs) whose return value can never be a string, so feeding
// their result to assert() cannot evaluate attacker input as code. Functions
// that can return a string (filter_var, base64_decode, ...) must never be
// added here.
var phpNonStringReturnBuiltins = map[string]struct{}{
	"isset": {}, "empty": {}, "defined": {},
	"file_exists": {}, "is_file": {}, "is_dir": {}, "is_link": {},
	"is_readable": {}, "is_writable": {}, "is_writeable": {}, "is_executable": {},
	"is_uploaded_file": {},
	"is_numeric":       {}, "is_string": {}, "is_array": {}, "is_int": {},
	"is_integer": {}, "is_long": {}, "is_bool": {}, "is_float": {},
	"is_double": {}, "is_null": {}, "is_object": {}, "is_callable": {},
	"is_iterable": {}, "is_countable": {}, "is_resource": {}, "is_a": {},
	"is_subclass_of": {},
	"in_array":       {}, "array_key_exists": {}, "key_exists": {},
	"property_exists": {}, "method_exists": {}, "function_exists": {},
	"class_exists": {}, "interface_exists": {}, "trait_exists": {}, "enum_exists": {},
	"str_contains": {}, "str_starts_with": {}, "str_ends_with": {},
	"preg_match": {}, "preg_match_all": {},
	"count": {}, "sizeof": {}, "strlen": {}, "mb_strlen": {},
	"strcmp": {}, "strcasecmp": {}, "strncmp": {}, "strncasecmp": {},
	"substr_compare": {}, "version_compare": {}, "hash_equals": {},
	"password_verify": {}, "checkdate": {},
	"ctype_alnum": {}, "ctype_alpha": {}, "ctype_cntrl": {}, "ctype_digit": {},
	"ctype_graph": {}, "ctype_lower": {}, "ctype_print": {}, "ctype_punct": {},
	"ctype_space": {}, "ctype_upper": {}, "ctype_xdigit": {},
}

// phpIsNonStringBuiltinCall reports whether expr is exactly one call to a
// builtin that never returns a string. isset/empty are language constructs
// and cannot be shadowed; other names are trusted only when fully qualified
// (\file_exists) or when the file cannot redirect unqualified names.
func phpIsNonStringBuiltinCall(expr string, trustUnqualified bool) bool {
	i := 0
	qualified := false
	if i < len(expr) && expr[i] == '\\' {
		qualified = true
		i++
	}
	if i >= len(expr) || !isPHPIdentifierStart(expr[i]) {
		return false
	}
	nameStart := i
	for i < len(expr) && isPHPIdentifierPart(expr[i]) {
		i++
	}
	name := strings.ToLower(expr[nameStart:i])
	if _, ok := phpNonStringReturnBuiltins[name]; !ok {
		return false
	}
	open := skipPHPWhitespace(expr, i)
	if open >= len(expr) || expr[open] != '(' {
		return false
	}
	if matchingParen(expr, open) != len(expr)-1 {
		return false
	}
	if name == "isset" || name == "empty" {
		return true
	}
	return qualified || trustUnqualified
}

// phpMayRedirectUnqualifiedBuiltin reports whether the source can make an
// unqualified trusted builtin name resolve to attacker-defined code: namespace
// fallback/shadowing, use-function imports, or same-file global polyfills for
// names that are builtins only on newer PHP versions. Closure captures
// (function () use ($x)), class methods, and trait use inside classes do not
// count.
func phpMayRedirectUnqualifiedBuiltin(code string) bool {
	prev := byte(0) // last significant byte
	classDepth := 0
	var braceStack []bool
	pendingClassScope := false
	importing := false
	i := 0
	for i < len(code) {
		c := code[i]
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			i = phpHeredocEnd(code, bodyStart, label)
			prev = '"'
			continue
		}
		if isPHPQuote(c) {
			i = skipPHPString(code, i) + 1
			prev = '"'
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		switch c {
		case '{':
			braceStack = append(braceStack, pendingClassScope)
			if pendingClassScope {
				classDepth++
			}
			pendingClassScope = false
			prev = c
			i++
			continue
		case '}':
			if len(braceStack) > 0 {
				last := len(braceStack) - 1
				if braceStack[last] && classDepth > 0 {
					classDepth--
				}
				braceStack = braceStack[:last]
			}
			pendingClassScope = false
			prev = c
			i++
			continue
		case ';':
			pendingClassScope = false
			importing = false
		}
		if !isPHPIdentifierStart(c) {
			prev = c
			i++
			continue
		}
		start := i
		for i < len(code) && isPHPIdentifierPart(code[i]) {
			i++
		}
		word := strings.ToLower(code[start:i])
		// Track simple and grouped imports in this pass. Searching to the
		// next semicolon at every "use" is quadratic in incomplete code.
		if importing && word == "function" {
			return true
		}
		guarded := isPHPIdentifierPart(prev) || prev == '$' || prev == '>' || prev == ':' || prev == '\\'
		prev = code[i-1]
		if guarded {
			continue
		}
		switch word {
		case "class", "interface", "trait", "enum":
			pendingClassScope = true
		case "namespace":
			return true
		case "function":
			if classDepth == 0 && phpFunctionDeclarationShadowsNonStringBuiltin(code, i) {
				return true
			}
		case "use":
			if classDepth > 0 {
				continue
			}
			j := skipPHPWhitespace(code, i)
			if j < len(code) && code[j] == '(' {
				continue // closure capture
			}
			importing = true
		}
	}
	return false
}

func phpFunctionDeclarationShadowsNonStringBuiltin(code string, from int) bool {
	i := skipPHPWhitespace(code, from)
	if i < len(code) && code[i] == '&' {
		i = skipPHPWhitespace(code, i+1)
	}
	if i >= len(code) || !isPHPIdentifierStart(code[i]) {
		return false
	}
	start := i
	for i < len(code) && isPHPIdentifierPart(code[i]) {
		i++
	}
	_, shadows := phpNonStringReturnBuiltins[strings.ToLower(code[start:i])]
	return shadows
}

// hasPregReplaceEvalWithRequest reports a preg_replace() call whose pattern
// carries the /e modifier and whose evaluated replacement or subject reads
// request input. The /e modifier (removed in PHP 7.0) evaluates the replacement
// as PHP after backreferences from the subject are interpolated, so pattern-only
// request input is not enough to call this a code-execution sink. Bare /e with
// static arguments is the legacy WordPress serialize-fix / autolink idiom --
// real /e usage, but not a dropper -- so it is gated on request-input
// correlation, the same way the shell, include, and assert detectors here gate
// their sinks.
// Walks the source skipping string literals so a documentation example in a
// string does not trip, then inspects the literal first argument of each call.
func (p phpExpressions) hasPregReplaceEvalWithRequest() bool {
	code := p.code
	searchFrom, scanned := 0, 0
	var anyVariable map[string]struct{}
	for {
		callStart, openParen, closeParen, ok := nextStandalonePHPCall(p.structure, searchFrom, pregReplaceCallName)
		if !ok {
			break
		}
		args := phpCallArguments(code, openParen+1, closeParen)
		if len(args) < 3 || !pregPatternArgumentHasEvalModifier(args[0]) {
			searchFrom = nextSearchOffset(closeParen, len(code))
			continue
		}
		var tainted map[string]struct{}
		if scanned < phpNestedScanBudget {
			tainted = requestTaintedVariablesBefore(code, callStart)
			scanned += callStart
		} else {
			if anyVariable == nil {
				anyVariable = variablesBesideRequestInput(code)
			}
			tainted = anyVariable
		}
		if pregReplacementReadsRequest(args[1], tainted) || phpExpressionReadsRequest(args[2], tainted) {
			return true
		}
		searchFrom = nextSearchOffset(closeParen, len(code))
	}
	return false
}

// variablesBesideRequestInput returns every variable name in code that reads
// request input at all: a superset of what can be tainted anywhere in it.
func variablesBesideRequestInput(code string) map[string]struct{} {
	names := map[string]struct{}{}
	if !containsRequestSuperglobalExpression(code) {
		return names
	}
	for i := 0; i < len(code); i++ {
		if code[i] == '$' {
			if name, _, ok := readPHPVariableName(code, i); ok {
				names[name] = struct{}{}
			}
		}
	}
	return names
}

func pregPatternArgumentHasEvalModifier(expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" || !isPHPQuote(expr[0]) {
		return false
	}
	end := skipPHPString(expr, 0)
	// skipPHPString returns the closing-quote index, or the last index for an
	// unterminated literal. Guard the slice: a quote in the final position
	// leaves no string body to inspect.
	if end <= 0 {
		return false
	}
	return pregPatternHasEvalModifier(expr[1:end])
}

func pregReplacementReadsRequest(expr string, tainted map[string]struct{}) bool {
	if phpExpressionReadsRequest(expr, tainted) {
		return true
	}
	body, _, ok := phpStringLiteralExpression(expr)
	if !ok {
		return false
	}
	return phpExpressionReadsRequest(body, tainted)
}

func phpExpressionReadsRequest(expr string, tainted map[string]struct{}) bool {
	return containsRequestSuperglobalExpression(expr) || phpExpressionReferencesTaintedVariable(expr, tainted)
}

func phpExpressionReferencesTaintedVariable(expr string, tainted map[string]struct{}) bool {
	if len(tainted) == 0 {
		return false
	}
	for i := 0; i < len(expr); i++ {
		if isPHPQuote(expr[i]) {
			i = skipPHPString(expr, i)
			continue
		}
		if expr[i] != '$' {
			continue
		}
		variable, next, ok := readPHPVariableName(expr, i)
		if !ok {
			continue
		}
		if _, found := tainted[variable]; found {
			return true
		}
		i = next - 1
	}
	return false
}

func requestTaintedVariablesBefore(code string, limit int) map[string]struct{} {
	if limit > len(code) {
		limit = len(code)
	}
	if limit <= 0 {
		return nil
	}
	scan := code[:limit]
	taintStack := []map[string]struct{}{{}}
	functionBraceStack := []bool{}
	pendingFunctionScope := false
	for i := 0; i < len(scan); i++ {
		if isPHPQuote(scan[i]) {
			i = skipPHPString(scan, i)
			continue
		}
		if end, ok := phpKeywordAt(scan, i, "function"); ok {
			pendingFunctionScope = true
			i = end - 1
			continue
		}
		switch scan[i] {
		case '{':
			functionBraceStack = append(functionBraceStack, pendingFunctionScope)
			if pendingFunctionScope {
				taintStack = append(taintStack, map[string]struct{}{})
			}
			pendingFunctionScope = false
			continue
		case '}':
			if len(functionBraceStack) > 0 {
				last := len(functionBraceStack) - 1
				if functionBraceStack[last] && len(taintStack) > 1 {
					taintStack = taintStack[:len(taintStack)-1]
				}
				functionBraceStack = functionBraceStack[:last]
			}
			pendingFunctionScope = false
			continue
		case ';':
			pendingFunctionScope = false
		}
		if scan[i] != '$' {
			continue
		}
		variable, next, ok := readPHPVariableName(scan, i)
		if !ok || isRequestSuperglobalVariable(variable) {
			continue
		}
		j := skipPHPWhitespace(scan, next)
		opLen, directAssign, appendAssign, ok := phpAssignmentOperator(scan, j)
		if !ok {
			i = next - 1
			continue
		}
		exprStart := skipPHPWhitespace(scan, j+opLen)
		exprEnd := phpExpressionEnd(scan, exprStart)
		expr := scan[exprStart:exprEnd]
		tainted := taintStack[len(taintStack)-1]
		exprTainted := phpExpressionReadsRequest(expr, tainted)
		switch {
		case directAssign:
			if exprTainted {
				tainted[variable] = struct{}{}
			} else {
				delete(tainted, variable)
			}
		case appendAssign:
			if exprTainted {
				tainted[variable] = struct{}{}
			}
		default:
			if exprTainted {
				tainted[variable] = struct{}{}
			} else {
				delete(tainted, variable)
			}
		}
		i = exprEnd - 1
	}
	return taintStack[len(taintStack)-1]
}

func phpKeywordAt(code string, start int, keyword string) (int, bool) {
	end := start + len(keyword)
	if end > len(code) || !strings.EqualFold(code[start:end], keyword) {
		return 0, false
	}
	if start > 0 {
		prev := code[start-1]
		if isPHPIdentifierPart(prev) || prev == '$' || prev == '>' || prev == ':' || prev == '\\' {
			return 0, false
		}
	}
	if end < len(code) && isPHPIdentifierPart(code[end]) {
		return 0, false
	}
	return end, true
}

func isRequestSuperglobalVariable(variable string) bool {
	switch strings.ToLower(variable) {
	case "_request", "_post", "_get", "_cookie", "_server":
		return true
	default:
		return false
	}
}

func phpStringLiteralExpression(expr string) (string, byte, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" || !isPHPQuote(expr[0]) {
		return "", 0, false
	}
	end := skipPHPString(expr, 0)
	if end <= 0 || end >= len(expr) || expr[end] != expr[0] {
		return "", 0, false
	}
	if skipPHPWhitespace(expr, end+1) != len(expr) {
		return "", 0, false
	}
	return expr[1:end], expr[0], true
}

func phpCallArguments(code string, start, end int) []string {
	if start < 0 {
		start = 0
	}
	if end > len(code) {
		end = len(code)
	}
	if start > end {
		return nil
	}

	var args []string
	argStart := skipPHPWhitespace(code, start)
	depth := 0
	for i := start; i < end; i++ {
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			i = phpHeredocEnd(code, bodyStart, label) - 1
			continue
		}
		if isPHPQuote(code[i]) {
			i = skipPHPString(code, i)
			continue
		}
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				args = append(args, strings.TrimSpace(code[argStart:i]))
				argStart = skipPHPWhitespace(code, i+1)
			}
		}
	}
	if tail := strings.TrimSpace(code[argStart:end]); tail != "" || len(args) > 0 {
		args = append(args, tail)
	}
	return args
}

// pregPatternHasEvalModifier returns true when the PCRE pattern string carries
// an "e" modifier after its closing delimiter.
func pregPatternHasEvalModifier(pat string) bool {
	if len(pat) < 2 {
		return false
	}
	open := pat[0]
	// PHP forbids alphanumeric, backslash, and whitespace delimiters.
	if isPHPIdentifierPart(open) || open == '\\' || open == ' ' {
		return false
	}
	closeDelim := open
	switch open {
	case '(':
		closeDelim = ')'
	case '[':
		closeDelim = ']'
	case '{':
		closeDelim = '}'
	case '<':
		closeDelim = '>'
	}
	idx := strings.LastIndexByte(pat, closeDelim)
	if idx <= 0 {
		return false
	}
	for _, c := range pat[idx+1:] {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
		if c == 'e' {
			return true
		}
	}
	return false
}

func nextIncludeExpression(line string, searchFrom int) (int, int, bool) {
	return phpExpressions{line, line}.nextIncludeExpression(searchFrom)
}

func (p phpExpressions) nextIncludeExpression(searchFrom int) (int, int, bool) {
	line := p.structure
	for i := searchFrom; i < len(line); i++ {
		if end := phpStringEnd(line, i); end > i {
			i = end - 1
			continue
		}
		keywordEnd, ok := includeKeywordEnd(line, i)
		if !ok {
			continue
		}
		exprStart := skipPHPWhitespace(p.code, keywordEnd)
		return exprStart, phpExpressionEnd(p.code, exprStart), true
	}
	return 0, 0, false
}

func includeKeywordEnd(line string, start int) (int, bool) {
	if !canStartIncludeKeyword(line, start) {
		return 0, false
	}
	for _, keyword := range includeKeywords {
		end := start + len(keyword)
		if end > len(line) || !strings.EqualFold(line[start:end], keyword) {
			continue
		}
		if end < len(line) && isPHPIdentifierPart(line[end]) {
			continue
		}
		if precededByFunctionKeyword(line, start) {
			continue
		}
		return end, true
	}
	return 0, false
}

func canStartIncludeKeyword(line string, start int) bool {
	if start == 0 {
		return true
	}
	prev := line[start-1]
	return !isPHPIdentifierPart(prev) && prev != '$' && prev != '>' && prev != ':' && prev != '\\'
}

// precededByFunctionKeyword reports whether the token before start is the
// `function` keyword, i.e. start begins a declared function or method name
// rather than a language construct. PHP 7 allows a reserved word as a method
// name, and a bootstrap method called include() is a common plugin idiom;
// treating that declaration as an include statement makes the method body its
// target expression, so any request input inside the method reads as an
// include of request input.
func precededByFunctionKeyword(line string, start int) bool {
	const kw = "function"
	// Only inspect the separator after a keyword match, never at each byte
	// offset. Separators have no length limit in PHP; each whitespace run is
	// visited at most once per matched keyword, keeping the full scan linear.
	end := skipPHPWhitespaceBack(line, 0, start)
	if end > 0 && line[end-1] == '&' {
		end = skipPHPWhitespaceBack(line, 0, end-1)
	}
	begin := end - len(kw)
	return begin >= 0 && strings.EqualFold(line[begin:end], kw) && canStartIncludeKeyword(line, begin)
}

func phpExpressionEnd(code string, start int) int {
	depth := 0
	for i := start; i < len(code); i++ {
		if end := phpStringEnd(code, i); end > i {
			i = end - 1
			continue
		}
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ';':
			if depth == 0 {
				return i
			}
		case ',':
			if depth == 0 {
				return i
			}
		}
	}
	return len(code)
}

// PHPExecutableCode returns src with inline HTML and PHP comments blanked,
// keeping byte offsets and line breaks, so line-oriented detectors see only
// code PHP would run. src must begin at the start of a file: a window cut from
// the middle can open inside a string or comment and shift which bytes count
// as code.
func PHPExecutableCode(src string) string {
	return stripPHPCommentsFromCode(phpCodeOnly(src))
}

// phpCodeOnly blanks the inline-HTML regions of a PHP source so only the code
// inside <?php ... ?> (and <?= ... ?>) spans is analysed for execution sinks.
// Inline HTML is literal output and cannot execute PHP, so scanning it as code
// only yields false positives: apostrophes in prose ("don't", "you're") desync
// the string scanner, and href URLs, JS backtick template literals, and English
// words like "include"/"require" in markup then read as PHP execution sinks.
//
// HTML bytes become spaces (newlines kept so line-oriented detectors keep their
// line structure); a closing "?>" becomes "; " so it still bounds the preceding
// statement and consecutive <?php?> blocks do not run their expressions
// together. The "?>" scan skips PHP strings, heredoc/nowdoc bodies, and block
// comments so a "?>" inside them does not end PHP mode and blank real code. A
// file with no PHP open tag yields all blanks -- it executes nothing.
func phpCodeOnly(src string) string {
	return canonicalSuperglobalAliases(phpCodeRegions(src))
}

// phpCodeRegions preserves PHP bytes for callers that use the result as a mask.
func phpCodeRegions(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	from := 0
	for block := range phpBlocks(src) {
		blankInlineHTML(&b, src[from:block.start])
		b.WriteString(src[block.start:block.codeEnd])
		// A line comment closed by a tag would otherwise swallow the
		// next block when the comment stripper sees the replaced tag.
		blankInlineHTML(&b, src[block.codeEnd:block.end])
		if block.after > block.end {
			b.WriteString("; ")
		}
		from = block.after
	}
	blankInlineHTML(&b, src[from:])
	return b.String()
}

// A PHP block occupies [tag, after), including its tags. A function inside
// an interpolated string can emit page text and then resume the expression.
type phpBlock struct {
	tag, start, end, after int
	codeEnd                int // before a line comment ended by the closing tag
	nested                 bool
}

func phpBlocks(src string) iter.Seq[phpBlock] {
	return func(yield func(phpBlock) bool) {
		l := phpLexer{modes: []byte{phpModeHTML}}
		var block phpBlock
		for i := 0; i < len(src); {
			mode := l.modes[len(l.modes)-1]
			token, _ := l.lexToken(src, i)
			switch {
			case mode == phpModeHTML && (token.push == phpModeCode || token.pop):
				block = phpBlock{tag: i, start: i + token.width}
			case token.push == phpModeLineComment:
				end := skipPHPLineComment(src, i)
				if strings.HasPrefix(src[end:], "?>") {
					block.codeEnd = i
				}
				i = end
				continue
			case token.push == phpModeHTML || mode == phpModeCode && token.pop:
				block.end, block.after = i, i+token.width
				block.nested = mode == phpModeBrace
				if block.codeEnd == 0 {
					block.codeEnd = i
				}
				if !yield(block) {
					return
				}
			}
			l.advance(src, i, token)
			i += token.width
		}
		if l.modes[len(l.modes)-1] != phpModeHTML {
			block.codeEnd, block.end, block.after = len(src), len(src), len(src)
			yield(block)
		}
	}
}

var reSuperglobalName = regexp.MustCompile(`^(?:'_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV|SESSION)'|"_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV|SESSION)")`)

// phpGaps finds where a run of whitespace and comments ends. It reads each
// comment once, however many aliases could open before or inside it.
type phpGaps struct {
	code        string
	after       map[int]int // end of the gap that goes on behind a comment
	line, block gapSearch
}

// gapSearch remembers that the first terminator behind from is at to.
type gapSearch struct{ from, to int }

func (s *gapSearch) find(code string, i int, terminators ...string) int {
	if i < s.from || i > s.to {
		s.from, s.to = i, len(code)
		for _, t := range terminators {
			if n := strings.Index(code[i:s.to], t); n >= 0 {
				s.to = i + n
			}
		}
	}
	return s.to
}

func (g *phpGaps) end(i int) int {
	var behind []int
	for {
		i = skipPHPWhitespace(g.code, i)
		next := g.commentEnd(i)
		if next < 0 {
			break
		}
		if end, known := g.after[next]; known {
			i = end
			break
		}
		behind = append(behind, next)
		i = next
	}
	for _, next := range behind {
		g.after[next] = i
	}
	return i
}

// commentEnd returns the offset behind the comment at i, or -1. A block
// comment must end at its first terminator; letting it cross that terminator
// can turn a concatenated variable name into a superglobal.
func (g *phpGaps) commentEnd(i int) int {
	rest := g.code[i:]
	switch {
	case strings.HasPrefix(rest, "/*"):
		if end := g.block.find(g.code, i+2, "*/"); end < len(g.code) {
			return end + 2
		}
	case strings.HasPrefix(rest, "#"), strings.HasPrefix(rest, "//"):
		if end := g.line.find(g.code, i, "\n", "\r"); end < len(g.code) {
			return end + 1
		}
	}
	return -1
}

// superglobalAliasAt reads ${'_GET'} or $GLOBALS['_GET'] at i, and returns the
// bounds of its quoted name and its end.
func superglobalAliasAt(g *phpGaps, i int) (nameStart, nameEnd, end int, ok bool) {
	closer := byte('}')
	nameStart = i + len("${")
	if !strings.HasPrefix(g.code[i:], "${") {
		closer = ']'
		nameStart = g.end(i + len("$GLOBALS"))
		if nameStart >= len(g.code) || g.code[nameStart] != '[' {
			return 0, 0, 0, false
		}
		nameStart++
	}
	nameStart = g.end(nameStart)
	name := reSuperglobalName.FindString(g.code[nameStart:])
	if name == "" {
		return 0, 0, 0, false
	}
	nameEnd = nameStart + len(name)
	end = g.end(nameEnd)
	if end >= len(g.code) || g.code[end] != closer {
		return 0, 0, 0, false
	}
	return nameStart, nameEnd, end + 1, true
}

// phpHeredocEnds holds the end of every heredoc in code by the start of its
// body. It answers as phpHeredocEnd does, without reading the body again for
// heredocs nested in each other.
type phpHeredocEnds map[int]int

func indexPHPHeredocEnds(code string) phpHeredocEnds {
	ends := phpHeredocEnds{}
	if strings.Contains(code, "<<<") {
		skipPHPNested(code, phpModeCode, phpHeredoc{}, ends)
	}
	return ends
}

func (e phpHeredocEnds) find(code string, bodyStart int) int {
	if end, ok := e[bodyStart]; ok {
		return end
	}
	return len(code)
}

// canonicalSuperglobalAliases exposes literal superglobal aliases to the
// request-input heuristics. Literal data and comments stay unchanged, including
// escaped dollars and nowdocs. Replacements retain byte and line-break offsets.
func canonicalSuperglobalAliases(code string) string {
	if !strings.Contains(code, "${") && !strings.Contains(code, "$GLOBALS") {
		return code
	}
	// A brace frame is executable interpolation inside a quoted string. A
	// heredoc frame ends at a known offset, not at a quote in its body.
	type mode struct {
		quote byte
		end   int
	}
	modes := []mode{{}}
	gaps := phpGaps{code: code, after: map[int]int{}}
	heredocs := indexPHPHeredocEnds(code)
	var out []byte
	for i := 0; i < len(code); {
		current := modes[len(modes)-1]
		if current.end != 0 && i >= current.end {
			modes = modes[:len(modes)-1]
			continue
		}
		inString := current.quote != 0 && current.quote != '{'
		if inString {
			switch {
			case code[i] == '\\':
				i += 2
				continue
			case current.end == 0 && code[i] == current.quote:
				modes = modes[:len(modes)-1]
				i++
				continue
			case strings.HasPrefix(code[i:], "{$"):
				modes = append(modes, mode{quote: '{'})
				i++
				continue
			case !strings.HasPrefix(code[i:], "${"):
				i++
				continue
			}
		} else {
			if _, body, ok := phpHeredocOpen(code, i); ok {
				end := heredocs.find(code, body)
				if strings.Contains(code[i:body], "'") {
					i = end
				} else {
					modes = append(modes, mode{quote: '\n', end: end})
					i = body
				}
				continue
			}
			if code[i] == '\'' {
				i = skipPHPString(code, i) + 1
				continue
			}
			if code[i] == '"' || code[i] == '`' {
				modes = append(modes, mode{quote: code[i]})
				i++
				continue
			}
			if strings.HasPrefix(code[i:], "/*") {
				end := strings.Index(code[i+2:], "*/")
				if end < 0 {
					break
				}
				i += end + 4
				continue
			}
			if isPHPLineCommentStart(code, i) {
				i = skipPHPLineComment(code, i)
				continue
			}
			if current.quote == '{' {
				switch code[i] {
				case '{':
					modes = append(modes, mode{quote: '{'})
				case '}':
					modes = modes[:len(modes)-1]
				}
			}
		}
		if code[i] == '$' && (strings.HasPrefix(code[i:], "${") || strings.HasPrefix(code[i:], "$GLOBALS")) {
			if nameStart, nameEnd, aliasEnd, ok := superglobalAliasAt(&gaps, i); ok {
				name := "$" + code[nameStart+1:nameEnd-1]
				if out == nil {
					out = []byte(code)
				}
				start, end := i, aliasEnd
				at := end - len(name)
				if len(modes) > 1 {
					// Retain interpolation delimiters so later string masking
					// cannot mistake nested quotes for the outer closing quote.
					start, end = nameStart, nameEnd
					at = start
				} else {
					for strings.ContainsAny(code[at:at+len(name)], "\r\n") {
						at--
					}
				}
				for j := start; j < end; j++ {
					if out[j] != '\n' && out[j] != '\r' {
						out[j] = ' '
					}
				}
				copy(out[at:], name)
				i = aliasEnd
				continue
			}
			if inString {
				modes = append(modes, mode{quote: '{'})
				i += 2
				continue
			}
		}
		i++
	}
	if out == nil {
		return code
	}
	return string(out)
}

// blankInlineHTML writes s as spaces, preserving newlines so line-based
// detectors keep their line boundaries across blanked template text.
func blankInlineHTML(b *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			b.WriteByte(s[i])
		} else {
			b.WriteByte(' ')
		}
	}
}

func nextStandalonePHPCall(code string, searchFrom int, names map[string]struct{}) (int, int, int, bool) {
	for i := searchFrom; i < len(code); i++ {
		if isPHPQuote(code[i]) {
			i = skipPHPString(code, i)
			continue
		}

		nameStart := i
		if code[i] == '\\' {
			if i+1 >= len(code) || !isPHPIdentifierStart(code[i+1]) || !canStartGlobalPHPFunction(code, i) {
				continue
			}
			nameStart = i + 1
		} else if !isPHPIdentifierStart(code[i]) || !canStartPHPFunctionName(code, i) {
			continue
		}

		nameEnd := nameStart + 1
		for nameEnd < len(code) && isPHPIdentifierPart(code[nameEnd]) {
			nameEnd++
		}
		if _, ok := names[strings.ToLower(code[nameStart:nameEnd])]; !ok {
			i = nameEnd - 1
			continue
		}

		openParen := skipPHPWhitespace(code, nameEnd)
		if openParen >= len(code) || code[openParen] != '(' {
			i = nameEnd - 1
			continue
		}
		return i, openParen, matchingParen(code, openParen), true
	}
	return 0, 0, 0, false
}

func nextSearchOffset(pos, codeLen int) int {
	if pos >= codeLen {
		return codeLen
	}
	return pos + 1
}

var requestSuperglobalNames = []string{"$_request", "$_post", "$_get", "$_cookie", "$_server"}

// includeTargetSuperglobalNames omits $_SERVER path keys: including a path
// built from the server document root or script filename is the standard
// WordPress bootstrap idiom, not an LFI/RFI primitive. Header-derived
// $_SERVER keys are handled separately below.
var includeTargetSuperglobalNames = []string{"$_request", "$_post", "$_get", "$_cookie"}

func containsRequestSuperglobal(code string) bool {
	return containsAnySuperglobal(code, requestSuperglobalNames)
}

func containsAnySuperglobal(code string, names []string) bool {
	code = strings.ToLower(code)
	for _, requestVar := range names {
		searchFrom := 0
		for {
			pos := strings.Index(code[searchFrom:], requestVar)
			if pos < 0 {
				break
			}
			end := searchFrom + pos + len(requestVar)
			if end >= len(code) || !isPHPIdentifierPart(code[end]) {
				return true
			}
			searchFrom = end
		}
	}
	return false
}

// PHP single-quoted strings do not interpolate variables, but double-quoted
// strings do. The decoder callback gate needs that distinction so a literal
// '$_POST' data value does not look like request input.
func containsRequestSuperglobalExpression(code string) bool {
	return containsSuperglobalExpression(code, requestSuperglobalNames)
}

// containsIncludeTargetExpression reports whether an include/require target
// expression reads an attacker-controlled superglobal. Non-header $_SERVER
// path keys are left alone (see includeTargetSuperglobalNames).
func containsIncludeTargetExpression(code string) bool {
	return containsSuperglobalExpression(code, includeTargetSuperglobalNames) ||
		containsServerHeaderIncludeExpression(code)
}

func containsSuperglobalExpression(code string, names []string) bool {
	start := 0
	for i := 0; i < len(code); i++ {
		if !isPHPQuote(code[i]) {
			continue
		}
		if containsAnySuperglobal(code[start:i], names) {
			return true
		}
		end := skipPHPString(code, i)
		if code[i] == '"' && containsAnySuperglobal(code[i:end+1], names) {
			return true
		}
		i = end
		start = end + 1
	}
	return containsAnySuperglobal(code[start:], names)
}

func containsServerHeaderIncludeExpression(code string) bool {
	for i := 0; i < len(code); i++ {
		if isPHPQuote(code[i]) {
			end := skipPHPString(code, i)
			if code[i] == '"' && end > i && containsServerHeaderReference(code[i+1:end]) {
				return true
			}
			i = end
			continue
		}
		dangerous, next, ok := serverIncludeReferenceAt(code, i)
		if !ok {
			continue
		}
		if dangerous {
			return true
		}
		i = next - 1
	}
	return false
}

func containsServerHeaderReference(code string) bool {
	for i := 0; i < len(code); i++ {
		dangerous, next, ok := serverIncludeReferenceAt(code, i)
		if !ok {
			continue
		}
		if dangerous {
			return true
		}
		i = next - 1
	}
	return false
}

func serverIncludeReferenceAt(code string, start int) (bool, int, bool) {
	const serverName = "$_server"
	end := start + len(serverName)
	if end > len(code) || !strings.EqualFold(code[start:end], serverName) {
		return false, start, false
	}
	if end < len(code) && isPHPIdentifierPart(code[end]) {
		return false, start, false
	}

	bracket := skipPHPWhitespace(code, end)
	if bracket >= len(code) || code[bracket] != '[' {
		return true, end, true
	}
	keyStart := skipPHPWhitespace(code, bracket+1)
	if keyStart >= len(code) {
		return true, len(code), true
	}
	if isPHPQuote(code[keyStart]) {
		keyEnd := skipPHPString(code, keyStart)
		key := phpStringLiteralValue(code, keyStart, keyEnd)
		next := skipPHPWhitespace(code, keyEnd+1)
		if next < len(code) && code[next] == ']' {
			return isAttackerControlledServerKey(key), next + 1, true
		}
		return true, next, true
	}
	if isPHPIdentifierStart(code[keyStart]) {
		keyEnd := keyStart + 1
		for keyEnd < len(code) && isPHPIdentifierPart(code[keyEnd]) {
			keyEnd++
		}
		key := code[keyStart:keyEnd]
		next := skipPHPWhitespace(code, keyEnd)
		if next < len(code) && code[next] == ']' {
			return isAttackerControlledServerKey(key), next + 1, true
		}
		return true, next, true
	}
	return true, keyStart + 1, true
}

func phpStringLiteralValue(code string, start, end int) string {
	var b strings.Builder
	quote := code[start]
	for i := start + 1; i < end; i++ {
		if code[i] != '\\' || i+1 >= end {
			b.WriteByte(code[i])
			continue
		}
		i++
		esc := code[i]
		if quote == '\'' {
			if esc == '\'' || esc == '\\' {
				b.WriteByte(esc)
			} else {
				b.WriteByte('\\')
				b.WriteByte(esc)
			}
			continue
		}
		switch esc {
		case 'x', 'X':
			if i+1 >= end || !isHexDigit(code[i+1]) {
				b.WriteByte('\\')
				b.WriteByte(esc)
				continue
			}
			value := hexVal(code[i+1])
			i++
			if i+1 < end && isHexDigit(code[i+1]) {
				value = value*16 + hexVal(code[i+1])
				i++
			}
			// #nosec G115 -- PHP hex string escapes are at most one byte.
			b.WriteByte(byte(value))
		case 'u':
			if i+2 >= end || code[i+1] != '{' || !isHexDigit(code[i+2]) {
				b.WriteByte('\\')
				b.WriteByte(esc)
				continue
			}
			value := 0
			j := i + 2
			for ; j < end && isHexDigit(code[j]) && value <= 0x10ffff; j++ {
				value = value*16 + hexVal(code[j])
			}
			if j >= end || code[j] != '}' {
				b.WriteByte('\\')
				b.WriteByte(esc)
				continue
			}
			if value > 0x10ffff {
				b.WriteByte('\\')
				b.WriteByte(esc)
				continue
			}
			// #nosec G115 -- value is capped at the largest valid Unicode code point.
			b.WriteRune(rune(value))
			i = j
		case '0', '1', '2', '3', '4', '5', '6', '7':
			value := int(esc - '0')
			digits := 1
			for i+1 < end && digits < 3 && code[i+1] >= '0' && code[i+1] <= '7' {
				value = value*8 + int(code[i+1]-'0')
				i++
				digits++
			}
			// #nosec G115 -- PHP octal string escapes are byte escapes.
			b.WriteByte(byte(value))
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case 'e':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case '\\', '$', '"':
			b.WriteByte(esc)
		default:
			b.WriteByte('\\')
			b.WriteByte(esc)
		}
	}
	return b.String()
}

func isAttackerControlledServerKey(key string) bool {
	key = strings.ToUpper(strings.TrimSpace(key))
	if strings.HasPrefix(key, "HTTP_") {
		return true
	}
	switch key {
	case "CONTENT_LENGTH", "CONTENT_TYPE", "PHP_AUTH_DIGEST", "PHP_AUTH_PW", "PHP_AUTH_USER":
		return true
	default:
		return false
	}
}

func canStartGlobalPHPFunction(code string, slash int) bool {
	if slash == 0 {
		return true
	}
	prev := code[slash-1]
	return !isPHPNameByte(prev) && prev != '$' && prev != '>' && prev != ':' && prev != '\\'
}

func canStartPHPFunctionName(code string, start int) bool {
	if start == 0 {
		return true
	}
	prev := code[start-1]
	return !isPHPNameByte(prev) && prev != '$' && prev != '>' && prev != ':' && prev != '\\'
}

// CheckPHPContent scans new/suspicious PHP files for obfuscation patterns,
// remote payload fetching, and eval chains. This is designed to catch droppers
// like the LEVIATHAN attack's file.php and files.php that use goto spaghetti,
// hex-encoded strings, and call_user_func with string-built function names.
//
// This check scans PHP files in directories that shouldn't normally contain
// user-authored PHP: wp-content/languages, wp-content/upgrade, wp-content/mu-plugins,
// and also checks any PHP files flagged by the file index as new.
// phpFileStamp is the cheap content-version key for a scanned PHP file. A file
// whose stamp matches the previous cycle is treated as unchanged.
type phpFileStamp struct {
	Mtime int64 `json:"m"`
	Size  int64 `json:"s"`
	// Unlike mtime, change time cannot be restored by a file's owner.
	Dev   uint64 `json:"d,omitempty"`
	Inode uint64 `json:"i,omitempty"`
	Ctime int64  `json:"c,omitempty"`
}

func phpFileStampOf(info os.FileInfo) phpFileStamp {
	stamp := phpFileStamp{Mtime: info.ModTime().Unix(), Size: info.Size()}
	if id, ok := selfWriteIdentityFromFileInfo(info); ok {
		stamp.Dev, stamp.Inode = id.Device, id.Inode
		stamp.Ctime = id.ChangeSec*1_000_000_000 + id.ChangeNsec
	}
	return stamp
}

// phpContentNow is indirected so tests can treat fixtures they just wrote as
// settled without sleeping out the change-time window.
var phpContentNow = time.Now

func (stamp phpFileStamp) cacheableAt(start time.Time) bool {
	// Missing identity must fail closed, including legacy mtime+size entries.
	// A recent read cannot authorize future skips: Linux can give a later
	// write the same coarse ctime. Wait a full second before the clean read,
	// also covering filesystems with whole-second timestamps. Do not sleep in
	// the scan; a later visit will read the file again and can then cache it.
	return stamp.Inode != 0 && stamp.Ctime != 0 &&
		time.Unix(0, stamp.Ctime).Before(start.Add(-time.Second))
}

// phpContentCache maps a file path to the stamp it carried when last confirmed
// clean. Only clean files are stored, so a present, matching entry means
// "unchanged and previously produced no finding."
type phpContentCache map[string]phpFileStamp

func loadPHPContentCache(stateDir string) phpContentCache {
	cache := phpContentCache{}
	if stateDir == "" {
		return cache
	}
	data, err := osFS.ReadFile(filepath.Join(stateDir, "phpcontentcache.json"))
	if err == nil {
		_ = json.Unmarshal(data, &cache)
	}
	return cache
}

func savePHPContentCache(stateDir string, cache phpContentCache) {
	if stateDir == "" {
		return
	}
	data, _ := json.Marshal(cache)
	tmpPath := filepath.Join(stateDir, "phpcontentcache.json.tmp")
	_ = os.WriteFile(tmpPath, data, 0600)
	_ = os.Rename(tmpPath, filepath.Join(stateDir, "phpcontentcache.json"))
}

// A timed-out check can outlive the runner's drain grace. Only the latest
// host scan may publish its snapshot; an older scan must not restore clean
// stamps that its successor invalidated. Account and audit scans do not write
// this cache and therefore do not take ownership away from a host scan.
var phpContentCacheWriter struct {
	sync.Mutex
	generation uint64
}

func beginPHPContentCacheRun() uint64 {
	phpContentCacheWriter.Lock()
	defer phpContentCacheWriter.Unlock()
	phpContentCacheWriter.generation++
	return phpContentCacheWriter.generation
}

func savePHPContentCacheRun(stateDir string, scan *phpContentScan, generation uint64) {
	phpContentCacheWriter.Lock()
	defer phpContentCacheWriter.Unlock()
	if generation == phpContentCacheWriter.generation {
		savePHPContentCache(stateDir, scan.merged())
	}
}

// phpContentHostScanCount drives a periodic forced full rescan that bypasses
// the content cache, mirroring the file-index cadence. This remains a backstop
// for filesystems whose metadata does not reliably distinguish content changes.
var phpContentHostScanCount int32

// phpContentAccountScanCount keeps account-scoped scans from consuming the
// host-wide full-rescan cadence. Account scans are subsets and never save the
// shared cache, so mixing the counters can make the host-wide backstop miss its
// intended cycle.
var phpContentAccountScanCount int32

func phpContentForceFull(ctx context.Context) bool {
	if AccountFromContext(ctx) != "" {
		return atomic.AddInt32(&phpContentAccountScanCount, 1)%6 == 0
	}
	return atomic.AddInt32(&phpContentHostScanCount, 1)%6 == 0
}

// phpContentScan carries the per-cycle cache state through the recursive walk.
// prev holds prior clean stamps not yet invalidated by this run; next holds
// files confirmed clean during this run.
type phpContentScan struct {
	cfg       *config.Config
	prev      phpContentCache
	next      phpContentCache
	forceFull bool
	// visited holds directories whose full entry list this run read. Their
	// prior stamps are authoritative-by-absence: a cached file the walk did
	// not see again is gone. Everything else is simply unreached.
	visited map[string]bool
	// attempted records whether rolling coverage can move past each path.
	attempted map[string]bool
}

func newPHPContentScan(cfg *config.Config, prev phpContentCache, forceFull bool) *phpContentScan {
	if prev == nil {
		prev = phpContentCache{}
	}
	return &phpContentScan{
		cfg:       cfg,
		prev:      prev,
		next:      phpContentCache{},
		forceFull: forceFull,
		visited:   map[string]bool{},
		attempted: map[string]bool{},
	}
}

// merged is the cache to persist after a run that may have been cut short. It
// keeps every stamp confirmed this cycle and carries forward prior stamps from
// directories the run never finished reading. A run that walked a directory
// prunes what vanished from it; a run that never reached one leaves its files
// cached so the next cycle does not re-read the whole host from scratch.
func (s *phpContentScan) merged() phpContentCache {
	out := make(phpContentCache, len(s.next)+len(s.prev))
	for path, stamp := range s.prev {
		// The periodic forced pass must also expire stamps outside its fixed
		// directories, so rolling coverage re-reads them on its next visit.
		if s.forceFull || s.visited[filepath.Dir(path)] {
			continue
		}
		out[path] = stamp
	}
	for path, stamp := range s.next {
		out[path] = stamp
	}
	return out
}

// pruneMissing drops cached stamps under roots for paths that are no longer on
// disk. Enumeration can omit unreadable directories and remapped extensions,
// so absence from its list alone is not proof that a cached path is gone.
func (s *phpContentScan) pruneMissing(roots []string, present []string) {
	live := make(map[string]struct{}, len(present))
	for _, path := range present {
		live[path] = struct{}{}
	}
	for path := range s.prev {
		if _, ok := live[path]; ok {
			continue
		}
		for _, root := range roots {
			if strings.HasPrefix(path, root+string(filepath.Separator)) {
				if _, err := osFS.Stat(path); os.IsNotExist(err) {
					delete(s.prev, path)
				}
				break
			}
		}
	}
}

// accountDocRootsComplete lists an account's document roots: public_html plus the
// addon-domain directories beside it, skipping the mail, control and temp
// directories that never serve web content.
func accountDocRootsComplete(homeDir string) ([]string, bool) {
	docRoots := []string{filepath.Join(homeDir, "public_html")}
	subDirs, err := osFS.ReadDir(homeDir)
	for _, sd := range subDirs {
		if sd.IsDir() && sd.Name() != "public_html" && accountContentDir(sd.Name()) {
			docRoots = append(docRoots, filepath.Join(homeDir, sd.Name()))
		}
	}
	return docRoots, err == nil || os.IsNotExist(err)
}

const suspiciousPHPMaxDepth = 4

// suspiciousPHPDirs are the directories of a document root that should not
// contain user PHP.
func suspiciousPHPDirs(docRoot string) []string {
	return []string{
		filepath.Join(docRoot, "wp-content", "languages"),
		filepath.Join(docRoot, "wp-content", "upgrade"),
		filepath.Join(docRoot, "wp-content", "mu-plugins"),
		filepath.Join(docRoot, "wp-content", "plugins"),
		filepath.Join(docRoot, "wp-content", "themes"),
	}
}

func CheckPHPContent(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	homeDirs := scanHomeDirsWithCoverage(ctx, "php_content")

	forcedFull := phpContentForceFull(ctx) || scanForceContent(ctx)
	persistCache := AccountFromContext(ctx) == "" && !scanForceContent(ctx)
	var cacheGeneration uint64
	if persistCache {
		cacheGeneration = beginPHPContentCacheRun()
	}
	scan := newPHPContentScan(cfg, loadPHPContentCache(cfg.StatePath), forcedFull)

	// A run cut short still falls through to the cache write below, so the
	// stamps it confirmed are not thrown away with the rest of the cycle.
accounts:
	for _, homeEntry := range homeDirs {
		if ctx.Err() != nil {
			break
		}
		if !homeEntry.IsDir() {
			continue
		}
		homeDir := scanHomeDirPath(homeEntry)
		docRoots, complete := accountDocRootsComplete(homeDir)
		if !complete {
			markCheckIncomplete(ctx, "php_content")
		}

		for _, docRoot := range docRoots {
			for _, dir := range suspiciousPHPDirs(docRoot) {
				scan.scanDir(ctx, dir, suspiciousPHPMaxDepth, phpHandlerOverlay{}, &findings)
				if ctx.Err() != nil {
					break accounts
				}
			}
		}
	}

	if rollingContentEnabled(ctx, cfg, forcedFull) {
		rollingContentPass(ctx, cfg, scan, homeDirs, &findings)
	}

	// Persist on every host-wide run, including one cut short by the check
	// budget: scan.merged() carries forward the stamps for directories this run
	// never read, so a host too large to finish in one cycle still makes
	// progress instead of re-reading everything next cycle. An account-scoped
	// run (account_scan) only walks one account, so its stamps must not
	// overwrite the host-wide cache. A forced-content scan (ForceContent=true)
	// re-reads every file regardless of the cache, so scan.next reflects only
	// the files visited this run and must not overwrite the host-wide live cache.
	if persistCache {
		savePHPContentCacheRun(cfg.StatePath, scan, cacheGeneration)
	}

	return findings
}

// scanDirForObfuscatedPHP scans dir without the content cache: every PHP file
// is read and analysed. Used where caching does not apply (no prior cycle to
// compare against).
func scanDirForObfuscatedPHP(ctx context.Context, dir string, maxDepth int, cfg *config.Config, findings *[]alert.Finding) {
	newPHPContentScan(cfg, nil, true).scanDir(ctx, dir, maxDepth, phpHandlerOverlay{}, findings)
}

// markPHPContentReadError names the path in a scan of found sites, where the
// report lists it, and marks the scheduled check incomplete anywhere else.
func markPHPContentReadError(ctx context.Context, path string, err error) {
	if g := siteReadGapsFrom(ctx); g != nil {
		g.addError(path, err)
		return
	}
	markTenantReadError(ctx, "php_content", err)
}

// scanDir recursively scans dir for PHP files with malicious content patterns.
// A file that was clean last cycle and has an unchanged stable stamp skips the
// read+parse, unless this is a forced full rescan. Files that produce a finding
// are never cached, so they re-surface on every cycle for the alert pipeline.
func (s *phpContentScan) scanDir(ctx context.Context, dir string, maxDepth int, overlay phpHandlerOverlay, findings *[]alert.Finding) {
	if ctx.Err() != nil {
		return
	}
	if maxDepth <= 0 {
		return
	}
	entries, err := readAccountDir(ctx, dir)
	if err != nil {
		markPHPContentReadError(ctx, dir, err)
		// A directory that is gone has no files left to cache. One we cannot
		// read may still hold them, so its stamps stay.
		if os.IsNotExist(err) {
			s.visited[dir] = true
		}
		return
	}

	// Layer this directory's .htaccess PHP handler remappings onto the set
	// inherited from parent directories. An attacker who maps a non-PHP
	// extension to the PHP interpreter (the LEVIATHAN .htaccess trick) or who
	// SetHandlers the whole directory must not be able to hide executable PHP
	// behind a name the stock handler would not run. Read once per directory.
	if accountSitesFrom(ctx) != nil {
		// After a failed read scanFile reads the file itself and names it.
		overlay, _ = overlay.mergeHandlerFile(readTenantHtaccessBounded("/", dir))
	} else {
		overlay, _ = overlay.mergeDirHtaccess(dir)
	}

	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		name := entry.Name()
		fullPath := filepath.Join(dir, name)

		// Check suppressed paths (bypassed for explicit full-scan / audit requests).
		suppressed := false
		if scanRespectsIgnores(ctx, s.cfg) {
			for _, ignore := range s.cfg.Suppressions.IgnorePaths {
				if matchGlob(fullPath, ignore) {
					suppressed = true
					break
				}
			}
		}
		if suppressed {
			continue
		}

		if entry.IsDir() {
			if nestedSite(ctx, fullPath) {
				continue
			}
			s.scanDir(ctx, fullPath, maxDepth-1, overlay, findings)
			continue
		}

		if accountSitesFrom(ctx) != nil && !entry.Type().IsRegular() {
			continue
		}
		s.scanFile(ctx, fullPath, overlay, findings)
	}
	s.visited[dir] = true
}

// scanFile content-analyses one PHP file using the same cache, size-guard, and
// finding logic as scanDir's per-entry loop. It re-stats fullPath (it no longer
// has the DirEntry) and decides whether it is PHP source or executes under the
// overlay. Files that produce a finding are never cached, so they re-surface
// each cycle for the alert pipeline. scanDir calls this for every non-directory
// entry; the rolling driver calls it for each path in its bounded slice.
func (s *phpContentScan) scanFile(ctx context.Context, fullPath string, overlay phpHandlerOverlay, findings *[]alert.Finding) (covered bool) {
	// Once attempted, only a fresh clean result may retain a stamp. Rolling
	// and interrupted directory walks cannot rely on directory completion to
	// invalidate a finding, read failure, or an earlier read in the same run.
	s.attempted[fullPath] = false
	previous, cached := s.prev[fullPath]
	delete(s.next, fullPath)
	defer func() {
		s.attempted[fullPath] = covered
		if _, clean := s.next[fullPath]; !clean {
			delete(s.prev, fullPath)
		}
	}()
	nameLower := strings.ToLower(filepath.Base(fullPath))
	if !contenttype.IsPHPSourceName(nameLower) && !overlay.executes(nameLower) {
		return
	}

	started := phpContentNow()
	info, statErr := osFS.Stat(fullPath)
	var stamp phpFileStamp
	canCache := statErr == nil
	if canCache {
		stamp = phpFileStampOf(info)
		canCache = stamp.cacheableAt(started)
	}

	// Full-scan file-size guard: when the caller sets a per-file byte cap
	// (MaxFileBytes > 0), skip content analysis for oversized files and
	// record a job-scoped warning instead. The warning is persisted in
	// scan_job_findings by the scan-job manager and never dispatched to the
	// live alert pipeline. Normal scheduled scans set MaxFileBytes=0 and
	// reach this block unchanged.
	if limit := scanMaxFileBytes(ctx); limit > 0 && info != nil && info.Size() > limit {
		*findings = append(*findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "full_scan_file_too_large",
			Message:  fmt.Sprintf("Full scan skipped oversized file: %s", fullPath),
			Details:  fmt.Sprintf("Size: %d, Limit: %d", info.Size(), limit),
			FilePath: fullPath,
		})
		return
	}

	var f *os.File
	var err error
	if accountSitesFrom(ctx) != nil {
		f, err = openAccountContent(ctx, fullPath)
	} else {
		f, err = osFS.Open(fullPath)
	}
	if err != nil {
		markPHPContentReadError(ctx, fullPath, err)
		// A vanished file or looping link is also absent from the rolling
		// pass. Only an unread candidate must hold its cursor back.
		return !tenantReadFailed(err)
	}
	defer func() { _ = f.Close() }()
	opened, openStatErr := f.Stat()
	canCache = canCache && openStatErr == nil && opened.Mode().IsRegular() && phpFileStampOf(opened) == stamp
	// Opening alone proves readability, not identity: a path can be swapped
	// between Stat and Open. Only reuse the clean result for the same inode.
	if canCache && !s.forceFull && cached && previous == stamp {
		s.next[fullPath] = stamp
		return true
	}
	var size int64 = -1
	if openStatErr == nil {
		size = opened.Size()
	}

	// Every PHP source file is content-analysed. No filename/path allowlist:
	// clean files produce no finding, so there is no benefit to skipping
	// them, and any skip is a place an attacker can hide a backdoor.
	head, tail, offset, ok := readPHPContentWindows(f, size)
	result := analyzePHPWindows(fullPath, f, head, tail, offset, ok)
	covered = result.readOK
	if !covered {
		if g := siteReadGapsFrom(ctx); g != nil {
			g.add(fullPath)
		} else if openStatErr == nil && opened.Mode().IsRegular() {
			markCheckIncomplete(ctx, "php_content")
		}
	}
	if result.severity >= 0 {
		var digest string
		limit := scanIdentityLimit(ctx)
		if result.readOK && size >= 0 && size <= max(limit, contentFingerprintMaxBytes) {
			digest = result.digest
			if digest == "" {
				digest = phpWindowDigest(f, size, head, tail)
			}
			if digest == "" && limit > 0 {
				siteReadGapsFrom(ctx).add(fullPath)
			}
		}
		finding := phpContentFinding(fullPath, result, info, digest)
		finding.ScanFileIdentity = accountContentIdentity(ctx, opened, digest)
		if size > contentFingerprintMaxBytes {
			finding.ContentSHA256 = ""
		}
		*findings = append(*findings, finding)
		return
	}

	// A clean read only validates the stamp if both the path and the opened
	// inode still match. Never attach one file's result to another's stamp or
	// retain a clean result for an inode changed during the read.
	if canCache && result.readOK {
		afterPath, pathErr := osFS.Stat(fullPath)
		afterFile, fileErr := f.Stat()
		if pathErr == nil && fileErr == nil &&
			phpFileStampOf(afterPath) == stamp && phpFileStampOf(afterFile) == stamp {
			s.next[fullPath] = stamp
		}
	}
	return covered
}

// phpContentFinding is the finding for one flagged PHP file. info may be nil
// when the file could not be statted.
func phpContentFinding(path string, result phpAnalysisResult, info os.FileInfo, contentSHA256 string) alert.Finding {
	details := result.details
	if info != nil {
		details += fmt.Sprintf("\nSize: %d, Mtime: %s", info.Size(), info.ModTime().Format("2006-01-02 15:04:05"))
	}
	return alert.Finding{
		Severity:      result.severity,
		Check:         result.check,
		Message:       fmt.Sprintf("%s: %s", result.message, path),
		Details:       details,
		FilePath:      path,
		ContentSHA256: contentSHA256,
		DetectLogic:   ContentDetectionVersion(),
	}
}

type phpAnalysisResult struct {
	severity   alert.Severity
	check      string
	message    string
	details    string
	indicators []string
	readOK     bool
	empty      bool
	digest     string // full file hash when the lexer has already read the gap
}

// analyzePHPContent reads a PHP file's head window (and tail window for large
// files) and checks for obfuscation and malicious patterns.
func analyzePHPContent(path string) phpAnalysisResult {
	f, err := osFS.Open(path)
	if err != nil {
		return phpAnalysisResult{severity: -1}
	}
	defer func() { _ = f.Close() }()

	var size int64 = -1
	if info, statErr := f.Stat(); statErr == nil {
		size = info.Size()
	}
	return analyzePHPContentReaderAt(path, f, size)
}

func analyzePHPContentWithFingerprint(path string) (phpAnalysisResult, string) {
	f, err := osFS.Open(path)
	if err != nil {
		return phpAnalysisResult{severity: -1}, ""
	}
	defer func() { _ = f.Close() }()

	var size int64 = -1
	info, statErr := f.Stat()
	if statErr == nil {
		size = info.Size()
	}
	if statErr == nil && info.Mode().IsRegular() && size <= contentFingerprintMaxBytes {
		data, err := io.ReadAll(io.LimitReader(f, contentFingerprintMaxBytes+1))
		if err != nil {
			return phpAnalysisResult{severity: -1, readOK: false}, ""
		}
		after, err := f.Stat()
		if err != nil || !sameCleanContentShape(after, info) || int64(len(data)) != size {
			return phpAnalysisResult{severity: -1, readOK: false}, ""
		}
		result := analyzePHPContentReaderAt(path, bytes.NewReader(data), int64(len(data)))
		if !result.readOK {
			return result, ""
		}
		sum := sha256.Sum256(data)
		return result, fmt.Sprintf("%x", sum)
	}
	return analyzePHPContentReaderAt(path, f, size), ""
}

// Hash the saved windows and any gap the lexer did not read.
func phpWindowDigest(f io.ReaderAt, size int64, head, tail []byte) string {
	middle := size - int64(len(head)+len(tail))
	h := sha256.New()
	h.Write(head)
	if _, err := io.CopyN(h, io.NewSectionReader(f, int64(len(head)), middle), middle); err != nil {
		return ""
	}
	h.Write(tail)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// PHPContentIndicators returns what the scheduled PHP analysis finds in a
// complete file held in memory.
func PHPContentIndicators(content []byte) []string {
	return analyzePHPContentReaderAt("", bytes.NewReader(content), int64(len(content))).indicators
}

func analyzePHPContentReaderAt(path string, f io.ReaderAt, size int64) phpAnalysisResult {
	head, tail, tailOffset, readOK := readPHPContentWindows(f, size)
	return analyzePHPWindows(path, f, head, tail, tailOffset, readOK)
}

func analyzePHPWindows(path string, f io.ReaderAt, head, tail []byte, tailOffset int64, readOK bool) phpAnalysisResult {
	if !readOK {
		return phpAnalysisResult{severity: -1, readOK: false}
	}
	if len(head) == 0 && len(tail) == 0 {
		return phpAnalysisResult{severity: -1, readOK: true, empty: true}
	}
	if len(tail) > 0 && tailOffset > int64(len(head)) {
		// The skipped bytes may close a quote or comment that starts in the
		// head. Score windows independently so head parser state cannot hide
		// executable tail code we did read.
		scan := phpTailScan{f: f, head: string(head), tail: string(tail), offset: tailOffset, left: phpTailLexBytes}
		return scan.analyze(path)
	}
	return analyzePHPCode(path, phpCodeOnlyWindows(head, tail), readOK)
}

// phpWindowsHarmless reports whether the scanned windows cannot support a
// Critical finding, however the last one starts. It never reads the gap.
func phpWindowsHarmless(path string, f io.ReaderAt, size int64) bool {
	head, tail, tailOffset, readOK := readPHPContentWindows(f, size)
	if !readOK {
		return false
	}
	if len(tail) == 0 || tailOffset <= int64(len(head)) {
		return analyzePHPWindows(path, f, head, tail, tailOffset, true).severity != alert.Critical
	}
	scan := phpTailScan{f: f, head: string(head), tail: string(tail), offset: tailOffset, keepGuesses: true}
	return scan.analyze(path).severity != alert.Critical
}

func (s *phpTailScan) analyze(path string) phpAnalysisResult {
	// Most files give the same view on every server. Score it only once.
	heads, tails := map[string]phpAnalysisResult{}, map[string]phpAnalysisResult{}
	var results []phpAnalysisResult
	score := func(src string, tail bool) phpAnalysisResult {
		cache := heads
		if tail {
			cache = tails
		}
		if result, ok := cache[src]; ok {
			return result
		}
		code := phpCodeOnly(src)
		result := analyzePHPCode(path, code, true)
		// Retain signals in archive data for review, but only the
		// compiled part of the window may support quarantine.
		if result.severity >= 0 && strings.Contains(code, "__") {
			structure := phpExpressionsIn(stripPHPCommentsFromCode(code)).structure
			if end := phpCompiledEnd(structure); end < len(code) {
				results = append(results, unprovenPHPResult(result))
				result = analyzePHPCode(path, code[:end], true)
			}
		}
		if tail {
			result = unprovenPHPResult(result)
		}
		cache[src] = result
		results = append(results, result)
		return result
	}

	proven, guesses := true, false
	for d := range phpDialects {
		if d&phpPlainHeredoc != 0 && d&phpHashComment == 0 {
			continue // every PHP before 7.3 also reads "#[" as a comment
		}
		reading := score(d.view(s.head), false)
		if src, trusted := s.source(d); src == "" {
			guesses = true
		} else if tail := score(src, true); trusted {
			reading = mergePHPAnalysisResults(reading, tail)
		}
		// Critical can quarantine a file. Never combine evidence from
		// different servers to reach it, or use guesses to get there.
		proven = proven && reading.severity == alert.Critical
	}
	if guesses {
		for _, opening := range []string{"", "<?php\n", "<?php '", `<?php "`, "<?php /*"} {
			score(opening+s.tail, true)
		}
		score("<?php\n"+phpTailUnquoted.Replace(s.tail), true)
	}
	result := mergePHPAnalysisResults(results...)
	// The head needs no guess about its context. It counts as in a small file.
	if !s.keepGuesses && result.severity == alert.Critical && heads[s.head].severity != alert.Critical && (!proven || s.readFailed) {
		result = unprovenPHPResult(result)
		result = suspiciousPHPResult(dedupePHPIndicators(result.indicators), true)
	}
	result.readOK = !s.readFailed
	if result.readOK {
		result.digest = s.digest
	}
	return result
}

// A check in the unscored gap or a different reading of the source
// can invalidate a proof. Keep the indicator for manual review.
func unprovenPHPResult(result phpAnalysisResult) phpAnalysisResult {
	for i, indicator := range result.indicators {
		result.indicators[i] = strings.TrimPrefix(indicator, indicatorProvenShell)
	}
	return result
}

func mergePHPAnalysisResults(results ...phpAnalysisResult) phpAnalysisResult {
	readOK := true
	var indicators []string
	for _, result := range results {
		readOK = readOK && result.readOK
		if result.severity >= 0 {
			indicators = append(indicators, result.indicators...)
		}
	}
	return phpAnalysisFromIndicators(indicators, readOK)
}

func analyzePHPCode(path, content string, readOK bool) phpAnalysisResult {
	contentLower := strings.ToLower(content)

	var indicators []string

	// --- Critical: Remote payload fetching ---
	// Paste sites are always suspicious in PHP files.
	// GitHub raw URLs are common in legitimate plugin update checkers,
	// so only count them as indicators when they appear on the same line
	// as a dangerous PHP function call.
	pasteHosts := []string{
		"pastebin.com/raw",
		"paste.ee/r/",
		"ghostbin.co/paste/",
		"hastebin.com/raw/",
	}
	for _, host := range pasteHosts {
		if strings.Contains(contentLower, host) {
			indicators = append(indicators, indicatorPasteURL+host)
		}
	}
	githubHosts := []string{"gist.githubusercontent.com", "raw.githubusercontent.com"}
	dangerousCalls := []string{"file_put_contents(", "fwrite(", "shell_", "passthru(", "popen("}
	for _, host := range githubHosts {
		if !strings.Contains(contentLower, host) {
			continue
		}
		// Same-line = strong signal (critical)
		sameLine := false
		for _, line := range strings.Split(contentLower, "\n") {
			if !strings.Contains(line, host) {
				continue
			}
			for _, fn := range dangerousCalls {
				if strings.Contains(line, fn) {
					indicators = append(indicators, fmt.Sprintf("remote payload URL with dangerous call: %s", host))
					sameLine = true
					break
				}
			}
			if sameLine {
				break
			}
		}
		// Co-presence (different lines, same 32 KB window) was previously
		// emitted as a weaker indicator. It generated standing FPs on
		// legit plugins that fetch upstream resources from github mirrors
		// (wp-statistics GeoLite2 updates, unyson font fetcher, polylang
		// language packs). Same-line is the strong signal kept above; the
		// co-presence path is removed entirely.
	}

	// --- Critical: eval() chains with decoding ---
	// Only flag when eval directly wraps a decoder (structural nesting),
	// not when they merely co-exist in the same file (which causes false
	// positives on legitimate plugins that use eval for templates and
	// base64_decode for unrelated data processing).
	decoders := []string{
		"base64_decode", "gzinflate", "gzuncompress", "str_rot13",
		"rawurldecode", "gzdecode", "bzdecompress",
		// Droppers rotate through every reversible transform PHP ships;
		// the four below were the unlisted ones seen wrapping eval in the
		// wild (hex payloads, reversed strings, URL-encoded blobs, uuencode).
		"hex2bin", "strrev", "urldecode", "convert_uudecode",
	}
	hasDecoder := false
	hasNestedEvalDecode := false
	for _, d := range decoders {
		if strings.Contains(contentLower, d) {
			hasDecoder = true
		}
	}
	// Check for structural nesting: eval(base64_decode(...)), eval(gzinflate(...)), etc.
	// PHP tolerates inline comments and arbitrary whitespace (including line
	// breaks) between the keyword and its open paren, so a naive line-by-line
	// `eval(` substring scan misses `eval /*x*/ ( base64_decode(...))` and
	// `eval // bypass\n( base64_decode(...))`. Strip PHP comments and
	// strings first, then match the structural pattern across whitespace,
	// and require the inner callee to be one of the known decoders /
	// decompressors.
	commentStripped := stripPHPCommentsFromCode(content)
	expressions := phpExpressionsIn(commentStripped)
	structure := expressions.structure
	// Callback offsets in this mask also address the original source.
	codeLower := lowerASCII(structure)
	for _, m := range nestedEvalDecodeRe.FindAllStringSubmatch(codeLower, -1) {
		if len(m) < 3 {
			continue
		}
		inner := m[2]
		for _, d := range decoders {
			if inner == d {
				hasNestedEvalDecode = true
				break
			}
		}
		if hasNestedEvalDecode {
			break
		}
	}
	if hasNestedEvalDecode {
		indicators = append(indicators, "eval() directly wrapping encoding/compression function")
	}
	if reEvalRequestInput.MatchString(codeLower) {
		indicators = append(indicators, "eval() of request input")
	}

	// eval wrapping dynamic code construction the decoder loop above
	// ignores: a variable callee (eval($f(...))) or a code-building
	// primitive (eval(create_function(...)), eval(call_user_func(...))).
	// These never appear in legitimate user-directory PHP; a single hit is
	// surfaced as a High signal (the >=2 gate still governs quarantine).
	hasEvalExecWrap := reEvalVarCallee.MatchString(codeLower)
	if !hasEvalExecWrap {
		for _, m := range nestedEvalDecodeRe.FindAllStringSubmatch(codeLower, -1) {
			if len(m) < 3 {
				continue
			}
			if m[1] != "eval" {
				continue
			}
			if _, ok := evalExecWrapInner[m[2]]; ok {
				hasEvalExecWrap = true
				break
			}
		}
	}
	if hasEvalExecWrap {
		indicators = append(indicators, "eval() wrapping a dynamic code-execution primitive")
	}

	// Backtick shell execution with request input -- `...$_GET...`.
	// Match only executable backtick spans, not quoted examples.
	if hasBacktickSuperglobal(commentStripped) {
		indicators = append(indicators, indicatorRequestShell)
	}

	// Request input that names the function it is passed to, and a variable
	// with request input in backticks. A fixed list of callbacks, a method
	// name and a fixed command do not count.
	if request := JudgePHPRequestCode(commentStripped, structure); request.Found() {
		proof := ""
		if request.Proven {
			proof = indicatorProvenShell
		}
		if request.Call {
			indicators = append(indicators, proof+indicatorRequestCall)
		}
		if request.Shell {
			indicators = append(indicators, proof+indicatorRequestShell)
		}
	}

	// Callback-position exec: an exec/decoder function name passed as a
	// string callback (array_map("system", ...), register_shutdown_function(
	// "passthru", ...)). Runs on the comment-stripped source so the literal
	// callback name is preserved.
	if hasCallbackExecName(commentStripped, codeLower) {
		indicators = append(indicators, "exec/decoder function name passed as a callback")
	}

	// Variable-variable / dynamic-expression function call co-located with
	// request input on the same line -- $$h($_GET[...]) -- a dynamic-dispatch
	// RCE shape. The same-line request-var gate keeps benign dispatcher code
	// (which uses $$var without attacker input) from tripping.
	for _, line := range strings.Split(codeLower, "\n") {
		if reVarVarCall.MatchString(line) && lineContainsRequestVar(line) {
			indicators = append(indicators, "variable-variable function call with request input")
			break
		}
	}

	// preg_replace() with the /e modifier evaluates its replacement as PHP.
	// Removed in PHP 7.0; flag it when request input reaches the evaluated
	// replacement or its subject backreferences.
	if expressions.hasPregReplaceEvalWithRequest() {
		indicators = append(indicators, "preg_replace with /e modifier (code execution)")
	}

	// include/require of request input or a remote/stream wrapper -- LFI,
	// RFI, and php://input code execution.
	if expressions.hasDangerousInclude() {
		indicators = append(indicators, "include/require of request input or remote/data wrapper")
	}

	// assert()/create_function() driven by request input -- both evaluate a
	// string argument as PHP.
	if expressions.hasCodeEvalPrimitiveWithRequest() {
		indicators = append(indicators, "code-eval primitive (assert/create_function) with request input")
	}

	// --- Critical: call_user_func with string-built function names ---
	// LEVIATHAN droppers build the target function name on the call itself:
	//   call_user_func("\x63"."\x75"."\x72"."\x6c", $payload)  ==  call_user_func("curl", ...)
	// File-wide hex/concat counts are unsafe here: WPML bundles PHPZip
	// (inc/wpml_zip.php) which declares 20+ ZIP-format signature constants
	// as hex literals ("\x50\x4b\x03\x04" etc.) and makes a single benign
	// call_user_func(self::$temp) call to invoke a temp-file factory.
	// Match the obfuscation on the callable target argument itself.
	if strings.Contains(codeLower, "call_user_func") && (strings.Contains(commentStripped, `"\x`) || strings.Contains(commentStripped, `"\u{`)) {
		for _, target := range phpCallUserFuncTargetArgs(commentStripped) {
			target = blankPHPHeredocs(target)
			// PHP accepts both hex and Unicode escapes in double quotes.
			escapes := countOccurrences(target, `"\x`) + countOccurrences(target, `"\u{`)
			concat := countOccurrences(target, `" . "`) + countOccurrences(target, `"."`)
			if escapes >= 3 && concat >= 2 {
				indicators = append(indicators, "call_user_func with obfuscated function names")
				break
			}
		}
	}

	// --- High: Goto obfuscation (LEVIATHAN signature) ---
	// Counting goto statements alone measures the wrong thing. WordPress
	// core's HTML API drives the HTML5 insertion-mode state machine with goto
	// and names every label after its spec section, so a plain count reports
	// authentic core on every site of every account. A descriptive label is
	// evidence against obfuscation: an obfuscator emits generated labels
	// precisely because they carry no meaning.
	//
	// Label shape is not enough on its own either. Commercial obfuscators
	// sold to plugin vendors emit the same generated labels, and their
	// output carries no payload: a paid-for plugin looked exactly like a
	// dropper. Malware still has to decode, execute, or read request input
	// somewhere, so both branches want a sink. This mirrors the evidence
	// the php_goto_obfuscation signature requires.
	var generatedGotos, alphaGotos int
	for _, m := range reGotoLabel.FindAllStringSubmatch(content, -1) {
		if gotoLabelIsGenerated(m[1]) {
			generatedGotos++
		} else {
			alphaGotos++
		}
	}
	switch {
	case generatedGotos > 8 && reGotoExecSink.MatchString(content):
		indicators = append(indicators, fmt.Sprintf("goto obfuscation (%d generated labels)", generatedGotos))
	case alphaGotos > 10 && reGotoExecSink.MatchString(content):
		indicators = append(indicators, fmt.Sprintf("goto obfuscation (%d labels reaching an execution sink)", alphaGotos))
	}

	// --- High: Hex-encoded string construction ---
	// Only flag hex strings when accompanied by concatenation - real obfuscation
	// builds function names like "\x63" . "\x75" . "\x72" . "\x6c" (= "curl").
	// Standalone hex arrays (Wordfence IPv6 subnet masks, binary data) are benign.
	hexStringCount := countOccurrences(content, `"\x`)
	dotConcatCount := countOccurrences(content, `" . "`)
	if hexStringCount > 20 && dotConcatCount > 10 {
		indicators = append(indicators, fmt.Sprintf(indicatorHexStrings+" (%d hex, %d concat - obfuscation pattern)", hexStringCount, dotConcatCount))
	}
	// The standalone "concat>30 alone" branch was removed: WordPress
	// themes and page builders concatenate literal CSS/HTML tokens
	// dozens of times in dynamic style/markup builders (sydney theme,
	// elementor, beaver builder), producing FPs on every install. Real
	// function-name obfuscation always pairs concat with hex escapes
	// and is still caught by the combined branch above.

	// --- Critical: function names resolved through variables ---
	// Attackers slip past the literal "eval(base64_decode(" detector by
	// binding the dangerous name to a variable on one line and calling it on
	// another:
	//     $d = "base64_decode";
	//     $r = "eval";
	//     $r($d("AAAA"));
	// Hits must form an execution sink, since plain variable function calls
	// show up in legitimate metaprogramming. A name that was also put together
	// from pieces or character codes is a second, independent indicator:
	// ordinary code has no reason to hide the function it runs request input
	// through.
	indicators = append(indicators, phpIndirectCallIndicators(content)...)

	// --- High: Variable function calls with obfuscated names ---
	// call_user_func + decoder alone is too broad - Elementor, WooCommerce, and
	// dozens of plugins use call_user_func_array with base64_decode legitimately.
	// Only flag when combined with hex-built callable target obfuscation.
	if strings.Contains(contentLower, "call_user_func") && hasDecoder {
		if expressions.hasCallUserFuncHexNameBuild() {
			indicators = append(indicators, "variable function call with decoder and obfuscation")
		}
	}

	// --- High: Shell execution functions combined with request input ---
	// Uses containsStandaloneFunc to avoid substring false positives
	// (e.g. "WP_Filesystem(" matching "exec(", "preg_match(" matching "exec(")
	shellFuncs := []string{"system(", "passthru(", "exec(", "shell_exec(", "popen(", "proc_open(", "pcntl_exec("}
	// Two-tier detection:
	// Same line = CRITICAL signal (auto-quarantine eligible)
	// Co-presence = HIGH signal (alert only, not quarantined alone)
	// This prevents bypass by splitting across lines while avoiding
	// false-positive quarantine of legitimate plugins.
	// The literal names above miss a call with whitespace or a comment before
	// its parenthesis, and an argument list that spans lines.
	shellCalls := phpCallSpans(structure, phpShellCallNames)
	hasShellFunc := len(shellCalls) > 0
	sameLineShellRequest := phpSpansReadRequest(commentStripped, structure, shellCalls)
	for _, sf := range shellFuncs {
		if containsStandaloneFunc(contentLower, sf) {
			hasShellFunc = true
			break
		}
	}
	hasRequestVar := containsRequestSuperglobal(contentLower)
	// Same-line is a strong signal on its own: "$ret = system($_POST['cmd']);"
	// almost never occurs in legitimate code. Co-presence is weaker: elFinder
	// and other media-processing libraries legitimately call exec() for
	// ImageMagick and also consume $_POST for AJAX routing, placing both
	// tokens in the same 32 KB window. The co-presence finding is therefore
	// only emitted as CORROBORATION after all the stronger indicators have
	// been collected -- see the deferred append further below.
	coPresenceCandidate := false
	if hasShellFunc && (hasRequestVar || sameLineShellRequest) {
		for _, line := range strings.Split(contentLower, "\n") {
			lineHasShell := false
			for _, sf := range shellFuncs {
				if containsStandaloneFunc(line, sf) {
					lineHasShell = true
					break
				}
			}
			if !lineHasShell {
				continue
			}
			if containsRequestSuperglobal(line) {
				sameLineShellRequest = true
				break
			}
		}
		if sameLineShellRequest {
			indicators = append(indicators, "shell function with request input on same line")
		} else if !IsVerifiedCMSFile(path) {
			coPresenceCandidate = true
		}
	}

	// --- High: base64 encoding/decoding with execution on same line ---
	if strings.Contains(contentLower, "base64_decode") && strings.Contains(contentLower, "base64_encode") {
		for _, line := range strings.Split(contentLower, "\n") {
			hasBoth := strings.Contains(line, "base64_decode") && strings.Contains(line, "base64_encode")
			hasExec := false
			for _, sf := range shellFuncs {
				if containsStandaloneFunc(line, sf) {
					hasExec = true
					break
				}
			}
			if hasBoth && hasExec {
				indicators = append(indicators, indicatorCommandRelay)
				break
			}
		}
		for _, call := range shellCalls {
			span := strings.ToLower(commentStripped[call.from:call.to])
			if strings.Contains(span, "base64_decode") && strings.Contains(span, "base64_encode") {
				indicators = append(indicators, indicatorCommandRelay)
				break
			}
		}
	}

	// Deferred corroboration: a lone co-presence is not enough. If a
	// stronger indicator was produced above, the co-presence is appended
	// both as extra context for the operator and to nudge the severity
	// into the >=2 Critical band for obfuscated droppers.
	if coPresenceCandidate && len(indicators) > 0 {
		indicators = append(indicators, "shell function co-present with request input")
	}

	// --- Determine severity based on indicators ---
	return phpAnalysisFromIndicators(indicators, readOK)
}

func phpAnalysisFromIndicators(indicators []string, readOK bool) phpAnalysisResult {
	indicators = dedupePHPIndicators(indicators)
	if len(indicators) == 0 {
		return phpAnalysisResult{severity: -1, readOK: readOK}
	}
	// Auto-quarantine in autoresponse.AutoQuarantineFiles acts only on
	// Critical findings. A single heuristic indicator has false-positive
	// classes severe enough to rm live production files (WPML's PHPZip
	// tripped the former "call_user_func with obfuscated" bypass on hex
	// constants that build ZIP magic bytes; legitimate plugins embed
	// pastebin URLs in support docstrings and release notes). Require
	// two converging indicators before the severity crosses the
	// destructive-action threshold; single hits surface as High and stay
	// in the operator queue. A traced flow that lets the request pick the
	// code to run is proof by itself.
	if len(indicators) >= 2 || slices.ContainsFunc(indicators, phpIndicatorProves) {
		return phpAnalysisResult{
			severity:   alert.Critical,
			check:      "obfuscated_php",
			message:    "Obfuscated/malicious PHP detected",
			details:    fmt.Sprintf("Indicators found:\n- %s", strings.Join(indicators, "\n- ")),
			readOK:     readOK,
			indicators: indicators,
		}
	}

	return suspiciousPHPResult(indicators, readOK)
}

func suspiciousPHPResult(indicators []string, readOK bool) phpAnalysisResult {
	return phpAnalysisResult{
		severity:   alert.High,
		check:      "suspicious_php_content",
		message:    "Suspicious PHP content detected",
		details:    fmt.Sprintf("Indicators found:\n- %s", strings.Join(indicators, "\n- ")),
		readOK:     readOK,
		indicators: indicators,
	}
}

const (
	indicatorPasteURL     = "remote payload URL: "
	indicatorHexStrings   = "heavy hex-encoded strings with concatenation"
	indicatorRequestCall  = "function named by request input and called with request input"
	indicatorRequestShell = "backtick shell execution with request input"
	indicatorProvenShell  = "confirmed web shell: "
	indicatorCommandRelay = "base64 encode+decode with execution on same line (command relay)"
)

func phpIndicatorProves(indicator string) bool {
	return strings.HasPrefix(indicator, indicatorProvenShell)
}

// phpIndicatorExecutes reports whether an indicator names code that runs
// something. An address or odd strings alone do not.
func phpIndicatorExecutes(indicator string) bool {
	return !strings.HasPrefix(indicator, indicatorPasteURL) && !strings.HasPrefix(indicator, indicatorHexStrings)
}

func dedupePHPIndicators(indicators []string) []string {
	seen := make(map[string]struct{}, len(indicators))
	out := indicators[:0]
	for _, indicator := range indicators {
		if _, ok := seen[indicator]; ok {
			continue
		}
		seen[indicator] = struct{}{}
		out = append(out, indicator)
	}
	return out
}

func countOccurrences(s, substr string) int {
	count := 0
	offset := 0
	for {
		idx := strings.Index(s[offset:], substr)
		if idx < 0 {
			break
		}
		count++
		offset += idx + len(substr)
	}
	return count
}

type hexNameAssignment struct {
	obfuscated bool
	hexEscapes int
	concatOps  int
	pos        int
	lastPos    int // highest pos up to this assignment
}

func (p phpExpressions) hasCallUserFuncHexNameBuild() bool {
	code := p.code
	assignments := findHexNameAssignments(blankPHPHeredocs(code))
	searchFrom := 0
	for {
		callStart, openParen, closeParen, ok := nextStandalonePHPCall(p.structure, searchFrom, callUserFuncCallNames)
		if !ok {
			return false
		}
		arg, argOK := firstPHPCallArgument(code[:nextSearchOffset(closeParen, len(code))], openParen+1)
		if argOK && phpExprHasHexNameBuild(blankPHPHeredocs(arg)) {
			return true
		}
		if argOK {
			if variable, varOK := singlePHPVariableExpr(arg); varOK && hexNameBuildAt(assignments[variable], callStart) {
				return true
			}
		}
		searchFrom = nextSearchOffset(closeParen, len(code))
	}
}

// findHexNameAssignments lists the assignments to each variable in source
// order. One pass serves nested assignments too: each one ends where the
// bracket level it started in ends its expression.
func findHexNameAssignments(code string) map[string][]hexNameAssignment {
	type parsed struct {
		hexNameAssignment
		variable             string
		directAssign, append bool
	}
	var found []parsed
	open := [][]int{nil} // unfinished assignments of each bracket level
	hexEscapes, concatOps := 0, 0
	finish := func(end int) {
		level := &open[len(open)-1]
		for _, k := range *level {
			found[k].hexEscapes = hexEscapes - found[k].hexEscapes
			found[k].concatOps = concatOps - found[k].concatOps
			found[k].pos = end
		}
		*level = (*level)[:0]
	}
	for i := 0; i < len(code); i++ {
		if isPHPQuote(code[i]) {
			end := skipPHPString(code, i)
			if code[i] == '"' {
				hexEscapes += countPHPStringHexEscapes(code[i : end+1])
			}
			i = end
			continue
		}
		switch code[i] {
		case '.':
			concatOps++
		case '(', '[', '{':
			open = append(open, nil)
		case ')', ']', '}':
			finish(i)
			if len(open) > 1 {
				open = open[:len(open)-1]
			}
		case ';', ',':
			finish(i)
		case '$':
			variable, next, ok := readPHPVariableName(code, i)
			if !ok {
				continue
			}
			i = next - 1
			j := skipPHPWhitespace(code, next)
			opLen, directAssign, appendAssign, ok := phpAssignmentOperator(code, j)
			if !ok {
				continue
			}
			i = skipPHPWhitespace(code, j+opLen) - 1
			if appendAssign {
				concatOps++ // the dot of ".=" counts for the assignment around it
			}
			level := &open[len(open)-1]
			*level = append(*level, len(found))
			found = append(found, parsed{
				hexNameAssignment: hexNameAssignment{hexEscapes: hexEscapes, concatOps: concatOps},
				variable:          variable,
				directAssign:      directAssign,
				append:            appendAssign,
			})
		}
	}
	for len(open) > 0 {
		finish(len(code))
		open = open[:len(open)-1]
	}

	assignments := map[string][]hexNameAssignment{}
	for _, a := range found {
		prev := lastHexNameAssignment(assignments[a.variable])
		switch {
		case a.append:
			a.hexEscapes += prev.hexEscapes
			a.concatOps += prev.concatOps + 1
		case !a.directAssign:
			a.hexEscapes, a.concatOps = 0, 0
		}
		a.obfuscated = phpExprCountsHaveHexNameBuild(a.hexEscapes, a.concatOps)
		a.lastPos = max(a.pos, prev.lastPos)
		assignments[a.variable] = append(assignments[a.variable], a.hexNameAssignment)
	}
	return assignments
}

func phpAssignmentOperator(code string, pos int) (int, bool, bool, bool) {
	if pos >= len(code) {
		return 0, false, false, false
	}
	if code[pos] == '=' && (pos+1 >= len(code) || (code[pos+1] != '=' && code[pos+1] != '>')) {
		return 1, true, false, true
	}
	if pos+1 < len(code) && code[pos] == '.' && code[pos+1] == '=' {
		return 2, false, true, true
	}
	if pos+1 < len(code) && strings.ContainsRune("+-*/%&|^", rune(code[pos])) && code[pos+1] == '=' {
		return 2, false, false, true
	}
	if pos+2 < len(code) {
		op := code[pos : pos+3]
		if op == "??=" || op == "<<=" || op == ">>=" || op == "**=" {
			return 3, false, false, true
		}
	}
	return 0, false, false, false
}

func lastHexNameAssignment(assignments []hexNameAssignment) hexNameAssignment {
	if len(assignments) == 0 {
		return hexNameAssignment{}
	}
	return assignments[len(assignments)-1]
}

func hexNameBuildAt(assignments []hexNameAssignment, callPos int) bool {
	n := sort.Search(len(assignments), func(k int) bool { return assignments[k].lastPos > callPos })
	return n > 0 && assignments[n-1].obfuscated
}

func singlePHPVariableExpr(expr string) (string, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" || expr[0] != '$' {
		return "", false
	}
	variable, next, ok := readPHPVariableName(expr, 0)
	if !ok || skipPHPWhitespace(expr, next) != len(expr) {
		return "", false
	}
	return variable, true
}

func phpExprHasHexNameBuild(expr string) bool {
	return phpExprCountsHaveHexNameBuild(countPHPStringHexEscapes(expr), countPHPConcatOperators(expr))
}

func phpExprCountsHaveHexNameBuild(hexEscapes, concatOps int) bool {
	return hexEscapes >= 3 && concatOps >= 2
}

func countPHPStringHexEscapes(expr string) int {
	count := 0
	for i := 0; i < len(expr); i++ {
		if expr[i] != '"' {
			if isPHPQuote(expr[i]) {
				i = skipPHPString(expr, i)
			}
			continue
		}
		end := skipPHPString(expr, i)
		if end > i {
			literal := strings.ToLower(expr[i+1 : end])
			count += countOccurrences(literal, `\x`)
			count += countOccurrences(literal, `\u{`)
		}
		i = end
	}
	return count
}

func countPHPConcatOperators(expr string) int {
	count := 0
	for i := 0; i < len(expr); i++ {
		if isPHPQuote(expr[i]) {
			i = skipPHPString(expr, i)
			continue
		}
		if expr[i] == '.' {
			count++
		}
	}
	return count
}

// phpCallUserFuncTargetArgs returns the callable of each call_user_func call.
// Find calls in executable code, but take their arguments from the original
// bytes. A string or comment can span lines and PHP need not be UTF-8.
func phpCallUserFuncTargetArgs(code string) []string {
	const name = "call_user_func"
	lower := lowerASCII(exposePHPInterpolations(stripPHPStringsFromCode(code), code))
	var args []string
	scanned := 0
	for from := 0; ; {
		pos := strings.Index(lower[from:], name)
		if pos < 0 {
			return args
		}
		pos += from
		from = pos + len(name)
		if strings.HasPrefix(lower[from:], "_array") {
			from += len("_array")
		}
		open := skipPHPWhitespace(code, from)
		if open >= len(code) || code[open] != '(' || pos > 0 && isPHPNameByte(lower[pos-1]) || !StartsPHPFunctionCall(lower, pos) {
			continue
		}
		if scanned >= phpNestedScanBudget {
			// Include this entire line and all remaining calls.
			return append(args, code[strings.LastIndexByte(code[:pos], '\n')+1:])
		}
		if arg, ok := firstPHPCallArgument(code, open+1); ok {
			args = append(args, arg)
			scanned += len(arg)
		} else {
			scanned += len(code) - open
		}
	}
}

func firstPHPCallArgument(s string, start int) (string, bool) {
	start = skipPHPWhitespace(s, start)
	end := phpExpressionEnd(s, start)
	if end < len(s) && (s[end] == ',' || s[end] == ')') {
		return s[start:end], true
	}
	return "", false
}

// containsStandaloneFunc reports whether content contains an occurrence of
// funcCall (e.g. "exec(") that is a real call to the named PHP function
// rather than something that shares the same suffix.
//
// Four shapes must be rejected:
//
//   - embedded identifiers: "doubleval(" must not match "eval("; the
//     preceding character is a letter/digit/underscore;
//   - method invocations: "$this->DB->exec(" must not match "exec(" even
//     though the preceding ">" is non-alphanumeric;
//   - static invocations: "Foo::exec(" must not match for the same reason;
//   - function declarations: "function exec(" names a local function of
//     the same name and must not be counted as a call site.
//
// The earlier implementation only guarded against the first case and was
// the source of false positives on elFinder volume drivers that call
// "$this->DB->exec(...)" (SQLite) alongside $_SERVER references on the
// same line.
func containsStandaloneFunc(content, funcCall string) bool {
	idx := 0
	for {
		pos := strings.Index(content[idx:], funcCall)
		if pos < 0 {
			return false
		}
		absPos := idx + pos
		nextIdx := absPos + len(funcCall)

		advance := func() bool {
			if nextIdx >= len(content) {
				return false
			}
			idx = nextIdx
			return true
		}

		if absPos == 0 {
			return true
		}

		prev := content[absPos-1]
		isAlnum := (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
			(prev >= '0' && prev <= '9') || prev == '_'
		if isAlnum {
			if !advance() {
				return false
			}
			continue
		}

		if absPos >= 2 {
			op := content[absPos-2 : absPos]
			if op == "->" || op == "::" {
				if !advance() {
					return false
				}
				continue
			}
		} else if absPos == 1 && (prev == '>' || prev == ':') {
			// Degenerate position: only one preceding byte, and it is
			// the tail char of a possible method ("->") or static
			// ("::") operator. We cannot confirm the second char
			// because there is no second char. The conservative choice
			// is to skip, so a truncated "->exec(" or "::exec(" at the
			// very start of a buffer does not get flagged as a real
			// shell-function call.
			if !advance() {
				return false
			}
			continue
		}
		const decl = "function "
		if absPos >= len(decl) && content[absPos-len(decl):absPos] == decl {
			if !advance() {
				return false
			}
			continue
		}

		return true
	}
}

func containsAny(strs []string, substrs ...string) bool {
	for _, s := range strs {
		for _, sub := range substrs {
			if strings.Contains(s, sub) {
				return true
			}
		}
	}
	return false
}

// benignPHPStubMaxScan caps how many bytes of a candidate stub the
// recogniser will read. Stub files in the wild (BackWPup folder.php
// caches at ~160 KB, WP "silence is golden" index.php at ~30 B, plugin
// 404-stub headers under 1 KB) fit comfortably under this bound;
// anything larger must surface for normal alerting rather than be
// accepted on faith.
const benignPHPStubMaxScan = 4 * 1024 * 1024

// MaxInertPHPScanBytes is the largest file the inert-content recognizers read
// in full. Translation caches and comment-only stubs need every byte to prove
// that no code follows; a proven PHP terminator can still be accepted from an
// incomplete prefix because its tail is unreachable.
const MaxInertPHPScanBytes = benignPHPStubMaxScan

// IsBenignPHPStub reports whether the reachable code region of a PHP
// file consists only of whitespace and comments, or terminates with a
// literal-argument die / exit, or __halt_compiler before any other statement.
// Files matching either shape cannot execute attacker-controlled code
// via a web request: PHP either runs to EOF emitting nothing, or hits
// the terminator and stops with the remaining bytes unreachable.
//
// The recogniser is content-shape only -- it does not look at the path,
// filename, parent directory, or whether a plugin is installed. An
// attacker cannot bypass it by naming a payload to mimic a known-plugin
// file because the gate fails the moment any executable statement
// appears before a terminator. Conversely a legitimate plugin that
// writes a stub-shaped working file (BackWPup writes
// "<?php //<json>" for job state and "<?php\n//path1\n//path2..." for
// folder caches) is recognised regardless of where it puts the file.
//
// Other detectors -- signature scans, YARA, suspicious filename, the
// webshell name list -- still run on the file in their own pipelines.
// Only the path-only "anomalous PHP location" warning is suppressed
// for files that this recogniser accepts.
func IsBenignPHPStub(path string) bool {
	f, err := osFS.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, benignPHPStubMaxScan)
	n, _ := f.Read(buf)
	if n == 0 {
		return false
	}
	info, err := f.Stat()
	complete := err == nil && info.Size() <= int64(n)
	return IsBenignPHPStubBytesComplete(buf[:n], complete)
}

// IsBenignPHPStubBytes is the buffer-only variant. The realtime fanotify
// path uses it on the bytes it already read from the file descriptor;
// IsBenignPHPStub provides the path-based entry point for the polled
// fileindex scan. Both rely on the same parser so realtime and scheduled
// scans agree on which files are stubs.
//
// The parser tokenises the leading region of the buffer:
//
//   - Optional UTF-8 BOM and whitespace, then the literal "<?php" opener.
//     The short-echo opener "<?=" is rejected because it emits output.
//     A "<?phpfoo" run-together opener is rejected because PHP requires
//     whitespace (or EOF) after the tag.
//   - Repeatedly accept whitespace, line comments ("//..." or "#..." up to
//     newline or "?>"), and balanced block comments ("/* ... */"). A "/*"
//     without a matching "*/" inside the scanned window is rejected -- we
//     cannot prove the rest of the file is comment.
//   - Accept die, exit, and __halt_compiler as terminators. die and exit may
//     carry a single literal argument (a non-interpolating string or a
//     decimal integer); __halt_compiler takes none. Once seen, the rest of
//     the buffer is treated as unreachable.
//   - Reject any closing "?>" tag (would allow HTML escape and a later
//     "<?php" re-entry that this gate does not analyse).
//   - Reject any other identifier (return, if, system, eval, function,
//     class, ...) and any stray punctuation ("$", "(", "=", ";", ...).
//     Those are statements we cannot prove benign.
//   - If the loop reaches EOF in a complete buffer having only seen
//     whitespace and comments, accept: PHP outputs nothing and executes
//     nothing.
func IsBenignPHPStubBytes(buf []byte) bool {
	return IsBenignPHPStubBytesComplete(buf, true)
}

// IsBenignPHPStubBytesComplete is like IsBenignPHPStubBytes, but complete
// tells the parser whether buf contains the entire file. Comment-only stubs
// require a complete buffer; terminators do not, because bytes after them are
// unreachable to PHP.
func IsBenignPHPStubBytesComplete(buf []byte, complete bool) bool {
	if len(buf) >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF {
		buf = buf[3:]
	}
	i := 0
	for i < len(buf) && isPHPSpace(buf[i]) {
		i++
	}
	const opener = "<?php"
	if !bytes.HasPrefix(buf[i:], []byte(opener)) {
		return false
	}
	i += len(opener)
	if i < len(buf) && !isPHPOpenTagSpace(buf[i]) {
		return false
	}
	for i < len(buf) {
		c := buf[i]
		if isPHPSpace(c) {
			i++
			continue
		}
		if isPHPLineCommentStart(buf, i) {
			i = skipPHPLineComment(buf, i)
			continue
		}
		if c == '/' && i+1 < len(buf) && buf[i+1] == '*' {
			i += 2
			end := bytes.Index(buf[i:], []byte("*/"))
			if end < 0 {
				return false
			}
			i += end + 2
			continue
		}
		if c == '?' && i+1 < len(buf) && buf[i+1] == '>' {
			return false
		}
		if isIdentStart(c) {
			start := i
			for i < len(buf) && isIdentCont(buf[i]) {
				i++
			}
			word := strings.ToLower(string(buf[start:i]))
			return isPHPTerminatorStatement(buf, i, word, complete)
		}
		return false
	}
	return complete
}

// PHPTerminatesImmediately recognizes a leading exit, die, or __halt_compiler
// in unencoded PHP source, with at most one plain literal argument. Callers
// must establish that PHP source conversion is disabled before using this
// to suppress findings: conversion can remove even a raw terminator keyword.
// Only the opening tag and whitespace may precede it. Unlike the broader
// stub parser, it never accepts comments before the terminator. A completed
// terminator can be recognized from a partial head; EOF alone is not proof.
func PHPTerminatesImmediately(buf []byte) bool {
	_, ok := PHPTerminatesImmediatelyAt(buf)
	return ok
}

// PHPTerminatesImmediatelyAt is PHPTerminatesImmediately plus the offset just
// past the terminator statement, so a caller can judge the unreachable tail.
func PHPTerminatesImmediatelyAt(buf []byte) (int, bool) {
	buf = bytes.TrimPrefix(buf, []byte{0xEF, 0xBB, 0xBF})
	i := skipPHPSpace(buf, 0)
	const opener = "<?php"
	if !bytes.HasPrefix(buf[i:], []byte(opener)) {
		return 0, false
	}
	i += len(opener)
	// PHP needs whitespace after the opening tag. Without it the tag is
	// literal text, the file never enters code mode here, and a later
	// `<?php` block is what actually runs.
	if i >= len(buf) || !isPHPOpenTagSpace(buf[i]) {
		return 0, false
	}
	i = skipPHPSpace(buf, i)
	start := i
	for i < len(buf) && isIdentCont(buf[i]) {
		i++
	}
	if i == start || !isIdentStart(buf[start]) {
		return 0, false
	}
	word := strings.ToLower(string(buf[start:i]))
	if !isPHPTerminatorStatement(buf, i, word, false) {
		return 0, false
	}
	return phpTerminatorStatementEnd(buf, i), true
}

// phpTerminatorStatementEnd returns the offset where the file's unreachable
// bytes begin. Past the validated terminator it also consumes any further
// terminator statements and the closing tag, because a state file commonly
// opens `exit('...'); __halt_compiler(); ?>` before its data.
func phpTerminatorStatementEnd(buf []byte, i int) int {
	for {
		i = skipPHPSpace(buf, i)
		if i < len(buf) && buf[i] == '(' {
			if next, ok := consumeEmptyPHPParens(buf, i); ok {
				i = next
			} else if next, ok := consumeLiteralPHPParens(buf, i); ok {
				i = next
			}
		}
		i = skipPHPSpace(buf, i)
		if i < len(buf) && buf[i] == ';' {
			i++
		}
		i = skipPHPSpace(buf, i)
		if i+1 < len(buf) && buf[i] == '?' && buf[i+1] == '>' {
			i += 2
			// PHP swallows one newline directly after the closing tag.
			if i < len(buf) && buf[i] == '\n' {
				i++
			} else if i+1 < len(buf) && buf[i] == '\r' && buf[i+1] == '\n' {
				i += 2
			}
			return i
		}
		start := i
		for i < len(buf) && isIdentCont(buf[i]) {
			i++
		}
		if i == start || !isIdentStart(buf[start]) {
			return start
		}
		next := strings.ToLower(string(buf[start:i]))
		if next != "die" && next != "exit" && next != "__halt_compiler" {
			return start
		}
	}
}

func isPHPSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// PHP's long opening tag excludes the form feed and vertical tab accepted
// by generic whitespace scanners. Accepting either would hide later PHP blocks.
func isPHPOpenTagSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentCont(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func skipPHPSpace(buf []byte, i int) int {
	for i < len(buf) && isPHPSpace(buf[i]) {
		i++
	}
	return i
}

// PHP 8 attributes begin with #[ and can precede executable declarations and
// statements on the same line. Every inert-content scanner must preserve them.
func isPHPLineCommentStart[T string | []byte](buf T, i int) bool {
	if buf[i] == '#' {
		return i+1 == len(buf) || buf[i+1] != '['
	}
	return buf[i] == '/' && i+1 < len(buf) && buf[i+1] == '/'
}

// skipPHPLineComment returns the index that ends the "//" or "#" comment at
// i. PHP ends one at a bare CR as well as at LF, so a CR must not be read as
// comment text: the statement after it runs.
func skipPHPLineComment[T string | []byte](buf T, i int) int {
	for i < len(buf) {
		if buf[i] == '\n' || buf[i] == '\r' {
			return i
		}
		if buf[i] == '?' && i+1 < len(buf) && buf[i+1] == '>' {
			return i
		}
		i++
	}
	return i
}

// isPHPTerminatorStatement reports whether the identifier at word, which
// starts the first statement of the buffer, ends execution. __halt_compiler
// takes no argument; die and exit may print one literal before stopping.
func isPHPTerminatorStatement(buf []byte, i int, word string, complete bool) bool {
	if word != "die" && word != "exit" && word != "__halt_compiler" {
		return false
	}
	i = skipPHPSpace(buf, i)

	if word == "__halt_compiler" {
		next, ok := consumeEmptyPHPParens(buf, i)
		if !ok {
			return false
		}
		return phpTerminatorStatementEnds(buf, next, complete)
	}

	if i >= len(buf) {
		return complete
	}
	if buf[i] == ';' {
		return true
	}
	if buf[i] == '?' && i+1 < len(buf) && buf[i+1] == '>' {
		return true
	}
	if buf[i] != '(' {
		return false
	}
	next, ok := consumeEmptyPHPParens(buf, i)
	if !ok {
		if next, ok = consumeLiteralPHPParens(buf, i); !ok {
			return false
		}
	}
	return phpTerminatorStatementEnds(buf, next, complete)
}

// consumeLiteralPHPParens accepts `( <literal> )` where the literal is a
// single-quoted string, a double-quoted string that interpolates nothing, or
// a decimal integer. exit and die evaluate their argument before stopping, so
// a literal is the only shape that proves no other code runs.
func consumeLiteralPHPParens(buf []byte, i int) (int, bool) {
	if i >= len(buf) || buf[i] != '(' {
		return i, false
	}
	i = skipPHPSpace(buf, i+1)
	if i >= len(buf) {
		return i, false
	}
	if isPHPQuote(buf[i]) {
		end, ok := endOfPHPLiteralString(buf, i)
		if !ok {
			return i, false
		}
		i = end
	} else {
		start := i
		for i < len(buf) && buf[i] >= '0' && buf[i] <= '9' {
			i++
		}
		if i == start {
			return i, false
		}
	}
	i = skipPHPSpace(buf, i)
	if i >= len(buf) || buf[i] != ')' {
		return i, false
	}
	return skipPHPSpace(buf, i+1), true
}

// endOfPHPLiteralString returns the index just past the string literal that
// starts at i. It fails on a string the buffer does not terminate and on a
// double-quoted string carrying a variable, because PHP evaluates `$x` and
// `{$x}` inside double quotes. Keep literals plain ASCII without escape or
// encoding-shift bytes: the shared stub parser also runs without an encoding
// policy, and source conversion can expose expressions inside such strings.
func endOfPHPLiteralString(buf []byte, i int) (int, bool) {
	quote := buf[i]
	for j := i + 1; j < len(buf); j++ {
		if buf[j] < ' ' || buf[j] > '~' || strings.ContainsRune("\\+=&~", rune(buf[j])) {
			return j, false
		}
		switch buf[j] {
		case '$':
			if quote == '"' {
				return j, false
			}
		case quote:
			return j + 1, true
		}
	}
	return len(buf), false
}

func consumeEmptyPHPParens(buf []byte, i int) (int, bool) {
	if i >= len(buf) || buf[i] != '(' {
		return i, false
	}
	i = skipPHPSpace(buf, i+1)
	if i >= len(buf) || buf[i] != ')' {
		return i, false
	}
	return skipPHPSpace(buf, i+1), true
}

func phpTerminatorStatementEnds(buf []byte, i int, complete bool) bool {
	i = skipPHPSpace(buf, i)
	if i >= len(buf) {
		return complete
	}
	if buf[i] == ';' {
		return true
	}
	return buf[i] == '?' && i+1 < len(buf) && buf[i+1] == '>'
}
