package checks

import (
	"regexp"
	"sort"
	"strings"
)

var phpShellCallNames = map[string]struct{}{
	"system": {}, "passthru": {}, "exec": {}, "shell_exec": {},
	"popen": {}, "proc_open": {}, "pcntl_exec": {},
}

// PHPShellCallReadsRequest reports a shell command that takes request input,
// in its arguments or on the line that starts the call. executable and
// structure are the PHPExecutableCode and PHPRequestFlowStructure of one
// source, not lowered: an offset must name the same byte in both.
func PHPShellCallReadsRequest(executable, structure string) bool {
	return phpSpansReadRequest(executable, structure, phpCallSpans(structure, phpShellCallNames))
}

// phpSpan is a range of byte offsets.
type phpSpan struct{ from, to int }

// phpCallSpans finds the calls to the named global functions as PHP reads
// them: whitespace may stand before the parenthesis, and case does not matter.
// structure must have comments and strings blanked. Each span runs from the
// start of the line with the name to the end of that line or of the argument
// list, whichever is later. A call that starts inside a span extends it.
func phpCallSpans(structure string, names map[string]struct{}) []phpSpan {
	var spans []phpSpan
	lineStart := 0
	for i := 0; i < len(structure); {
		if structure[i] == '\n' {
			lineStart = i + 1
		}
		if !isPHPNameByte(structure[i]) {
			i++
			continue
		}
		start := i
		for i < len(structure) && isPHPNameByte(structure[i]) {
			i++
		}
		if _, named := names[strings.ToLower(structure[start:i])]; !named {
			continue
		}
		open := skipPHPWhitespace(structure, i)
		if open >= len(structure) || structure[open] != '(' || !StartsPHPFunctionCall(structure, start) {
			continue
		}
		end := min(matchingParen(structure, open)+1, len(structure))
		if n := len(spans); n > 0 && start < spans[n-1].to {
			if end > spans[n-1].to {
				spans[n-1].to = end
			}
		} else {
			to := end
			if n := strings.IndexByte(structure[start:], '\n'); n < 0 {
				to = len(structure)
			} else {
				to = max(to, start+n)
			}
			spans = append(spans, phpSpan{lineStart, to})
		}
		if n := strings.LastIndexByte(structure[i:end], '\n'); n >= 0 {
			lineStart = i + n + 1
		}
		i = end
	}
	return spans
}

// PHP accepts every byte above ASCII in a name.
func isPHPNameByte(b byte) bool {
	return isPHPIdentifierPart(b) || b >= 0x80
}

// StartsPHPFunctionCall reports whether the name at start is a function PHP
// calls, and not a method, a variable, a class, a declaration or a function of
// another namespace. structure must have comments and strings blanked.
func StartsPHPFunctionCall(structure string, start int) bool {
	prev, word := phpTokenBefore(structure, start)
	if slash := prev; slash >= 0 && structure[slash] == '\\' {
		prev, word = phpTokenBefore(structure, slash)
		if word != "" && prev == slash-1 {
			if word != "namespace" {
				return false
			}
			prev, word = phpTokenBefore(structure, slash-len(word))
		}
	}
	if prev < 0 {
		return true
	}
	switch structure[prev] {
	case '$':
		return false
	case ':':
		return prev == 0 || structure[prev-1] != ':'
	case '>':
		// "->" is a method, but "-->" is a decrement and a comparison.
		dashes := prev - len(strings.TrimRight(structure[:prev], "-"))
		return dashes%2 == 0
	case '&':
		prev, word = phpTokenBefore(structure, prev)
		if word != "function" {
			return true
		}
		// "function &name" declares, but "$function & name" combines two values.
		prev, _ = phpTokenBefore(structure, prev+1-len(word))
		return prev >= 0 && strings.IndexByte("$>:", structure[prev]) >= 0
	}
	return word != "function" && word != "new"
}

// phpTokenBefore returns the offset of the last byte before end that is not
// whitespace, or -1, and the lowered name that ends there.
func phpTokenBefore(structure string, end int) (int, string) {
	last := end - 1
	for last >= 0 && isPHPSpace(structure[last]) {
		last--
	}
	start := last + 1
	for start > 0 && isPHPNameByte(structure[start-1]) {
		start--
	}
	// Callers go back by the length of the word. PHP folds only ASCII, and
	// strings.ToLower makes invalid text longer.
	return last, lowerASCII(structure[start : last+1])
}

var (
	phpRequestInputRE = regexp.MustCompile(`^\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b`)
	phpRequestBodyRE  = regexp.MustCompile(`(?i)['"]php://input['"]`)
	// The web server sets these itself. A client cannot put text in them.
	phpServerOwnValueRE = regexp.MustCompile(`\$_SERVER\s*\[\s*(['"]?)(?:DOCUMENT_ROOT|SCRIPT_FILENAME|REMOTE_ADDR|SERVER_ADDR)['"]?\s*\]`)
	phpOtherSourceRE    = regexp.MustCompile(`(?i)\$(?:_|GLOBALS\b|HTTP_)|input|getenv|headers\s*\(`)
	phpVariableNameRE   = regexp.MustCompile(`\$[\s${]`)
)

// phpSpansReadRequest reports whether any span of executable reads request
// input.
func phpSpansReadRequest(executable, structure string, spans []phpSpan) bool {
	if len(spans) == 0 || PHPReadsOnlyServerValues(executable, structure) {
		return false
	}
	reads := phpRequestReads(executable, structure)
	for _, span := range spans {
		if n := sort.SearchInts(reads, span.from); n < len(reads) && reads[n] < span.to {
			return true
		}
	}
	return false
}

// PHPReadsOnlyServerValues reports whether the script has no request source but
// the values the web server sets itself. With another source, those values may
// hold request text too: a script can put it there in more ways than a scanner
// can list.
func PHPReadsOnlyServerValues(executable, structure string) bool {
	_, rest := phpServerOwnValues(executable, structure)
	return !phpOtherSourceRE.MatchString(rest) && !phpVariableNameRE.MatchString(structure)
}

// MaskPHPServerValues returns structure with the values the web server sets
// itself blanked, so a command built from them is not proof of request input.
// A later request read must belong to the same argument. For example,
// exec's output parameter does not contribute to the command.
func MaskPHPServerValues(executable, structure string) string {
	own, rest := phpServerOwnValues(executable, structure)
	if len(own) == 0 {
		return structure
	}
	reads := phpRequestReads(rest, structure)
	var alone []int
	// Read backwards so a nested argument contributes to its enclosing
	// expression without borrowing input from the next argument.
	var outer []bool
	hasInput := false
	for i := len(structure) - 1; len(own) > 0; i-- {
		if n := len(reads); n > 0 && reads[n-1] == i {
			hasInput = true
			reads = reads[:n-1]
		}
		if n := len(own); own[n-1] == i {
			if !hasInput {
				alone = append(alone, i)
			}
			own = own[:n-1]
		}
		switch structure[i] {
		case ')', ']':
			outer = append(outer, hasInput)
			hasInput = false
		case '(', '[':
			if n := len(outer); n > 0 {
				hasInput = hasInput || outer[n-1]
				outer = outer[:n-1]
			}
		case ',':
			if n := len(outer); n > 0 {
				outer[n-1] = outer[n-1] || hasInput
			}
			hasInput = false
		case ';':
			hasInput = false
		}
	}
	return blankPHPServerNames(structure, alone)
}

// phpServerOwnValues lists the offsets of values the web server sets itself,
// and returns executable without their variable names. Outside a string, a key
// without quotes is a constant that can hold any other key.
func phpServerOwnValues(executable, structure string) (own []int, rest string) {
	for _, m := range phpServerOwnValueRE.FindAllStringSubmatchIndex(executable, -1) {
		if m[2] < m[3] || structure[m[0]] != '$' {
			own = append(own, m[0])
		}
	}
	return own, blankPHPServerNames(executable, own)
}

func blankPHPServerNames(code string, offsets []int) string {
	out := []byte(code)
	for _, at := range offsets {
		for i := at; i < at+len("$_SERVER"); i++ {
			out[i] = ' '
		}
	}
	return string(out)
}

// phpRequestReads lists the offsets where code without comments reads request
// input. Single-quoted strings and nowdocs only name it; double-quoted strings,
// heredocs and backticks read it unless its dollar sign is escaped. structure
// keeps the one string that is a source, the request body.
func phpRequestReads(code, structure string) []int {
	var reads []int
	for _, m := range phpRequestBodyRE.FindAllStringIndex(structure, -1) {
		reads = append(reads, m[0])
	}
	if !strings.Contains(code, "$_") {
		return reads
	}
	walkPHPInterpolations(code, nil, nil, func(at int, _ byte, _ bool) {
		if !strings.HasPrefix(code[at:], "$_") {
			return
		}
		if m := phpRequestInputRE.FindStringIndex(code[at:]); m != nil {
			if end := at + m[1]; end == len(code) || !isPHPNameByte(code[end]) {
				reads = append(reads, at)
			}
		}
	})
	sort.Ints(reads)
	return reads
}
