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
	return last, strings.ToLower(structure[start : last+1])
}

const phpServerOwnValue = `\$_SERVER\s*\[\s*['"]?(?:DOCUMENT_ROOT|SCRIPT_FILENAME|REMOTE_ADDR|SERVER_ADDR)['"]?\s*\]`

var (
	phpRequestInputRE = regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b`)
	phpRequestAnyRE   = regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b`)
	phpRequestBodyRE  = regexp.MustCompile(`(?i)['"]php://input['"]`)
	// The web server sets these itself. A client cannot put text in them.
	phpServerOwnValueRE = regexp.MustCompile(phpServerOwnValue)
	phpServerWriteRE    = regexp.MustCompile(`(?:` + phpServerOwnValue + `|\$_SERVER)\s*[.+?]*=[^=>]`)
	phpStatementEndRE   = regexp.MustCompile(`;|\)\s*\{`)
)

// phpSpansReadRequest reports whether any span of executable reads request
// input.
func phpSpansReadRequest(executable, structure string, spans []phpSpan) bool {
	if len(spans) == 0 {
		return false
	}
	reads := phpRequestReads(executable, phpRequestInputRE)
	if _, trusted := phpServerOwnReads(executable, structure); !trusted {
		reads = append(reads, matchOffsets(phpServerOwnValueRE, executable)...)
		sort.Ints(reads)
	}
	for _, span := range spans {
		if n := sort.SearchInts(reads, span.from); n < len(reads) && reads[n] < span.to {
			return true
		}
	}
	return false
}

// MaskPHPServerValues returns structure with the values the web server sets
// itself blanked, so a command built from them is not taken for request input.
// A value stays when more request input follows in its statement, and all of
// them stay when the script puts request input in one.
func MaskPHPServerValues(executable, structure string) string {
	own, trusted := phpServerOwnReads(executable, structure)
	if len(own) == 0 || !trusted {
		return structure
	}
	out := []byte(structure)
	for _, at := range own {
		for i := at; i < at+len("$_SERVER"); i++ {
			out[i] = ' '
		}
	}
	return string(out)
}

// phpServerOwnReads lists the offsets of values the web server sets itself, in
// statements that read no request input after them. trusted is false when the
// script puts request input in such a value.
func phpServerOwnReads(executable, structure string) (own []int, trusted bool) {
	values := matchOffsets(phpServerOwnValueRE, executable)
	if len(values) == 0 {
		return nil, true
	}
	reads := append(phpRequestReads(executable, phpRequestAnyRE), matchOffsets(phpRequestBodyRE, executable)...)
	sort.Ints(reads)
	ends := matchOffsets(phpStatementEndRE, structure)
	requestFollows := func(at int) bool {
		n := sort.SearchInts(reads, at+1)
		end := sort.SearchInts(ends, at)
		return n < len(reads) && (end == len(ends) || reads[n] < ends[end])
	}
	for _, at := range matchOffsets(phpServerWriteRE, executable) {
		if structure[at] == '$' && requestFollows(at) {
			return nil, false
		}
	}
	for _, at := range values {
		if !requestFollows(at) {
			own = append(own, at)
		}
	}
	return own, true
}

func matchOffsets(re *regexp.Regexp, code string) []int {
	var offsets []int
	for _, m := range re.FindAllStringIndex(code, -1) {
		offsets = append(offsets, m[0])
	}
	return offsets
}

// phpRequestReads lists the offsets where code without comments reads the
// request input that input matches, without the values the web server sets
// itself. Single-quoted strings and nowdocs only name it; double-quoted
// strings, heredocs and backticks read it unless its dollar sign is escaped.
func phpRequestReads(code string, input *regexp.Regexp) []int {
	if !strings.Contains(code, "$_") {
		return nil
	}
	server := make(map[int]bool)
	for _, at := range matchOffsets(phpServerOwnValueRE, code) {
		server[at] = true
	}
	var reads []int
	collect := func(from, to int) {
		for _, m := range input.FindAllStringIndex(code[from:to], -1) {
			at := from + m[0]
			escapes := at - from - len(strings.TrimRight(code[from:at], `\`))
			if escapes%2 == 0 && !server[at] {
				reads = append(reads, at)
			}
		}
	}
	live := 0
	for i := 0; i < len(code); {
		end, inert := i+1, false
		if label, body, ok := phpHeredocOpen(code, i); ok {
			end, inert = phpHeredocEnd(code, body, label), strings.Contains(code[i:body], "'")
		} else if isPHPQuote(code[i]) || code[i] == '`' {
			end, inert = skipPHPString(code, i)+1, code[i] == '\''
		}
		if inert {
			collect(live, i)
			live = end
		}
		i = end
	}
	collect(live, len(code))
	return reads
}
