// Package jstaint reports keystroke values that reach a network sink in a
// JavaScript source file.
//
// It exists because the regex keylogger rule can only match a syntactically
// direct capture. A keylogger that moves the keystroke through variables needs
// variable identity to detect, which requires backreferences that neither
// YARA-X nor RE2 provides.
//
// The package is pure: bytes in, report out. It touches no filesystem, config,
// store, or process global, so callers own every I/O and persistence decision.
package jstaint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// Status is the outcome of an analysis attempt. Callers must not infer a clean
// file from an empty result slice: only StatusAnalyzed means the content was
// examined end to end. StatusNotCandidate excludes unsupported documents and
// content without flow tokens; all remaining statuses are coverage gaps.
type Status uint8

const (
	// StatusNotCandidate means the content lacks the required flow tokens or
	// is a recognized non-JavaScript document. Embedded scripts are not examined.
	StatusNotCandidate Status = iota
	// StatusAnalyzed means the content was parsed and examined to completion, or
	// until a limit when it has results.
	StatusAnalyzed
	StatusOversize
	StatusParseError
	StatusResourceLimit
	StatusCanceled
	StatusPanic
	// StatusUnreadableCode means a timer runs a string that is not known or not
	// valid code. The rest of the file was examined without a finding.
	StatusUnreadableCode
	// StatusUnclear means a key is only sent when a function or an object other
	// than the one that a name selects gets it.
	StatusUnclear
)

// String names the status for metrics labels and operator-facing text.
func (s Status) String() string {
	switch s {
	case StatusNotCandidate:
		return "not_candidate"
	case StatusAnalyzed:
		return "analyzed"
	case StatusOversize:
		return "oversize"
	case StatusParseError:
		return "parse_error"
	case StatusResourceLimit:
		return "resource_limit"
	case StatusCanceled:
		return "canceled"
	case StatusPanic:
		return "panic"
	case StatusUnreadableCode:
		return "unreadable_code"
	case StatusUnclear:
		return "unclear"
	}
	return "unknown"
}

// MaxSourceBytes bounds the complete source an analysis accepts. Parsing
// allocates on the order of 18x the input, so this also bounds transient
// memory. Callers should read one byte past it to tell an exact-limit file
// from a truncated prefix.
const MaxSourceBytes = 2 << 20

// MaxReasonBytes bounds Report.Reason. Parser diagnostics can contain
// attacker-controlled text, so reports retain only sanitized, bounded context.
const MaxReasonBytes = 256

const (
	// maxAnalysisDepth must cover real minified bundles, whose parse trees
	// reach depth 905, while staying below the parser's pinned 1000 nesting
	// limit so a parseable fixture can still distinguish this limit from a
	// parser error.
	maxAnalysisDepth   = 950
	maxPropagatedFacts = 1_000_000
	// maxStateWork bounds the statements run and the variables, objects, fields
	// and facts copied, merged or walked. The largest of about 2,000 published
	// scripts and bundles needs 18,000,000; a file at the limit takes two to six
	// seconds.
	maxStateWork = 20_000_000
	// maxKept bounds the references to objects that sets and lists of holders get,
	// and also the properties and objects that are made. All of these can stay in
	// memory to the end, unlike most of what the work counts. Of the same scripts
	// about ten reach it, and all but two of these reach maxStateWork without it.
	maxKept = 1_000_000
)

// stateWorkLimit is maxStateWork except in tests that count coverage.
var stateWorkLimit = maxStateWork

type analysisLimitError uint8

const (
	errAnalysisDepthLimit analysisLimitError = iota
	errFactLimit
	errNodeLimit
	errWorkLimit
	errUnreadableCode
	errUnclear
)

func (e analysisLimitError) Error() string {
	switch e {
	case errAnalysisDepthLimit:
		return "maximum AST recursion depth exceeded"
	case errNodeLimit:
		return "maximum AST node count exceeded"
	case errWorkLimit:
		return "maximum propagation work exceeded"
	case errUnreadableCode:
		return "a timer runs a string that is not readable code"
	case errUnclear:
		return "a name decides whether a key is sent"
	default:
		return "maximum propagated fact count exceeded"
	}
}

// Result is one keystroke-to-sink flow.
type Result struct {
	// Source is the keyboard property read, such as "e.which".
	Source string
	// Via lists the canonical names the value passed through, in order.
	Via []string
	// Sink names the network operation that received the value.
	Sink string
}

// Report is the outcome of analysing one source file.
type Report struct {
	Status Status
	// Results is non-empty only when Status is StatusAnalyzed.
	Results []Result
	// TotalResults counts every distinct flow before evidence truncation, but no
	// more than maxValueSources for one sent value. It is non-zero only when Status
	// is StatusAnalyzed.
	TotalResults int
	// Reason carries bounded diagnostic context for a non-analyzed status.
	Reason string
	// EvidenceTruncated reports that a flow or display segment exceeded an
	// evidence limit, or that a limit ended the search for more flows.
	EvidenceTruncated bool
}

// Analyze examines src for keystroke data reaching a network sink.
//
// It never panics: a panic anywhere inside is converted to StatusPanic so one
// malformed input cannot take down a scan.
func Analyze(ctx context.Context, src []byte) Report {
	return analyzeWithPass(ctx, src, taintPass)
}

type analysisPass func(context.Context, *js.AST, *resourceBudget) (results []Result, total int, truncated bool, err error)

func analyzeWithPass(ctx context.Context, src []byte, pass analysisPass) (report Report) {
	defer func() {
		if r := recover(); r != nil {
			report = Report{Status: StatusPanic, Reason: "recovered panic during analysis"}
		}
		report = finalizeReport(report)
	}()

	if err := ctx.Err(); err != nil {
		return Report{Status: StatusCanceled, Reason: cancellationReason(err)}
	}

	// The size gate runs before the pre-filter so an oversize file is reported
	// as a coverage gap even when its first bytes look uninteresting. Deciding
	// "not a candidate" from a prefix would let padding hide a payload.
	if len(src) > MaxSourceBytes {
		return Report{Status: StatusOversize}
	}

	if !isCandidate(src) {
		return Report{Status: StatusNotCandidate}
	}

	ast, err := js.Parse(parse.NewInputBytes(src), js.Options{})
	if err != nil {
		// A document marker inside a JavaScript literal or comment must never
		// suppress analysis. Classify other formats only after JS parsing fails.
		if isNonJSDocument(src) {
			return Report{Status: StatusNotCandidate}
		}
		return Report{Status: StatusParseError, Reason: parseFailureContext(err)}
	}

	results, total, evidenceTruncated, err := pass(ctx, ast, &resourceBudget{})
	if err != nil {
		status := analysisErrorStatus(err)
		return Report{
			Status:            status,
			Results:           results,
			TotalResults:      total,
			Reason:            analysisErrorReason(status, err),
			EvidenceTruncated: evidenceTruncated,
		}
	}

	return Report{
		Status:            StatusAnalyzed,
		Results:           results,
		TotalResults:      total,
		EvidenceTruncated: evidenceTruncated,
	}
}

// MayBeJSSource reports whether a prefix could be JavaScript source at all.
// It exists for files too large to analyze: the deep walk hands every
// readable file to this analyzer, and without a content check each oversize
// one became "JavaScript we failed to examine" -- 118,688 claimed skips over
// eight weeks on a live host, whose examples were .jpg, .png, .zip and
// .mmdb.
//
// The test is deliberately "is this source at all" rather than "is this a
// candidate". Analyze runs its size gate ahead of isCandidate on purpose, so
// padding cannot hide a payload behind an uninteresting prefix; deciding
// candidacy from a prefix here would reintroduce exactly that. NUL suggests
// binary content but is legal inside JS literals and comments. Only reject
// binary bytes the lexer encounters outside those tokens; incomplete tokens
// and ambiguous syntax must keep their coverage gap.
func MayBeJSSource(prefix []byte) bool {
	if bytes.IndexByte(prefix, 0) < 0 {
		return true
	}

	// The parser input appends a sentinel. Cap the slice so it cannot write
	// into a caller's source beyond the peek, including concurrent readers.
	input := parse.NewInputBytes(prefix[:len(prefix):len(prefix)])
	lexer := js.NewLexer(input)
	for {
		token, data := lexer.Next()
		switch token {
		case js.ErrorToken:
			// EOF can split a literal, comment or UTF-8 sequence. Other
			// syntax errors are not proof of binary content either.
			if input.Err() != nil {
				return true
			}
			if !utf8.Valid(data) {
				return false
			}
			return len(data) != 1 || (data[0] >= 0x20 && data[0] != 0x7f)
		case js.DivToken, js.DivEqToken:
			// Distinguishing division from a regexp needs parser context.
			// Either may lead to a literal containing binary bytes.
			return true
		}
	}
}

// isCandidate reports whether src carries both a key-handler token and a sink
// token. Matching is ASCII-case-insensitive so React's onKeyDown and a quoted
// "KeyDown" event name are admitted alongside the lowercase spellings.
func isCandidate(src []byte) bool {
	return containsAnyASCIIFold(src, "fetch", "sendbeacon", "send", "open", "src", "websocket") &&
		(containsAnyASCIIFold(src, keyEventTypes[:]...) || hasSplitKeyName(src))
}

// Parts of an event name may come from separate variables in any order.
// Check whether quoted fragments can spell a name before paying to parse
// the file. The analysis still has to see them joined at a registration.
func hasSplitKeyName(src []byte) bool {
	if bytes.IndexByte(src, '+') < 0 && !bytes.Contains(src, []byte("${")) &&
		!bytes.Contains(src, []byte("join")) && !bytes.Contains(src, []byte("concat")) {
		return false
	}
	const longest = len("onkeypress")
	var pieces [len(keyEventTypes)][longest][longest + 1]bool
	for i, quote := range src {
		if quote != '\'' && quote != '"' && quote != '`' && quote != '}' {
			continue
		}
		start, end := i+1, i+1
		for end < len(src) && end-start < longest && 'a' <= src[end] && src[end] <= 'z' {
			end++
		}
		if end == start || end == len(src) {
			continue
		}
		if quote == '`' || quote == '}' {
			if src[end] != '`' && !bytes.HasPrefix(src[end:], []byte("${")) {
				continue
			}
		} else if src[end] != quote {
			continue
		}
		length := end - start
		for n, event := range keyEventTypes {
			word := "on" + event
			for j := 0; j+length <= len(word); j++ {
				if word[j:j+length] == string(src[start:end]) {
					pieces[n][j][j+length] = true
				}
			}
		}
	}
	for n, event := range keyEventTypes {
		// The DOM property starts with "on". A listener takes just the event.
		possible := [longest + 1]bool{0: true, 2: true}
		for start := range pieces[n] {
			if possible[start] {
				for end, found := range pieces[n][start] {
					possible[end] = possible[end] || found
				}
			}
		}
		if possible[len("on")+len(event)] {
			return true
		}
	}
	return false
}

func containsAnyASCIIFold(src []byte, tokens ...string) bool {
	for i, c := range src {
		c = asciiLower(c)
		for _, token := range tokens {
			if c != token[0] || len(src)-i < len(token) {
				continue
			}
			matched := true
			for j := 1; j < len(token); j++ {
				if asciiLower(src[i+j]) != token[j] {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
	}
	return false
}

func asciiLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

type resourceBudget struct {
	depth int
	facts int
	nodes int
	// work counts statements run, and entries copied, merged or walked in
	// abstract states.
	work int
}

func (b *resourceBudget) enterAST() error {
	if b.depth >= maxAnalysisDepth {
		return errAnalysisDepthLimit
	}
	b.depth++
	return nil
}

func (b *resourceBudget) leaveAST() {
	b.depth--
}

func (b *resourceBudget) addFact() error {
	if b.facts >= maxPropagatedFacts {
		return errFactLimit
	}
	b.facts++
	return nil
}

type limitVisitor struct {
	ctx    context.Context
	budget *resourceBudget
	err    error
}

func (v *limitVisitor) Enter(node js.INode) js.IVisitor {
	if v.err != nil {
		return nil
	}
	if err := v.ctx.Err(); err != nil {
		v.err = err
		return nil
	}
	if err := v.budget.enterAST(); err != nil {
		v.err = err
		return nil
	}
	// Count each parser node once, here, so the taint pass need not recount as it
	// revisits basic blocks during fixed-point iteration.
	v.budget.nodes++
	if v.budget.nodes > maxASTNodes {
		v.err = errNodeLimit
		v.budget.leaveAST()
		return nil
	}
	walkComputedClassName(v, node)
	return v
}

func (v *limitVisitor) Exit(js.INode) {
	v.budget.leaveAST()
}

func analysisErrorStatus(err error) Status {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return StatusCanceled
	case errors.Is(err, errAnalysisDepthLimit), errors.Is(err, errFactLimit), errors.Is(err, errNodeLimit), errors.Is(err, errWorkLimit):
		return StatusResourceLimit
	case errors.Is(err, errUnreadableCode):
		return StatusUnreadableCode
	case errors.Is(err, errUnclear):
		return StatusUnclear
	default:
		panic(fmt.Sprintf("unexpected analyzer error: %v", err))
	}
}

func analysisErrorReason(status Status, err error) string {
	if status == StatusCanceled {
		return cancellationReason(err)
	}
	return err.Error()
}

func cancellationReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded.Error()
	}
	return context.Canceled.Error()
}

func parseFailureContext(err error) string {
	var parseErr *parse.Error
	if errors.As(err, &parseErr) {
		return fmt.Sprintf("invalid JavaScript at line %d, column %d", parseErr.Line, parseErr.Column)
	}
	return "invalid JavaScript"
}

func finalizeReport(report Report) Report {
	if report.Status == StatusAnalyzed {
		report.Reason = ""
		return report
	}

	report.Results = nil
	report.TotalResults = 0
	report.EvidenceTruncated = false
	detail := sanitizeReason(report.Reason)
	report.Reason = report.Status.String()
	if detail != "" {
		report.Reason += ": " + detail
	}
	report.Reason = boundReason(report.Reason)
	return report
}

func sanitizeReason(reason string) string {
	reason = strings.ToValidUTF8(reason, "?")
	reason = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, reason)
	return strings.Join(strings.Fields(reason), " ")
}

func boundReason(reason string) string {
	reason = sanitizeReason(reason)
	if len(reason) <= MaxReasonBytes {
		return reason
	}
	cut := MaxReasonBytes - 3
	for cut > 0 && !utf8.RuneStart(reason[cut]) {
		cut--
	}
	return reason[:cut] + "..."
}
