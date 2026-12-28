// Package phptaint reports remotely-fetched content that reaches a PHP
// code-execution sink.
//
// It exists because binding an executed variable to a fetched one requires a
// backreference, which neither YARA-X nor Go's RE2 provides.
//
// The package is pure: bytes in, report out. It touches no filesystem,
// config, store, or process global that any caller can observe or that
// carries state across calls. The exceptions are declTreeBuilds and
// summaryBodyEvals, package-level counters incremented during analysis purely
// so same-package tests can assert structural invariants. Nothing in this
// package branches on either, so neither is observable to a caller; see their
// own doc comments.
package phptaint

import (
	"context"
	"errors"
	"slices"
	"sort"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// Status is the outcome of an analysis attempt. Callers must not infer a
// clean file from an empty result slice. StatusAnalyzed and StatusNotCandidate
// are the two completed outcomes; every other status is a coverage gap and must
// be accounted for as such rather than counted as a clean file.
type Status uint8

const (
	// StatusNotCandidate means the pre-filter alone proved the content
	// cannot contain a flow this analyzer reports.
	StatusNotCandidate Status = iota
	// StatusAnalyzed means the content parsed cleanly and the data-flow pass
	// ran to completion.
	StatusAnalyzed
	StatusOversize
	// StatusParseError means no usable tree was produced.
	StatusParseError
	// StatusPartialParse means the parser recovered from syntax errors and
	// returned an incomplete tree. Analysing it would under-report silently,
	// so it is a coverage gap rather than a result.
	StatusPartialParse
	StatusResourceLimit
	StatusCanceled
	StatusPanic
	// StatusTimeout means analysis was still running when its deadline
	// expired and the process running it was killed. It is distinct from
	// StatusCanceled, which is the caller withdrawing: a timeout means the
	// analyzer did not stop on its own, which for this package is the
	// expected outcome of a parser loop rather than a surprise.
	StatusTimeout
	// StatusWorkerFailure means analysis could not be carried out because the
	// isolated process failed -- it exited unexpectedly, could not be
	// started, or its reply was unusable. The content was never examined.
	StatusWorkerFailure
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
	case StatusPartialParse:
		return "partial_parse"
	case StatusResourceLimit:
		return "resource_limit"
	case StatusCanceled:
		return "canceled"
	case StatusPanic:
		return "panic"
	case StatusTimeout:
		return "timeout"
	case StatusWorkerFailure:
		return "worker_failure"
	}
	return "unknown"
}

// Confidence grades how firmly the source was shown to be remote.
type Confidence uint8

const (
	// ConfidenceLow means the source function also reads local files and its
	// argument could not be proven either way.
	ConfidenceLow Confidence = iota
	// ConfidenceHigh means the argument carries a remote scheme.
	ConfidenceHigh
	// ConfidenceCertain means a remote source additionally passed through a
	// decoder before reaching the sink.
	ConfidenceCertain
)

// String names the confidence for operator-facing text.
func (c Confidence) String() string {
	switch c {
	case ConfidenceLow:
		return "low"
	case ConfidenceHigh:
		return "high"
	case ConfidenceCertain:
		return "certain"
	}
	return "unknown"
}

// Basis names how a result's source was shown to be remote, or that it was
// not. It is explanation for reviewers and for the reporting decision in
// internal/checks; nothing inside this package detects on it.
type Basis string

const (
	// BasisAlwaysRemote: the acquiring call can only read over the network.
	BasisAlwaysRemote Basis = "always-remote"
	// BasisLiteral: text in the file gives the path a remote scheme, in the
	// call itself or in a value the path can hold.
	BasisLiteral Basis = "literal"
	// BasisDecoded: the scheme appears only after PHP escape or builtin decoding.
	BasisDecoded Basis = "decoded"
	// BasisRequest: a requester can supply the beginning of the path.
	BasisRequest Basis = "request"
	// BasisCallArgument: a same-file call site supplied the remote argument.
	BasisCallArgument Basis = "call-argument"
	// BasisUnresolved: the analyzer followed every modeled construct and
	// could not decide the argument's locality.
	BasisUnresolved Basis = "unresolved"
)

// Valid reports whether b is one of the defined bases.
func (b Basis) Valid() bool {
	return basisRank(b) >= 0
}

// MaxSourceBytes bounds the complete source an analysis accepts. Callers
// should read one byte past it to tell an exact-limit file from a truncated
// prefix.
const MaxSourceBytes = 2 << 20

// MaxReasonBytes bounds Report.Reason. Parser diagnostics can contain
// attacker-controlled text, so reports retain only sanitized, bounded context.
const MaxReasonBytes = 256

// Analyzer budgets. These bound work regardless of the parser's own
// resilience: a Go stack overflow is fatal and cannot be recovered, so
// analyzer recursion is capped explicitly.
const (
	// maxCollectedNodes bounds nodes of interest recorded per scope. Total
	// traversal work is separately bounded by MaxSourceBytes.
	maxCollectedNodes  = 800_000
	maxSummarizedFuncs = 2_000
	maxAnalysisDepth   = 256
	// MaxEvidenceResults bounds returned evidence paths; TotalResults still
	// reports the full count. It is exported so the worker protocol can reject
	// a clean reply that silently omits evidence.
	MaxEvidenceResults = 8
	// maxDeclarations bounds how many functions/methods/classes one file's
	// declaration tree is built from. declarationTree is linearithmic in
	// this count (not quadratic -- see its doc comment), so this exists as
	// defence in depth against a future regression rather than as the
	// primary complexity fix, and is set far above any real single PHP
	// file's declaration count.
	maxDeclarations = 20_000
	// maxNestedSinkBytes bounds the source read again for sinks and file
	// writes that contain others. The rest are disjoint, so together they
	// never read more than the file.
	maxNestedSinkBytes = 4 * MaxSourceBytes
)

// errNestedSinks is an analyzer limit, reported like the path limits.
var errNestedSinks = errors.New("nested-sink-limit")

// Result is one remote-source-to-sink flow.
type Result struct {
	// Source is the acquiring call, such as "curl_exec".
	Source string
	// Identifiers lists every distinct variable and call name that appears
	// in the sink's own expression, sorted alphabetically. This is context
	// for a reviewer reading the report, not a laundering path: it includes
	// names that never carried the tainted value, and carries no ordering
	// information about how the value actually moved.
	Identifiers []string
	// Sink names the executing construct, such as "eval".
	Sink string
	// Confidence grades how firmly the source was shown to be remote.
	Confidence Confidence
	// Basis explains how the source's locality was established. It never
	// changes Confidence; see the Basis type.
	Basis Basis
	// ResolutionOffset is the zero-based byte offset of the outermost call
	// site where a parameter relation was resolved, or -1 for a direct result.
	ResolutionOffset int
}

// Report is the outcome of analysing one source file.
type Report struct {
	Status Status
	// Results is non-empty only when Status is StatusAnalyzed.
	Results []Result
	// TotalResults counts every distinct source-sink endpoint pair before
	// evidence truncation. It is non-zero only when Status is StatusAnalyzed.
	TotalResults int
	// Reason carries a stable status label plus bounded sanitized context.
	// It never contains source excerpts.
	Reason string
	// PrecisionLoss names constructs that defeat variable identity, such as
	// variable variables or extract(). Recorded, never silently ignored.
	PrecisionLoss []string
	// EvidenceTruncated reports that displayed evidence was shortened.
	EvidenceTruncated bool
}

// CoverageGap constructs an incomplete report through the same boundary used
// by Analyze. Supervisors use it for failures that happen outside the analyzer
// so error text cannot bypass the report's sanitizing and size bounds.
func CoverageGap(status Status, reason string) Report {
	return finalizeReport(Report{Status: status, Reason: reason})
}

// recovered recovers a panic at the package boundary so a parser or analyzer
// defect degrades to a coverage gap instead of taking down the caller.
func recovered(fn func() Report) (report Report) {
	defer func() {
		if r := recover(); r != nil {
			// A panic value may contain parser tokens or source text. The status
			// is actionable without reflecting that attacker-controlled value.
			report = Report{Status: StatusPanic, Reason: "recovered panic during analysis"}
		}
		report = finalizeReport(report)
	}()
	return fn()
}

// finalizeReport enforces the package boundary invariants in one place. Only a
// completed analysis may carry findings; every evidence segment leaving the
// package is printable and bounded even if an internal producer misses a cap.
func finalizeReport(report Report) Report {
	if report.Status == StatusAnalyzed {
		report.Reason = ""
		for i := range report.Results {
			var cutSource, cutSink, cutIdentifiers bool
			report.Results[i].Source, cutSource = sanitize(report.Results[i].Source, maxSegmentBytes)
			report.Results[i].Sink, cutSink = sanitize(report.Results[i].Sink, maxSegmentBytes)
			report.Results[i].Identifiers, cutIdentifiers = truncateChain(report.Results[i].Identifiers)
			report.EvidenceTruncated = report.EvidenceTruncated || cutSource || cutSink || cutIdentifiers
		}
		for i := range report.PrecisionLoss {
			report.PrecisionLoss[i] = sanitizeSegment(report.PrecisionLoss[i])
		}
		return report
	}

	report.Results = nil
	report.TotalResults = 0
	report.PrecisionLoss = nil
	report.EvidenceTruncated = false
	if report.Status == StatusNotCandidate {
		report.Reason = ""
		return report
	}

	detail := sanitizeReason(report.Reason)
	report.Reason = report.Status.String()
	if detail != "" {
		report.Reason += ": " + detail
	}
	report.Reason = sanitizeReason(report.Reason)
	return report
}

// Analyze owns the size check, pre-filter, parse, and data-flow pass. It
// recovers a panic at the package boundary via the recovered helper.
func Analyze(ctx context.Context, src []byte) Report {
	return recovered(func() Report { return analyze(ctx, src) })
}

// incomplete reports an analysis that stopped early: at one of the analyzer's
// own limits, or because the caller withdrew.
func incomplete(err error) Report {
	switch err {
	case errSummaryLimit, errNestedSinks, errSharedLimit, errLocalityState, errLocalityDepth, errTextLimit, errDecodeOutput, errDecodeWork:
		return Report{Status: StatusResourceLimit, Reason: err.Error()}
	}
	return Report{Status: StatusCanceled, Reason: err.Error()}
}

// filePaths shares whole-file name resolution across scopes. Build the
// definition index on demand. Fetches, path comparisons and implicit
// iterator calls share the same name budget.
type filePaths struct {
	root  ast.Vertex
	tree  declTree
	calls resolvedCallIndex
	index *definitionIndex
	// yields lists the outermost yields of the file.
	yields       []*ast.StmtReturn
	factsByScope map[ast.Vertex]*scopeFacts
	shared       *sharedFlow
	buffers      outputBuffers
	// lostWrite is set when a scope that includes a file writes remote
	// content to a path no include can be compared with.
	lostWrite bool
	// lostPath is set when an include uses a path another body read from a
	// source whose location is not known.
	lostPath bool
	// exportRuns is set when an exported value can call a method.
	exportRuns bool
	// readStarts is where each sink and each written value of the file
	// starts, in order. nestedLeft is what is left of maxNestedSinkBytes.
	readStarts []int
	nestedLeft int
}

func (p *filePaths) indexReads(all *scopeFacts) {
	add := func(n ast.Vertex) {
		if span, ok := spanOf(n); ok {
			p.readStarts = append(p.readStarts, span.start)
		}
	}
	for _, s := range all.sinks {
		add(s.expr)
	}
	for _, w := range all.fileWrites {
		for _, data := range w.data {
			add(data)
		}
	}
	slices.Sort(p.readStarts)
	p.nestedLeft = maxNestedSinkBytes
}

// canRead charges the walk over one sink or written value if others are
// inside it. Once one does not fit, none that contain others are read.
func (p *filePaths) canRead(n ast.Vertex) bool {
	span, ok := spanOf(n)
	if !ok {
		return true
	}
	if i, _ := slices.BinarySearch(p.readStarts, span.start+1); i == len(p.readStarts) || p.readStarts[i] >= span.end {
		return true
	}
	if size := span.end - span.start; p.nestedLeft < size {
		p.nestedLeft = -1
	} else {
		p.nestedLeft -= size
	}
	return p.nestedLeft >= 0
}

func (p *filePaths) definitions() *definitionIndex {
	if p.index == nil {
		p.index = indexDefinitions(p.root, p.tree, p.calls)
	}
	return p.index
}

// A send and a sink in the same scope see the same local variables and
// caller-specific fetch grades. Collect those facts once, independently
// of the facts used to summarize what the declaration returns.
func (p *filePaths) executionFacts(scope ast.Vertex) *scopeFacts {
	if f := p.factsByScope[scope]; f != nil {
		return f
	}
	exclude := p.tree.exclusionFor(scope)
	var f *scopeFacts
	switch d := scope.(type) {
	case nil:
		f = collectTopLevel(p.root, &exclude)
	case *ast.StmtFunction:
		f = collectOwnStmts(d.Stmts, &exclude)
	case *ast.StmtClassMethod:
		f = collectOwnStmts(methodStmts(d.Stmt), &exclude)
	case *ast.ExprClosure:
		f = collectOwnStmts(d.Stmts, &exclude)
	case *ast.ExprArrowFunction:
		f = collectOwnStmts(arrowFunctionBody(d), &exclude)
	default:
		// Class bodies introduce no executable local scope.
		return nil
	}
	f = p.calls.apply(f)
	if p.factsByScope == nil {
		p.factsByScope = make(map[ast.Vertex]*scopeFacts)
	}
	p.factsByScope[scope] = f
	return f
}

func analyze(ctx context.Context, src []byte) Report {
	if len(src) > MaxSourceBytes {
		return Report{Status: StatusOversize, Reason: "source exceeds maximum analyzed size"}
	}
	if err := ctx.Err(); err != nil {
		return Report{Status: StatusCanceled, Reason: err.Error()}
	}
	if !IsCandidate(src) {
		return Report{Status: StatusNotCandidate}
	}
	root, status, reason := parseSource(src)
	if status != StatusAnalyzed {
		return Report{Status: status, Reason: reason}
	}
	if err := ctx.Err(); err != nil {
		return Report{Status: StatusCanceled, Reason: err.Error()}
	}

	// all: whole-file inventory, used for the declaration list and the
	// budget. top: the file's top-level statements only, collected below via
	// collectTopLevel. These MUST stay separate. A single flat taint map over
	// the whole file lets a function-local variable taint an unrelated
	// top-level variable that merely shares its name, which fires on clean
	// code -- names like $data and $content are ubiquitous in real PHP.
	// Function and method bodies get their own state below.
	all := collectScope(root)
	if all.budgetExceeded {
		return Report{Status: StatusResourceLimit, Reason: "collection budget exceeded"}
	}
	if err := ctx.Err(); err != nil {
		return Report{Status: StatusCanceled, Reason: err.Error()}
	}

	// tree indexes every declaration in the file once (see declarationTree
	// for why this must happen exactly once, not once per declaration), so
	// each scope below can derive its own exclusion index by lookup.
	// functionSummaries calls f.declarationTree() again on this same all;
	// that hits scopeFacts' own cache rather than rebuilding. Check the
	// defence-in-depth cap before any further work, including
	// functionSummaries, so a file that trips it does no summarization work
	// either. This is a coverage gap, not a silent skip: StatusResourceLimit
	// means the file was not examined, matching the same contract already
	// used for a collection-budget overrun above.
	tree := all.declarationTree()
	if tree.count > maxDeclarations {
		return Report{Status: StatusResourceLimit, Reason: "too many declarations to analyze"}
	}
	if err := ctx.Err(); err != nil {
		return Report{Status: StatusCanceled, Reason: err.Error()}
	}
	paths := filePaths{root: root, tree: tree, calls: newResolvedCallIndex(all)}
	all.iterators = paths.iterators(all)
	paths.calls.iterators = all.iterators
	paths.yields = all.yields
	paths.checkComparisons(src, all)
	paths.indexExports(src, all)
	// gap is a limit reached while following paths. The rest of the analysis
	// does not need them, so it goes on and may still prove a flow.
	var gap error
	var depthGap bool
	// Paths can reach another body through a store or an argument.
	// Identify those destinations before tracing paths back to callers.
	paths.buffers = paths.indexBuffers(all)
	var err error
	paths.shared, err = paths.shareContent(ctx, all)
	if isPathLimit(err) {
		gap = err
	} else if err != nil {
		return incomplete(err)
	}
	resolved, err := paths.resolveFetches(ctx, all)
	if isPathLimit(err) {
		if gap == nil {
			gap = err
		}
	} else if err != nil {
		return incomplete(err)
	}
	paths.bufferedResponses(&resolved)
	all.fetches = resolved.returned
	if resolved.targets != nil {
		all.helperTargets = resolved.targets
	}
	for span, g := range resolved.returned {
		resolved.executed.raise(span, g)
	}
	// Execution sees caller-specific proofs. Return summaries do not.
	paths.calls.fetches = resolved.executed
	for _, facts := range paths.factsByScope {
		facts.fetches = resolved.executed
	}
	if len(all.fileWrites) == 0 && len(all.iterators) == 0 {
		paths.index = nil
	}
	summaries, loss, err := summariesWithSends(ctx, all, &paths)
	if err != nil {
		return incomplete(err)
	}
	if s := paths.shared; s != nil {
		if s.exhausted && gap == nil {
			gap = errSharedLimit
		}
		if s.lost {
			loss = append(loss, "computed-property")
		}
	}
	if resolved.loose {
		loss = append(loss, "unresolved-call-args")
	}
	if resolved.undecoded {
		loss = append(loss, "unresolved-static-decode")
	}

	paths.indexReads(all)
	top := paths.executionFacts(nil)
	flows, err := paths.findFlows(ctx, top, summaries, top.exclude)
	if err == errLocalityDepth {
		depthGap = true
	} else if err != nil {
		return incomplete(err)
	}
	// droppedTaint tracks whether ANY scope assigns tainted content to a
	// target this package cannot key (see hasUnresolvableTaintedTarget):
	// method-call-chain, static-property and variable-variable targets all
	// silently drop the flow rather than risk a false positive by guessing.
	// Checked per scope (top level, each function, each method) using the SAME scope-isolated facts already
	// collected here for findFlows, so "tainted" means tainted within that
	// specific scope's own taint state -- never a same-named variable
	// leaking taint in from an unrelated scope. Direct call origins come from
	// all so namespace-level `use function` aliases stay resolved inside
	// separately collected declaration bodies; source positions still limit
	// them to the exact RHS being checked.
	droppedTaint, err := hasUnresolvableTaintedTarget(ctx, top, summaries)
	if err != nil {
		return incomplete(err)
	}

	// Sinks inside function bodies count too, each against its own state.
	// collectOwnStmts (not collectAll) skips any function/class/method/
	// closure/arrow-function nested inside this body, for the same reason
	// collectTopLevel skips declarations at the file level: a nested
	// declaration's locals must not taint an identically-named local in the
	// enclosing body.
	analyzeScope := func(scope ast.Vertex) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		body := paths.executionFacts(scope)
		bodyFlows, err := paths.findFlows(ctx, body, summaries, body.exclude)
		if err == errLocalityDepth {
			depthGap, err = true, nil
		} else if err != nil {
			return err
		}
		flows = append(flows, bodyFlows...)
		if !droppedTaint {
			droppedTaint, err = hasUnresolvableTaintedTarget(ctx, body, summaries)
		}
		return err
	}
	for _, fn := range all.funcs {
		if err := analyzeScope(fn); err != nil {
			return incomplete(err)
		}
	}
	for _, m := range all.methods {
		if err := analyzeScope(m); err != nil {
			return incomplete(err)
		}
	}
	// Closures are the most common nested scope in real PHP (WordPress hooks,
	// shutdown/callback registration, ...), so they get the exact same
	// treatment as a named function's body: excluded from the enclosing
	// scope above via declarationTree, analysed here in their own. Recording
	// the span without this loop (or the reverse) would either let a closure
	// local borrow an unrelated outer variable's taint or stop examining the
	// closure's own sinks entirely -- see the closures field doc in facts.go.
	for _, cl := range all.closures {
		if err := analyzeScope(cl); err != nil {
			return incomplete(err)
		}
	}
	// An arrow function's body is a single implicit-return expression rather
	// than a statement list (see arrowFunctionBody), but it is the same kind
	// of nested scope as a closure and needs the same two-sided treatment.
	for _, af := range all.arrowFuncs {
		if err := analyzeScope(af); err != nil {
			return incomplete(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return incomplete(err)
	}

	capturedTaint, captureErr := hasDroppedCapture(ctx, all, tree, paths.factsByScope, summaries)
	if captureErr != nil {
		return Report{Status: StatusCanceled, Reason: captureErr.Error()}
	}
	if droppedTaint {
		loss = append(loss, "unresolvable-assign-target")
	}
	if capturedTaint {
		loss = append(loss, "closure-capture")
	}
	if paths.lostPath {
		loss = append(loss, "shared-include-path")
	}
	if depthGap {
		loss = append(loss, errLocalityDepth.Error())
	}
	if paths.index != nil && paths.index.joiner.exhausted() {
		gap = errLocalityState
	} else if paths.lostWrite {
		loss = append(loss, "unresolvable-write-path")
	}
	if gap == nil && paths.nestedLeft < 0 {
		gap = errNestedSinks
	}
	if all.precisionLoss[errLocalityState.Error()] {
		gap = errLocalityState
	} else if gap != nil {
		loss = append(loss, gap.Error())
	}
	if depthGap || gap != nil {
		// Without a proven flow the file was not fully examined: whatever the
		// limit cut off could be one.
		if !slices.ContainsFunc(flows, func(f flowResult) bool { return f.Confidence >= ConfidenceHigh }) {
			if gap != nil {
				return incomplete(gap)
			}
			return incomplete(errLocalityDepth)
		}
	}
	// One sort after every append keeps the markers in a fixed order.
	sort.Strings(loss)

	flows = dedupeAndSort(flows)
	total := len(flows)
	truncated := total > MaxEvidenceResults
	flows = retainStrongestEvidence(flows)
	results := make([]Result, len(flows))
	for i, flow := range flows {
		results[i] = flow.Result
		truncated = truncated || flow.evidenceTruncated
	}
	return Report{
		Status:            StatusAnalyzed,
		Results:           results,
		TotalResults:      total,
		PrecisionLoss:     loss,
		EvidenceTruncated: truncated,
	}
}
