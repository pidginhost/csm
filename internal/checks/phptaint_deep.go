package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phptaint"
)

// phpTaintDeepCursorCheck is the host-scope scan-cursor key for the scheduled
// PHP taint consumer of the shared deep-content walk. It is distinct from the
// JS consumer's key so the two advance independently: they admit different
// files, so a shared cursor would let one consumer's progress hide the other's
// unscanned remainder.
const phpTaintDeepCursorCheck = logicalOwnerPHPTaintDeep

// phpTaintDeepPerFileTimeout bounds one file's analysis as seen by this
// consumer. The supervised worker applies its own, shorter deadline and kills
// the process when it expires; this outer bound only covers the case where the
// worker layer itself becomes unresponsive.
const phpTaintDeepPerFileTimeout = 30 * time.Second

// Display bounds mirror the JS consumer's: message, details, and diagnostic
// example paths.
// maxPHPTaintGapPaths bounds the exact paths one run retains for carry-forward.
//
// The supervisor rejects non-candidates in-process, but an unavailable worker
// can still leave every candidate unexamined. Bound retained path strings for
// large scans. Past the bound the run stops enumerating and reports itself as
// unable to enumerate, which suppresses the purge wholesale rather than
// carrying forward an arbitrary prefix.
const maxPHPTaintGapPaths = 50_000

const (
	phpTaintMessageMaxBytes = 512
	phpTaintDetailsMaxBytes = 2048
	phpTaintExampleMaxBytes = 256
)

// phpTaintGapCollector aggregates per-path PHP coverage gaps for one deep run:
// exact paths feed the carry-forward, counts and one example per status feed
// the php_taint_scan_incomplete diagnostic. A non-completed status is never
// counted as a clean file.
type phpTaintGapCollector struct {
	gapPathSet
	phpTaintCounts
	recordCoverage func([]string)
	defeatInputs   [][sha256.Size]byte
	defeatOverflow hash.Hash
}

func newPHPTaintGapCollector() *phpTaintGapCollector {
	return &phpTaintGapCollector{gapPathSet: newGapPathSet(maxPHPTaintGapPaths, phpTaintExampleMaxBytes, lexicalGapAliases)}
}

func (g *phpTaintGapCollector) record(path, status string) {
	g.recordSnapshot(path, status, "")
}

func (g *phpTaintGapCollector) recordSnapshot(path, status, contentSHA256 string) {
	if isPHPTaintAnalyzerDefeatStatus(status) {
		identity := sha256.Sum256([]byte(path + "\x00" + status + "\x00" + contentSHA256))
		if len(g.defeatInputs) < maxPHPTaintGapPaths {
			g.defeatInputs = append(g.defeatInputs, identity)
		} else {
			// Beyond the memory bound, retain all evidence in a streaming
			// digest. Order changes may re-alert in this extreme case, but
			// a dismissal must never hide failures beyond the retained set.
			if g.defeatOverflow == nil {
				g.defeatOverflow = sha256.New()
			}
			_, _ = g.defeatOverflow.Write(identity[:])
		}
	}
	if aliases := g.retain(path, status); len(aliases) > 0 && g.recordCoverage != nil {
		g.recordCoverage(aliases)
	}
}

// isPHPTaintAnalyzerDefeatStatus identifies per-file hard failures.
// StatusPanic covers defects anywhere in the analyzer stack, including the
// known upstream lexer defect. StatusTimeout means the isolated worker had to
// be killed after analysis stopped making progress. Neither may be attributed
// solely to the parser, but both need to remain visible instead of being buried
// under routine coverage gaps.
func isPHPTaintAnalyzerDefeatStatus(status string) bool {
	return status == phptaint.StatusPanic.String() || status == phptaint.StatusTimeout.String()
}

// findings splits routine coverage gaps from content that crashed or stalled
// the analyzer. Collector-wide range-loss facts are attached exactly once.
func (g *phpTaintGapCollector) findings() []alert.Finding {
	var out []alert.Finding
	routine := make(map[string]int, len(g.byStatus))
	defeats := make(map[string]int, 2)
	for status, n := range g.byStatus {
		if isPHPTaintAnalyzerDefeatStatus(status) {
			defeats[status] = n
		} else {
			routine[status] = n
		}
	}
	hasRoutineFinding := len(routine) > 0 || g.unknown > 0
	if hasRoutineFinding {
		out = append(out, g.buildFinding(routine, true, false))
	}
	if len(defeats) > 0 {
		out = append(out, g.buildFinding(defeats, !hasRoutineFinding, true))
	}
	return out
}

// finding reports every gap in one alert. Retained for callers that do not
// need the split.
func (g *phpTaintGapCollector) finding() alert.Finding {
	return g.buildFinding(g.byStatus, true, false)
}

func (g *phpTaintGapCollector) buildFinding(byStatus map[string]int, includeRangeLoss, analyzerDefeat bool) alert.Finding {
	total, parts := g.statusParts(byStatus)
	if includeRangeLoss {
		parts = append(parts, g.rangeLossParts()...)
	}
	message := fmt.Sprintf("PHP taint deep scan could not analyze %d file(s)", total)
	// Routine coverage loss is one host condition. Analyzer defeats are
	// input-specific so dismissing one cannot hide different failing files.
	dedupKey := "coverage_gap"
	if analyzerDefeat {
		message = fmt.Sprintf("PHP taint deep scan was defeated by %d file(s) that crashed or stalled the analyzer", total)
		dedupKey = g.analyzerDefeatDedupKey()
	} else if total == 0 {
		message = fmt.Sprintf("PHP taint deep scan could not cover %d location(s)", g.unknown)
	}
	return alert.Finding{
		Severity: alert.Warning,
		Check:    "php_taint_scan_incomplete",
		Message:  message,
		Details:  strings.Join(parts, "; "),
		DedupKey: dedupKey,
	}
}

func (g *phpTaintGapCollector) analyzerDefeatDedupKey() string {
	// Hash every full input identity, not just sanitized display examples.
	// Sorting keeps ordinary traversal-order changes out of the alert key.
	sort.Slice(g.defeatInputs, func(i, j int) bool {
		return bytes.Compare(g.defeatInputs[i][:], g.defeatInputs[j][:]) < 0
	})
	digest := sha256.New()
	for _, identity := range g.defeatInputs {
		_, _ = digest.Write(identity[:])
	}
	if g.defeatOverflow != nil {
		_, _ = digest.Write([]byte("overflow:"))
		_, _ = digest.Write(g.defeatOverflow.Sum(nil))
	}
	return fmt.Sprintf("analyzer_defeat:%x", digest.Sum(nil))
}

// carryForwardPHPTaintFindings keeps at most one prior state finding for each
// path the current full cycle could not analyze, so a file that goes from
// analyzed to unexaminable does not silently lose its existing finding.
func carryForwardPHPTaintFindings(prior []alert.Finding, gaps *phpTaintGapCollector) []alert.Finding {
	return carryForwardLatestPerPath(prior, "php_remote_taint", &gaps.gapPathSet)
}

// analyzePHPTaintSnapshot runs the PHP consumer on one complete in-memory
// snapshot and converts the result into at most one finding. Only StatusAnalyzed
// and StatusNotCandidate mean the file was examined; every other status is
// recorded as a known-path coverage gap. judge is asked only about a file
// whose flows all stayed unresolved.
func analyzePHPTaintSnapshot(ctx context.Context, path, contentSHA256 string, data []byte, gaps *phpTaintGapCollector, judge func() phpTaintJudgment) []alert.Finding {
	fileCtx, cancel := context.WithTimeout(ctx, phpTaintDeepPerFileTimeout)
	report := runPHPTaintAnalysis(fileCtx, data)
	cancel()
	d := decidePHPTaint(report, judge)
	gaps.count(report, d)
	if d.gap {
		gaps.recordSnapshot(path, report.Status.String(), contentSHA256)
	}
	if !d.reported {
		return nil
	}
	return []alert.Finding{phpTaintDeepFinding(path, contentSHA256, report, d)}
}

// phpTaintDeepFinding renders the single finding for one analyzed file. Every
// display field is sanitized and bounded; FilePath keeps the exact live path
// for remediation while only its display copy is sanitized.
func phpTaintDeepFinding(path, contentSHA256 string, report phptaint.Report, d phpTaintDecision) alert.Finding {
	flows := make([]string, 0, len(report.Results))
	for _, res := range report.Results {
		flows = append(flows, fmt.Sprintf("%s -> %s (%s, %s)", res.Source, res.Sink, phpTaintConfidence(res.Confidence), res.Basis))
	}
	message, lead := "PHP remote-source code execution data flow: ", "Remotely fetched content reaches a code-execution construct."
	const unresolved = "The analyzer could not tell where the executed content comes from."
	switch {
	case d.unjudged != "":
		message = "PHP code execution from an unresolved source, not checked by YARA: "
		lead = "YARA could not check this file: " + d.unjudged + ". " + unresolved
	case len(d.rules) > 0:
		message = "PHP code execution from an unresolved source, with a YARA match: "
		lead = "YARA rules that match this file: " + strings.Join(d.rules, ", ") + ". " + unresolved
	}
	details := lead + " Evidence: " + strings.Join(flows, "; ")
	if extra := report.TotalResults - len(report.Results); extra > 0 {
		details += fmt.Sprintf("; %d additional flow(s) beyond returned evidence", extra)
	}
	if report.EvidenceTruncated {
		details += " [evidence truncated]"
	}
	if len(report.PrecisionLoss) > 0 {
		details += "; reduced precision: " + strings.Join(report.PrecisionLoss, ", ")
	}
	return alert.Finding{
		Severity:      d.severity,
		Check:         "php_remote_taint",
		Message:       sanitizeJSTaintDisplay(message+path, phpTaintMessageMaxBytes),
		Details:       sanitizeJSTaintDisplay(details, phpTaintDetailsMaxBytes),
		DedupKey:      phpTaintDedupKey(path, d.severity, report.Results),
		FilePath:      path,
		ContentSHA256: contentSHA256,
		DetectLogic:   ContentDetectionVersion(),
		CoverageScope: deepFileCoverageScope(path),
	}
}

// phpTaintDedupKey pins a finding's identity to the file, its severity and
// the distinct source and sink endpoints of its flows. Details carry the
// evidence wording, basis and context, which change between releases; if
// they fed the key, each such change would re-key every stored finding, drop
// its dismissal and alert again. The content hash is left out too: a library
// file still flagged after an update is the same finding. Any change to the
// reported flows, file or severity still makes a new one.
func phpTaintDedupKey(path string, severity alert.Severity, results []phptaint.Result) string {
	type endpoint struct{ source, sink string }
	seen := make(map[endpoint]bool, len(results))
	pairs := make([]endpoint, 0, len(results))
	for _, res := range results {
		e := endpoint{res.Source, res.Sink}
		if !seen[e] {
			seen[e] = true
			pairs = append(pairs, e)
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].source != pairs[j].source {
			return pairs[i].source < pairs[j].source
		}
		return pairs[i].sink < pairs[j].sink
	})
	identity := make([]byte, 0, 128)
	appendField := func(value string) {
		identity = binary.BigEndian.AppendUint64(identity, uint64(len(value)))
		identity = append(identity, value...)
	}
	appendField(path)
	appendField(severity.String())
	for _, e := range pairs {
		appendField(e.source)
		appendField(e.sink)
	}
	digest := sha256.Sum256(identity)
	return fmt.Sprintf("php-taint:%x", digest[:12])
}

// phpTaintSeverity grades a report by the strongest flow it contains.
//
// Confidence is what separates a fetch this analyzer PROVED was remote from
// one it merely could not rule out, and on real hosts that distinction is the
// whole signal. Measured over 1,104,790 files on a production cPanel server:
// 30,276 analyzed, 33 findings, every one of them ConfidenceLow and every one
// a third-party library that legitimately reads a file and evaluates it --
// template compilers, cache layers, SDK bootstrap code. Nothing graded High or
// Certain. Reporting all of them at one severity would bury a genuine remote
// code-execution flow among library noise on its first scan.
//
// Low alone does not decide a finding: decidePHPTaint asks YARA first.
func phpTaintSeverity(results []phptaint.Result) alert.Severity {
	strongest := phptaint.ConfidenceLow
	for _, res := range results {
		if res.Confidence > strongest {
			strongest = res.Confidence
		}
	}
	switch strongest {
	case phptaint.ConfidenceCertain:
		return alert.Critical
	case phptaint.ConfidenceHigh:
		return alert.High
	default:
		return alert.Warning
	}
}

func phpTaintConfidence(c phptaint.Confidence) string {
	switch c {
	case phptaint.ConfidenceCertain:
		return "certain"
	case phptaint.ConfidenceHigh:
		return "high"
	default:
		return "low"
	}
}

// phpTaintOversizePeekBytes bounds the prefix read to decide whether an
// oversize file could be PHP. An open tag in a PHP file is at the top; a
// larger peek would only buy false positives from binary content that happens
// to contain the byte sequence.
const phpTaintOversizePeekBytes = 64 << 10

type phpRegularFilePrefixReader interface {
	ReadRegularFilePrefix(string, os.FileInfo, int64) ([]byte, error)
}
