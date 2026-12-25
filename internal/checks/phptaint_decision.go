package checks

import (
	"context"
	"os"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/yara"
)

// phpTaintDecision is what to do with one PHP report. A Low flow means the
// analyzer could not tell where the executed content comes from. Template
// compilers and cache layers look like that, so a file with nothing stronger
// is reported only when YARA also finds it bad, or could not judge it.
type phpTaintDecision struct {
	gap      bool
	reported bool
	severity alert.Severity
	rules    []string
	unjudged string // why YARA could not judge a Low-only file
}

type phpTaintJudgment struct {
	rules    []string
	unjudged string
}

// decidePHPTaint asks for a judgment only when every flow is Low.
func decidePHPTaint(report phptaint.Report, judge func() phpTaintJudgment) phpTaintDecision {
	switch report.Status {
	case phptaint.StatusNotCandidate:
		return phpTaintDecision{}
	case phptaint.StatusAnalyzed:
	default:
		return phpTaintDecision{gap: true}
	}
	if len(report.Results) == 0 {
		return phpTaintDecision{}
	}
	if severity := phpTaintSeverity(report.Results); severity > alert.Warning {
		return phpTaintDecision{reported: true, severity: severity}
	}
	switch j := judge(); {
	case j.unjudged != "":
		return phpTaintDecision{reported: true, severity: alert.Warning, unjudged: j.unjudged}
	case len(j.rules) > 0:
		return phpTaintDecision{reported: true, severity: alert.High, rules: j.rules}
	}
	return phpTaintDecision{}
}

// phpTaintCounts are the files whose flows stayed unresolved: the ones YARA
// found nothing in, which only the log mentions, and the ones it did not judge.
type phpTaintCounts struct{ unresolved, unchecked int }

func (c *phpTaintCounts) count(report phptaint.Report, d phpTaintDecision) {
	switch {
	case d.unjudged != "":
		c.unchecked++
	case !d.gap && !d.reported && len(report.Results) > 0:
		c.unresolved++
	}
}

// yaraSnapshot scans the bytes of one file at most once, for whichever
// consumer asks first. A failed scan is kept too, never retried.
type yaraSnapshot struct {
	backend  yara.Backend
	current  func() bool
	info     os.FileInfo
	disabled bool
	path     string
	data     []byte
	maxBytes int64

	generation uint64
	scanned    bool
	matches    []yara.Match
	err        error
}

func captureYARA(active func() yara.Backend, disabled bool, maxBytes int64) yaraSnapshot {
	current := yara.TrackBackend()
	return yaraSnapshot{backend: active(), current: current, disabled: disabled, maxBytes: maxBytes}
}

func (s *yaraSnapshot) scan() ([]yara.Match, error) {
	if !s.scanned {
		s.scanned = true
		s.generation = yara.CacheGeneration()
		s.matches, s.err = yara.ScanBytesChecked(s.backend, s.path, s.data)
	}
	return s.matches, s.err
}

// judge gives YARA's opinion of the bytes the PHP analyzer read. Anything
// short of one completed scan under unchanged rules is no opinion at all.
func (s *yaraSnapshot) judge(ctx context.Context) phpTaintJudgment {
	if s.disabled {
		return phpTaintJudgment{unjudged: "YARA scanning is disabled"}
	}
	if s.backend == nil || s.backend.RuleCount() <= 0 {
		return phpTaintJudgment{unjudged: "no YARA rules are loaded"}
	}
	if _, checked := s.backend.(yara.CheckedScanner); !checked {
		return phpTaintJudgment{unjudged: "the YARA backend does not report failed scans"}
	}
	if int64(len(s.data)) > s.maxBytes {
		return phpTaintJudgment{unjudged: "the file is over the scan size limit"}
	}
	if contenttype.IsArchiveFile(s.path, s.data) {
		return phpTaintJudgment{unjudged: "YARA does not scan archives"}
	}
	if ctx.Err() != nil {
		return phpTaintJudgment{unjudged: "the scan was canceled"}
	}
	const changed = "the YARA backend or rules changed during the scan"
	if s.current != nil && !s.current() {
		return phpTaintJudgment{unjudged: changed}
	}
	matches, err := s.scan()
	if err != nil {
		return phpTaintJudgment{unjudged: "the YARA scan failed"}
	}
	var rules []string
	for _, m := range matches {
		// A rule without a severity counts as critical elsewhere. Here it
		// says nothing about how sure the rule is.
		switch strings.ToLower(m.Meta["severity"]) {
		case "high", "critical":
			rules = append(rules, m.RuleName)
		}
	}
	slices.Sort(rules)
	if s.info != nil {
		now, err := osFS.Lstat(s.path)
		if err != nil || !SameFileVersion(s.info, now) {
			return phpTaintJudgment{unjudged: "the file changed during the scan"}
		}
	}
	if s.backend.RuleCount() <= 0 || s.generation != yara.CacheGeneration() || (s.current != nil && !s.current()) {
		return phpTaintJudgment{unjudged: changed}
	}
	if ctx.Err() != nil {
		return phpTaintJudgment{unjudged: "the scan was canceled"}
	}
	return phpTaintJudgment{rules: slices.Compact(rules)}
}
