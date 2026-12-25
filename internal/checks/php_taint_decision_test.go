package checks

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/yara"
)

// phpTaintDecision is what a scan would do with one PHP report once flows
// the analyzer could not resolve need a second opinion. Nothing in production
// uses it yet: the library corpus measures it first.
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

// judgePHPTaintWithYARA scans the bytes the analyzer read. Anything short of
// one completed scan under unchanged rules is no judgment at all.
func judgePHPTaintWithYARA(b yara.Backend, path string, data []byte, maxBytes int) phpTaintJudgment {
	generation := yara.CacheGeneration()
	if b == nil || b.RuleCount() == 0 {
		return phpTaintJudgment{unjudged: "no rules loaded"}
	}
	if _, checked := b.(yara.CheckedScanner); !checked {
		return phpTaintJudgment{unjudged: "scan errors are not reported"}
	}
	if len(data) > maxBytes {
		return phpTaintJudgment{unjudged: "file too large"}
	}
	if contenttype.IsArchiveFile(path, data) {
		return phpTaintJudgment{unjudged: "archive"}
	}
	matches, err := yara.ScanBytesChecked(b, path, data)
	if err != nil {
		return phpTaintJudgment{unjudged: "scan failed"}
	}
	if b.RuleCount() == 0 || generation != yara.CacheGeneration() {
		return phpTaintJudgment{unjudged: "rules changed"}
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
	return phpTaintJudgment{rules: slices.Compact(rules)}
}

type fakeRules struct {
	count         int
	matches       []yara.Match
	err           error
	reload        bool
	reloadOnCount bool
	scans         int
}

func (f *fakeRules) RuleCount() int {
	if f.reloadOnCount && f.scans > 0 {
		yara.InvalidateCaches()
	}
	return f.count
}
func (f *fakeRules) Reload() error                 { return nil }
func (f *fakeRules) ScanBytes([]byte) []yara.Match { return f.matches }
func (f *fakeRules) ScanBytesChecked([]byte) ([]yara.Match, error) {
	f.scans++
	if f.reload {
		yara.InvalidateCaches()
	}
	return f.matches, f.err
}

// uncheckedRules hides whether a scan failed.
type uncheckedRules struct{}

func (uncheckedRules) RuleCount() int                { return 1 }
func (uncheckedRules) Reload() error                 { return nil }
func (uncheckedRules) ScanBytes([]byte) []yara.Match { return nil }

func TestDecidePHPTaint(t *testing.T) {
	flows := func(grades ...phptaint.Confidence) phptaint.Report {
		r := phptaint.Report{Status: phptaint.StatusAnalyzed}
		for _, g := range grades {
			r.Results = append(r.Results, phptaint.Result{Confidence: g})
		}
		return r
	}
	low, high, certain := phptaint.ConfidenceLow, phptaint.ConfidenceHigh, phptaint.ConfidenceCertain
	hit, miss, unjudged := phpTaintJudgment{rules: []string{"r"}}, phpTaintJudgment{}, phpTaintJudgment{unjudged: "x"}
	for _, tc := range []struct {
		name   string
		report phptaint.Report
		judge  *phpTaintJudgment // nil: must not be asked
		want   phpTaintDecision
	}{
		{"not a candidate", phptaint.Report{Status: phptaint.StatusNotCandidate}, nil, phpTaintDecision{}},
		{"no flow", flows(), nil, phpTaintDecision{}},
		{"timeout", phptaint.Report{Status: phptaint.StatusTimeout}, nil, phpTaintDecision{gap: true}},
		{"partial parse", phptaint.Report{Status: phptaint.StatusPartialParse, Results: flows(high).Results}, nil, phpTaintDecision{gap: true}},
		{"certain", flows(low, certain), nil, phpTaintDecision{reported: true, severity: alert.Critical}},
		{"high beside low", flows(low, high), nil, phpTaintDecision{reported: true, severity: alert.High}},
		{"low with a match", flows(low, low), &hit, phpTaintDecision{reported: true, severity: alert.High, rules: []string{"r"}}},
		{"low without a match", flows(low), &miss, phpTaintDecision{}},
		{"low not judged", flows(low), &unjudged, phpTaintDecision{reported: true, severity: alert.Warning, unjudged: "x"}},
	} {
		asked := 0
		got := decidePHPTaint(tc.report, func() phpTaintJudgment {
			asked++
			if tc.judge == nil {
				t.Errorf("%s: YARA asked", tc.name)
				return phpTaintJudgment{}
			}
			return *tc.judge
		})
		if tc.judge != nil && asked != 1 {
			t.Errorf("%s: YARA asked %d times, want once", tc.name, asked)
		}
		if got.gap != tc.want.gap || got.reported != tc.want.reported || got.severity != tc.want.severity ||
			got.unjudged != tc.want.unjudged || !slices.Equal(got.rules, tc.want.rules) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestJudgePHPTaintWithYARA(t *testing.T) {
	match := func(name, severity string) yara.Match {
		return yara.Match{RuleName: name, Meta: map[string]string{"severity": severity}}
	}
	zip := []byte("PK\x03\x04rest")
	for _, tc := range []struct {
		name, path string
		data       []byte
		backend    yara.Backend
		rules      []string
		judged     bool
	}{
		{"no backend", "a.php", nil, nil, nil, false},
		{"no rules", "a.php", nil, &fakeRules{}, nil, false},
		{"unchecked backend", "a.php", nil, uncheckedRules{}, nil, false},
		{"scan error with a hit", "a.php", nil, &fakeRules{count: 1, matches: []yara.Match{match("a", "high")}, err: errors.New("x")}, nil, false},
		{"rules reloaded", "a.php", nil, &fakeRules{count: 1, matches: []yara.Match{match("a", "high")}, reload: true}, nil, false},
		{"reload during final count", "a.php", nil, &fakeRules{count: 1, reloadOnCount: true}, nil, false},
		{"too large", "a.php", make([]byte, 65), &fakeRules{count: 1}, nil, false},
		{"archive by name and bytes", "a.zip", zip, &fakeRules{count: 1}, nil, false},
		{"archive bytes only", "a.php", zip, &fakeRules{count: 1}, nil, true},
		{"archive name only", "a.zip", []byte("<?php"), &fakeRules{count: 1}, nil, true},
		{"no match", "a.php", nil, &fakeRules{count: 1}, nil, true},
		{"weak or missing severity", "a.php", nil, &fakeRules{count: 1, matches: []yara.Match{match("a", "medium"), match("b", ""), {RuleName: "c"}}}, nil, true},
		{"sorted once each", "a.php", nil, &fakeRules{count: 1, matches: []yara.Match{match("b", "HIGH"), match("a", "Critical"), match("b", "high")}}, []string{"a", "b"}, true},
	} {
		got := judgePHPTaintWithYARA(tc.backend, tc.path, tc.data, 64)
		if b, ok := tc.backend.(*fakeRules); ok && tc.judged && b.scans != 1 {
			t.Errorf("%s: %d checked scans, want one", tc.name, b.scans)
		}
		if (got.unjudged == "") != tc.judged || !slices.Equal(got.rules, tc.rules) {
			t.Errorf("%s: got %+v", tc.name, got)
		}
	}
}
