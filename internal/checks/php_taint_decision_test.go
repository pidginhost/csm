package checks

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/yara"
)

type fakeRules struct {
	count         int
	matches       []yara.Match
	err           error
	reload        bool
	reloadOnCount bool
	emptyAfter    bool // no rules left once a scan ran
	onScan        func()
	scans         int
}

func (f *fakeRules) RuleCount() int {
	if f.reloadOnCount && f.scans > 0 {
		yara.InvalidateCaches()
	}
	if f.emptyAfter && f.scans > 0 {
		return 0
	}
	return f.count
}
func (f *fakeRules) Reload() error                 { return nil }
func (f *fakeRules) ScanBytes([]byte) []yara.Match { return f.matches }
func (f *fakeRules) ScanBytesChecked([]byte) ([]yara.Match, error) {
	f.scans++
	if f.onScan != nil {
		f.onScan()
	}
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

func TestYARASnapshotJudge(t *testing.T) {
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
		{"rules gone after the scan", "a.php", nil, &fakeRules{count: 1, emptyAfter: true}, nil, false},
		{"too large", "a.php", make([]byte, 65), &fakeRules{count: 1}, nil, false},
		{"archive by name and bytes", "a.zip", zip, &fakeRules{count: 1}, nil, false},
		{"archive bytes only", "a.php", zip, &fakeRules{count: 1}, nil, true},
		{"archive name only", "a.zip", []byte("<?php"), &fakeRules{count: 1}, nil, true},
		{"no match", "a.php", nil, &fakeRules{count: 1}, nil, true},
		{"weak or missing severity", "a.php", nil, &fakeRules{count: 1, matches: []yara.Match{match("a", "medium"), match("b", ""), {RuleName: "c"}}}, nil, true},
		{"sorted once each", "a.php", nil, &fakeRules{count: 1, matches: []yara.Match{match("b", "HIGH"), match("a", "Critical"), match("b", "high")}}, []string{"a", "b"}, true},
	} {
		scan := &yaraSnapshot{backend: tc.backend, path: tc.path, data: tc.data, maxBytes: 64}
		got := scan.judge(t.Context())
		if again := scan.judge(t.Context()); (again.unjudged == "") != (got.unjudged == "") || !slices.Equal(again.rules, got.rules) {
			t.Errorf("%s: second judgment %+v, first %+v", tc.name, again, got)
		}
		if b, ok := tc.backend.(*fakeRules); ok && tc.judged && b.scans != 1 {
			t.Errorf("%s: %d checked scans, want one", tc.name, b.scans)
		}
		if b, ok := tc.backend.(*fakeRules); ok && (b.scans > 1 || b.count == 0 && b.scans > 0) {
			t.Errorf("%s: scanned %d times", tc.name, b.scans)
		}
		if (got.unjudged == "") != tc.judged || !slices.Equal(got.rules, tc.rules) {
			t.Errorf("%s: got %+v", tc.name, got)
		}
	}
}

// A scan nobody may use, or one that outlived its caller, is no opinion.
func TestYARASnapshotJudgeStopsWithItsCaller(t *testing.T) {
	hit := []yara.Match{{RuleName: "a", Meta: map[string]string{"severity": "high"}}}
	off := &fakeRules{count: 1, matches: hit}
	if got := (&yaraSnapshot{backend: off, disabled: true, path: "a.php", maxBytes: 64}).judge(t.Context()); got.unjudged == "" || off.scans != 0 {
		t.Errorf("disabled: %+v after %d scans", got, off.scans)
	}
	ctx, cancel := context.WithCancel(t.Context())
	during := &fakeRules{count: 1, matches: hit, onScan: cancel}
	if got := (&yaraSnapshot{backend: during, path: "a.php", maxBytes: 64}).judge(ctx); got.unjudged == "" || during.scans != 1 {
		t.Errorf("canceled during the scan: %+v after %d scans", got, during.scans)
	}
	before := &fakeRules{count: 1, matches: hit}
	if got := (&yaraSnapshot{backend: before, path: "a.php", maxBytes: 64}).judge(ctx); got.unjudged == "" || before.scans != 0 {
		t.Errorf("canceled before the scan: %+v after %d scans", got, before.scans)
	}
}
