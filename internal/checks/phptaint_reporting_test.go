package checks

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/yara"
)

// phpTaintTestFinding builds the finding for a report whose severity needs no
// YARA opinion, or none was available.
func phpTaintTestFinding(path, sha string, report phptaint.Report) alert.Finding {
	d := phpTaintDecision{reported: true, severity: phpTaintSeverity(report.Results)}
	if d.severity == alert.Warning {
		d.unjudged = "no YARA rules are loaded"
	}
	return phpTaintDeepFinding(path, sha, report, d)
}

func phpFlow(c phptaint.Confidence, b phptaint.Basis) phptaint.Report {
	return phptaint.Report{Status: phptaint.StatusAnalyzed, TotalResults: 1, Results: []phptaint.Result{{
		Source: "file_get_contents", Sink: "eval", Confidence: c, Basis: b, ResolutionOffset: -1,
	}}}
}

func unresolvedPHPFlow(context.Context, []byte) phptaint.Report {
	return phpFlow(phptaint.ConfidenceLow, phptaint.BasisUnresolved)
}

func TestPHPTaintUnresolvedFindingText(t *testing.T) {
	report := phpFlow(phptaint.ConfidenceLow, phptaint.BasisUnresolved)
	hit := phpTaintDeepFinding("/x.php", "sha", report, phpTaintDecision{severity: alert.High, rules: []string{"rule_a", "rule_b"}})
	miss := phpTaintDeepFinding("/x.php", "sha", report, phpTaintDecision{severity: alert.Warning, unjudged: "the YARA scan failed"})
	for _, tc := range []struct {
		name    string
		f       alert.Finding
		message string
		lead    string
	}{
		{"match", hit, "with a YARA match", "YARA rules that match this file: rule_a, rule_b."},
		{"not judged", miss, "not checked by YARA", "YARA could not check this file: the YARA scan failed."},
	} {
		if !strings.Contains(tc.f.Message, "unresolved source") || !strings.Contains(tc.f.Message, tc.message) {
			t.Errorf("%s: message %q", tc.name, tc.f.Message)
		}
		if !strings.HasPrefix(tc.f.Details, tc.lead) || !strings.Contains(tc.f.Details, "could not tell where") ||
			!strings.Contains(tc.f.Details, "file_get_contents -> eval (low, unresolved)") {
			t.Errorf("%s: details %q", tc.name, tc.f.Details)
		}
	}
	if hit.Key() == miss.Key() {
		t.Error("a severity change kept the finding's identity")
	}
	other := phpTaintDeepFinding("/x.php", "sha", report, phpTaintDecision{severity: alert.High, rules: []string{"rule_c"}})
	if hit.Key() != other.Key() {
		t.Error("another rule name changed the finding's identity")
	}
	long := phpTaintDeepFinding("/"+strings.Repeat("a", 4096), "sha", report,
		phpTaintDecision{severity: alert.High, rules: []string{strings.Repeat("r\x1b", 4096)}})
	if len(long.Message) > phpTaintMessageMaxBytes || len(long.Details) > phpTaintDetailsMaxBytes || strings.Contains(long.Details, "\x1b") {
		t.Errorf("unbounded text: %d and %d bytes", len(long.Message), len(long.Details))
	}
}

func TestCheckYARADeepAsksYARAAboutUnresolvedPHPFlows(t *testing.T) {
	rule := func(severity string) []yara.Match {
		return []yara.Match{{RuleName: "bad_loader", Meta: map[string]string{"severity": severity}}}
	}
	low, high := phpFlow(phptaint.ConfidenceLow, phptaint.BasisUnresolved), phpFlow(phptaint.ConfidenceHigh, phptaint.BasisLiteral)
	for _, tc := range []struct {
		name      string
		report    phptaint.Report
		backend   *fakeRules
		yaraAhead bool // the YARA cursor already passed the file
		yaraOff   bool
		severity  alert.Severity
		reported  bool
		scans     int
		yaraHits  int
		yaraGaps  int
		log       string
	}{
		{"no match", low, &fakeRules{count: 1}, false, false, 0, false, 1, 0, 0, "unresolved=1 unchecked=0"},
		{"match", low, &fakeRules{count: 1, matches: rule("high")}, false, false, alert.High, true, 1, 1, 0, "unresolved=0 unchecked=0"},
		{"rule without a severity", low, &fakeRules{count: 1, matches: rule("")}, false, false, 0, false, 1, 1, 0, "unresolved=1 unchecked=0"},
		{"match, YARA ahead", low, &fakeRules{count: 1, matches: rule("critical")}, true, false, alert.High, true, 1, 0, 0, "unresolved=0 unchecked=0"},
		{"failed scan", low, &fakeRules{count: 1, err: errors.New("x")}, false, false, alert.Warning, true, 1, 0, 1, "unresolved=0 unchecked=1"},
		{"failed scan, YARA ahead", low, &fakeRules{count: 1, err: errors.New("x")}, true, false, alert.Warning, true, 1, 0, 0, "unresolved=0 unchecked=1"},
		{"YARA disabled", low, &fakeRules{count: 1, matches: rule("high")}, false, true, alert.Warning, true, 0, 0, 0, "unresolved=0 unchecked=1"},
		{"no backend", low, nil, false, false, alert.Warning, true, 0, 0, 0, "unresolved=0 unchecked=1"},
		{"proven flow", high, &fakeRules{count: 1}, true, false, alert.High, true, 0, 0, 0, "unresolved=0 unchecked=0"},
		{"no flow", phptaint.Report{Status: phptaint.StatusAnalyzed}, &fakeRules{count: 1}, true, false, 0, false, 0, 0, 0, "unresolved=0 unchecked=0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := useRollingStore(t)
			useNilYARABackend(t)
			if tc.backend != nil {
				activeYARABackend = func() yara.Backend { return tc.backend }
			}
			enablePHPTaintConsumer(t)
			withPHPTaintAnalyzer(t, func(context.Context, []byte) phptaint.Report { return tc.report })
			root := t.TempDir()
			path := writeYARADeepFile(t, root, "a.php", "<?php")
			if tc.yaraAhead {
				if err := db.PutScanCursor(store.ScanCursorRecord{Check: yaraDeepCursorCheck, LastPath: path + "z"}); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &config.Config{AccountRoots: []string{root}, DisabledChecks: []string{"js_keylogger_dataflow"}}
			if tc.yaraOff {
				cfg.DisabledChecks = append(cfg.DisabledChecks, "yara_deep")
			}
			var findings []alert.Finding
			logged := captureStderr(t, func() { findings = CheckYARADeep(t.Context(), cfg, nil) })

			got := findingsByCheck(findings, "php_remote_taint")
			if (len(got) == 1) != tc.reported || (tc.reported && got[0].Severity != tc.severity) {
				t.Errorf("PHP findings = %+v", got)
			}
			if tc.backend != nil && tc.backend.scans != tc.scans {
				t.Errorf("%d YARA scans, want %d", tc.backend.scans, tc.scans)
			}
			if n := countByCheck(findings, "yara_match_scheduled"); n != tc.yaraHits {
				t.Errorf("%d YARA findings, want %d", n, tc.yaraHits)
			}
			if n := countByCheck(findings, "yara_scan_incomplete"); n != tc.yaraGaps {
				t.Errorf("%d YARA gaps, want %d", n, tc.yaraGaps)
			}
			if n := countByCheck(findings, "php_taint_scan_incomplete"); n != 0 {
				t.Errorf("a missing YARA opinion was reported as a PHP gap: %+v", findings)
			}
			if want := "php taint: " + tc.log + " scan=complete\n"; strings.Count(logged, want) != 1 {
				t.Errorf("log %q, want %q once", logged, want)
			}
		})
	}
}

// The PHP analyzer can read a file that is over the YARA limit.
func TestCheckYARADeepUnresolvedPHPFlowOverTheYARALimit(t *testing.T) {
	useRollingStore(t)
	backend := &fakeRules{count: 1}
	useNilYARABackend(t)
	activeYARABackend = func() yara.Backend { return backend }
	enablePHPTaintConsumer(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	root := t.TempDir()
	writeYARADeepFile(t, root, "a.php", strings.Repeat("a", 1<<20+1))
	cfg := &config.Config{AccountRoots: []string{root}, DisabledChecks: []string{"js_keylogger_dataflow"}}
	cfg.Thresholds.FullScanMaxFileMB = 1

	got := findingsByCheck(CheckYARADeep(t.Context(), cfg, nil), "php_remote_taint")
	if len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "size limit") || backend.scans != 0 {
		t.Fatalf("findings = %+v after %d scans", got, backend.scans)
	}
}

func TestCheckYARADeepLogsHowThePHPWindowEnded(t *testing.T) {
	db := useRollingStore(t)
	useNilYARABackend(t)
	activeYARABackend = func() yara.Backend { return &fakeRules{count: 1} }
	enablePHPTaintConsumer(t)
	root := t.TempDir()
	first := writeYARADeepFile(t, root, "a.php", "<?php")
	second := writeYARADeepFile(t, root, "b.php", "<?php")
	cfg := &config.Config{AccountRoots: []string{root}}
	st := openRollingRetireState(t)
	prior := []alert.Finding{
		phpTaintTestFinding(first, "sha", phpFlow(phptaint.ConfidenceLow, phptaint.BasisUnresolved)),
		phpTaintTestFinding(second, "sha", phpFlow(phptaint.ConfidenceLow, phptaint.BasisUnresolved)),
	}
	st.SetLatestFindings(prior)

	if err := db.PutScanCursor(store.ScanCursorRecord{Check: phpTaintDeepCursorCheck, LastPath: first}); err != nil {
		t.Fatal(err)
	}
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	ctx, coverage := withCoveragePathCollector(t.Context())
	logged := captureStderr(t, func() { CheckYARADeep(ctx, cfg, st) })
	if !strings.Contains(logged, "php taint: unresolved=1 unchecked=0 scan=partial\n") {
		t.Errorf("resumed scan logged %q", logged)
	}
	// Only the file this window examined may lose its stored Warning.
	scopes := coverage.completedScopes(logicalOwnerPHPTaintDeep)
	if scopes[deepFileCoverageScope(first)] || !scopes[deepFileCoverageScope(second)] {
		t.Errorf("retired scopes = %v", scopes)
	}

	ctx, cancel := context.WithCancel(t.Context())
	withPHPTaintAnalyzer(t, func(c context.Context, src []byte) phptaint.Report {
		defer cancel()
		return unresolvedPHPFlow(c, src)
	})
	var findings []alert.Finding
	logged = captureStderr(t, func() { findings = CheckYARADeep(ctx, cfg, st) })
	if !strings.Contains(logged, "php taint: unresolved=0 unchecked=1 scan=canceled\n") || len(findings) != 0 {
		t.Errorf("canceled scan logged %q and returned %+v", logged, findings)
	}

	cfg.DisabledChecks = []string{"php_remote_taint"}
	if logged = captureStderr(t, func() { CheckYARADeep(t.Context(), cfg, st) }); strings.Contains(logged, "php taint:") {
		t.Errorf("a scan without the PHP analyzer logged %q", logged)
	}
}

func TestCompanionSweepAsksYARAAboutUnresolvedPHPFlows(t *testing.T) {
	hit := []yara.Match{{RuleName: "bad_loader", Meta: map[string]string{"severity": "high"}}}
	for _, tc := range []struct {
		name     string
		backend  *fakeRules
		severity alert.Severity
		reported bool
		planted  int
		disabled []string
		scans    int
		log      string
	}{
		{"no match", &fakeRules{count: 1}, 0, false, 1, nil, 1, "php taint companion sweep: unresolved=1 unchecked=0\n"},
		{"match", &fakeRules{count: 1, matches: hit}, alert.High, true, 0, nil, 1, ""},
		{"failed scan", &fakeRules{count: 1, err: errors.New("x")}, alert.Warning, true, 0, nil, 1, "php taint companion sweep: unresolved=0 unchecked=1\n"},
		{"YARA disabled", &fakeRules{count: 1, matches: hit}, alert.Warning, true, 0, []string{"yara_deep"}, 0, "php taint companion sweep: unresolved=0 unchecked=1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := kitDir(t)
			planted := time.Now().Add(-3 * time.Hour)
			fs := &stampedOS{dir: dir, stamps: map[string]time.Time{"loader-1.php": planted, "fetch.php": planted.Add(time.Second)}}
			anchor := writeKitFile(t, dir, "loader-1.php", []byte("<?php // detected\n"))
			writeKitFile(t, dir, "fetch.php", []byte("<?php // other\n"))
			useStampedOS(t, fs)
			useNilYARABackend(t)
			activeYARABackend = func() yara.Backend { return tc.backend }
			enablePHPTaintConsumer(t)
			withPHPTaintAnalyzer(t, unresolvedPHPFlow)

			var findings []alert.Finding
			logged := captureStderr(t, func() {
				findings = sweepCompanions(t.Context(), &config.Config{DisabledChecks: tc.disabled}, anchorAt(t, anchor, time.Now()))
			})
			got := findingsByCheck(findings, "php_remote_taint")
			if (len(got) == 1) != tc.reported || (tc.reported && (got[0].Severity != tc.severity || got[0].FilePath != filepath.Join(dir, "fetch.php"))) {
				t.Errorf("PHP findings = %+v", got)
			}
			if n := countByCheck(findings, "malware_companion_files"); n != tc.planted {
				t.Errorf("%d planted-file reports, want %d", n, tc.planted)
			}
			if tc.backend.scans != tc.scans {
				t.Errorf("%d YARA scans of one file, want %d", tc.backend.scans, tc.scans)
			}
			if tc.log == "" && strings.Contains(logged, "php taint") || !strings.Contains(logged, tc.log) {
				t.Errorf("log %q, want %q", logged, tc.log)
			}
		})
	}
}
