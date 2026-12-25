package checks

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/yara"
)

func TestPHPJudgmentRejectsReplacedWalkBackend(t *testing.T) {
	db := useRollingStore(t)
	root := t.TempDir()
	first := writeYARADeepFile(t, root, "a.php", "<?php")
	second := writeYARADeepFile(t, root, "b.php", "<?php")
	if err := db.PutScanCursor(store.ScanCursorRecord{Check: yaraDeepCursorCheck, LastPath: first}); err != nil {
		t.Fatal(err)
	}
	old := &fakeRules{count: 1}
	next := &fakeRules{count: 1}
	useCompanionYARA(t, old)
	enablePHPTaintConsumer(t)
	withPHPTaintAnalyzer(t, func(ctx context.Context, data []byte) phptaint.Report {
		if yara.Active() == old {
			yara.SetActive(next)
		}
		return unresolvedPHPFlow(ctx, data)
	})
	cfg := &config.Config{AccountRoots: []string{root}}
	got := CheckYARADeep(t.Context(), cfg, nil)
	php := findingsByCheck(got, "php_remote_taint")
	if len(php) != 2 || php[0].FilePath != first || php[1].FilePath != second ||
		php[0].Severity != alert.Warning || php[1].Severity != alert.Warning {
		t.Errorf("stale backend judged PHP: %+v", php)
	}
	if old.scans != 1 || next.scans != 0 || countByCheck(got, "yara_scan_incomplete") != 0 {
		t.Errorf("ordinary YARA should only scan the second file: old=%d next=%d findings=%+v", old.scans, next.scans, got)
	}
}

func TestPHPJudgmentRejectsChangedFile(t *testing.T) {
	path, hash := writePHPTaintReverifyFile(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	withReverifyYARA(t, &fakeRules{count: 1, onScan: func() {
		if err := os.WriteFile(path, []byte("<?php echo 2; // changed"), 0o600); err != nil {
			t.Fatal(err)
		}
	}})
	res := VerifyFindingInput(VerifyInput{Check: "php_remote_taint", Path: path, ContentSHA256: hash})
	if res.Resolved || res.Checked || !strings.Contains(res.Detail, "changed") {
		t.Fatalf("recheck used a superseded snapshot: %+v", res)
	}
}

type cancelOnCount struct {
	fakeRules
	cancel context.CancelFunc
}

func (b *cancelOnCount) RuleCount() int {
	if b.scans > 0 {
		b.cancel()
	}
	return b.count
}

func TestPHPJudgmentCanceledDuringFinalCount(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b := &cancelOnCount{fakeRules: fakeRules{count: 1}, cancel: cancel}
	scan := yaraSnapshot{backend: b, path: "a.php", data: []byte("<?php"), maxBytes: 64}
	if got := scan.judge(ctx); b.scans != 1 || !strings.Contains(got.unjudged, "canceled") {
		t.Fatalf("judgment = %+v after %d scans", got, b.scans)
	}
}

func TestPHPJudgmentKeepsGapInResumedWindow(t *testing.T) {
	db := useRollingStore(t)
	root := t.TempDir()
	before := writeYARADeepFile(t, root, "a.php", "<?php")
	short := writeYARADeepFile(t, root, "b.php", "x<?php")
	clean := writeYARADeepFile(t, root, "c.php", "<?php")
	if err := db.PutScanCursor(store.ScanCursorRecord{Check: phpTaintDeepCursorCheck, LastPath: before}); err != nil {
		t.Fatal(err)
	}
	st := openRollingRetireState(t)
	var prior []alert.Finding
	for _, path := range []string{before, short, clean} {
		prior = append(prior, phpTaintTestFinding(path, "old", unresolvedPHPFlow(t.Context(), nil)))
	}
	st.SetLatestFindings(prior)
	fs := &faultingYARADeepOS{OS: realOS{}}
	fs.open = func(path string) (*os.File, error) {
		f, err := fs.OS.Open(path)
		if path == short && err == nil {
			// Return EOF one byte early without a read error.
			if _, seekErr := f.Seek(1, 0); seekErr != nil {
				t.Fatal(seekErr)
			}
		}
		return f, err
	}
	withMockOS(t, fs)
	b := &fakeRules{count: 1}
	useCompanionYARA(t, b)
	enablePHPTaintConsumer(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	cfg := &config.Config{AccountRoots: []string{root}}
	runDeepTierCycle(t, st, cfg)
	latest := st.LatestFindings()
	php := findingsByCheck(latest, "php_remote_taint")
	if len(php) != 2 || php[0].FilePath == php[1].FilePath {
		t.Fatalf("expected the skipped file and gap: %+v", latest)
	}
	for _, f := range php {
		if (f.FilePath != before && f.FilePath != short) || f.ContentSHA256 != "old" {
			t.Errorf("wrong retained finding: %+v", f)
		}
	}
	if b.scans != 3 || countByCheck(latest, "yara_scan_incomplete") != 0 || countByCheck(latest, "php_taint_scan_incomplete") != 1 {
		t.Errorf("scans=%d latest=%+v", b.scans, latest)
	}
}

func TestPHPSnapshotShrinksBeforeOpen(t *testing.T) {
	useRollingStore(t)
	enablePHPTaintConsumer(t)
	root := t.TempDir()
	path := writeYARADeepFile(t, root, "mixed.js", jsKeyloggerFixture+"<?php")
	st := openRollingRetireState(t)
	prior := phpTaintTestFinding(path, "old", phpFlow(phptaint.ConfidenceHigh, phptaint.BasisLiteral))
	st.SetLatestFindings([]alert.Finding{prior})
	fs := &faultingYARADeepOS{OS: realOS{}}
	fs.open = func(name string) (*os.File, error) {
		if name == path {
			if err := os.Truncate(path, int64(len(jsKeyloggerFixture))); err != nil {
				t.Fatal(err)
			}
		}
		return fs.OS.Open(name)
	}
	withMockOS(t, fs)
	b := &recordingYARABackend{}
	useCompanionYARA(t, b)
	cfg := &config.Config{AccountRoots: []string{root}}
	runDeepTierCycle(t, st, cfg)
	got := st.LatestFindings()
	php := findingsByCheck(got, "php_remote_taint")
	if len(php) != 1 || php[0].Key() != prior.Key() || countByCheck(got, "php_taint_scan_incomplete") != 1 {
		t.Errorf("truncated file lost its PHP finding or gap: %+v", got)
	}
	if len(b.scanned) != 1 || b.scanned[0] != jsKeyloggerFixture || countByCheck(got, "js_keylogger_dataflow") != 1 {
		t.Errorf("wrong shared snapshot: scans=%q findings=%+v", b.scanned, got)
	}
	fs.open = nil
	runDeepTierCycle(t, st, cfg)
	got = st.LatestFindings()
	if countByCheck(got, "php_remote_taint") != 0 || countByCheck(got, "php_taint_scan_incomplete") != 0 {
		t.Errorf("stable read retained PHP findings: %+v", got)
	}
}

func TestPHPSnapshotLost(t *testing.T) {
	const size = 20
	for _, tc := range []struct {
		name string
		data string
		want bool
	}{
		{"unchanged", "<?php echo 1; // abc", false},
		{"growing log", "PHP Warning: x in y on line 1", false},
		{"growing PHP", "<?php echo 1; // abcdef", true},
		{"shrunk PHP", "<?php echo 1;", true},
		{"shrunk to nothing", "", true},
		{"grown over the limit", strings.Repeat("a", 65), true},
	} {
		if got := phpSnapshotLost([]byte(tc.data), size, 64); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
}

func TestPHPJudgmentCompanionRespectsScheduledLimit(t *testing.T) {
	dir := kitDir(t)
	anchor := writeKitFile(t, dir, "shell.php", []byte("<?php"))
	writeKitFile(t, dir, "other.php", make([]byte, 1<<20+1))
	b := &fakeRules{count: 1}
	useCompanionYARA(t, b)
	enablePHPTaintConsumer(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	cfg := &config.Config{}
	cfg.Thresholds.FullScanMaxFileMB = 1
	for _, tc := range []struct {
		limit                 int64
		warnings, scans, gaps int
	}{
		{0, 1, 0, 1},
		{1 << 20, 0, 0, 1},
		{2 << 20, 1, 1, 0},
	} {
		b.scans = 0
		ctx := ContextWithScanOptions(t.Context(), AccountScanOptions{MaxFileBytes: tc.limit})
		got := sweepCompanions(ctx, cfg, anchorAt(t, anchor, time.Now()))
		php := findingsByCheck(got, "php_remote_taint")
		if len(php) != tc.warnings || b.scans != tc.scans || countByCheck(got, "malware_companion_scan_incomplete") != tc.gaps {
			t.Errorf("limit %d: results = %+v after %d ordinary scans", tc.limit, got, b.scans)
		}
		if len(php) > 0 && (php[0].Severity != alert.Warning || !strings.Contains(php[0].Details, "size limit")) {
			t.Errorf("limit %d: wrong reason or severity: %+v", tc.limit, php)
		}
	}
}

func TestPHPJudgmentUsesNewRulesOnNextFile(t *testing.T) {
	useRollingStore(t)
	root := t.TempDir()
	first := writeYARADeepFile(t, root, "a.php", "<?php")
	writeYARADeepFile(t, root, "b.php", "<?php")
	b := &fakeRules{count: 1}
	b.onScan = func() {
		if b.scans == 1 {
			yara.InvalidateCaches()
		}
	}
	useCompanionYARA(t, b)
	enablePHPTaintConsumer(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	cfg := &config.Config{AccountRoots: []string{root}}
	got := findingsByCheck(CheckYARADeep(t.Context(), cfg, nil), "php_remote_taint")
	if len(got) != 1 || got[0].FilePath != first || got[0].Severity != alert.Warning || b.scans != 2 {
		t.Fatalf("reload affected the wrong files: %+v after %d scans", got, b.scans)
	}
}

func TestPHPJudgmentRejectsSupersededScan(t *testing.T) {
	useRollingStore(t)
	root := t.TempDir()
	path := writeYARADeepFile(t, root, "a.php", "<?php")
	b := &fakeRules{count: 1, onScan: func() {
		if err := os.WriteFile(path, []byte("<?php // changed"), 0o600); err != nil {
			t.Fatal(err)
		}
	}}
	useCompanionYARA(t, b)
	enablePHPTaintConsumer(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	got := CheckYARADeep(t.Context(), &config.Config{AccountRoots: []string{root}}, nil)
	php := findingsByCheck(got, "php_remote_taint")
	if len(php) != 1 || php[0].Severity != alert.Warning || !strings.Contains(php[0].Details, "changed") || b.scans != 1 {
		t.Fatalf("superseded scan: %+v after %d scans", got, b.scans)
	}
}

func TestPHPJudgmentCountsFilesBeforeStockFilter(t *testing.T) {
	useRollingStore(t)
	dir := kitDir(t)
	anchor := writeKitFile(t, dir, "anchor.php", []byte("anchor"))
	archive := writeKitFile(t, dir, "backup.zip", []byte("PK\x03\x04<?php"))
	writeKitFile(t, dir, "app.php", []byte("<?php"))
	stubStockVerdict(t, stockDigests(FileContentSHA256(archive)))
	b := &fakeRules{count: 1}
	useCompanionYARA(t, b)
	enablePHPTaintConsumer(t)
	withPHPTaintAnalyzer(t, func(ctx context.Context, data []byte) phptaint.Report {
		if string(data) == "anchor" {
			return phptaint.Report{Status: phptaint.StatusNotCandidate}
		}
		report := unresolvedPHPFlow(ctx, data)
		other := report.Results[0]
		other.Sink = "include"
		report.Results = append(report.Results, other)
		report.TotalResults = 2
		return report
	})
	cfg := &config.Config{AccountRoots: []string{dir}}
	var findings []alert.Finding
	log := captureStderr(t, func() { findings = CheckYARADeep(t.Context(), cfg, nil) })
	got := findingsByCheck(findings, "php_remote_taint")
	if len(got) != 1 || got[0].FilePath != archive || got[0].Severity != alert.Warning || b.scans != 2 ||
		strings.Count(log, "php taint: unresolved=1 unchecked=1 scan=complete\n") != 1 {
		t.Fatalf("scheduled results = %+v after %d scans, log %q", got, b.scans, log)
	}
	b.scans = 0
	log = captureStderr(t, func() { findings = sweepCompanions(t.Context(), cfg, anchorAt(t, anchor, time.Now())) })
	if countByCheck(findings, "php_remote_taint") != 0 || b.scans != 1 ||
		strings.Count(log, "php taint companion sweep: unresolved=1 unchecked=1\n") != 1 {
		t.Fatalf("companion results = %+v after %d scans, log %q", findings, b.scans, log)
	}
}

func TestPHPJudgmentCompanionRejectsChangedFile(t *testing.T) {
	dir := kitDir(t)
	anchor := writeKitFile(t, dir, "shell.php", []byte("anchor"))
	path := writeKitFile(t, dir, "other.php", []byte("<?php"))
	useCompanionYARA(t, &fakeRules{count: 1, onScan: func() {
		if err := os.WriteFile(path, []byte("<?php // changed"), 0o600); err != nil {
			t.Fatal(err)
		}
	}})
	enablePHPTaintConsumer(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	got := findingsByCheck(sweepCompanions(t.Context(), &config.Config{}, anchorAt(t, anchor, time.Now())), "php_remote_taint")
	if len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "changed") {
		t.Fatalf("a superseded scan judged the file: %+v", got)
	}
}
