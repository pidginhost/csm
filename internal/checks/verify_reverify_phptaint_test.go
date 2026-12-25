package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/yara"
)

func writePHPTaintReverifyFile(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	withQuarantineAllowedRoots(t, dir)
	path := filepath.Join(dir, "probe.php")
	if err := os.WriteFile(path, []byte("<?php echo 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, FileContentSHA256(path)
}

func TestReverifyPHPTaintUsesIsolatedAnalyzer(t *testing.T) {
	path, hash := writePHPTaintReverifyFile(t)
	withPHPTaintAnalyzer(t, func(context.Context, []byte) phptaint.Report {
		return phptaint.Report{
			Status:       phptaint.StatusAnalyzed,
			TotalResults: 1,
			Results: []phptaint.Result{{
				Source: "curl_exec", Sink: "eval", Confidence: phptaint.ConfidenceHigh,
				Basis: phptaint.BasisAlwaysRemote, ResolutionOffset: -1,
			}},
		}
	})

	res := VerifyFindingInput(VerifyInput{
		Check: "php_remote_taint", Path: path, ContentSHA256: hash,
	})
	if !res.Checked || res.Resolved {
		t.Fatalf("PHP taint finding verified as %+v, want still flagged", res)
	}
	if !strings.Contains(res.Detail, "remote-source code execution") {
		t.Fatalf("detail = %q, want PHP taint classifier result", res.Detail)
	}
}

func TestReverifyPHPTaintFailsClosedOnCoverageGap(t *testing.T) {
	path, hash := writePHPTaintReverifyFile(t)
	withPHPTaintAnalyzer(t, func(context.Context, []byte) phptaint.Report {
		return phptaint.CoverageGap(phptaint.StatusTimeout, "worker killed")
	})

	res := VerifyFindingInput(VerifyInput{
		Check: "php_remote_taint", Path: path, ContentSHA256: hash,
	})
	if res.Checked || res.Resolved {
		t.Fatalf("coverage gap verified as %+v, want unresolved and unchecked", res)
	}
	if !strings.Contains(res.Detail, "timeout") {
		t.Fatalf("detail = %q, want timeout coverage status", res.Detail)
	}
}

// The sweep may clear a stored unresolved flow only when YARA completed a scan
// of the unchanged file and found nothing.
func TestStaleSweepDoesNotDismissLivePHPTaintFinding(t *testing.T) {
	path, hash := writePHPTaintReverifyFile(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	hit := []yara.Match{{RuleName: "bad_loader", Meta: map[string]string{"severity": "high"}}}
	for _, tc := range []struct {
		name    string
		backend yara.Backend
		cleared bool
	}{
		{"no YARA", nil, false},
		{"failed scan", &fakeRules{count: 1, err: errors.New("worker down")}, false},
		{"matching rule", &fakeRules{count: 1, matches: hit}, false},
		{"completed negative", &fakeRules{count: 1}, true},
	} {
		withReverifyYARA(t, tc.backend)
		finding := alert.Finding{
			Check: "php_remote_taint", Message: "live", FilePath: path, ContentSHA256: hash,
		}
		store := &fakeFindingStore{
			findings:  []alert.Finding{finding},
			dismissed: map[string]bool{},
		}
		if got := ReverifyStaleFindings(store); (len(got) != 0) != tc.cleared {
			t.Errorf("%s: sweep reported %+v", tc.name, got)
		}
		if store.dismissed[finding.Key()] != tc.cleared {
			t.Errorf("%s: dismissed = %v, want %v", tc.name, !tc.cleared, tc.cleared)
		}
	}
}

func withReverifyYARA(t *testing.T, b yara.Backend) {
	t.Helper()
	prev := contentYARAScanner
	contentYARAScanner = func() yara.Backend { return b }
	t.Cleanup(func() { contentYARAScanner = prev })
}

func TestReverifyUnresolvedPHPFlowFollowsYARA(t *testing.T) {
	path, hash := writePHPTaintReverifyFile(t)
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	late, cancelLate := context.WithCancel(t.Context())
	hit := []yara.Match{{RuleName: "bad_loader", Meta: map[string]string{"severity": "critical"}}}
	off := &config.Config{DisabledChecks: []string{"yara_deep"}}
	for _, tc := range []struct {
		name              string
		ctx               context.Context
		cfg               *config.Config
		backend           yara.Backend
		sha               string
		checked, resolved bool
		detail            string
	}{
		{"no YARA", nil, nil, nil, hash, false, false, "no YARA rules are loaded"},
		{"YARA disabled", nil, off, &fakeRules{count: 1}, hash, false, false, "disabled"},
		{"canceled", canceled, nil, &fakeRules{count: 1}, hash, false, false, "canceled"},
		{"canceled during YARA", late, nil, &fakeRules{count: 1, onScan: cancelLate}, hash, false, false, "canceled"},
		{"match", nil, nil, &fakeRules{count: 1, matches: hit}, hash, true, false, "bad_loader"},
		{"no match", nil, nil, &fakeRules{count: 1}, hash, true, true, "no longer flagged"},
		{"no match, changed file", nil, nil, &fakeRules{count: 1}, "other", true, false, "modified since detection"},
		{"no match, no fingerprint", nil, nil, &fakeRules{count: 1}, "", true, false, "no detection-time fingerprint"},
	} {
		withReverifyYARA(t, tc.backend)
		prev := config.Active()
		config.SetActive(tc.cfg)
		res := VerifyFindingInput(VerifyInput{Check: "php_remote_taint", Path: path, ContentSHA256: tc.sha, Context: tc.ctx})
		config.SetActive(prev)
		if res.Checked != tc.checked || res.Resolved != tc.resolved || !strings.Contains(res.Detail, tc.detail) {
			t.Errorf("%s: %+v", tc.name, res)
		}
	}
}

// The re-check keeps the scheduled scan's YARA size limit.
func TestReverifyUnresolvedPHPFlowOverTheYARALimit(t *testing.T) {
	path, _ := writePHPTaintReverifyFile(t)
	if err := os.WriteFile(path, make([]byte, 1<<20+1), 0o600); err != nil {
		t.Fatal(err)
	}
	withPHPTaintAnalyzer(t, unresolvedPHPFlow)
	backend := &fakeRules{count: 1}
	withReverifyYARA(t, backend)
	cfg := &config.Config{}
	cfg.Thresholds.FullScanMaxFileMB = 1
	prev := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prev) })

	res := VerifyFindingInput(VerifyInput{Check: "php_remote_taint", Path: path, ContentSHA256: FileContentSHA256(path)})
	if res.Checked || !strings.Contains(res.Detail, "size limit") || backend.scans != 0 {
		t.Fatalf("%+v after %d scans", res, backend.scans)
	}
}
