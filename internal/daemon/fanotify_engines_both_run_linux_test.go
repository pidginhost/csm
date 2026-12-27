//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/signatures"
	"github.com/pidginhost/csm/internal/yara"
)

const realtimeHighRule = `
version: 1
rules:
  - name: test_high_marker
    description: "high-severity yml rule"
    severity: high
    category: obfuscation
    file_types: [".php"]
    patterns: ["EVIL_MARKER_A"]
    min_match: 1
`

func useRealtimeRules(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.yml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	// Init is once-guarded, so it cannot install these rules if any earlier
	// test already initialized the global scanner. Swap the scanner directly
	// and restore the previous one, or every caller after the first silently
	// runs against another test's rules.
	previous := signatures.SetGlobal(signatures.NewScanner(dir))
	t.Cleanup(func() { signatures.SetGlobal(previous) })
}

func drainChecks(alerts <-chan alert.Finding) map[string]alert.Severity {
	got := map[string]alert.Severity{}
	for {
		select {
		case f := <-alerts:
			got[f.Check] = f.Severity
		default:
			return got
		}
	}
}

// A .yml hit used to end the realtime scan before YARA-X ran, so a file
// that matched a High .yml rule never met the Critical YARA rule and the
// inline quarantine that only a Critical match triggers. Both engines must
// see every file.
func TestRealtimeScanRunsYARAAfterYAMLMatch(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	yara.SetActive(matchingFanotifyYARABackend{})
	t.Cleanup(func() { yara.SetActive(nil) })

	alerts := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: alerts}
	path := "/home/alice/public_html/shell.php"
	if !fm.runSignatureScan([]byte("<?php EVIL_MARKER_A; ?>"), path, ".php", "") {
		t.Fatal("scan reported no match")
	}
	got := drainChecks(alerts)
	if got["signature_match_realtime"] != alert.High {
		t.Fatalf("yml finding = %v, want High signature_match_realtime", got)
	}
	if got["yara_match_realtime"] != alert.Critical {
		t.Fatalf("YARA did not run after the yml match: %v", got)
	}
}

// The directory dedup of a non-critical .yml match suppresses that alert
// only; it must not swallow the YARA verdict for the next file.
func TestRealtimeScanDedupDoesNotSkipYARA(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	yara.SetActive(matchingFanotifyYARABackend{})
	t.Cleanup(func() { yara.SetActive(nil) })

	alerts := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: alerts}
	dir := "/home/alice/public_html/plugin"
	fm.runSignatureScan([]byte("<?php EVIL_MARKER_A; ?>"), dir+"/a.php", ".php", "")
	drainChecks(alerts)
	fm.runSignatureScan([]byte("<?php EVIL_MARKER_A; ?>"), dir+"/b.php", ".php", "")
	got := drainChecks(alerts)
	if _, dup := got["signature_match_realtime"]; dup {
		t.Fatalf("directory dedup no longer suppresses the repeated yml alert: %v", got)
	}
	if got["yara_match_realtime"] != alert.Critical {
		t.Fatalf("YARA skipped for the deduplicated file: %v", got)
	}
}

const realtimeOrderedRules = `
version: 1
rules:
  - name: test_tool_comment
    description: "high rule listed first"
    severity: high
    category: webshell
    file_types: [".php"]
    patterns: ["TOOL_COMMENT"]
    min_match: 1
  - name: test_backdoor
    description: "critical rule outside the quarantine categories"
    severity: critical
    category: backdoor
    file_types: [".php"]
    patterns: ["EVIL_MARKER_B"]
    min_match: 1
  - name: test_dropper
    description: "critical rule in a quarantine category"
    severity: critical
    category: dropper
    file_types: [".php"]
    patterns: ["EVIL_MARKER_C"]
    min_match: 1
`

// Rules match in file order. A weaker rule listed first must not decide the
// severity, the shared cooldown or the quarantine of a stronger match.
func TestRealtimeScanActsOnStrongestYAMLMatch(t *testing.T) {
	useRealtimeRules(t, realtimeOrderedRules)
	var offered []string
	previous := inlineQuarantineSignature
	t.Cleanup(func() { inlineQuarantineSignature = previous })
	inlineQuarantineSignature = func(_ *config.Config, f *alert.Finding, _ string, _ []byte, _ os.FileInfo) (string, bool, *alert.Finding) {
		offered = append(offered, f.Details)
		return "", false, nil
	}
	tests := []struct {
		name, body, rule, others string
		severity                 alert.Severity
	}{
		{"high before critical", "TOOL_COMMENT EVIL_MARKER_C", "test_dropper", "test_tool_comment", alert.Critical},
		{"backdoor before dropper", "EVIL_MARKER_B EVIL_MARKER_C", "test_dropper", "test_backdoor", alert.Critical},
		{"all three", "TOOL_COMMENT EVIL_MARKER_B EVIL_MARKER_C", "test_dropper", "test_tool_comment, test_backdoor", alert.Critical},
		{"high before backdoor", "TOOL_COMMENT EVIL_MARKER_B", "test_backdoor", "test_tool_comment", alert.Critical},
		{"only high", "TOOL_COMMENT", "test_tool_comment", "", alert.High},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			offered = nil
			alerts := make(chan alert.Finding, 8)
			fm := &FileMonitor{cfg: &config.Config{}, alertCh: alerts}
			dir := "/home/alice/public_html/x"
			for _, name := range []string{"a.php", "b.php"} {
				fm.runSignatureScan([]byte("<?php /* "+tt.body+" */"), filepath.Join(dir, name), ".php", "")
			}
			want := 2
			if tt.severity != alert.Critical {
				want = 1
			}
			if len(alerts) != want {
				t.Fatalf("%d findings for two files, want %d", len(alerts), want)
			}
			f := <-alerts
			if f.Severity != tt.severity || !strings.Contains(f.Message, "["+tt.rule+"]") {
				t.Errorf("finding = %v %q, want %v from %s", f.Severity, f.Message, tt.severity, tt.rule)
			}
			if got := strings.Contains(f.Details, "\nAlso matched: "); got != (tt.others != "") {
				t.Errorf("details list other rules = %v: %q", got, f.Details)
			}
			if tt.others != "" && !strings.HasSuffix(f.Details, "\nAlso matched: "+tt.others) {
				t.Errorf("details = %q, want other rules %q", f.Details, tt.others)
			}
			if tt.severity == alert.Critical && len(offered) != 2 {
				t.Errorf("quarantine considered %d files, want 2", len(offered))
			}
		})
	}
}
