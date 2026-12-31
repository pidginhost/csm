//go:build linux

package daemon

import (
	"bytes"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/yara"
)

// ruleListBackend answers every scan with the same matches.
type ruleListBackend []yara.Match

func (b ruleListBackend) ScanFile(string, int) []yara.Match             { return b }
func (b ruleListBackend) ScanBytes([]byte) []yara.Match                 { return b }
func (b ruleListBackend) ScanBytesChecked([]byte) ([]yara.Match, error) { return b, nil }
func (b ruleListBackend) RuleCount() int                                { return 1 }
func (b ruleListBackend) Reload() error                                 { return nil }

func yaraRule(name, severity, category string, shipped bool) yara.Match {
	return yara.Match{RuleName: name, Shipped: shipped, Meta: map[string]string{"severity": severity, "category": category}}
}

func useYARARules(t *testing.T, matches ...yara.Match) {
	t.Helper()
	previous := yara.Active()
	yara.SetActive(ruleListBackend(matches))
	t.Cleanup(func() { yara.SetActive(previous) })
}

// variedText passes the content proof without looking like any other finding.
func variedText(n int) []byte {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-"
	r := rand.New(rand.NewSource(1)) // #nosec G404 -- test content only.
	out := make([]byte, n)
	for i := range out {
		out[i] = letters[r.Intn(len(letters))]
	}
	return out
}

func scanEvent(t *testing.T, fm *FileMonitor, path string, content []byte, window int) []alert.Finding {
	t.Helper()
	alerts := make(chan alert.Finding, 8)
	fm.alertCh = alerts
	fd := openRawFd(t, path)
	fm.runEventSignatureScan(fd, content[:min(len(content), window)], window, path, filepath.Ext(path), "")
	var got []alert.Finding
	for len(alerts) > 0 {
		got = append(got, <-alerts)
	}
	return got
}

// Rules match in file order. The strongest rule names the finding and sets
// its severity, as for the other rule engine.
func TestRealtimeYARAReportsStrongestRule(t *testing.T) {
	low := yaraRule("low", "medium", "webshell", true)
	high := yaraRule("high", "high", "webshell", true)
	forge := yaraRule("forge", "critical", "webshell", false)
	accepted := yaraRule("accepted", "critical", "dropper", true)
	tests := []struct {
		matches  []yara.Match
		rule     string
		severity alert.Severity
		others   string
	}{
		{[]yara.Match{low, high, forge, accepted}, "accepted", alert.Critical, "Also matched: low, high, forge"},
		{[]yara.Match{low, high}, "high", alert.High, "Also matched: low"},
		{[]yara.Match{low}, "low", alert.Warning, ""},
	}
	for _, tt := range tests {
		t.Run(tt.rule, func(t *testing.T) {
			fm, root := quarantineMonitor(t)
			useYARARules(t, tt.matches...)
			path := filepath.Join(root, "short.php")
			content := []byte("short")
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			got := scanEvent(t, fm, path, content, 1024)
			if len(got) != 1 || got[0].Check != "yara_match_realtime" || got[0].Severity != tt.severity ||
				!strings.Contains(got[0].Message, "["+tt.rule+"]") {
				t.Fatalf("findings = %+v, want %v from %s", got, tt.severity, tt.rule)
			}
			if tt.others != "" && !strings.Contains(got[0].Details, tt.others) || tt.others == "" && strings.Contains(got[0].Details, "Also") {
				t.Errorf("details = %q, want %q", got[0].Details, tt.others)
			}
		})
	}
}

func TestRealtimeYARAMatchIsQuarantined(t *testing.T) {
	accepted := yaraRule("accepted", "critical", "webshell", true)
	tests := []struct {
		name    string
		match   yara.Match
		size    int
		moved   bool
		disable bool
	}{
		{name: "accepted rule", match: accepted, size: 4096, moved: true},
		{name: "file longer than the scan window", match: accepted, size: 64 << 10, moved: true},
		{name: "rule from another file", match: yaraRule("forge", "critical", "webshell", false), size: 4096},
		{name: "below critical", match: yaraRule("high", "high", "webshell", true), size: 4096},
		{name: "other category", match: yaraRule("kit", "critical", "phishing", true), size: 4096},
		{name: "quarantine off", match: accepted, size: 4096, disable: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fm, root := quarantineMonitor(t)
			fm.cfg.AutoResponse.QuarantineFiles = !tt.disable
			fm.cfg.AutoResponse.DryRun = new(false)
			useYARARules(t, tt.match)
			path := filepath.Join(root, "kit.php")
			content := variedText(tt.size)
			copy(content, "<?php system($_GET['c']); //")
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			got := scanEvent(t, fm, path, content, 32<<10)
			_, err := os.Lstat(path)
			if os.IsNotExist(err) != tt.moved {
				t.Fatalf("moved = %v, want %v; findings %+v", os.IsNotExist(err), tt.moved, got)
			}
			action := len(got) == 2 && got[1].Check == "auto_response" && strings.Contains(got[1].Details, "Rule: "+tt.match.RuleName)
			if got[0].Check != "yara_match_realtime" || action != tt.moved || !tt.moved && len(got) != 1 {
				t.Fatalf("findings = %+v", got)
			}
		})
	}
}

// The event was scanned, then the customer replaced the file.
func TestRealtimeYARALeavesReplacedFile(t *testing.T) {
	fm, root := quarantineMonitor(t)
	useYARARules(t, yaraRule("accepted", "critical", "webshell", true))
	path := filepath.Join(root, "kit.php")
	content := variedText(8192)
	copy(content, "<?php system($_GET['c']); //")
	if err := os.WriteFile(path, content[:4096], 0o600); err != nil {
		t.Fatal(err)
	}
	fd := openRawFd(t, path)
	if err := os.WriteFile(path, content[4096:], 0o600); err != nil {
		t.Fatal(err)
	}
	fm.runEventSignatureScan(fd, content[:4096], 32<<10, path, ".php", "")
	now, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(now, content[4096:]) {
		t.Fatalf("the new file was moved: %v", err)
	}
}

// One event makes one attempt, or two engines would charge the budget twice.
func TestRealtimeYARADoesNotRepeatSignatureAttempt(t *testing.T) {
	useRealtimeRules(t, realtimeOrderedRules)
	fm, root := quarantineMonitor(t)
	useYARARules(t, yaraRule("accepted", "critical", "webshell", true))
	attempts := 0
	previous := inlineQuarantineSignature
	t.Cleanup(func() { inlineQuarantineSignature = previous })
	inlineQuarantineSignature = func(_ *config.Config, f *alert.Finding, _ string, _ []byte, _ os.FileInfo) (string, bool, *alert.Finding) {
		attempts++
		f.AutoFileResponseEvaluated = true
		return "", false, nil
	}
	path := filepath.Join(root, "kit.php")
	content := append([]byte("<?php system($_GET['c']); // EVIL_MARKER_C "), variedText(4096)...)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	got := scanEvent(t, fm, path, content, 32<<10)
	if attempts != 1 || len(got) != 2 || !got[1].RuleMayQuarantine || !got[1].AutoFileResponseEvaluated {
		t.Fatalf("%d attempts, findings %+v", attempts, got)
	}
}

// A plugin file stays where the site needs it. The dispatcher cleans it.
func TestRealtimeYARACleansPluginFileInPlace(t *testing.T) {
	fm, root := quarantineMonitor(t)
	useYARARules(t, yaraRule("accepted", "critical", "webshell", true))
	t.Cleanup(checks.SetQuarantineFixRootsForTest([]string{root}))
	path := filepath.Join(root, "public_html", "wp-content", "plugins", "example", "example.php")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("<?php\n@include(\"/tmp/.x.php\");\n/* Plugin Name: Example " + string(variedText(4096)) + " */\necho 'ok';\n")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	got := scanEvent(t, fm, path, content, 32<<10)
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, content) {
		t.Fatalf("the inline path changed the file: %v", err)
	}
	d := openRepeatDaemon(t, fm.cfg)
	d.dispatchBatch(got)
	now, err := os.ReadFile(path)
	if err != nil || bytes.Contains(now, []byte("@include")) || !bytes.Contains(now, []byte("Plugin Name")) {
		t.Fatalf("the plugin file was not cleaned in place: %v", err)
	}
}

func TestDispatchYARAResponseBeforePHPEscalation(t *testing.T) {
	for queued, live := range []bool{true, false} {
		fm, root := quarantineMonitor(t)
		useYARARules(t, yaraRule("webshell_generic_passthru", "critical", "webshell", live))
		t.Cleanup(checks.SetQuarantineFixRootsForTest([]string{root}))
		path := filepath.Join(root, "wp-content", "plugins", "example", "example.php")
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		data := []byte("<?php\n@include(\"/tmp/.x.php\");\n/* Plugin Name: Example " + string(variedText(4096)) + " */\necho 'ok';\n")
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		rows := scanEvent(t, fm, path, data, 32<<10)
		if len(rows) != 1 {
			t.Fatalf("got %d rows", len(rows))
		}
		rows = append(rows, alert.Finding{Check: "obfuscated_php_realtime", FilePath: path, Severity: alert.Critical})
		d := openRepeatDaemon(t, fm.cfg)
		d.dispatchBatch(rows)
		now, err := os.ReadFile(path)
		if err != nil || bytes.Equal(now, data) == live || len(d.phpEscalations) != queued {
			t.Fatalf("live=%t changed=%t queued=%d err=%v", live, !bytes.Equal(now, data), len(d.phpEscalations), err)
		}
	}
}

func TestRealtimeYARAReviewCannotBorrowProofFromTail(t *testing.T) {
	fm, root := quarantineMonitor(t)
	useYARARules(t, yaraRule("webshell_generic_passthru", "critical", "webshell", true))
	path := filepath.Join(root, "kit.php")
	data := append([]byte("<?php system($_GET['c']); //"+strings.Repeat("x", 1024)), variedText(65536)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	rows := scanEvent(t, fm, path, data, 1024)
	if len(rows) != 1 || rows[0].Check != "yara_match_realtime" {
		t.Fatalf("want one finding, got %d", len(rows))
	}
	if actions := checks.AutoQuarantineFiles(fm.cfg, rows); len(actions) != 0 || rows[0].AutoFileResponseEvaluated {
		t.Fatalf("got %d actions from an unproven window", len(actions))
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, data) {
		t.Fatalf("file changed: %v", err)
	}
}
