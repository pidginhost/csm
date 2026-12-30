package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/yara"
)

// acceptedYARAMatch is a match of a rule that meets the whole bar.
func acceptedYARAMatch() yara.Match {
	return yara.Match{RuleName: "webshell_test", Shipped: true, Meta: map[string]string{"severity": "critical", "category": "webshell"}}
}

func yaraScript(t *testing.T, size int) []byte {
	t.Helper()
	data := makeHighEntropyContent(t, size)
	copy(data, "<?php system($_GET['c']); //")
	return data
}

func testYARAFinding(t *testing.T, m yara.Match, path string, data []byte, digest string) alert.Finding {
	t.Helper()
	f := scheduledYARAFinding(m, path, data, digest)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	BindYARAResponse(&f, info, data, m.RuleName, NewYARAEvidence(yara.Active()))
	return f
}

func yaraResponseConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	return cfg
}

func writeYARATarget(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// injectedYARAPlugin is a plugin file with one line the cleaner removes and enough
// varied text to pass the content proof.
func injectedYARAPlugin(t *testing.T) []byte {
	return []byte("<?php\n@include(\"/tmp/.x.php\");\n/* Plugin Name: Example " + string(makeHighEntropyContent(t, 2048)) + " */\necho 'ok';\n")
}

// belowBar lists one change each that takes a match below the bar.
var belowBar = map[string]func(*yara.Match){
	"rule from another file":  func(m *yara.Match) { m.Shipped = false },
	"severity high":           func(m *yara.Match) { m.Meta["severity"] = "high" },
	"severity missing":        func(m *yara.Match) { delete(m.Meta, "severity") },
	"category outside set":    func(m *yara.Match) { m.Meta["category"] = "phishing" },
	"category missing":        func(m *yara.Match) { delete(m.Meta, "category") },
	"category only in prefix": func(m *yara.Match) { m.Meta["category"] = "webshell_generic" },
}

func TestScheduledYARAMatchMovesOnlyAcceptedRules(t *testing.T) {
	payload := yaraScript(t, 2048)
	setup := func(t *testing.T) (string, *config.Config) {
		root, _ := redirectQuarantineForFullScan(t)
		path := filepath.Join(root, "public_html", "kit.php")
		writeYARATarget(t, path, payload)
		return path, yaraResponseConfig(t)
	}

	t.Run("accepted", func(t *testing.T) {
		path, cfg := setup(t)
		findings := []alert.Finding{testYARAFinding(t, acceptedYARAMatch(), path, payload, hashBytes(payload))}
		actions := AutoQuarantineFiles(cfg, findings)
		if exists(path) || len(actions) != 1 || actions[0].RemediationStatus != "quarantined" {
			t.Fatalf("file still there = %v, actions = %+v", exists(path), actions)
		}
		if !findings[0].AutoFileResponseEvaluated {
			t.Error("the dispatcher would repeat the response")
		}
	})
	for name, change := range belowBar {
		t.Run(name, func(t *testing.T) {
			path, cfg := setup(t)
			m := acceptedYARAMatch()
			change(&m)
			findings := []alert.Finding{testYARAFinding(t, m, path, payload, hashBytes(payload))}
			// The text of a finding must not raise it over the bar.
			findings[0].Details += "\nCategory: webshell"
			actions := AutoQuarantineFiles(cfg, findings)
			if !exists(path) || len(actions) != 0 {
				t.Fatalf("a match below the bar acted: %+v", actions)
			}
			if findings[0].AutoFileResponseEvaluated {
				t.Error("a match for review marks the file as handled")
			}
			if _, eligible := (SiteTarget{}).QuarantineFindingFile(findings[0]); eligible || !exists(path) {
				t.Error("the full scan acted on a match below the bar")
			}
		})
	}
}

func TestYARAMatchNeedsProofAndScannedContent(t *testing.T) {
	random := yaraScript(t, 4096)
	plain := []byte("<?php /* " + strings.Repeat("a", 2048) + " */ system($_GET['c']);")
	tests := map[string]struct {
		scanned, now []byte
		plant        func(t *testing.T, path string)
	}{
		"low entropy":       {scanned: plain, now: plain},
		"short":             {scanned: random[:400], now: random[:400]},
		"changed same size": {scanned: random[:2048], now: random[2048:]},
		"appended":          {scanned: random[:2048], now: random},
		"symlink": {scanned: random, now: random, plant: func(t *testing.T, path string) {
			if err := os.Rename(path, path+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".real", path); err != nil {
				t.Fatal(err)
			}
		}},
		"directory": {scanned: random, now: random, plant: func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			root, _ := redirectQuarantineForFullScan(t)
			path := filepath.Join(root, "kit.php")
			writeYARATarget(t, path, tt.now)
			if tt.plant != nil {
				tt.plant(t, path)
			}
			cfg := yaraResponseConfig(t)
			f := testYARAFinding(t, acceptedYARAMatch(), path, tt.scanned, hashBytes(tt.scanned))
			findings := []alert.Finding{f}
			if actions := AutoQuarantineFiles(cfg, findings); len(actions) != 0 || !exists(path) {
				t.Errorf("batch acted: %+v", actions)
			}
			if findings[0].AutoFileResponseEvaluated {
				t.Error("batch marked the file as handled")
			}
			if result, _ := (SiteTarget{}).QuarantineFindingFile(f); result.Success || !exists(path) {
				t.Errorf("full scan acted: %+v", result)
			}
			inline := f
			inline.Check = "yara_match_realtime"
			if _, ok, _ := InlineQuarantineGatedIdentified(cfg, &inline, path, tt.scanned, nil); ok || !exists(path) {
				t.Error("inline quarantine acted")
			}
		})
	}
}

// A finding without the digest of the whole file proves nothing about it.
func TestYARAMatchWithoutDigestDoesNotAct(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	payload := yaraScript(t, 2048)
	path := filepath.Join(root, "kit.php")
	writeYARATarget(t, path, payload)
	cfg := yaraResponseConfig(t)
	f := testYARAFinding(t, acceptedYARAMatch(), path, payload, "")
	AutoQuarantineFiles(cfg, []alert.Finding{f})
	SiteTarget{}.QuarantineFindingFile(f)
	f.Check = "yara_match_realtime"
	InlineQuarantineGatedIdentified(cfg, &f, path, payload, nil)
	if !exists(path) || f.AutoFileResponseEvaluated {
		t.Fatal("a match without a digest acted")
	}
	// The attempts of an hour are few, and this one could never succeed.
	if entries, err := os.ReadDir(cfg.StatePath); err != nil || len(entries) != 0 {
		t.Fatalf("the match used up a response attempt: %v, %v", entries, err)
	}
}

func TestYARAMatchHonoursPolicyAndSuppressions(t *testing.T) {
	payload := yaraScript(t, 2048)
	tests := map[string]func(t *testing.T, cfg *config.Config, path string){
		"quarantine off": func(_ *testing.T, cfg *config.Config, _ string) { cfg.AutoResponse.QuarantineFiles = false },
		"response off":   func(_ *testing.T, cfg *config.Config, _ string) { cfg.AutoResponse.Enabled = false },
		"observe mode":   func(_ *testing.T, cfg *config.Config, _ string) { cfg.Mode = "observe" },
		"path suppressed": func(t *testing.T, cfg *config.Config, path string) {
			st, err := state.Open(cfg.StatePath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if err := st.SaveSuppressions([]state.SuppressionRule{
				{Check: "yara_match_scheduled", PathPattern: path},
				{Check: "yara_match_realtime", PathPattern: path},
			}); err != nil {
				t.Fatal(err)
			}
		},
		"rules unreadable": func(t *testing.T, cfg *config.Config, _ string) {
			if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, set := range tests {
		t.Run(name, func(t *testing.T) {
			root, _ := redirectQuarantineForFullScan(t)
			path := filepath.Join(root, "kit.php")
			writeYARATarget(t, path, payload)
			cfg := yaraResponseConfig(t)
			set(t, cfg, path)
			f := testYARAFinding(t, acceptedYARAMatch(), path, payload, hashBytes(payload))
			if actions := AutoQuarantineFiles(cfg, []alert.Finding{f}); len(actions) != 0 || !exists(path) {
				t.Errorf("batch acted: %+v", actions)
			}
			f.Check = "yara_match_realtime"
			if _, ok, _ := InlineQuarantineGatedIdentified(cfg, &f, path, payload, nil); ok || !exists(path) {
				t.Error("inline quarantine acted")
			}
		})
	}
}

// Moving a plugin file takes the site down. Every path cleans it in place, and
// the inline path leaves that to the batch.
func TestYARAMatchCleansPluginFileInPlace(t *testing.T) {
	for _, dir := range []string{"wp-content/plugins/example", "wp-content/themes/example", "wp-includes"} {
		for _, path := range []string{"batch", "full scan"} {
			t.Run(dir+" "+path, func(t *testing.T) {
				root, qdir := redirectQuarantineForFullScan(t)
				content := injectedYARAPlugin(t)
				file := filepath.Join(root, "public_html", filepath.FromSlash(dir), "example.php")
				writeYARATarget(t, file, content)
				cfg := yaraResponseConfig(t)
				f := testYARAFinding(t, acceptedYARAMatch(), file, content, hashBytes(content))
				if path == "batch" {
					f.Check = "yara_match_realtime"
					if _, ok, _ := InlineQuarantineGatedIdentified(cfg, &f, file, content, nil); ok || f.AutoFileResponseEvaluated {
						t.Fatal("the inline path did not leave the file to the batch")
					}
					actions := AutoQuarantineFiles(cfg, []alert.Finding{f})
					if len(actions) != 1 || actions[0].RemediationStatus != "cleaned" {
						t.Fatalf("actions = %+v, want one clean", actions)
					}
				} else if result, eligible := (SiteTarget{}).QuarantineFindingFile(f); !eligible || result.RemediationStatus != "cleaned" {
					t.Fatalf("result = %+v, eligible = %v, want cleaned", result, eligible)
				}
				after, err := os.ReadFile(file)
				if err != nil || strings.Contains(string(after), "@include") || !strings.Contains(string(after), "Plugin Name") {
					t.Fatalf("the file was not cleaned in place: %v", err)
				}
				entries, _ := os.ReadDir(qdir)
				for _, e := range entries {
					if e.Name() != "pre_clean" {
						t.Fatalf("the file was moved: %s", e.Name())
					}
				}
			})
		}
	}
}

func TestInlineYARAMatchMovesAcceptedRule(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	payload := yaraScript(t, 2048)
	path := filepath.Join(root, "kit.php")
	writeYARATarget(t, path, payload)
	f := testYARAFinding(t, acceptedYARAMatch(), path, payload, hashBytes(payload))
	f.Check = "yara_match_realtime"
	qPath, ok, _ := InlineQuarantineGatedIdentified(yaraResponseConfig(t), &f, path, payload, nil)
	if !ok || exists(path) || !exists(qPath) || !f.AutoFileResponseEvaluated {
		t.Fatalf("moved = %v to %q", ok, qPath)
	}
}

// The account scan is what `csm scan --full --quarantine` acts on.
func TestFullScanYARAFindingIsQuarantined(t *testing.T) {
	root := filepath.Join(t.TempDir(), "home")
	withAccountHomeRoots(t, root)
	_, _ = redirectQuarantineForFullScan(t)
	fixQuarantineAllowedRoots = []string{root}
	payload := yaraScript(t, 2048)
	bad := writeYARADeepFile(t, root, "alice/public_html/uploads/kit.php", string(payload))
	yara.SetActive(fixedYARABackend{acceptedYARAMatch()})
	t.Cleanup(func() { yara.SetActive(nil) })
	cfg := &config.Config{StatePath: t.TempDir()}

	findings := RunAccountScanWithOptions(context.Background(), cfg, nil, "alice", FullScanOptions(cfg, false))
	acted := 0
	for _, f := range findings {
		if f.Check != "yara_match_scheduled" {
			continue
		}
		if result, eligible := (SiteTarget{}).QuarantineFindingFile(f); eligible && result.Success {
			acted++
		}
	}
	if acted != 1 || exists(bad) {
		t.Fatalf("acted on %d findings, file still there = %v", acted, exists(bad))
	}
}

// fixedYARABackend answers every scan with the same matches.
type fixedYARABackend []yara.Match

func (b fixedYARABackend) ScanFile(string, int) []yara.Match             { return b }
func (b fixedYARABackend) ScanBytes([]byte) []yara.Match                 { return b }
func (b fixedYARABackend) ScanBytesChecked([]byte) ([]yara.Match, error) { return b, nil }
func (b fixedYARABackend) RuleCount() int                                { return 1 }
func (b fixedYARABackend) Reload() error                                 { return nil }

// A Critical match for review must not stop the scheduled analysis of a file
// the PHP detector reported in the same batch.
func TestYARAMatchForReviewKeepsPHPEscalation(t *testing.T) {
	cfg := yaraResponseConfig(t)
	path := "/home/alice/public_html/x.php"
	for _, may := range []bool{false, true} {
		got := RealtimePHPEscalationCandidates(cfg, []alert.Finding{
			{Severity: alert.Critical, Check: "yara_match_realtime", FilePath: path, RuleMayQuarantine: may},
			{Severity: alert.Critical, Check: "obfuscated_php_realtime", FilePath: path},
		})
		if len(got) != 1 {
			t.Errorf("RuleMayQuarantine = %v: %d candidates, want 1", may, len(got))
		}
	}
	if got := RealtimePHPEscalationCandidates(cfg, []alert.Finding{
		{Severity: alert.Critical, Check: "yara_match_realtime", FilePath: path, AutoFileResponseEvaluated: true},
		{Severity: alert.Critical, Check: "obfuscated_php_realtime", FilePath: path},
	}); len(got) != 0 {
		t.Error("a file with a finished YARA response is analyzed again")
	}
}

func TestStrongestYARAMatch(t *testing.T) {
	rule := func(name, severity, category string, shipped bool) yara.Match {
		return yara.Match{RuleName: name, Shipped: shipped, Meta: map[string]string{"severity": severity, "category": category}}
	}
	accepted := rule("accepted", "critical", "dropper", true)
	other := rule("forge", "critical", "webshell", false)
	high := rule("high", "high", "webshell", true)
	low := rule("low", "medium", "webshell", true)
	tests := []struct {
		matches  []yara.Match
		name     string
		severity alert.Severity
		may      bool
		others   string
	}{
		{[]yara.Match{low, high, other, accepted}, "accepted", alert.Critical, true, "low,high,forge"},
		{[]yara.Match{low, high, other}, "forge", alert.Critical, false, "low,high"},
		{[]yara.Match{low, high}, "high", alert.High, false, "low"},
		{[]yara.Match{low}, "low", alert.Warning, false, ""},
		{[]yara.Match{{RuleName: "bare"}}, "bare", alert.Critical, false, ""},
	}
	for _, tt := range tests {
		m, severity, may, others := StrongestYARAMatch(tt.matches)
		if m.RuleName != tt.name || severity != tt.severity || may != tt.may || strings.Join(others, ",") != tt.others {
			t.Errorf("got %s %v %v %v, want %+v", m.RuleName, severity, may, others, tt)
		}
	}
}

// File quarantine uses its own policy even when firewall changes are a dry
// run. Inline and scheduled matches share the same per-account reservation.
func TestYARAResponseSharesAccountBudget(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "  dry_run: true\n  max_file_actions_per_hour: 10\n  max_file_actions_per_account_per_hour: 1\n")
	data := yaraScript(t, 2048)
	finding := func(account, name string) alert.Finding {
		path := responseFile(t, homes, account, name, data).FilePath
		return testYARAFinding(t, acceptedYARAMatch(), path, data, hashBytes(data))
	}
	first := finding("alice", "first.php")
	first.Check = "yara_match_realtime"
	if _, moved, _ := InlineQuarantineGatedIdentified(cfg, &first, first.FilePath, data, nil); !moved {
		t.Fatal("inline response did not use the first slot")
	}
	second := finding("alice", "second.php")
	other := finding("bob", "first.php")
	actions := AutoQuarantineFiles(cfg, []alert.Finding{second, other})
	if responsePauses(actions) != 1 || len(actions) != 2 || exists(other.FilePath) {
		t.Fatalf("got %d actions, %d pauses, other account still present=%t", len(actions), responsePauses(actions), exists(other.FilePath))
	}
	assertResponseFile(t, second.FilePath, data)
}
