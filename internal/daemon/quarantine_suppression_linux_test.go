//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func TestInlineQuarantineHonorsSuppressions(t *testing.T) {
	dense := strings.Repeat("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-", 32)
	for _, src := range []struct{ name, check, body string }{
		{"signature", "signature_match_realtime", "<?php /* EVIL_MARKER_A " + dense + " */"},
		{"confirmed PHP", "webshell_content_realtime", `<?php system($_POST['command']);`},
	} {
		for _, tc := range []struct {
			name         string
			rules        func(path string) []state.SuppressionRule
			broken, kept bool
		}{
			{name: "no rule"},
			{name: "another file", rules: func(path string) []state.SuppressionRule {
				return []state.SuppressionRule{{Check: src.check, PathPattern: path + ".old"}}
			}},
			{name: "suppressed", kept: true, rules: func(path string) []state.SuppressionRule {
				return []state.SuppressionRule{{Check: src.check, PathPattern: path}}
			}},
			{name: "unreadable rules", broken: true, kept: true},
		} {
			t.Run(src.name+"/"+tc.name, func(t *testing.T) {
				useRealtimeRules(t, strings.ReplaceAll(strings.ReplaceAll(realtimeHighRule, "severity: high", "severity: critical"), "category: obfuscation", "category: dropper"))
				root := t.TempDir()
				t.Cleanup(checks.SetAccountHomeRootsForTest([]string{root}))
				t.Cleanup(checks.SetQuarantineDirForTest(filepath.Join(root, "quarantine")))
				cfg := &config.Config{StatePath: t.TempDir()}
				cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
				cfg.AutoResponse.DryRun = new(false)
				path := filepath.Join(root, "alice", "public_html", "x.php")
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(src.body), 0600); err != nil {
					t.Fatal(err)
				}
				st, err := state.Open(cfg.StatePath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = st.Close() }()
				if tc.rules != nil {
					if err := st.SaveSuppressions(tc.rules(path)); err != nil {
						t.Fatal(err)
					}
				}
				if tc.broken {
					if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				ch := make(chan alert.Finding, 16)
				fm := &FileMonitor{cfg: cfg, alertCh: ch}

				if !fm.checkPHPContent(openRawFd(t, path), path, "") {
					t.Fatal("detection lost")
				}

				close(ch)
				var found *alert.Finding
				pauses := 0
				for f := range ch {
					if f.Check == src.check {
						found = &f
					}
					if f.Check == "auto_response_paused" {
						pauses++
					}
				}
				if found == nil {
					t.Fatalf("no %s finding", src.check)
				}
				if _, err := os.Lstat(path); tc.kept && err != nil || !tc.kept && !os.IsNotExist(err) {
					t.Fatalf("stat error = %v, want file kept = %t", err, tc.kept)
				}
				wantPauses := 0
				if tc.broken {
					wantPauses = 1
				}
				if strings.Count(found.Context, "cannot read suppression rules") != wantPauses || pauses != wantPauses {
					t.Errorf("context = %q, pauses = %d, want note and pause = %t", found.Context, pauses, tc.broken)
				}
				if found.AutoFileResponseEvaluated == tc.kept || found.RealtimeFileResponse == nil || found.RealtimeFileResponse.Load() == tc.kept {
					t.Errorf("evaluated = %t for a file kept = %t", found.AutoFileResponseEvaluated, tc.kept)
				}
			})
		}
	}
}

func TestSuppressedPHPQuarantineLeavesSignatureEligible(t *testing.T) {
	useRealtimeRules(t, realtimeOrderedRules)
	fm, root := quarantineMonitor(t)
	d := openRepeatDaemon(t, fm.cfg)
	path := filepath.Join(root, "one.php")
	body := quarantineShell + " // EVIL_MARKER_C " + string(variedText(4096))
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: "webshell_content_realtime", PathPattern: path}}); err != nil {
		t.Fatal(err)
	}
	ch := make(chan alert.Finding, 8)
	fm.alertCh = ch
	if !fm.checkPHPContent(openRawFd(t, path), path, "") {
		t.Fatal("PHP detection missing")
	}
	close(ch)
	var php, signature alert.Finding
	actions := 0
	for f := range ch {
		switch f.Check {
		case "webshell_content_realtime":
			php = f
		case "signature_match_realtime":
			signature = f
		case "auto_response":
			actions++
		}
	}
	if php.AutoFileResponseEvaluated || !signature.AutoFileResponseEvaluated || php.RealtimeFileResponse == nil ||
		php.RealtimeFileResponse != signature.RealtimeFileResponse || !php.RealtimeFileResponse.Load() || actions != 1 {
		t.Fatalf("evaluated PHP = %t, signature = %t, actions = %d", php.AutoFileResponseEvaluated, signature.AutoFileResponseEvaluated, actions)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("independent signature did not move the file: %v", err)
	}
}

func TestSuppressedSignatureLeavesPHPResponseEligible(t *testing.T) {
	useRealtimeRules(t, realtimeOrderedRules)
	fm, root := quarantineMonitor(t)
	d := openRepeatDaemon(t, fm.cfg)
	path := filepath.Join(root, "one.php")
	body := "<?php\n$u = 'pastebin.com/raw/abc';\nev" + "al(base64_decode($x));\n/* EVIL_MARKER_C " + string(variedText(4096)) + " */"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: "signature_match_realtime", PathPattern: path}}); err != nil {
		t.Fatal(err)
	}
	ch := make(chan alert.Finding, 8)
	fm.alertCh = ch
	if !fm.checkPHPContent(openRawFd(t, path), path, "") {
		t.Fatal("PHP detection missing")
	}
	close(ch)
	var batch []alert.Finding
	for f := range ch {
		batch = append(batch, f)
	}
	if len(batch) != 3 || batch[2].Check != "signature_match_realtime" || batch[2].AutoFileResponseEvaluated ||
		batch[2].RealtimeFileResponse == nil || batch[2].RealtimeFileResponse.Load() {
		t.Fatalf("want two PHP reports and an unclaimed signature, got %+v", batch)
	}
	claim := batch[2].RealtimeFileResponse
	d.dispatchBatch(batch)
	if len(d.phpEscalations) != 1 || claim.Load() {
		t.Fatal("the signature blocked PHP analysis or claimed a response in dispatch")
	}
	startPHPEscalationWorker(t, d)
	result := receivePHPEscalation(t, d)
	if result.Check != "obfuscated_php" || result.RealtimeFileResponse != claim {
		t.Fatal("the PHP verdict lost the original file event")
	}
	d.dispatchBatch([]alert.Finding{result})
	if _, err := os.Lstat(path); !os.IsNotExist(err) || !claim.Load() {
		t.Fatalf("PHP verdict did not quarantine the file: %v", err)
	}
}

func TestSuppressedYARADoesNotInheritSignatureResponse(t *testing.T) {
	useRealtimeRules(t, realtimeOrderedRules)
	useYARARules(t, yaraRule("accepted", "critical", "webshell", true))
	fm, root := quarantineMonitor(t)
	d := openRepeatDaemon(t, fm.cfg)
	path := filepath.Join(root, "one.php")
	body := append([]byte(quarantineShell+" // EVIL_MARKER_C "), variedText(4096)...)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	// A refused signature attempt still leaves the file for YARA to inspect.
	if err := os.WriteFile(filepath.Join(root, "file-response.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: "yara_match_realtime"}}); err != nil {
		t.Fatal(err)
	}
	got := scanEvent(t, fm, path, body, len(body))
	if len(got) != 3 || got[0].Check != "signature_match_realtime" || !got[0].AutoFileResponseEvaluated ||
		got[1].Check != "auto_response_paused" || got[2].Check != "yara_match_realtime" || got[2].AutoFileResponseEvaluated {
		t.Fatalf("expected a signature refusal and unevaluated YARA detection, got %+v", got)
	}
	d.dispatchBatch(got)
	if got[2].AutoFileResponseEvaluated {
		t.Error("dispatch copied the response to the suppressed match")
	}
}
