//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func scanResponseFiles(t *testing.T, cfg *config.Config, st *state.Store, files ...alert.Finding) (map[string]alert.Finding, int) {
	t.Helper()
	got, _ := runParallel(cfg, st, []namedCheck{{"backdoor_binaries", func(context.Context, *config.Config, *state.Store) []alert.Finding {
		return files
	}}}, "deep", false)
	reported := map[string]alert.Finding{}
	for _, f := range got {
		if f.Check == "backdoor_binary" {
			reported[f.FilePath] = f
		}
	}
	return reported, responsePauses(got)
}

func storeForConfig(t *testing.T, cfg *config.Config) *state.Store {
	t.Helper()
	st, err := state.Open(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestScanQuarantineHonorsSuppressions(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	st := storeForConfig(t, cfg)
	kept := responseFile(t, homes, "alice", "kept", []byte("one"))
	moved := responseFile(t, homes, "alice", "moved", []byte("two"))
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: kept.Check, PathPattern: kept.FilePath}}); err != nil {
		t.Fatal(err)
	}

	reported, pauses := scanResponseFiles(t, cfg, st, kept, moved)

	assertResponseFile(t, kept.FilePath, []byte("one"))
	if exists(moved.FilePath) {
		t.Error("the unsuppressed file was not quarantined")
	}
	if pauses != 0 {
		t.Errorf("pause notices = %d for readable rules", pauses)
	}
	// Only a real response may cover the file for later detectors.
	if f, ok := reported[kept.FilePath]; !ok || f.AutoFileResponseEvaluated || f.Context != "" {
		t.Errorf("suppressed report = %+v, present %t; want it unchanged", f, ok)
	}
	if n := fileResponseAttempts(t, cfg.StatePath); n != 1 {
		t.Errorf("attempts = %d, want 1: a suppressed file must not use capacity", n)
	}
}

func TestScanQuarantineSkipsUnreadableSuppressions(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	st := storeForConfig(t, cfg)
	f := responseFile(t, homes, "alice", "kit", []byte("one"))
	if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}

	other := responseFile(t, homes, "bob", "kit", []byte("two"))
	reported, pauses := scanResponseFiles(t, cfg, st, f, other)
	got := reported[f.FilePath]

	assertResponseFile(t, f.FilePath, []byte("one"))
	assertResponseFile(t, other.FilePath, []byte("two"))
	if pauses != 1 {
		t.Errorf("pause notices = %d for two files, want 1", pauses)
	}
	if !strings.Contains(got.Context, "cannot read suppression rules") {
		t.Errorf("context = %q, want the reason the file was left", got.Context)
	}
	if got.Key() != f.Key() {
		t.Error("the note changed the finding's identity")
	}
	// The dispatcher can offer the same report again.
	again := []alert.Finding{got}
	if actions := AutoQuarantineFiles(cfg, again); len(actions) != 0 {
		t.Errorf("a later pass acted: %+v", actions)
	}
	if again[0].Context != got.Context {
		t.Errorf("the note was repeated: %q", again[0].Context)
	}
	if got.AutoFileResponseEvaluated || again[0].AutoFileResponseEvaluated || fileResponseAttempts(t, cfg.StatePath) != 0 {
		t.Error("unreadable rules consumed a response")
	}
}

func TestQuarantineSuppressionUsesResponsePath(t *testing.T) {
	for _, mode := range []string{"message", "inline"} {
		t.Run(mode, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			body := makeHighEntropyContent(t, 2048)
			f := responseFile(t, homes, "alice", "kept.php", body)
			path := f.FilePath
			f.FilePath = ""
			f.Message = "Detected file=" + path
			if mode == "inline" {
				f.Check, f.Details = "signature_match_realtime", "Category: dropper"
				f.Message = "Signature match"
			}
			if err := storeForConfig(t, cfg).SaveSuppressions([]state.SuppressionRule{{Check: f.Check, PathPattern: path}}); err != nil {
				t.Fatal(err)
			}
			if mode == "inline" {
				if qPath, moved, pause := InlineQuarantineGatedIdentified(cfg, &f, path, body, nil); moved || qPath != "" || pause != nil {
					t.Errorf("inline response = %q, %t, %v", qPath, moved, pause)
				}
			} else {
				batch := []alert.Finding{f}
				if got := AutoQuarantineFiles(cfg, batch); len(got) != 0 {
					t.Errorf("got %d actions for a suppressed path", len(got))
				}
				f = batch[0]
			}
			if f.FilePath != "" || f.AutoFileResponseEvaluated || fileResponseAttempts(t, cfg.StatePath) != 0 {
				t.Error("suppression changed the report or used a response slot")
			}
			assertResponseFile(t, path, body)
		})
	}
}

func TestQuarantineSuppressionFileUnavailable(t *testing.T) {
	for _, mode := range []string{"broken link", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			path := filepath.Join(cfg.StatePath, "suppressions.json")
			if mode == "pipe" {
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink(filepath.Join(cfg.StatePath, "missing"), path); err != nil {
				t.Fatal(err)
			}
			batch := []alert.Finding{responseFile(t, homes, "alice", "kept", []byte("one"))}
			done := make(chan []alert.Finding, 1)
			go func() { done <- AutoQuarantineFiles(cfg, batch) }()
			select {
			case got := <-done:
				if len(got) != 1 || responsePauses(got) != 1 || batch[0].AutoFileResponseEvaluated || fileResponseAttempts(t, cfg.StatePath) != 0 {
					t.Error("unavailable rules did not pause quarantine before admission")
				}
				assertResponseFile(t, batch[0].FilePath, []byte("one"))
			case <-time.After(3 * time.Second):
				// Release a reader waiting for a writer before test cleanup.
				if mode == "pipe" {
					if w, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
						_ = w.Close()
					}
				}
				<-done
				t.Fatal("reading suppression rules blocked the responder")
			}
		})
	}
}

func TestQuarantineSuppressionBeforeDuplicateResponse(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "one.php", []byte("one"))
	if err := storeForConfig(t, cfg).SaveSuppressions([]state.SuppressionRule{{Check: f.Check}}); err != nil {
		t.Fatal(err)
	}
	other := f
	other.Check = "webshell"
	batch := []alert.Finding{f, other, f}
	if got := AutoQuarantineFiles(cfg, batch); quarantinedActions(got) != 1 || fileResponseAttempts(t, cfg.StatePath) != 1 {
		t.Fatalf("want one independent response, got %+v", got)
	}
	if batch[0].AutoFileResponseEvaluated || !batch[1].AutoFileResponseEvaluated || batch[2].AutoFileResponseEvaluated {
		t.Error("only the unsuppressed finding should carry the response")
	}
}

func TestQuarantineSuppressionChangesWithinBatch(t *testing.T) {
	for _, mode := range []string{"next file", "same event"} {
		t.Run(mode, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "  max_file_actions_per_hour: 1\n")
			st := storeForConfig(t, cfg)
			first := responseFile(t, homes, "alice", "one.php", []byte("one"))
			first.RealtimeFileResponse = new(atomic.Bool)
			second := first
			second.Check = "webshell"
			suppressed := 0
			if mode == "next file" {
				second = responseFile(t, homes, "bob", "two.php", []byte("two"))
				suppressed = 1
			}
			batch := []alert.Finding{first, second}
			f := batch[suppressed]
			quarantineSteps[1].at(t, func() {
				if err := st.SaveSuppressions([]state.SuppressionRule{{Check: f.Check, PathPattern: f.FilePath}}); err != nil {
					t.Fatal(err)
				}
			})
			got := AutoQuarantineFiles(cfg, batch)
			if len(got) != 1 || quarantinedActions(got) != 1 || fileResponseAttempts(t, cfg.StatePath) != 1 {
				t.Errorf("want one independent quarantine without a pause, got %+v", got)
			}
			if batch[suppressed].AutoFileResponseEvaluated || !batch[1-suppressed].AutoFileResponseEvaluated || !first.RealtimeFileResponse.Load() {
				t.Error("only the unsuppressed detector should claim the response")
			}
			if mode == "next file" {
				assertResponseFile(t, second.FilePath, []byte("two"))
			}
		})
	}
}

func TestQuarantineSuppressionDuringConcurrentPHPResponse(t *testing.T) {
	for _, check := range []string{"signature_match_realtime", "obfuscated_php"} {
		t.Run(check, func(t *testing.T) { testConcurrentSuppression(t, check) })
	}
}

func testConcurrentSuppression(t *testing.T, check string) {
	cfg, homes := fileResponseFixture(t, "  max_file_actions_per_hour: 1\n")
	st := storeForConfig(t, cfg)
	body := []byte(escalationCriticalPHP + "/*" + strings.Repeat("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-", 32) + "*/")
	sig := responseFile(t, homes, "alice", "one.php", body)
	sig.Check, sig.Details = "signature_match_realtime", "Category: dropper"
	sig.RealtimeFileResponse = new(atomic.Bool)
	php := realtimePHPFinding("obfuscated_php_realtime", sig.FilePath)
	php.RealtimeFileResponse = sig.RealtimeFileResponse
	verdict := EscalateRealtimePHP(cfg, []alert.Finding{php})
	if len(verdict) != 1 || verdict[0].Check != "obfuscated_php" {
		t.Fatal("expected an independent PHP verdict")
	}

	synctest.Test(t, func(t *testing.T) {
		var actions []alert.Finding
		started := false
		suppressSignature := check == sig.Check
		save := func() {
			if err := st.SaveSuppressions([]state.SuppressionRule{{Check: check}}); err != nil {
				t.Fatal(err)
			}
		}
		quarantineSteps[1].at(t, func() {
			if started {
				return
			}
			started = true
			if suppressSignature {
				save()
			}
			if got := RealtimePHPEscalationCandidates(cfg, []alert.Finding{php}); len(got) != 1 {
				t.Error("an unfinished reservation prevented PHP analysis")
			}
			// Dispatch can receive a verdict while the watcher waits for disk.
			go func() { actions = AutoQuarantineFiles(cfg, verdict) }()
			synctest.Wait()
			if !suppressSignature {
				save()
			}
		})
		qPath, moved, pause := InlineQuarantineGatedIdentified(cfg, &sig, sig.FilePath, body, nil)
		if !started || sig.AutoFileResponseEvaluated == suppressSignature || moved == suppressSignature || (qPath != "") != moved || pause != nil {
			t.Errorf("signature evaluated = %t, moved = %t, suppressed = %t", sig.AutoFileResponseEvaluated, moved, suppressSignature)
		}
		synctest.Wait()
		wantPHP := 0
		if suppressSignature {
			wantPHP = 1
		}
		if len(actions) != wantPHP || quarantinedActions(actions) != wantPHP || verdict[0].AutoFileResponseEvaluated != suppressSignature {
			t.Errorf("PHP evaluated = %t, actions = %d, want %d PHP responses", verdict[0].AutoFileResponseEvaluated, len(actions), wantPHP)
		}
		if !sig.RealtimeFileResponse.Load() || fileResponseAttempts(t, cfg.StatePath) != 1 {
			t.Error("the event should have exactly one response")
		}
	})
}

func TestQuarantineSuppressionRefundFailure(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	st := storeForConfig(t, cfg)
	f := responseFile(t, homes, "alice", "kept.php", []byte("one"))
	f.RealtimeFileResponse = new(atomic.Bool)
	write := writeFileResponseState
	t.Cleanup(func() { writeFileResponseState = write })
	saved := false
	writeFileResponseState = func(path string, mode os.FileMode, v any) error {
		if saved {
			return os.ErrPermission
		}
		if err := st.SaveSuppressions([]state.SuppressionRule{{Check: f.Check}}); err != nil {
			t.Fatal(err)
		}
		saved = true
		return write(path, mode, v)
	}
	batch := []alert.Finding{f}
	got := AutoQuarantineFiles(cfg, batch)
	if len(got) != 1 || responsePauses(got) != 1 || !strings.Contains(got[0].Details, "skipped") || !strings.Contains(got[0].Details, "remains charged") {
		t.Errorf("pause must distinguish a skipped action from a completed one: %+v", got)
	}
	if batch[0].AutoFileResponseEvaluated || f.RealtimeFileResponse.Load() || fileResponseAttempts(t, cfg.StatePath) != 1 {
		t.Error("only the durable reservation should remain")
	}
	assertResponseFile(t, f.FilePath, []byte("one"))
}

func TestQuarantineSuppressionKeepsIndependentPHPEscalation(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	other := responseFile(t, homes, "alice", "one.php", []byte(escalationCriticalPHP))
	php := realtimePHPFinding("obfuscated_php_realtime", other.FilePath)
	php.RealtimeFileResponse = new(atomic.Bool)
	other.RealtimeFileResponse = php.RealtimeFileResponse
	st := storeForConfig(t, cfg)
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: other.Check}}); err != nil {
		t.Fatal(err)
	}
	batch := []alert.Finding{other, php}
	if got := AutoQuarantineFiles(cfg, batch); len(got) != 0 || php.RealtimeFileResponse.Load() {
		t.Fatal("the suppressed check claimed the event")
	}
	got := EscalateRealtimePHP(cfg, batch)
	if len(got) != 1 || got[0].Check != "obfuscated_php" || got[0].RealtimeFileResponse != php.RealtimeFileResponse {
		t.Errorf("expected one independent PHP verdict, got %+v", got)
	}
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: other.Check, PathPattern: other.FilePath}}); err != nil {
		t.Fatal(err)
	}
	batch[0].FilePath = filepath.Dir(other.FilePath) + "//one.php"
	if got := AutoQuarantineFiles(cfg, batch); len(got) != 0 || batch[0].AutoFileResponseEvaluated {
		t.Fatal("an alternate spelling bypassed the suppression")
	}
	if got := RealtimePHPEscalationCandidates(cfg, batch); len(got) != 1 || got[0].Check != php.Check {
		t.Error("an alternate spelling let the suppressed report cover the PHP candidate")
	}
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: php.Check}}); err != nil {
		t.Fatal(err)
	}
	if got := EscalateRealtimePHP(cfg, []alert.Finding{php}); len(got) != 0 {
		t.Error("a suppressed PHP report triggered its own escalation")
	}
}

func TestUnreadableSuppressionsKeepPHPAnalysis(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	path := responseFile(t, homes, "alice", "one.php", []byte(escalationCriticalPHP)).FilePath
	if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	// A weak rule match has no response to pause. The independent analysis
	// still reports what it found and explains why it cannot act.
	batch := []alert.Finding{realtimePHPFinding("signature_match_realtime", path), realtimePHPFinding("php_dropper_realtime", path)}
	batch[0].Details = "Category: dropper"
	if got := AutoQuarantineFiles(cfg, batch); len(got) != 0 || batch[0].Context != "" {
		t.Error("weak signature consumed the pause notice")
	}
	verdict := EscalateRealtimePHP(cfg, batch)
	if len(verdict) != 1 || verdict[0].Check != "obfuscated_php" {
		t.Fatalf("lost the independent PHP verdict: %+v", verdict)
	}
	got := AutoQuarantineFiles(cfg, verdict)
	if len(got) != 1 || responsePauses(got) != 1 || !strings.Contains(verdict[0].Context, "cannot read suppression rules") {
		t.Error("the eligible response did not explain its pause")
	}
	assertResponseFile(t, path, []byte(escalationCriticalPHP))
}

func TestRestoredQuarantineHonorsDirectiveSuppression(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	st := storeForConfig(t, cfg)
	const keep = "# site\nSecRuleEngine Off\n"
	content := []byte(keep + "AddHandler cgi-script .alfa\n")
	path := responseFile(t, homes, "alice", ".htaccess", content).FilePath
	rememberRemovedFile(path, hashBytes(content), int64(len(content)), "clean")
	batch := []alert.Finding{restoredFinding(path)}
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: "htaccess_security_disabled", PathPattern: path}}); err != nil {
		t.Fatal(err)
	}
	if got := AutoQuarantineFiles(cfg, batch); len(got) != 1 || got[0].RemediationStatus != "cleaned" {
		t.Fatalf("want one clean of the unsuppressed directive, got %+v", got)
	}
	assertResponseFile(t, path, []byte(keep))
}

func TestRestoredQuarantineSuppressedBeforeCleaning(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	st := storeForConfig(t, cfg)
	content := []byte("SecRuleEngine Off\n")
	path := responseFile(t, homes, "alice", ".htaccess", content).FilePath
	rememberRemovedFile(path, hashBytes(content), int64(len(content)), "clean")
	batch := []alert.Finding{restoredFinding(path)}
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: RemovedFileRestoredCheck}}); err != nil {
		t.Fatal(err)
	}
	rules := st.LoadSuppressions()
	got := AutoCleanHtaccessWithPolicy(cfg, batch, func(f alert.Finding) bool { return !st.IsSuppressed(f, rules) })
	got = append(got, AutoQuarantineFiles(cfg, batch)...)
	if len(got) != 0 || batch[0].AutoFileResponseEvaluated || fileResponseAttempts(t, cfg.StatePath) != 0 {
		t.Error("suppressed restore was treated as an evaluated response")
	}
	assertResponseFile(t, path, content)
}

func TestRestoredQuarantineSuppressionDuringAdmission(t *testing.T) {
	const keep = "SecRuleEngine Off\n"
	for _, tc := range []struct {
		name, check, extra string
		wantActions        int
	}{
		{"restore", RemovedFileRestoredCheck, "", 0},
		{"only directive", "htaccess_security_disabled", "", 0},
		{"one of two", "htaccess_security_disabled", "AddHandler cgi-script .alfa\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, homes := restoreFileResponseFixture(t, "")
			t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
			st := storeForConfig(t, cfg)
			content := []byte(keep + tc.extra)
			path := responseFile(t, homes, "alice", ".htaccess", content).FilePath
			rememberRemovedFile(path, hashBytes(content), int64(len(content)), "clean")
			batch := []alert.Finding{restoredFinding(path)}
			saved := false
			quarantineSteps[1].at(t, func() {
				if !saved {
					if err := st.SaveSuppressions([]state.SuppressionRule{{Check: tc.check, PathPattern: path}}); err != nil {
						t.Fatal(err)
					}
					saved = true
				}
			})
			got := AutoQuarantineFiles(cfg, batch)
			if !saved || len(got) != tc.wantActions || fileResponseAttempts(t, cfg.StatePath) != tc.wantActions {
				t.Errorf("want %d actions after the new suppression, got %+v", tc.wantActions, got)
			}
			if tc.check == RemovedFileRestoredCheck && batch[0].AutoFileResponseEvaluated {
				t.Error("suppressed restore marked evaluated")
			}
			assertResponseFile(t, path, []byte(keep))
		})
	}
}

func TestQuarantineSuppressionDuringAdmission(t *testing.T) {
	for _, mode := range []string{"batch", "clean", "inline", "YARA"} {
		for _, change := range []string{"suppressed", "unreadable"} {
			t.Run(mode+"/"+change, func(t *testing.T) {
				cfg, homes := fileResponseFixture(t, "  max_file_actions_per_hour: 1\n")
				st := storeForConfig(t, cfg)
				name, body := "one.php", yaraScript(t, 2048)
				if mode == "clean" {
					name, body = "wp-content/plugins/example/main.php", injectedYARAPlugin(t)
				}
				f := responseFile(t, homes, "alice", name, body)
				switch mode {
				case "inline":
					f.Check, f.Details = "signature_match_realtime", "Category: dropper"
				case "YARA":
					f = testYARAFinding(t, acceptedYARAMatch(), f.FilePath, body, hashBytes(body))
				}
				f.RealtimeFileResponse = new(atomic.Bool)
				saved := false
				quarantineSteps[1].at(t, func() {
					if saved {
						return
					}
					saved = true
					if change == "unreadable" {
						if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0600); err != nil {
							t.Fatal(err)
						}
					} else if err := st.SaveSuppressions([]state.SuppressionRule{{Check: f.Check, PathPattern: f.FilePath}}); err != nil {
						t.Fatal(err)
					}
				})
				var actions []alert.Finding
				if mode == "inline" {
					qPath, moved, pause := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, body, nil)
					if moved || qPath != "" {
						t.Error("inline quarantine ignored changed rules")
					}
					if pause != nil {
						actions = append(actions, *pause)
					}
				} else {
					batch := []alert.Finding{f}
					actions = AutoQuarantineFiles(cfg, batch)
					f = batch[0]
				}
				if !saved {
					t.Fatal("the test did not reach admission")
				}
				wantPauses := 0
				if change == "unreadable" && mode != "YARA" {
					wantPauses = 1
				}
				if len(actions) != wantPauses || responsePauses(actions) != wantPauses || strings.Count(f.Context, "cannot read suppression rules") != wantPauses {
					t.Errorf("got %d actions and context %q, want %d pauses", len(actions), f.Context, wantPauses)
				}
				if f.AutoFileResponseEvaluated || f.RealtimeFileResponse.Load() || fileResponseAttempts(t, cfg.StatePath) != 0 {
					t.Error("suppressed attempt kept the response or its reservation")
				}
				assertResponseFile(t, f.FilePath, body)
			})
		}
	}
}
