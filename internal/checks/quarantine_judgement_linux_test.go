//go:build linux

package checks

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

const harmlessPHP = "<?php echo 'site';\n"

// A finding that no longer holds takes nothing from the hourly limit.
func TestOutdatedFindingLeavesTheLimit(t *testing.T) {
	scheduled := func(f *alert.Finding) {
		f.Check, f.DetectLogic, f.ContentSHA256 = "obfuscated_php", ContentDetectionVersion(), hashBytes([]byte(criticalPHP))
	}
	for _, tc := range []struct {
		name, rel, body string
		set             func(t *testing.T, f *alert.Finding)
	}{
		{"weak signature match", "a.php", string(bytes.Repeat([]byte("<?php echo 'hello'; ?>\n"), 40)), func(_ *testing.T, f *alert.Finding) {
			f.Check, f.Details = "signature_match_realtime", "Category: dropper\n"
		}},
		{"cleaned file", "a.php", harmlessPHP, func(_ *testing.T, f *alert.Finding) { scheduled(f) }},
		{"cleaned plugin file", "wp-content/plugins/example/a.php", harmlessPHP, func(_ *testing.T, f *alert.Finding) { scheduled(f) }},
		{"rewritten scheduled file", "a.php", harmlessPHP, func(_ *testing.T, f *alert.Finding) {
			scheduled(f)
			f.FileResponseIdentity = "earlier"
		}},
		{"other file at a removed path", "a.php", "other content", func(t *testing.T, f *alert.Finding) {
			rememberRemovedFile(f.FilePath, hashBytes([]byte("REMOVED BYTES")), int64(len("other content")), "quarantine")
			*f = restoredFinding(f.FilePath)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := withActionSink(t)
			cfg, homes := fileResponseFixture(t, "  max_file_actions_per_hour: 1\n")
			outdated := responseFile(t, homes, "alice", tc.rel, []byte(tc.body))
			tc.set(t, &outdated)
			malware := responseFile(t, homes, "bob", "miner", []byte("detected content"))
			actions := AutoQuarantineFiles(cfg, []alert.Finding{outdated, malware})
			assertResponseFile(t, outdated.FilePath, []byte(tc.body))
			if _, err := os.Lstat(malware.FilePath); !os.IsNotExist(err) {
				t.Errorf("malware was not moved: %v", err)
			}
			if len(actions) != 1 || actions[0].RemediationStatus != "quarantined" {
				t.Errorf("actions: %+v", actions)
			}
			for _, r := range sink.records {
				if r.Result != actionlog.Applied {
					t.Errorf("record: %+v", r)
				}
			}
		})
	}
}

// Without the scanned bytes the file itself is judged first.
func TestWeakMatchWithoutDataLeavesTheLimit(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "  max_file_actions_per_hour: 1\n")
	weak := responseFile(t, homes, "alice", "a.php", bytes.Repeat([]byte("<?php echo 'hello'; ?>\n"), 40))
	weak.Check, weak.Details = "signature_match_realtime", "Category: dropper\n"
	if _, moved := InlineQuarantineGated(cfg, weak, weak.FilePath, nil); moved {
		t.Fatal("moved a weak match")
	}
	malware := responseFile(t, homes, "bob", "miner", []byte("detected content"))
	if actions := AutoQuarantineFiles(cfg, []alert.Finding{malware}); responsePauses(actions) != 0 {
		t.Fatalf("actions: %+v", actions)
	}
}

// A cleaned file gives no row, also when its site was replaced.
func TestFullScanLeavesACleanedFile(t *testing.T) {
	replaced := SiteTarget{Binding: &alert.SiteBinding{Root: filepath.Join(t.TempDir(), "site")}}
	path := filepath.Join(t.TempDir(), "a.php")
	writeQuarantineSource(t, path, harmlessPHP)
	f := alert.Finding{Check: "obfuscated_php", Severity: alert.Critical, FilePath: path,
		DetectLogic: ContentDetectionVersion(), ContentSHA256: hashBytes([]byte(criticalPHP))}
	if got, eligible := replaced.QuarantineFindingFile(f); eligible {
		t.Fatalf("row: %+v", got)
	}
}

type realtimeCase struct {
	name, body string
	inline     func(cfg *config.Config, f *alert.Finding, data []byte, event *os.File, scanned os.FileInfo) bool
	set        func(f *alert.Finding)
	batch      func(cfg *config.Config, f alert.Finding) []alert.Finding
}

func realtimeCases(t *testing.T) []realtimeCase {
	signature := func(f *alert.Finding) {
		f.Check, f.Details = "signature_match_realtime", "Category: dropper\n"
	}
	return []realtimeCase{
		{"signature", "/* a */" + string(makeHighEntropyContent(t, 2048)),
			func(cfg *config.Config, f *alert.Finding, data []byte, _ *os.File, scanned os.FileInfo) bool {
				_, moved, _ := InlineQuarantineGatedIdentified(cfg, f, f.FilePath, data, scanned)
				return moved
			}, signature,
			func(_ *config.Config, f alert.Finding) []alert.Finding { return []alert.Finding{f} }},
		{"confirmed php", "<?php /* a */\n" + escalationCriticalPHP[len("<?php\n"):],
			func(cfg *config.Config, f *alert.Finding, data []byte, event *os.File, scanned os.FileInfo) bool {
				_, moved, _ := InlineQuarantineConfirmedPHPGatedIdentifiedFD(cfg, f, f.FilePath, data, scanned, int(event.Fd()))
				return moved
			}, func(f *alert.Finding) { f.Check = "obfuscated_php_realtime" },
			func(cfg *config.Config, f alert.Finding) []alert.Finding {
				return EscalateRealtimePHP(cfg, []alert.Finding{f})
			}},
	}
}

func scannedFile(t *testing.T, homes string, tc realtimeCase) (alert.Finding, *os.File, os.FileInfo) {
	t.Helper()
	f := responseFile(t, homes, "alice", "a.php", []byte(tc.body))
	tc.set(&f)
	old := time.Unix(1600000000, 0)
	if err := os.Chtimes(f.FilePath, old, old); err != nil {
		t.Fatal(err)
	}
	event, err := os.Open(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = event.Close() })
	scanned, err := event.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return f, event, scanned
}

// The comment in the file changes before the response. The batch judges the
// file again and moves it.
func TestBatchJudgesAnEditedFileAgain(t *testing.T) {
	for _, tc := range realtimeCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			f, event, scanned := scannedFile(t, homes, tc)
			edited := bytes.Replace([]byte(tc.body), []byte("/* a */"), []byte("/* b */"), 1)
			writeQuarantineSource(t, f.FilePath, string(edited))
			if tc.inline(cfg, &f, []byte(tc.body), event, scanned) || f.AutoFileResponseEvaluated {
				t.Fatalf("first response: evaluated=%t", f.AutoFileResponseEvaluated)
			}
			assertResponseFile(t, f.FilePath, edited)
			batch := tc.batch(cfg, f)
			actions := AutoQuarantineFiles(cfg, batch)
			if _, err := os.Lstat(f.FilePath); !os.IsNotExist(err) {
				t.Fatalf("the file stays: %v, %+v", err, actions)
			}
		})
	}
}

// One detection leads to at most two responses.
func TestDetectionHasAtMostTwoResponses(t *testing.T) {
	for _, tc := range realtimeCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			f, event, scanned := scannedFile(t, homes, tc)
			writeQuarantineSource(t, f.FilePath, string(bytes.Replace([]byte(tc.body), []byte("/* a */"), []byte("/* b */"), 1)))
			prev := quarantineBeforeLease
			t.Cleanup(func() { quarantineBeforeLease = prev })
			quarantineBeforeLease = func(path string) error {
				return os.WriteFile(path, bytes.Replace([]byte(tc.body), []byte("/* a */"), []byte("/* c */"), 1), 0o600)
			}
			tc.inline(cfg, &f, []byte(tc.body), event, scanned)
			batch := tc.batch(cfg, f)
			for range 3 {
				AutoQuarantineFiles(cfg, batch)
			}
			if len(batch) != 1 || !batch[0].AutoFileResponseEvaluated {
				t.Fatalf("batch: %+v", batch)
			}
			state, err := readFileResponseState(filepath.Join(cfg.StatePath, fileResponseStateName), time.Now())
			if err != nil || len(state.Attempts) > 2 {
				t.Fatalf("attempts: %+v, %v", state, err)
			}
			if _, err := os.Lstat(f.FilePath); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The name has another file with the same content. The batch moves that file.
func TestBatchJudgesAReplacedSignatureMatch(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	body := makeHighEntropyContent(t, 2048)
	f := responseFile(t, homes, "alice", "a.php", body)
	f.Check, f.Details = "signature_match_realtime", "Category: dropper\n"
	info, err := os.Stat(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.FilePath, f.FilePath+".old"); err != nil {
		t.Fatal(err)
	}
	writeQuarantineSource(t, f.FilePath, string(body))
	if _, moved, _ := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, body, info); moved || f.AutoFileResponseEvaluated {
		t.Fatalf("moved=%t evaluated=%t", moved, f.AutoFileResponseEvaluated)
	}
	assertResponseFile(t, f.FilePath, body)
	AutoQuarantineFiles(cfg, []alert.Finding{f})
	if _, err := os.Lstat(f.FilePath); !os.IsNotExist(err) {
		t.Fatalf("the file stays: %v", err)
	}
	assertResponseFile(t, f.FilePath+".old", body)
}
