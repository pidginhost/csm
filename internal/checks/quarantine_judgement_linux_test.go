//go:build linux

package checks

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestBatchJudgesChangesDuringInlineQuarantine(t *testing.T) {
	for _, tc := range realtimeCases(t) {
		for _, step := range quarantineSteps[1:] {
			t.Run(tc.name+"/"+step.name, func(t *testing.T) {
				cfg, homes := fileResponseFixture(t, "")
				f, event, scanned := scannedFile(t, homes, tc)
				edited := bytes.Replace([]byte(tc.body), []byte("/* a */"), []byte("/* b */"), 1)
				writer, openErr := os.OpenFile(f.FilePath, os.O_WRONLY, 0)
				if openErr != nil {
					t.Fatal(openErr)
				}
				defer writer.Close()
				changed := false
				step.at(t, func() {
					if changed {
						return
					}
					changed = true
					if step.name == "during admission" {
						if err := os.Rename(f.FilePath, f.FilePath+".old"); err != nil {
							t.Fatal(err)
						}
						writeQuarantineSource(t, f.FilePath, string(edited))
					} else if _, err := writer.WriteAt(edited, 0); err != nil {
						t.Fatal(err)
					}
				})
				if tc.inline(cfg, &f, []byte(tc.body), event, scanned) || !changed || f.AutoFileResponseEvaluated {
					t.Fatalf("changed=%t evaluated=%t", changed, f.AutoFileResponseEvaluated)
				}
				assertResponseFile(t, f.FilePath, edited)
				batch := tc.batch(cfg, f)
				got := AutoQuarantineFiles(cfg, batch)
				state, err := readFileResponseState(filepath.Join(cfg.StatePath, fileResponseStateName), time.Now())
				if err != nil || len(state.Attempts) != 2 || state.Attempts[0].Failed || state.Attempts[1].Failed {
					t.Fatalf("attempts: %+v, %v", state, err)
				}
				if len(got) != 1 || got[0].RemediationStatus != "quarantined" {
					t.Fatalf("batch response: %+v", got)
				}
				if _, kept := onlyQuarantineRecord(t); !bytes.Equal(kept, edited) {
					t.Fatal("wrong content in quarantine")
				}
			})
		}
	}
}

func TestQuarantineChecksTheRestoreRecord(t *testing.T) {
	for _, changeMode := range []bool{false, true} {
		m := automaticMove(t, "backdoor_binary", "miner", "detected content")
		file := handle(t, m.path)
		quarantineSteps[4].at(t, func() {
			files, err := filepath.Glob(filepath.Join(quarantineDir, "*.meta"))
			if err != nil || len(files) != 1 {
				t.Fatalf("records: %v, %v", files, err)
			}
			if err := os.WriteFile(files[0], []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if changeMode {
				if err := os.Chmod(file, 0640); err != nil {
					t.Fatal(err)
				}
			}
		})
		m.respond()
		if failedResponses(t, m.state) != 1 {
			t.Errorf("missing failure for changed record, mode change=%t", changeMode)
		}
		assertResponseFile(t, m.path, []byte("detected content"))
	}
}

func sparseSignatureCopy(t *testing.T, head []byte, copied *bool) {
	t.Helper()
	prev := quarantineCopyByFD
	t.Cleanup(func() { quarantineCopyByFD = prev })
	quarantineCopyByFD = func(_ *os.File, dst string, meta []byte, size int64) error {
		if err := os.WriteFile(dst, head, 0600); err != nil {
			return err
		}
		if err := os.Truncate(dst, size); err != nil {
			return err
		}
		*copied = true
		return os.WriteFile(dst+".meta", meta, 0600)
	}
}

func TestLargeSignatureDuringMove(t *testing.T) {
	for _, step := range quarantineSteps[1:] {
		for _, change := range []string{"mode", "head", "mtime"} {
			t.Run(step.name+"/"+change, func(t *testing.T) {
				cfg, homes := fileResponseFixture(t, "")
				head := makeHighEntropyContent(t, 2048)
				f := responseFile(t, homes, "alice", "a.php", head)
				f.Check, f.Details = "signature_match_realtime", "Category: dropper\n"
				if err := os.Truncate(f.FilePath, contentFingerprintMaxBytes+1); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(f.FilePath)
				if err != nil {
					t.Fatal(err)
				}
				path := handle(t, f.FilePath)
				copied, changed := false, false
				sparseSignatureCopy(t, head, &copied)
				step.at(t, func() {
					if changed {
						return
					}
					changed = true
					switch change {
					case "mode":
						err = os.Chmod(path, 0640)
					case "head":
						w, openErr := os.OpenFile(path, os.O_WRONLY, 0)
						if openErr != nil {
							t.Fatal(openErr)
						}
						_, err = w.WriteAt([]byte{head[0] ^ 1}, 0)
						err = errors.Join(err, w.Close(), os.Chtimes(path, info.ModTime(), info.ModTime()))
					case "mtime":
						at := info.ModTime().Add(time.Second)
						err = os.Chtimes(path, at, at)
					}
					if err != nil {
						t.Fatal(err)
					}
				})
				_, moved, _ := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, head, info)
				_, err = os.Lstat(f.FilePath)
				if !changed || moved != (change == "mode") || moved != f.AutoFileResponseEvaluated || moved != os.IsNotExist(err) || failedResponses(t, cfg.StatePath) != 0 {
					t.Fatalf("changed=%t moved=%t evaluated=%t source=%v", changed, moved, f.AutoFileResponseEvaluated, err)
				}
				if moved {
					if meta, kept := onlyQuarantineRecord(t); !copied || meta.Mode != "-rw-r-----" || !bytes.HasPrefix(kept, head) {
						t.Fatalf("copied=%t mode=%s", copied, meta.Mode)
					}
				}
			})
		}
	}
}

func TestLargeSignatureCopyHasTheScannedHead(t *testing.T) {
	for _, mode := range []string{"inline", "batch"} {
		t.Run(mode, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			block := make([]byte, 256)
			for i := range block {
				block[i] = byte(i)
			}
			head := bytes.Repeat(block, 8)
			if mode == "batch" {
				head = bytes.Repeat(block, 10<<12)
			}
			f := responseFile(t, homes, "alice", "a.php", head)
			f.Check, f.Details = "signature_match_realtime", "Category: dropper\n"
			if err := os.Truncate(f.FilePath, contentFingerprintMaxBytes+1); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(f.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			copied := false
			sparseSignatureCopy(t, nil, &copied)
			var moved bool
			if mode == "batch" {
				moved = len(AutoQuarantineFiles(cfg, []alert.Finding{f})) != 0
			} else {
				_, moved, _ = InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, head, info)
			}
			if !copied || moved || f.AutoFileResponseEvaluated || failedResponses(t, cfg.StatePath) != 0 {
				t.Fatalf("copied=%t moved=%t evaluated=%t", copied, moved, f.AutoFileResponseEvaluated)
			}
			if _, err := os.Stat(f.FilePath); err != nil {
				t.Fatal(err)
			}
			if left, err := os.ReadDir(quarantineDir); err != nil || len(left) != 0 {
				t.Fatalf("quarantine entries: %v, %v", left, err)
			}
		})
	}
}

func TestWrittenBackFileNeedsADigestBeforeOpen(t *testing.T) {
	path, info := seedRemovedFileTarget(t, "removed")
	rememberRemovedFile(path, "", info.Size(), "quarantine")
	f := restoredFinding(path)
	event, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer event.Close()
	if err := acquireQuarantineLease(event); err != nil {
		t.Fatal(err)
	}
	defer releaseQuarantineLease(event)
	if _, matched := restoredFileResponseInfo(path, f.DedupKey, info); matched != nil {
		t.Fatal("matched an unhashed removal")
	}
	if err := requireQuarantineLease(event); err != nil {
		t.Fatal("opened the file without a digest")
	}
}

func TestInlineQuarantineLeavesChangedNamesForTheBatch(t *testing.T) {
	for _, when := range []string{"before open", "original name restored", "after copy", "other size"} {
		t.Run(when, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			tc := realtimeCases(t)[0]
			f, event, scanned := scannedFile(t, homes, tc)
			changed := false
			replace := func() {
				if changed {
					return
				}
				changed = true
				if when == "other size" {
					writeQuarantineSource(t, f.FilePath, tc.body+"more")
					return
				}
				if err := os.Chmod(f.FilePath, 0640); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(f.FilePath, f.FilePath+".old"); err != nil {
					t.Fatal(err)
				}
				writeQuarantineSource(t, f.FilePath, tc.body)
			}
			if when == "before open" || when == "original name restored" {
				prev := quarantineTargetFn
				t.Cleanup(func() { quarantineTargetFn = prev })
				quarantineTargetFn = func(src, dst string, info os.FileInfo, meta []byte, id string) error {
					quarantineTargetFn = prev
					replace()
					err := prev(src, dst, info, meta, id)
					if when == "original name restored" {
						if renameErr := os.Rename(src+".old", src); renameErr != nil {
							t.Fatal(renameErr)
						}
					}
					return err
				}
			} else {
				quarantineSteps[3].at(t, replace)
			}
			if tc.inline(cfg, &f, []byte(tc.body), event, scanned) || !changed || f.AutoFileResponseEvaluated {
				t.Errorf("changed=%t evaluated=%t", changed, f.AutoFileResponseEvaluated)
			}
			if when == "after copy" {
				meta, kept := onlyQuarantineRecord(t)
				if meta.Mode != "-rw-r-----" || string(kept) != tc.body {
					t.Errorf("retained mode=%s", meta.Mode)
				}
			}
			if got := AutoQuarantineFiles(cfg, []alert.Finding{f}); len(got) != 1 || got[0].RemediationStatus != "quarantined" {
				t.Fatalf("batch response: %+v", got)
			}
		})
	}
}

func TestRemovedContentNeedsTheRecordedSize(t *testing.T) {
	const body = "removed content"
	path, info := seedRemovedFileTarget(t, body+"more")
	rememberRemovedFile(path, hashBytes([]byte(body)), int64(len(body)), "quarantine")
	removed, ok := RemovedFileAt(path)
	if !ok || removed.Size == info.Size() {
		t.Fatal("expected a removal of a different size")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := requireRemovedContent(file, removed); !errors.Is(err, errFileResponseRefused) {
		t.Fatalf("size mismatch: %v", err)
	}
}

func TestCleanPHPKeepsTheBudgetDuringAttributeChanges(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	body := []byte(harmlessPHP + strings.Repeat(" ", 65536))
	f := responseFile(t, homes, "alice", "page.php", body)
	f.Check, f.DetectLogic = "obfuscated_php", ContentDetectionVersion()
	started, done := make(chan struct{}), make(chan error, 1)
	stop := make(chan struct{})
	go func() {
		for i := int64(0); ; i++ {
			at := time.Unix(1600000000+i, 0)
			if err := os.Chtimes(f.FilePath, at, at); err != nil {
				done <- err
				return
			}
			if i == 0 {
				close(started)
			}
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
		}
	}()
	select {
	case err := <-done:
		t.Fatal(err)
	case <-started:
	}
	for range 3 {
		AutoQuarantineFiles(cfg, []alert.Finding{f})
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	assertResponseFile(t, f.FilePath, body)
	state, err := readFileResponseState(filepath.Join(cfg.StatePath, fileResponseStateName), time.Now())
	if err != nil || len(state.Attempts) != 0 {
		t.Fatalf("attempts: %+v, %v", state, err)
	}
}
