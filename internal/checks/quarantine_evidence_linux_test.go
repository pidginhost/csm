//go:build linux

package checks

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
)

func TestQuarantineMatchesTheEntireIdentity(t *testing.T) {
	const body = "detected content"
	path, info := seedRemovedFileTarget(t, body)
	_, other := seedRemovedFileTarget(t, body)
	dst := filepath.Join(t.TempDir(), "copy")
	err := quarantineScannedTarget(path, dst, info, quarantineMetadata(path, info, "test"), contentIdentity(other, hashBytes([]byte(body))))
	if !errors.Is(err, errFileResponseRefused) {
		t.Fatalf("other identity: %v", err)
	}
	assertResponseFile(t, path, []byte(body))
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("unexpected copy: %v", err)
	}
}

func TestQuarantineChecksRetainedCopy(t *testing.T) {
	m := automaticMove(t, "backdoor_binary", "miner", "detected content")
	sink := withActionSink(t)
	prev := quarantineCopyByFD
	t.Cleanup(func() { quarantineCopyByFD = prev })
	quarantineCopyByFD = func(fd *os.File, dst string, meta []byte, size int64) error {
		writeQuarantineSource(t, m.path, "modified content")
		if err := prev(fd, dst, meta, size); err != nil {
			return err
		}
		writeQuarantineSource(t, m.path+".new", "replacement")
		return os.Rename(m.path+".new", m.path)
	}
	m.respond()
	assertResponseFile(t, m.path, []byte("replacement"))
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.Refused || sink.records[0].RecoveryPath != "" || failedResponses(t, m.state) != 0 {
		t.Fatalf("unexpected record: %+v", sink.records)
	}
	if left, err := os.ReadDir(quarantineDir); err != nil || len(left) != 0 {
		t.Fatalf("unexpected quarantine entries: %v, %v", left, err)
	}
}

func TestQuarantineNeedsBothRecoveryFiles(t *testing.T) {
	for _, suffix := range []string{"", ".meta"} {
		t.Run("copy"+suffix, func(t *testing.T) {
			m := confirmedMove(t, confirmedShell, len(confirmedShell))
			quarantineSteps[4].at(t, func() {
				files, err := filepath.Glob(filepath.Join(quarantineDir, "*_a.php"+suffix))
				if err != nil || len(files) != 1 {
					t.Fatalf("recovery files %v, %v", files, err)
				}
				if err := os.Remove(files[0]); err != nil {
					t.Fatal(err)
				}
			})
			report := m.respond()
			assertResponseFile(t, m.path, []byte(confirmedShell))
			if failedResponses(t, m.state) != 1 {
				t.Fatalf("storage failure not recorded: %s", report)
			}
		})
	}
}

func TestQuarantineFinalAttributes(t *testing.T) {
	for _, phase := range []string{"source read", "name gone"} {
		t.Run(phase, func(t *testing.T) {
			m := automaticMove(t, "backdoor_binary", "miner", "detected content")
			file := handle(t, m.path)
			at := time.Unix(1600000000, 1234)
			change := func() {
				if err := errors.Join(os.Chmod(file, 0640), os.Chtimes(file, at, at)); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "source read" {
				prev := quarantineAfterCapturedRead
				t.Cleanup(func() { quarantineAfterCapturedRead = prev })
				quarantineAfterCapturedRead = func() {
					change()
					quarantineAfterCapturedRead = prev
				}
			} else {
				quarantineSteps[3].at(t, func() {
					change()
					if err := os.Rename(m.path, m.path+".old"); err != nil {
						t.Fatal(err)
					}
				})
			}
			m.respond()
			meta, kept := onlyQuarantineRecord(t)
			if meta.Mode != "-rw-r-----" || !meta.OriginalModTime.Equal(at) || string(kept) != "detected content" {
				t.Fatalf("restore record: %+v, content %q", meta, kept)
			}
		})
	}
}

func TestQuarantineBusyInitialRead(t *testing.T) {
	for _, mode := range []string{"manual", "home scan"} {
		t.Run(mode, func(t *testing.T) {
			m := scanHomeMove(t, "webshell", "public_html/index.php", "detected content")
			file, err := os.Open(m.path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if err := acquireQuarantineLease(file); err != nil {
				t.Fatal(err)
			}
			defer releaseQuarantineLease(file)
			prev := quarantineTargetFn
			t.Cleanup(func() { quarantineTargetFn = prev })
			quarantineTargetFn = func(path, dst string, info os.FileInfo, meta []byte, id string) error {
				releaseQuarantineLease(file)
				return prev(path, dst, info, meta, id)
			}
			var result RemediationResult
			if mode == "manual" {
				result = fixQuarantine(m.path)
			} else {
				result, _ = SiteTarget{}.QuarantineFindingFile(alert.Finding{Check: "webshell", Severity: alert.Critical, FilePath: m.path})
			}
			if !result.Refused || result.Success {
				t.Fatalf("busy file: %+v", result)
			}
			releaseQuarantineLease(file)
			assertResponseFile(t, m.path, []byte("detected content"))
		})
	}
}

func TestQuarantineSignatureAfterAdmission(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	body := makeHighEntropyContent(t, 2048)
	f := responseFile(t, homes, "alice", "a.php", body)
	f.Check, f.Details = "signature_match_realtime", "Category: dropper\n"
	if err := os.Truncate(f.FilePath, contentFingerprintMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	event, err := os.Open(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	defer event.Close()
	scanned, err := event.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err = acquireQuarantineLease(event); err != nil {
		t.Fatal(err)
	}
	defer releaseQuarantineLease(event)
	admitted := false
	quarantineSteps[1].at(t, func() {
		if admitted {
			return
		}
		admitted = true
		if err := requireQuarantineLease(event); err != nil {
			t.Error("file opened before admission")
		}
	})
	_, ok, _ := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, body, scanned)
	if !admitted || ok || !f.AutoFileResponseEvaluated || failedResponses(t, cfg.StatePath) != 0 {
		t.Fatalf("moved=%t evaluated=%t", ok, f.AutoFileResponseEvaluated)
	}
}

func TestQuarantineEventIdentityUsesScannedHead(t *testing.T) {
	path, info := seedRemovedFileTarget(t, "original tail")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if id, err := scannedEventIdentity(int(file.Fd()), []byte("modified"), info); err != nil || id != contentIdentity(info, hashBytes([]byte("modified tail"))) {
		t.Fatalf("event identity %q, %v", id, err)
	}
}

func TestQuarantineAdmissionReads(t *testing.T) {
	for _, check := range []string{"signature_match_realtime", "obfuscated_php", RemovedFileRestoredCheck} {
		t.Run(check, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "  max_file_actions_per_hour: 1\n")
			first := responseFile(t, homes, "bob", "first", []byte("detected"))
			AutoQuarantineFiles(cfg, []alert.Finding{first})
			f := responseFile(t, homes, "alice", "next.php", makeHighEntropyContent(t, 2048))
			f.Check, f.Details = check, "Category: dropper\n"
			switch check {
			case RemovedFileRestoredCheck:
				st := actionlog.Stat(f.FilePath)
				rememberRemovedFile(f.FilePath, st.Digest, st.Size, "quarantine")
				f = restoredFinding(f.FilePath)
			case "obfuscated_php":
				f.DetectLogic = ContentDetectionVersion()
				f.FileResponseIdentity = "earlier"
			}
			event, err := os.Open(f.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			defer event.Close()
			if err := acquireQuarantineLease(event); err != nil {
				t.Fatal(err)
			}
			defer releaseQuarantineLease(event)
			actions := AutoQuarantineFiles(cfg, []alert.Finding{f})
			if err := requireQuarantineLease(event); err != nil || responsePauses(actions) != 1 {
				t.Fatalf("expected a pause before opening the file: %v, %+v", err, actions)
			}
		})
	}
}

func TestQuarantineSignatureSnapshot(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	body := makeHighEntropyContent(t, 2048)
	f := responseFile(t, homes, "alice", "a.php", []byte("other content"))
	f.Check, f.Details = "signature_match_realtime", "Category: dropper\n"
	if _, moved := InlineQuarantineGated(cfg, f, f.FilePath, body); moved {
		t.Fatal("moved a file that differed from the scanned bytes")
	}
	assertResponseFile(t, f.FilePath, []byte("other content"))
}

func TestQuarantineCleanupError(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "copy")
	writeQuarantineSource(t, filepath.Join(dst+".meta", "entry"), "record")
	err := discardUntrustworthyQuarantineCopy(dst, refuseFileResponse(errors.New("changed file")))
	if err == nil || errors.Is(err, errFileResponseRefused) {
		t.Fatalf("cleanup failure classified as a refusal: %v", err)
	}
}

func TestQuarantineReadFailure(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "a.php", []byte(confirmedShell+"tail"))
	f.Check = "webshell_content_realtime"
	file, err := os.OpenFile(f.FilePath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	_, moved, _ := InlineQuarantineConfirmedPHPGatedIdentifiedFD(cfg, &f, f.FilePath, []byte(confirmedShell), info, int(file.Fd()))
	if moved || failedResponses(t, cfg.StatePath) != 1 {
		t.Fatal("read failure was not counted")
	}
	assertResponseFile(t, f.FilePath, []byte(confirmedShell+"tail"))
}

func TestQuarantineSignatureVerdictIsFinal(t *testing.T) {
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
	if _, moved, _ := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, body, info); moved {
		t.Fatal("moved another file")
	}
	if actions := AutoQuarantineFiles(cfg, []alert.Finding{f}); len(actions) != 0 {
		t.Fatalf("repeated response: %+v", actions)
	}
	assertResponseFile(t, f.FilePath, body)
}

func TestQuarantineRefreshPrecedesLastRead(t *testing.T) {
	m := automaticMove(t, "backdoor_binary", "miner", "detected content")
	file := handle(t, m.path)
	quarantineSteps[4].at(t, func() {
		if err := os.Chmod(file, 0640); err != nil {
			t.Fatal(err)
		}
	})
	prev := quarantineAfterCapturedRead
	t.Cleanup(func() { quarantineAfterCapturedRead = prev })
	read := false
	quarantineAfterCapturedRead = func() {
		read = true
		if meta, _ := onlyQuarantineRecord(t); meta.Mode != "-rw-r-----" {
			t.Errorf("mode at final read: %s", meta.Mode)
		}
	}
	m.respond()
	if !read {
		t.Fatal("no final read")
	}
}

func TestQuarantineWrittenBackFileSizeLimit(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "a.php", []byte("restored file"))
	if err := os.Truncate(f.FilePath, contentFingerprintMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	snapshot := actionlog.Stat(f.FilePath)
	rememberRemovedFile(f.FilePath, snapshot.Digest, snapshot.Size, "quarantine")
	f = restoredFinding(f.FilePath)
	quarantineSteps[2].at(t, func() {
		if err := os.Chtimes(f.FilePath, time.Unix(1600000000, 0), time.Unix(1600000000, 0)); err != nil {
			t.Fatal(err)
		}
	})
	if got := AutoQuarantineFiles(cfg, []alert.Finding{f}); len(got) != 0 {
		t.Fatalf("unexpected response: %+v", got)
	}
	if _, err := os.Stat(f.FilePath); err != nil {
		t.Fatal(err)
	}
}

func TestQuarantineVersionedRecovery(t *testing.T) {
	for _, phase := range []string{"copy", "record"} {
		t.Run(phase, func(t *testing.T) {
			const body = "versioned source"
			path, info := seedRemovedFileTarget(t, body)
			dst := filepath.Join(t.TempDir(), "copy")
			if phase == "copy" {
				quarantineSteps[3].at(t, func() {
					if err := os.Truncate(dst, 0); err != nil {
						t.Fatal(err)
					}
				})
			} else {
				quarantineSteps[4].at(t, func() {
					if err := os.Remove(dst + ".meta"); err != nil {
						t.Fatal(err)
					}
				})
			}
			if err := quarantineFileVersionedTOCTOUSafe(path, dst, info, []byte("{}"), []byte(body)); err == nil {
				t.Fatal("accepted incomplete recovery files")
			}
			assertResponseFile(t, path, []byte(body))
		})
	}
}

func TestQuarantineEventIdentityRequiresTheEventFile(t *testing.T) {
	_, info := seedRemovedFileTarget(t, "original tail")
	path, _ := seedRemovedFileTarget(t, "original tail")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	id, err := scannedEventIdentity(int(file.Fd()), []byte("original"), info)
	if id != "" || !errors.Is(err, errFileResponseRefused) {
		t.Fatalf("other event file returned %q, %v", id, err)
	}
}
