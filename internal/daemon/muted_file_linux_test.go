//go:build linux

package daemon

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/yara"
)

func monitorRewrites(t *testing.T, capacity int) (*FileMonitor, chan alert.Finding) {
	t.Helper()
	old := yara.Active()
	yara.SetActive(nil)
	t.Cleanup(func() { yara.SetActive(old) })
	ch := make(chan alert.Finding, capacity)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch, stopCh: make(chan struct{})}
	fm.wg.Add(2)
	go fm.overflowReporter()
	go fm.mutedFileLoop()
	t.Cleanup(func() {
		close(fm.stopCh)
		fm.wg.Wait()
	})
	return fm, ch
}

func TestMutedRewriteDuringFirstPreparation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 2)
		path := filepath.Join(t.TempDir(), "a.php")
		var digest string
		sent := fm.withAlertCooldown("signature_match_realtime", alert.High, time.Now(), func() {
			// A second worker matches before the first alert enters the queue.
			digest = scanRewrite(t, fm, path, "last")
			time.Sleep(time.Second)
		}, func() bool { return true }, path)
		if !sent {
			t.Fatal("first alert lost its reservation")
		}
		time.Sleep(alertDedupTTL - time.Second)
		synctest.Wait()
		if len(ch) != 0 {
			t.Fatal("cooldown started before the first alert entered the queue")
		}
		time.Sleep(time.Second)
		f := expectRewrite(t, ch, path, digest, "last")
		if since := time.Since(f.Timestamp); since != alertDedupTTL+time.Second {
			t.Fatalf("lost observation time, age %v", since)
		}
	})
}

func TestMutedRewriteIdenticalStatDuringPreparation(t *testing.T) {
	for _, second := range []string{"orig", "last"} {
		t.Run(second, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fm, ch := monitorRewrites(t, 2)
				path := filepath.Join(t.TempDir(), "coarse.php")
				if err := os.WriteFile(path, []byte(second), 0o600); err != nil {
					t.Fatal(err)
				}
				stamp := scannedIdentity(openRawFd(t, path))
				f := alert.Finding{Check: "signature_match_realtime", FilePath: path, Severity: alert.High, ProcessInfo: "first"}
				next := f
				next.ProcessInfo = "second"
				original := fmt.Sprintf("%x", sha256.Sum256([]byte("orig")))
				final := fmt.Sprintf("%x", sha256.Sum256([]byte(second)))
				fm.sendScannedFinding(&f, stamp, func() {
					next.ContentSHA256 = final
					fm.sendScannedFinding(&next, stamp, nil, path)
					f.ContentSHA256 = original
				}, path)
				expectRewrite(t, ch, path, original, "first")
				time.Sleep(alertDedupTTL)
				if second != "orig" {
					expectRewrite(t, ch, path, final, "second")
				}
				time.Sleep(alertDedupTTL)
				synctest.Wait()
				if len(ch) != 0 {
					t.Fatalf("repeated an already reported version of %s", path)
				}
			})
		})
	}
}

func TestMutedRewriteKeepsInPlaceEditAfterLateScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 2)
		path := filepath.Join(t.TempDir(), "a.php")
		first := scanRewrite(t, fm, path, "first")
		expectRewrite(t, ch, path, first, "first")
		old := openRawFd(t, path)
		scanRewrite(t, fm, path, "middle")
		body := []byte("<?php /* EVIL_MARKER_A rewritten in place */")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if !fm.checkPHPContent(openRawFd(t, path), path, "last") || !fm.checkPHPContent(old, path, "old") {
			t.Fatal("test marker did not match both versions")
		}
		time.Sleep(alertDedupTTL)
		expectRewrite(t, ch, path, fmt.Sprintf("%x", sha256.Sum256(body)), "last")
	})
}

// Replacing the inode distinguishes successive writes even on a filesystem
// where several writes can share one timestamp.
func scanRewrite(t *testing.T, fm *FileMonitor, path, text string) string {
	t.Helper()
	return scanMarkedRewrite(t, fm, path, "EVIL_MARKER_A", text)
}

func scanMarkedRewrite(t *testing.T, fm *FileMonitor, path, marker, text string) string {
	t.Helper()
	body := []byte("<?php /* " + marker + " " + text + " */")
	if err := os.WriteFile(path+".tmp", body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
	if !fm.checkPHPContent(openRawFd(t, path), path, text) {
		t.Fatal("test marker did not match")
	}
	return fmt.Sprintf("%x", sha256.Sum256(body))
}

func TestMutedRewriteSurvivesLongerDirectoryCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, secondRule, _ := strings.Cut(realtimeHighRule, "rules:\n")
		secondRule = strings.NewReplacer("EVIL_MARKER_A", "MARKER_B", "test_high_marker", "second_marker").Replace(secondRule)
		useRealtimeRules(t, realtimeHighRule+secondRule)
		fm, ch := monitorRewrites(t, 3)
		dir := t.TempDir()
		path, sibling := filepath.Join(dir, "a.php"), filepath.Join(dir, "b.php")
		first := scanRewrite(t, fm, path, "first")
		expectRewrite(t, ch, path, first, "first")
		time.Sleep(5 * time.Second)
		other := scanMarkedRewrite(t, fm, sibling, "MARKER_B", "sibling")
		expectRewrite(t, ch, sibling, other, "sibling")
		time.Sleep(5 * time.Second)
		scanMarkedRewrite(t, fm, path, "MARKER_B", "changed rule")
		time.Sleep(alertDedupTTL - 10*time.Second)
		synctest.Wait()
		if len(ch) != 0 {
			t.Fatal("the path deadline ignored the directory cooldown")
		}
		last := scanMarkedRewrite(t, fm, path, "MARKER_B", "last")
		scanMarkedRewrite(t, fm, filepath.Join(dir, "c.php"), "MARKER_B", "new sibling")
		time.Sleep(5 * time.Second)
		expectRewrite(t, ch, path, last, "last")
		time.Sleep(alertDedupTTL)
		synctest.Wait()
		if len(ch) != 0 {
			t.Fatal("directory grouping became a delayed alert for every sibling")
		}
	})
}

func TestMutedRewriteWithIdenticalStatAndNewDigest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 2)
		path := filepath.Join(t.TempDir(), "coarse.php")
		const prefix = "<?php /* EVIL_MARKER_A "
		if err := os.WriteFile(path, []byte(prefix+"last */"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Model a filesystem that gave all three snapshots the same times.
		fd := openRawFd(t, path)
		stamp := scannedIdentity(fd)
		scan := func(label string) string {
			t.Helper()
			source := []byte(prefix + label + " */")
			if int64(len(source)) != stamp.Size() || !fm.runSignatureScanWithSize(source, stamp.Size(), path, ".php", label, fd, stamp) {
				t.Fatal("expected equal-sized matching snapshots")
			}
			return fmt.Sprintf("%x", sha256.Sum256(source))
		}
		first := scan("orig")
		expectRewrite(t, ch, path, first, "orig")
		last := scan("last")
		scan("late")
		time.Sleep(alertDedupTTL)
		expectRewrite(t, ch, path, last, "last")
		scan("last")
		time.Sleep(alertDedupTTL)
		synctest.Wait()
		if len(ch) != 0 {
			t.Fatal("the same digest at the same stamp was reported twice")
		}
	})
}

func expectRewrite(t *testing.T, ch chan alert.Finding, path, digest, writer string) alert.Finding {
	t.Helper()
	synctest.Wait()
	if len(ch) != 1 {
		t.Fatalf("queued %d findings for %s, want one", len(ch), writer)
	}
	f := <-ch
	if f.FilePath != path || f.Check != "signature_match_realtime" || f.ContentSHA256 != digest || f.ProcessInfo != writer {
		t.Fatalf("got %s for %s from %s with digest %s, want the version from %s", f.Check, f.FilePath, f.ProcessInfo, f.ContentSHA256, writer)
	}
	return f
}

func TestMutedRewriteReportsLastVersionOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 4)
		path := filepath.Join(t.TempDir(), "a.php")
		first := scanRewrite(t, fm, path, "first")
		expectRewrite(t, ch, path, first, "first")
		time.Sleep(time.Second)
		scanRewrite(t, fm, path, "middle")
		time.Sleep(alertDedupTTL - 2*time.Second)
		last := scanRewrite(t, fm, path, "last")
		// Directory grouping still covers a different file with the same rule.
		scanRewrite(t, fm, filepath.Join(filepath.Dir(path), "b.php"), "other")
		synctest.Wait()
		if len(ch) != 0 {
			t.Fatal("a rewrite ended the cooldown early")
		}
		time.Sleep(time.Second)
		f := expectRewrite(t, ch, path, last, "last")
		if f.Severity != alert.High || !strings.Contains(f.Details, "high-severity yml rule") || f.DetectLogic == "" {
			t.Fatalf("lost detection evidence: %+v", f)
		}
		// An unrelated observation of the very same version adds no work.
		fm.checkPHPContent(openRawFd(t, path), path, "repeat")
		time.Sleep(2 * alertDedupTTL)
		synctest.Wait()
		if len(ch) != 0 {
			t.Fatal("repeated the final version or replayed a directory alert")
		}
	})
}

func TestMutedRewriteReachesDispatch(t *testing.T) {
	var first, last alert.Finding
	path := filepath.Join(t.TempDir(), "a.php")
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 2)
		digest := scanRewrite(t, fm, path, "first")
		first = expectRewrite(t, ch, path, digest, "first")
		time.Sleep(time.Second)
		digest = scanRewrite(t, fm, path, "last")
		time.Sleep(alertDedupTTL)
		last = expectRewrite(t, ch, path, digest, "last")
	})
	if first.Key() != last.Key() || first.Fingerprint() != last.Fingerprint() || first.ContentSHA256 == last.ContentSHA256 {
		t.Fatal("expected different content with the same alert text and identity")
	}
	for _, mode := range []string{"normal", "held", "replay", "dismissed", "changed after dismissal", "hash unavailable"} {
		t.Run(mode, func(t *testing.T) {
			earlier, rewrite := first, last
			cfg, hook := emailRepeatSetup(t)
			openStoreForTest(t)
			d := openRepeatDaemon(t, cfg)
			calls := stubQueueCompanionSweeps(t)
			want := 2
			switch mode {
			case "held":
				// A startup baseline can hold the dispatcher past a cooldown.
				d.dispatchBatch([]alert.Finding{earlier, rewrite})
				want = 1
			case "replay":
				d.dispatchBatch([]alert.Finding{earlier})
				if err := d.store.AppendPendingFindings([]alert.Finding{rewrite}); err != nil {
					t.Fatal(err)
				}
				d.replayPendingFindings()
			case "dismissed":
				earlier.ContentSHA256 = rewrite.ContentSHA256
				dismissListed(d, earlier)
				want = 0
			case "hash unavailable":
				dismissListed(d, earlier)
				rewrite.ContentSHA256 = ""
				want = 0
			case "changed after dismissal":
				dismissListed(d, earlier)
				d.dispatchBatch([]alert.Finding{rewrite})
				want = 1
			default:
				d.dispatchBatch([]alert.Finding{earlier})
				d.dispatchBatch([]alert.Finding{rewrite})
			}
			d.dispatchBatch([]alert.Finding{rewrite})
			if got := hook.count(rewrite.Message); got != want {
				t.Errorf("webhook deliveries = %d, want %d", got, want)
			}
			if got := queuedPaths(*calls)[path]; got != want {
				t.Errorf("follow-ups = %d, want %d", got, want)
			}
			history, count := d.store.ReadHistory(10, 0)
			if count != want || len(history) != want || want > 0 && history[0].ContentSHA256 != last.ContentSHA256 {
				t.Fatalf("history count = %d, want %d with the final version first", count, want)
			}
		})
	}
}

func TestMutedRewriteDoesNotPostponeDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 2)
		path := filepath.Join(t.TempDir(), "a.php")
		first := scanRewrite(t, fm, path, "first")
		expectRewrite(t, ch, path, first, "first")
		for period := range 3 {
			var digest, writer string
			for i := range 5 {
				writer = fmt.Sprintf("cycle %d write %d", period, i)
				digest = scanRewrite(t, fm, path, writer)
				if len(ch) != 0 {
					t.Fatal("a rewrite ended the cooldown early")
				}
				time.Sleep(alertDedupTTL / 5)
			}
			expectRewrite(t, ch, path, digest, writer)
		}
	})
}

func TestMutedRewriteDiscardsStaleEvidence(t *testing.T) {
	for _, change := range []string{"clean", "deleted", "suppressed", "unrelated suppression"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				useRealtimeRules(t, realtimeHighRule)
				fm, ch := monitorRewrites(t, 2)
				path := filepath.Join(t.TempDir(), "a.php")
				first := scanRewrite(t, fm, path, "first")
				expectRewrite(t, ch, path, first, "first")
				last := scanRewrite(t, fm, path, "muted")
				if !fm.muted.waiting("signature_match_realtime:" + path) {
					t.Fatal("rewrite was not pending before the change")
				}
				switch change {
				case "clean":
					if err := os.WriteFile(path, []byte("<?php echo 1;"), 0o600); err != nil {
						t.Fatal(err)
					}
				case "deleted":
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				case "suppressed", "unrelated suppression":
					previous := config.Active()
					t.Cleanup(func() { config.SetActive(previous) })
					ignore := path
					if change == "unrelated suppression" {
						ignore += ".bak"
					}
					reloaded := *fm.currentCfg()
					reloaded.Suppressions.IgnorePaths = []string{ignore}
					config.SetActive(&reloaded)
				}
				time.Sleep(alertDedupTTL)
				synctest.Wait()
				if fm.muted.waiting("signature_match_realtime:" + path) {
					t.Fatal("rewrite remained pending after its deadline")
				}
				if change == "unrelated suppression" {
					expectRewrite(t, ch, path, last, "muted")
					return
				}
				if len(ch) != 0 {
					t.Fatalf("obsolete finding for %s file", change)
				}
			})
		})
	}
}

func TestMutedRewriteDoesNotRepeatInlineResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, "severity: high", "severity: critical"))
		old := inlineQuarantineSignature
		t.Cleanup(func() { inlineQuarantineSignature = old })
		attempts := 0
		inlineQuarantineSignature = func(_ *config.Config, f *alert.Finding, _ string, _ []byte, _ os.FileInfo) (string, bool, *alert.Finding) {
			attempts++
			f.AutoFileResponseEvaluated = true
			return "", false, nil
		}
		fm, ch := monitorRewrites(t, 2)
		path := filepath.Join(t.TempDir(), "a.php")
		first := scanRewrite(t, fm, path, "first")
		expectRewrite(t, ch, path, first, "first")
		last := scanRewrite(t, fm, path, "last")
		time.Sleep(alertDedupTTL)
		f := expectRewrite(t, ch, path, last, "last")
		if attempts != 2 || !f.AutoFileResponseEvaluated {
			t.Fatalf("attempts=%d evaluated=%v, want one attempt per file event", attempts, f.AutoFileResponseEvaluated)
		}
	})
}

func TestMutedRewriteBoundAndBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 1)
		firstPath := filepath.Join(t.TempDir(), "first.php")
		secondPath := filepath.Join(t.TempDir(), "second.php")
		for _, path := range []string{firstPath, secondPath} {
			digest := scanRewrite(t, fm, path, "first")
			expectRewrite(t, ch, path, digest, "first")
			scanRewrite(t, fm, path, "muted")
		}
		if fm.droppedAlerts != 1 {
			t.Fatalf("overflow drops = %d, want one", fm.droppedAlerts)
		}
		scanRewrite(t, fm, firstPath, "latest")
		ch <- alert.Finding{Check: "filler"}
		time.Sleep(alertDedupTTL)
		synctest.Wait()
		if fm.droppedAlerts != 2 || len(ch) != 1 || (<-ch).Check != "filler" {
			t.Fatalf("full delivery queue and pending overflow gave %d drops, want two", fm.droppedAlerts)
		}
		digest := scanRewrite(t, fm, firstPath, "next")
		expectRewrite(t, ch, firstPath, digest, "next")
	})
}

func TestMutedRewriteKeepsPathFindingAndEscalation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fm, ch := monitorRewrites(t, 2)
		path := filepath.Join(t.TempDir(), ".user.ini")
		write := func(body, writer string) {
			t.Helper()
			if err := os.WriteFile(path+".tmp", []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".tmp", path); err != nil {
				t.Fatal(err)
			}
			fm.checkUserINI(openRawFd(t, path), path, writer)
		}
		large := strings.Repeat(";", checks.PHPConfigMaxBytes+1)
		write(large, "first")
		if len(ch) != 1 || (<-ch).Severity != alert.High {
			t.Fatal("expected an oversized configuration warning")
		}
		write(large+";", "muted")
		time.Sleep(time.Second)
		write("disable_functions =\n", "critical")
		if len(ch) != 1 || (<-ch).Severity != alert.Critical {
			t.Fatal("a more severe finding did not pass the cooldown")
		}
		write("disable_functions =\n; changed\n", "last")
		time.Sleep(alertDedupTTL - time.Second)
		synctest.Wait()
		if len(ch) != 0 {
			t.Fatal("old warning or early repeat after escalation")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(ch) != 1 || (<-ch).ProcessInfo != "last" {
			t.Fatal("missing last matching configuration change")
		}
	})
}

// A cache or a restored template can be written over and over with the
// same bytes. That is one suspicious version, whatever check found it.
func TestMutedRewriteIdenticalBytes(t *testing.T) {
	for _, check := range []string{"signature", "ini"} {
		t.Run(check, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				useRealtimeRules(t, realtimeHighRule)
				fm, ch := monitorRewrites(t, 40)
				dir := t.TempDir()
				write := func(text string) {
					if check == "signature" {
						scanRewrite(t, fm, filepath.Join(dir, "a.php"), text)
						return
					}
					path := filepath.Join(dir, ".user.ini")
					if err := os.WriteFile(path, []byte("disable_functions =\n;"+text+"\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					fm.checkUserINI(openRawFd(t, path), path, "writer")
				}
				rewrites := func(text string) (reported int) {
					for range 12 {
						write(text)
						time.Sleep(10 * time.Second)
						synctest.Wait()
						for len(ch) != 0 {
							if f := <-ch; !f.FileRewriteAt.IsZero() {
								reported++
							}
						}
					}
					return reported
				}
				if n := rewrites("same"); n != 0 {
					t.Errorf("reported %d rewrites of unchanged bytes", n)
				}
				write("other")
				if n := rewrites("other"); n != 1 {
					t.Errorf("reported %d rewrites for one change, want 1", n)
				}
			})
		})
	}
}

func TestMutedRewriteSurvivesMetadataChange(t *testing.T) {
	for name, change := range map[string]func(string) error{
		"chmod": func(p string) error { return os.Chmod(p, 0o644) },
		"link":  func(p string) error { return os.Link(p, p+".x") },
		"touch": func(p string) error { return os.Chtimes(p, time.Unix(1, 0), time.Unix(1, 0)) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				useRealtimeRules(t, realtimeHighRule)
				fm, ch := monitorRewrites(t, 2)
				path := filepath.Join(t.TempDir(), "a.php")
				first := scanRewrite(t, fm, path, "first")
				expectRewrite(t, ch, path, first, "first")
				last := scanRewrite(t, fm, path, "last")
				if err := change(path); err != nil {
					t.Fatal(err)
				}
				time.Sleep(alertDedupTTL)
				expectRewrite(t, ch, path, last, "last")
			})
		})
	}
}

// The timer drops the version before the last one while that last one is
// still being scanned. The scan then has to report it as a rewrite.
func TestMutedRewriteScannedAcrossDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 2)
		path := filepath.Join(t.TempDir(), "a.php")
		first := scanRewrite(t, fm, path, "first")
		expectRewrite(t, ch, path, first, "first")
		scanRewrite(t, fm, path, "middle")
		time.Sleep(alertDedupTTL - time.Second)
		body := []byte("<?php /* EVIL_MARKER_A last one */")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		fm.checkPHPContent(openRawFd(t, path), path, "last")
		if f := expectRewrite(t, ch, path, fmt.Sprintf("%x", sha256.Sum256(body)), "last"); f.FileRewriteAt.IsZero() {
			t.Error("the last version looks like a repeat of the first alert")
		}
	})
}

func TestMutedRewriteQueuedAtShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		old := yara.Active()
		yara.SetActive(nil)
		defer yara.SetActive(old)
		ch := make(chan alert.Finding, 4)
		fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch, stopCh: make(chan struct{})}
		fm.wg.Add(1)
		go fm.mutedFileLoop()
		dir := t.TempDir()
		path, late := filepath.Join(dir, "a.php"), filepath.Join(dir, "sub", "b.php")
		if err := os.Mkdir(filepath.Dir(late), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{path, late} {
			expectRewrite(t, ch, p, scanRewrite(t, fm, p, "first"), "first")
		}
		last := scanRewrite(t, fm, path, "last")
		close(fm.stopCh)
		fm.wg.Wait()
		if f := expectRewrite(t, ch, path, last, "last"); f.FileRewriteAt.IsZero() {
			t.Error("the waiting rewrite looks like a repeat")
		}
		// Workers still drain events that were read before the stop.
		last = scanRewrite(t, fm, late, "last")
		if f := expectRewrite(t, ch, late, last, "last"); f.FileRewriteAt.IsZero() {
			t.Error("a rewrite scanned while stopping looks like a repeat")
		}
		for _, p := range []string{path, late} {
			scanRewrite(t, fm, p, "last")
			if f := expectRewrite(t, ch, p, last, "last"); !f.FileRewriteAt.IsZero() {
				t.Error("a late copy repeated a notification already queued for shutdown")
			}
		}
	})
}

// An attacker can put a file back right after its quarantine. The queue must
// get it again, or no response runs on the restored copy.
func TestMutedRewriteRestoredAfterResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 2)
		path := filepath.Join(t.TempDir(), "a.php")
		digest := scanRewrite(t, fm, path, "same")
		expectRewrite(t, ch, path, digest, "same")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		scanRewrite(t, fm, path, "same")
		time.Sleep(alertDedupTTL)
		if f := expectRewrite(t, ch, path, digest, "same"); !f.FileRewriteAt.IsZero() {
			t.Error("the restored bytes count as new content")
		}
	})
}

// A severity upgrade can still be preparing when a timer expires. The
// queued replacement needs its own response, even if the upgrade reports
// those same bytes before the timer can claim the next window.
func TestMutedRewriteSameBytesDuringUpgrade(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fm, ch := monitorRewrites(t, 3)
		path := filepath.Join(t.TempDir(), "site.php")
		write := func(body string) os.FileInfo {
			t.Helper()
			if err := os.WriteFile(path+".tmp", []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".tmp", path); err != nil {
				t.Fatal(err)
			}
			return scannedIdentity(openRawFd(t, path))
		}
		report := func(body string, level alert.Severity) alert.Finding {
			return alert.Finding{Check: "signature_match_realtime", FilePath: path, Severity: level,
				ContentSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))), Timestamp: time.Now()}
		}
		first := report("first", alert.Warning)
		fm.sendScannedFinding(&first, write("first"), nil, path)
		<-ch
		time.Sleep(time.Second)
		upgrade, stamp := report("next", alert.High), write("next")
		time.Sleep(time.Second)
		replacement := report("next", alert.Warning)
		fm.sendScannedFinding(&replacement, write("next"), nil, path)
		time.Sleep(alertDedupTTL - 3*time.Second)
		fm.sendScannedFinding(&upgrade, stamp, func() {
			time.Sleep(2 * time.Second)
			synctest.Wait()
		}, path)
		if got := <-ch; got.Severity != alert.High || got.FileRewriteAt.IsZero() {
			t.Fatal("the upgrade did not report the changed bytes")
		}
		time.Sleep(alertDedupTTL)
		synctest.Wait()
		if len(ch) != 1 {
			t.Fatalf("got %d queued replacements, want one for automatic response", len(ch))
		}
		if got := <-ch; !got.FileRewriteAt.IsZero() || got.ContentSHA256 != replacement.ContentSHA256 || !got.Timestamp.Equal(replacement.Timestamp) {
			t.Errorf("replacement repeated a notification or lost its own evidence: %+v", got)
		}
	})
}
