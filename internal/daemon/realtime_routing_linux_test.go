//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/yara"
)

func TestRecheckUsesOnlyOriginalRuleWindowAndWholeFile(t *testing.T) {
	previous := yara.Active()
	t.Cleanup(func() { yara.SetActive(previous) })
	for _, tc := range []struct{ name, body string }{
		{"page.htm", "OLD_MARKER" + strings.Repeat(" ", 18000) + "EVIL_MARKER_A"},
		{".temp.1..htaccess", "# OLD_MARKER EVIL_MARKER_A"},
		{".temp.1.php.ini", "; OLD_MARKER EVIL_MARKER_A"},
		{".temp.1..user.ini", "; OLD_MARKER EVIL_MARKER_A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body + strings.Repeat(" ", 36000) + "CLEAN_MARKER")
			useRealtimeRules(t, strings.NewReplacer("EVIL_MARKER_A", "OLD_MARKER", "CLEAN_MARKER", "OLD_EXCLUSION").Replace(excludingRule))
			yara.SetActive(matchingFanotifyYARABackend{})
			found := ruleFindings(t, "", tc.name, body)

			// Only the code window matches the new rule. Neither a page nor
			// a configuration file was scanned with that window.
			useRealtimeRules(t, excludingRule)
			yara.SetActive(excludingYARABackend{})
			if again := analyzeMappedFindings(t, "", tc.name, 0o644, body); len(again) != 0 {
				t.Fatalf("new scan raised %+v", again)
			}
			for _, f := range found {
				if res := recheckFinding(t, f); !res.Checked || !res.Resolved {
					t.Errorf("%s kept a superseded finding: %+v", f.Check, res)
				}
			}
		})
	}
}

func TestRecheckKeepsFileChangedDuringPrefixScan(t *testing.T) {
	previous := yara.Active()
	t.Cleanup(func() { yara.SetActive(previous) })
	useRealtimeRules(t, excludingRule)
	yara.SetActive(matchingFanotifyYARABackend{})
	found := ruleFindings(t, "", "page.html", []byte("EVIL_MARKER_A"+strings.Repeat(" ", 40000)))
	for _, f := range found {
		if f.Check != "yara_match_realtime" {
			continue
		}
		calls := 0
		yara.SetActive(&snapshotBackend{t: t, noMatch: true, beforeScan: func() {
			calls++
			if calls == 2 {
				appendToFile(t, f.FilePath, "changed")
			}
		}})
		if res := recheckFinding(t, f); calls != 2 || res.Checked || res.Resolved || res.Demote || !strings.Contains(res.Detail, "changed during verification") {
			t.Fatalf("recheck after %d calls = %+v, want the changed file left open", calls, res)
		}
		return
	}
	t.Fatal("no YARA finding")
}

func TestHandlerMappedTemporaryDocroot(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	useRealtimeRules(t, realtimeHighRule)
	for _, recoverDrop := range []bool{false, true} {
		root := t.TempDir()
		fm := newDropperWiringTestMonitor(root, time.Minute)
		fm.docRootPatterns = newWebRootSet([]string{root})
		ch := make(chan alert.Finding, 16)
		fm.alertCh = ch
		if err := os.WriteFile(filepath.Join(root, ".htaccess"), []byte(phpHandlerFor(".html")), 0o644); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "page.html")
		if err := os.WriteFile(path, []byte("<?php echo 'EVIL_MARKER_A'; ?>"), 0o644); err != nil {
			t.Fatal(err)
		}
		if recoverDrop {
			fm.recordDroppedDir(path)
			fm.reconcileDrops()
		} else {
			event, admit := fm.classifyEvent(path, openRawFd(t, path))
			if !admit || !event.phpExecutable {
				t.Fatal("mapped page not admitted")
			}
			fm.analyzeFile(event)
		}
		if got := drainChecks(ch); got["signature_match_realtime"] != alert.High {
			t.Errorf("recovery=%t: missing PHP rule match in %v", recoverDrop, got)
		}
	}
}

func TestHandlerMappedImageKeepsPayloadCheck(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	body := []byte("<?php /* EVIL_MARKER_A */ include 'page.php'; ?>")
	for _, mode := range []os.FileMode{0o644, 0o755} {
		got := analyzeMapped(t, phpHandlerFor(".jpg"), "x.jpg", mode, body)
		if got["signature_match_realtime"] != alert.High || got["php_in_image_realtime"] != alert.Critical {
			t.Errorf("mode %o: want both image and PHP findings, got %v", mode, got)
		}
	}
}

func TestHandlerMappedINIFileKeepsBothChecks(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	body := []byte("disable_functions = \n; <?php echo 'EVIL_MARKER_A'; ?>")
	got := analyzeMapped(t, phpHandlerFor(".ini"), ".user.ini", 0o644, body)
	if got["signature_match_realtime"] != alert.High || got["php_config_realtime"] != alert.Critical {
		t.Fatalf("want both configuration and PHP findings, got %v", got)
	}
}

func TestHandlerMappedAfterLostConfigurationEvent(t *testing.T) {
	root := eventFilterDir(t)
	fm := newDropperWiringTestMonitor(root, time.Minute)
	path, fd := classifyFixture(t, root, "page.custom", 0o644)
	if _, admit := fm.classifyEvent(path, fd); admit {
		t.Fatal("unmapped file was admitted")
	}
	if err := os.WriteFile(filepath.Join(root, ".htaccess"), []byte(phpHandlerFor(".custom")), 0o644); err != nil {
		t.Fatal(err)
	}
	fm.handleQueueOverflow()
	if event, admit := fm.classifyEvent(path, fd); !admit || !event.phpExecutable {
		t.Fatal("mapping cached across a kernel overflow")
	}
}

func TestHandlerMappedExecutableWithoutPHP(t *testing.T) {
	body := []byte("Tutorial: system($_GET['c'])")
	if got := analyzeMapped(t, phpHandlerFor(".custom"), "notes.custom", 0o755, body); len(got) != 0 {
		t.Fatalf("plain text raised %v", got)
	}
	useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, ".php", ".custom"))
	got := analyzeMapped(t, phpHandlerFor(".custom"), "x.custom", 0o644, []byte("EVIL_MARKER_A"))
	if got["signature_match_realtime"] != alert.High {
		t.Fatalf("custom rule lost for a non-PHP file: %v", got)
	}
}

func TestHandlerMappedExecutableRespectsSuppressions(t *testing.T) {
	root := eventFilterDir(t)
	fm := newDropperWiringTestMonitor(root, time.Minute)
	path := filepath.Join(root, "page.custom")
	fm.cfg.Suppressions.IgnorePaths = []string{path}
	if err := os.WriteFile(filepath.Join(root, ".htaccess"), []byte(phpHandlerFor(".custom")), 0o644); err != nil {
		t.Fatal(err)
	}
	useRealtimeRules(t, realtimeHighRule)
	if err := os.WriteFile(path, []byte("<?php echo 'EVIL_MARKER_A'; ?>"), 0o755); err != nil {
		t.Fatal(err)
	}
	event, admit := fm.classifyEvent(path, openRawFd(t, path))
	if !admit || !event.phpExecutable || !event.dropperOnly {
		t.Fatal("expected a handler mapping admitted by the tracker")
	}
	fm.analyzeFile(event)
	if len(fm.alertCh) != 0 {
		t.Fatal("suppressed path raised a finding")
	}
}

// A backend may return after a same-size edit beyond the rule window.
// The edited bytes must not become the detection-time fingerprint.
func TestRealtimeRuleFingerprintRejectsLaterTail(t *testing.T) {
	previous := yara.Active()
	t.Cleanup(func() { yara.SetActive(previous) })
	for _, name := range []string{"page.html", "page.php", "script.pl"} {
		t.Run(name, func(t *testing.T) {
			root := eventFilterDir(t)
			path := filepath.Join(root, name)
			body := []byte("<?php include 'original.png'; ?>" + strings.Repeat(" ", 40000))
			if err := os.WriteFile(path, body, 0o644); err != nil {
				t.Fatal(err)
			}
			yara.SetActive(&snapshotBackend{t: t, beforeScan: func() {
				body[len(body)-1] = 'x'
				if err := os.WriteFile(path, body, 0o644); err != nil {
					t.Fatal(err)
				}
				then := time.Now().Add(-time.Hour)
				if err := os.Chtimes(path, then, then); err != nil {
					t.Fatal(err)
				}
			}})
			fm := newDropperWiringTestMonitor(root, time.Minute)
			fm.docRootPatterns = newWebRootSet([]string{root})
			ch := make(chan alert.Finding, 8)
			fm.alertCh = ch
			fm.analyzeFile(fileEvent{path: path, fd: openRawFd(t, path)})
			if len(ch) != 1 {
				t.Fatalf("got %d findings, want one", len(ch))
			}
			f := <-ch
			yara.SetActive(cleanYARABackend{})
			if res := recheckFinding(t, f); f.Check != "yara_match_realtime" || !res.Checked || res.Resolved || res.Demote {
				t.Fatalf("%s after tail rewrite: %+v", f.Check, res)
			}
		})
	}
}

// Older page findings have a fingerprint but no recorded extension or
// window. Both spellings of a page met the HTML rules.
func TestRecheckLegacyHTMFinding(t *testing.T) {
	useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, ".php", ".html"))
	body := []byte(`<form><input type="email">EVIL_MARKER_A</form>` + strings.Repeat(" ", 1024))
	found := analyzeMappedFindings(t, "", "page.HTM", 0o644, body)
	if len(found) != 1 || found[0].Check != "signature_match_realtime" || found[0].ContentSHA256 == "" {
		t.Fatalf("want one fingerprinted page finding, got %+v", found)
	}
	f := found[0]
	f.DetectLogic = "php=5;scan=5;sig=1;yara=0"
	if res := recheckFinding(t, f); !res.Checked || res.Resolved || res.Demote {
		t.Fatalf("the page rule still matches: %+v", res)
	}
}
