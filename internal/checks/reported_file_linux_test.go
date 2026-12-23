package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/safepath"
)

// A change after the scan must not save malware from quarantine, and must
// save a file its owner has already cleaned.
func TestQuarantineRechecksChangedFile(t *testing.T) {
	shell := scheduledPayload + " system($_GET['c']);"
	write := func(t *testing.T, path, body string) {
		t.Helper()
		writeTestFile(t, path+".new", []byte(body))
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		keep   bool
		change func(t *testing.T, path string)
	}{
		{"unchanged", false, func(*testing.T, string) {}},
		{"touched", false, func(t *testing.T, path string) {
			later := time.Now().Add(time.Minute)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Fatal(err)
			}
		}},
		{"new mode", false, func(t *testing.T, path string) {
			if err := os.Chmod(path, 0640); err != nil {
				t.Fatal(err)
			}
		}},
		{"rewritten shell", false, func(t *testing.T, path string) { write(t, path, shell+"\n// 2\n") }},
		{"padded past the fingerprint limit", false, func(t *testing.T, path string) {
			if err := os.Truncate(path, contentFingerprintMaxBytes+1); err != nil {
				t.Fatal(err)
			}
		}},
		{"cleaned", true, func(t *testing.T, path string) { write(t, path, "<?php echo 'hello';") }},
	} {
		for _, response := range []string{"automatic", "full scan"} {
			t.Run(tc.name+"/"+response, func(t *testing.T) {
				cfg, homes := fileResponseFixture(t, "")
				if response == "full scan" {
					homes, _ = redirectQuarantineForFullScan(t)
				}
				path := responseFile(t, homes, "alice", "shell.php", []byte(shell)).FilePath
				var findings []alert.Finding
				newPHPContentScan(cfg, nil, true).scanFile(context.Background(), path, phpHandlerOverlay{}, &findings)
				if len(findings) != 1 || findings[0].Severity != alert.Critical || findings[0].ContentSHA256 == "" {
					t.Fatalf("scan found %+v", findings)
				}
				tc.change(t, path)
				if response == "automatic" {
					AutoQuarantineFiles(cfg, findings)
				} else {
					SiteTarget{Binding: findings[0].Site}.QuarantineFindingFile(findings[0])
				}
				if _, err := os.Lstat(path); (err == nil) != tc.keep {
					t.Errorf("file still in place = %v, want %v", err == nil, tc.keep)
				}
			})
		}
	}
}

func TestScanFingerprintsTheFileItRead(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	body := []byte(scheduledPayload + " system($_GET['c']);")
	path := responseFile(t, homes, "alice", "shell.php", body).FilePath
	replacement := []byte("ordinary content")
	swapped := false
	withMockOS(t, &mockOS{stat: os.Stat, lstat: os.Lstat, open: func(name string) (*os.File, error) {
		file, err := os.Open(name)
		if err == nil && name == path && !swapped {
			if renameErr := os.Rename(path, path+".old"); renameErr != nil {
				file.Close()
				t.Fatal(renameErr)
			}
			writeTestFile(t, path, replacement)
			swapped = true
		}
		return file, err
	}})
	var findings []alert.Finding
	newPHPContentScan(cfg, nil, true).scanFile(context.Background(), path, phpHandlerOverlay{}, &findings)
	if !swapped || len(findings) != 1 || findings[0].Severity != alert.Critical {
		t.Fatalf("expected a critical finding for the original file, got %v", findings)
	}
	if findings[0].ContentSHA256 != hashBytes(body) {
		t.Error("recorded a fingerprint for the wrong content")
	}
	if actions := AutoQuarantineFiles(cfg, findings); len(actions) != 0 {
		t.Errorf("acted on the replacement: %v", actions)
	}
	assertResponseFile(t, path, replacement)
}

// Linking a parent directory must not count as a failed response: enough
// failures pause responses for every account.
func TestLinkedParentDoesNotPauseResponses(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "  max_file_action_failures_per_hour: 1\n")
	f := responseFile(t, homes, "alice", "real/file.bin", []byte("test evidence"))
	parent := filepath.Dir(f.FilePath)
	link := filepath.Join(filepath.Dir(parent), "alias")
	if err := os.Symlink(parent, link); err != nil {
		t.Fatal(err)
	}
	f.FilePath = filepath.Join(link, "file.bin")
	if got := AutoQuarantineFiles(cfg, []alert.Finding{f}); len(got) != 0 {
		t.Errorf("linked parent caused action or pause: %v", got)
	}
	assertOtherAccountCanRespond(t, cfg, homes)
}

func TestDisplacedSourceGrowthKeepsOriginal(t *testing.T) {
	root := t.TempDir()
	stage, err := safepath.OpenDirNoFollow(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stage.Close() }()
	path := filepath.Join(root, "captured")
	writeTestFile(t, path, []byte("original"))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, []byte("original and more"))
	if _, err := preserveDisplacedSource(stage, "captured", filepath.Join(t.TempDir(), "backup"), path, info); err == nil {
		t.Error("accepted a recovery copy with stale size")
	}
	assertResponseFile(t, path, []byte("original and more"))
}

// The replacement came from the same site as the file it replaced, so its
// record names that site too. A record from before sites names none.
func TestDisplacedSourceRecordKeepsTheSite(t *testing.T) {
	for name, site := range map[string]*alert.SiteBinding{
		"in a site": {Root: "/srv/site", Dev: 1, Ino: 2, UID: 3},
		"no site":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			stage, err := safepath.OpenDirNoFollow(root)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = stage.Close() }()
			captured := filepath.Join(root, "captured")
			writeTestFile(t, captured, []byte("replacement"))
			info, err := os.Stat(captured)
			if err != nil {
				t.Fatal(err)
			}
			qPath := filepath.Join(t.TempDir(), "first")
			first, err := json.Marshal(QuarantineMeta{OriginalPath: "/srv/site/x.php", Site: site})
			if err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, qPath+".meta", first)
			recovery, err := preserveDisplacedSource(stage, "captured", qPath, "/srv/site/x.php", info)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(recovery + ".meta")
			if err != nil {
				t.Fatal(err)
			}
			var meta QuarantineMeta
			if err := json.Unmarshal(data, &meta); err != nil || !reflect.DeepEqual(meta.Site, site) {
				t.Errorf("record names site %+v, %v; want %+v", meta.Site, err, site)
			}
		})
	}
}

func TestInlineDirectoryRefusesLinkedParent(t *testing.T) {
	_, homes := fileResponseFixture(t, "")
	body := []byte("ordinary content")
	f := responseFile(t, homes, "alice", "site/kit/index.php", body)
	site := filepath.Dir(filepath.Dir(f.FilePath))
	alias := filepath.Join(filepath.Dir(site), "alias")
	if err := os.Symlink(site, alias); err != nil {
		t.Fatal(err)
	}
	f.Details = "Category: webshell"
	if _, moved := InlineQuarantine(f, filepath.Join(alias, "kit"), makeHighEntropyContent(t, 2048)); moved {
		t.Error("moved a directory through a linked parent")
	}
	assertResponseFile(t, f.FilePath, body)
}

func TestCleanerKeepsEditMadeWhileCleaning(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	replacement := []byte(wholeFileShell + "echo 'new';\n")
	f := responseFile(t, homes, "alice", "wp-includes/index.php", []byte(wholeFileShell+"echo 'old';\n"))
	f.Check = "obfuscated_php"
	info, err := os.Stat(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	stubPackageListing(t, func(string) (bool, bool) { return true, true })
	old := cleanAfterTempCreated
	t.Cleanup(func() { cleanAfterTempCreated = old })
	cleanAfterTempCreated = func(string) {
		writeTestFile(t, f.FilePath, replacement)
		if err := os.Chtimes(f.FilePath, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
	}
	actions := AutoQuarantineFiles(cfg, []alert.Finding{f})
	if len(actions) != 1 || actions[0].RemediationStatus != "refused" {
		t.Errorf("expected a refusal for changed content, got %+v", actions)
	}
	assertResponseFile(t, f.FilePath, replacement)
}

// The scan reads the end of a large file too, so padding must not hide a
// shell from the response.
func TestQuarantinePaddedShell(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	body := bytes.Repeat([]byte("// padding line\n"), contentFingerprintMaxBytes/16+1)
	body = append(append([]byte("<?php\n"), body...), scheduledPayload[len("<?php "):]+" system($_GET['c']);\n"...)
	path := responseFile(t, homes, "alice", "big.php", body).FilePath
	var findings []alert.Finding
	newPHPContentScan(cfg, nil, true).scanFile(context.Background(), path, phpHandlerOverlay{}, &findings)
	if len(findings) != 1 || findings[0].Severity != alert.Critical {
		t.Fatalf("scan found %+v", findings)
	}
	AutoQuarantineFiles(cfg, findings)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("padded shell left in place: %v", err)
	}
}

func TestManualQuarantineUnderLinkedHome(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	path := responseFile(t, root, "alice", "shell.php", []byte(scheduledPayload)).FilePath
	link := filepath.Join(root, "linked")
	if err := os.Symlink(filepath.Dir(path), link); err != nil {
		t.Fatal(err)
	}
	if result := fixQuarantine(filepath.Join(link, "shell.php")); !result.Success {
		t.Errorf("manual quarantine failed: %+v", result)
	}
}

// A finding escalated in real time names one version of the file. Another
// version is judged afresh.
func TestQuarantineRechecksEscalatedFinding(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		keep       bool
	}{
		{"rewritten shell", escalationCriticalPHP + "\n", false},
		{"cleaned", "<?php echo 'hello';", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			path := responseFile(t, homes, "alice", "shell.php", []byte(escalationCriticalPHP)).FilePath
			f, ok := scheduledPHPFinding(path)
			if !ok {
				t.Fatal("expected escalation")
			}
			writeTestFile(t, path+".new", []byte(tc.body))
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
			AutoQuarantineFiles(cfg, []alert.Finding{f})
			if _, err := os.Lstat(path); (err == nil) != tc.keep {
				t.Errorf("file still in place = %v, want %v", err == nil, tc.keep)
			}
		})
	}
}

func TestFullScanPreservesLinkedHome(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	body := []byte(scheduledPayload)
	f := responseFile(t, root, "alice", "shell.php", body)
	link := filepath.Join(root, "linked")
	if err := os.Symlink(filepath.Dir(f.FilePath), link); err != nil {
		t.Fatal(err)
	}
	f.FilePath = filepath.Join(link, "shell.php")
	f.Check = "webshell"
	if result, _ := (SiteTarget{Binding: f.Site}).QuarantineFindingFile(f); result.Success {
		t.Error("unattended scan moved a file through a linked parent")
	}
	assertResponseFile(t, f.FilePath, body)
}

func TestFullScanKeepsReplacementAfterRecheck(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	path := responseFile(t, root, "alice", "wp-includes/index.php", []byte(escalationCriticalPHP)).FilePath
	f, ok := scheduledPHPFinding(path)
	if !ok {
		t.Fatal("expected critical finding")
	}
	clean := []byte("<?php echo 'site';")
	swapped := false
	stubPackageListing(t, func(string) (bool, bool) {
		writeTestFile(t, path+".new", clean)
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
		swapped = true
		return false, true
	})
	if result, _ := (SiteTarget{Binding: f.Site}).QuarantineFindingFile(f); !swapped || result.Success {
		t.Fatalf("swapped = %v, result = %+v", swapped, result)
	}
	assertResponseFile(t, path, clean)
}

func TestRealtimeQuarantineJudgesCurrentFile(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "shell.php", makeHighEntropyContent(t, 2048))
	f.Check = "signature_match_realtime"
	f.Details = "Category: webshell"
	clean := []byte("<?php echo 'site';")
	swapped := false
	withMockOS(t, &mockOS{open: os.Open, stat: os.Stat, lstat: func(path string) (os.FileInfo, error) {
		if path == f.FilePath && !swapped {
			writeTestFile(t, path+".new", clean)
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
			swapped = true
		}
		return os.Lstat(path)
	}})
	if got := AutoQuarantineFiles(cfg, []alert.Finding{f}); !swapped || len(got) != 0 {
		t.Fatalf("swapped = %v, actions = %+v", swapped, got)
	}
	assertResponseFile(t, f.FilePath, clean)
}

func TestQuarantineRechecksUnfingerprintedPHP(t *testing.T) {
	for _, large := range []string{"original", "cleaned"} {
		t.Run(large, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			path := responseFile(t, homes, "alice", "shell.php", []byte(escalationCriticalPHP)).FilePath
			grow := func() {
				if err := os.Truncate(path, contentFingerprintMaxBytes+1); err != nil {
					t.Fatal(err)
				}
			}
			if large == "original" {
				grow()
			}
			var findings []alert.Finding
			newPHPContentScan(cfg, nil, true).scanFile(context.Background(), path, phpHandlerOverlay{}, &findings)
			if len(findings) != 1 || findings[0].Severity != alert.Critical || (findings[0].ContentSHA256 == "") != (large == "original") {
				t.Fatalf("unexpected findings: %v", findings)
			}
			writeTestFile(t, path, []byte("<?php echo 'site';"))
			if large == "cleaned" {
				grow()
			}
			if actions := AutoQuarantineFiles(cfg, findings); len(actions) != 0 {
				t.Fatalf("acted on cleaned file: %v", actions)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFullScanKeepsWholeFileUnderChangedParent(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	body := []byte(wholeFileShell)
	f := responseFile(t, root, "alice", "wp-includes/index.php", body)
	f.Check = "obfuscated_php"
	stubPackageListing(t, func(string) (bool, bool) { return true, true })
	parent := filepath.Dir(f.FilePath)
	store := storeQuarantineBackup
	t.Cleanup(func() { storeQuarantineBackup = store })
	storeQuarantineBackup = func(path string, data []byte, meta QuarantineMeta, mode os.FileMode) error {
		if err := store(path, data, meta, mode); err != nil {
			return err
		}
		if err := os.Rename(parent, parent+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(parent+".old", parent); err != nil {
			t.Fatal(err)
		}
		return nil
	}
	if result, _ := (SiteTarget{Binding: f.Site}).QuarantineFindingFile(f); result.Success {
		t.Fatal("moved a file through a linked parent after cleaning")
	}
	if _, err := os.Readlink(parent); err != nil {
		t.Fatal(err)
	}
	assertResponseFile(t, f.FilePath, body)
}
