//go:build linux

package checks

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/yara"
)

func deepYARATarget(t *testing.T, data []byte) alert.Finding {
	t.Helper()
	root, _ := redirectQuarantineForFullScan(t)
	path := filepath.Join(root, "kit.php")
	writeYARATarget(t, path, data)
	previous := yara.Active()
	yara.SetActive(fixedYARABackend{acceptedYARAMatch()})
	t.Cleanup(func() { yara.SetActive(previous) })
	rows := CheckYARADeep(context.Background(), &config.Config{AccountRoots: []string{root}}, nil)
	for _, row := range rows {
		if row.Check == "yara_match_scheduled" && row.FilePath == path {
			return row
		}
	}
	t.Fatal("missing scheduled match")
	return alert.Finding{}
}

func TestYARAResponseKeepsScanIdentity(t *testing.T) {
	for _, mode := range []string{"replacement", "site refusal", "already handled", "old site", "ignored", "carried"} {
		t.Run(mode, func(t *testing.T) {
			data := yaraScript(t, 2048)
			f := deepYARATarget(t, data)
			if !f.RuleMayQuarantine {
				t.Fatal("test needs an actionable match")
			}
			path := f.FilePath
			rows := []alert.Finding{f}
			cfg := yaraResponseConfig(t)
			switch mode {
			case "replacement":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				writeYARATarget(t, path, data)
			case "site refusal":
				rows[0].ScanQuarantineRefusal = siteOwnerUnknown
			case "already handled":
				prior := f
				prior.Check = "signature_match_realtime"
				prior.AutoFileResponseEvaluated = true
				rows = append(rows, prior)
			case "carried":
				rows[0].ScanCarryForward = true
			case "ignored":
				cfg.Suppressions.IgnorePaths = []string{path}
			case "old site":
				rows[0].Site = &alert.SiteBinding{Root: filepath.Dir(path)}
			}
			if actions := AutoQuarantineFiles(cfg, rows); len(actions) != 0 || !exists(path) {
				t.Fatalf("automatic response changed the file (%d actions)", len(actions))
			}
			if mode == "replacement" {
				if result, _ := (SiteTarget{}).QuarantineFindingFile(f); result.Success || !exists(path) {
					t.Fatal("full scan moved a different file")
				}
			}
		})
	}
}

func TestQuarantineRequiresStableFinalRead(t *testing.T) {
	data := []byte("test content")
	m := automaticMove(t, "backdoor_binary", "miner", string(data))
	writer, openErr := os.OpenFile(m.path, os.O_WRONLY, 0)
	if openErr != nil {
		t.Fatal(openErr)
	}
	defer writer.Close()
	old := quarantineAfterCapturedRead
	t.Cleanup(func() { quarantineAfterCapturedRead = old })
	reads := 0
	quarantineAfterCapturedRead = func() {
		reads++
		mode := os.FileMode(0600)
		if reads%2 == 1 {
			mode = 0640
		}
		if err := writer.Chmod(mode); err != nil {
			t.Error(err)
		}
		if reads == 3 {
			if _, err := writer.WriteAt([]byte("!"), 0); err != nil {
				t.Error(err)
			}
		}
	}
	m.respond()
	now, err := os.ReadFile(m.path)
	if reads != 3 || err != nil || len(now) != len(data) || now[0] != '!' {
		t.Fatalf("unstable source removed after %d reads (%v)", reads, err)
	}
}

func TestYARAResponseRechecksAfterAdmission(t *testing.T) {
	data := yaraScript(t, 2048)
	f := deepYARATarget(t, data)
	replaced := false
	quarantineSteps[1].at(t, func() {
		if !replaced {
			if err := os.Rename(f.FilePath, f.FilePath+".old"); err != nil {
				t.Fatal(err)
			}
			writeYARATarget(t, f.FilePath, data)
			replaced = true
		}
	})
	actions := AutoQuarantineFiles(yaraResponseConfig(t), []alert.Finding{f})
	if !replaced || !exists(f.FilePath) || len(actions) != 0 {
		t.Fatalf("replaced=%t, got %d actions on a changed target", replaced, len(actions))
	}
}

// Root runs also cover a file belonging to a different account and a
// root-owned file with a name in an account directory.
func writeLinkedYARATarget(t *testing.T, path string, data []byte, rootOwned bool) {
	t.Helper()
	writeYARATarget(t, path, data)
	if os.Geteuid() == 0 {
		if err := os.Chown(filepath.Dir(path), 1001, 1001); err != nil {
			t.Fatal(err)
		}
		if !rootOwned {
			if err := os.Chown(path, 1002, 1002); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestYARAResponseMovesLinkedFile(t *testing.T) {
	link := func(t *testing.T, path string) {
		if err := os.Link(path, path+".other"); err != nil {
			t.Fatal(err)
		}
	}
	for _, when := range []string{"before the scan", "after the scan", "during the response"} {
		for _, how := range []string{"batch", "inline", "full scan"} {
			t.Run(when+" "+how, func(t *testing.T) {
				root, qdir := redirectQuarantineForFullScan(t)
				path := filepath.Join(root, "kit.php")
				data := yaraScript(t, 2048)
				writeLinkedYARATarget(t, path, data, when == "before the scan")
				original, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if when == "before the scan" {
					link(t, path)
				}
				f := testYARAFinding(t, acceptedYARAMatch(), path, data, hashBytes(data))
				switch when {
				case "after the scan":
					link(t, path)
				case "during the response":
					// The full scan makes no reservation.
					linked, step := false, quarantineSteps[1]
					if how == "full scan" {
						step = quarantineSteps[2]
					}
					step.at(t, func() {
						if !linked {
							linked = true
							link(t, path)
						}
					})
				}
				report := ""
				switch how {
				case "batch":
					for _, action := range AutoQuarantineFiles(yaraResponseConfig(t), []alert.Finding{f}) {
						report += action.Details
					}
				case "inline":
					f.Check = "yara_match_realtime"
					key := f.Key()
					if _, moved, _ := InlineQuarantineGatedIdentified(yaraResponseConfig(t), &f, path, data, nil); !moved {
						t.Error("not moved")
					}
					if key != f.Key() {
						t.Fatal("warning changed the finding identity")
					}
					report = f.Context
				case "full scan":
					result, _ := SiteTarget{}.QuarantineFindingFile(f)
					report = result.Description
				}
				if exists(path) || !strings.Contains(report, "hard link") {
					t.Fatalf("still there = %t, report %q", exists(path), report)
				}
				if kept, readErr := os.ReadFile(path + ".other"); readErr != nil || !bytes.Equal(kept, data) {
					t.Fatalf("the other name changed: %v", readErr)
				}
				copies, err := filepath.Glob(filepath.Join(qdir, "*kit.php"))
				if err != nil || len(copies) != 1 {
					t.Fatalf("quarantine copies = %v, %v", copies, err)
				}
				copyInfo, err := os.Stat(copies[0])
				if err != nil {
					t.Fatal(err)
				}
				otherInfo, err := os.Stat(path + ".other")
				if err != nil || os.SameFile(copyInfo, otherInfo) || !sameCleanFileState(original, otherInfo) {
					t.Fatalf("quarantine copy shared or changed the surviving link: %v", err)
				}
				assertResponseFile(t, copies[0], data)
			})
		}
	}
}

func TestYARAResponseRequiresExecutableCode(t *testing.T) {
	for name, body := range map[string]string{
		"namespace function":   `<?php namespace Tool; namespace\exec($_GET['c']);`,
		"invalid opening tag":  "<?php-example system($_GET['c']);",
		"local data":           "<?php $_get = ['c'=>'true']; system($_get['c']);",
		"longer function name": "<?php r\u00e9sum\u00e9exec($_GET['c']);",
		"short tag example":    "<?php echo 'example'; ?><? system($_GET['c']); ?>",
	} {
		t.Run(name, func(t *testing.T) {
			data := append([]byte(body+" //"), makeHighEntropyContent(t, 4096)...)
			f := deepYARATarget(t, data)
			if f.RuleMayQuarantine {
				t.Fatal("inert example qualified for quarantine")
			}
		})
	}
}

func TestYARAResponseRequiresWholeArchive(t *testing.T) {
	encoded, err := os.ReadFile("../attackcorpus/testdata/corpus/archive/gif_phar_polyglot/avatar.gif.b64")
	if err != nil {
		t.Fatal(err)
	}
	archive, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		data   []byte
		window int
		want   bool
	}{
		{"avatar.gif", archive, len(archive), true},
		{"backup.bin", append(bytes.Clone(archive), "backup data"...), len(archive), false},
		{"message.eml", append([]byte("Subject: sample\n\n"), archive...), 0, false},
		{"guide.md", append([]byte("PHP examples\n"), archive...), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := redirectQuarantineForFullScan(t)
			path := filepath.Join(root, tc.name)
			writeYARATarget(t, path, tc.data)
			window := tc.data
			if tc.window > 0 {
				window = window[:tc.window]
			}
			f := testYARAFinding(t, acceptedYARAMatch(), path, window, hashBytes(tc.data))
			if f.RuleMayQuarantine != tc.want {
				t.Fatalf("may act = %v, want %v", f.RuleMayQuarantine, tc.want)
			}
		})
	}
}

// At the final path check the scanned name is briefly back. The open file
// read for the response was a different copy of the same bytes.
func TestYARAResponseMatchesTheOpenedFile(t *testing.T) {
	data := yaraScript(t, 2048)
	f := deepYARATarget(t, data)
	original, err := os.Stat(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(f.FilePath, f.FilePath+".original"); err != nil {
		t.Fatal(err)
	}
	writeYARATarget(t, f.FilePath, data)
	replacement, err := os.Stat(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = fullScanLstatOS{OS: prev, info: original}
	if _, err := signatureContent(f, f.FilePath, replacement, nil); err == nil {
		t.Fatal("response bound the move to a different inode")
	}
}

func TestYARAResponseCleansOnlyTheDetectedName(t *testing.T) {
	for _, full := range []bool{false, true} {
		for _, change := range []string{"linked", "late link", "concurrent edit", "during sync"} {
			name := "batch/"
			if full {
				name = "full/"
			}
			t.Run(name+change, func(t *testing.T) {
				root, _ := redirectQuarantineForFullScan(t)
				path := filepath.Join(root, "wp-content/plugins/plugin/index.php")
				other := filepath.Join(root, "other.php")
				data := injectedYARAPlugin(t)
				writeLinkedYARATarget(t, path, data, change == "linked")
				link := func() {
					if err := os.Link(path, other); err != nil {
						t.Fatal(err)
					}
				}
				if change != "late link" {
					link()
				}
				before, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				f := testYARAFinding(t, acceptedYARAMatch(), path, data, hashBytes(data))
				var edited []byte
				switch change {
				case "late link":
					withCleanAfterTempCreated(t, func(string) { link() })
				case "during sync":
					old := syncCleanParent
					t.Cleanup(func() { syncCleanParent = old })
					syncCleanParent = func(dir *safepath.Dir) error {
						edited = bytes.Clone(data)
						edited[len(data)-2] = ' '
						writeYARATarget(t, other, edited)
						return old(dir)
					}
				case "concurrent edit":
					old := exchangeLoaderFile
					t.Cleanup(func() { exchangeLoaderFile = old })
					exchangeLoaderFile = func(src *safepath.Dir, from string, dst *safepath.Dir, to string) error {
						edited = bytes.Clone(data)
						edited[len(data)-2] = ' '
						writeYARATarget(t, other, edited)
						if timeErr := os.Chtimes(other, before.ModTime(), before.ModTime()); timeErr != nil {
							t.Fatal(timeErr)
						}
						return old(src, from, dst, to)
					}
				}
				var cleaned bool
				var report string
				if full {
					res, _ := (SiteTarget{}).QuarantineFindingFile(f)
					cleaned, report = res.Success, res.Description
				} else {
					actions := AutoQuarantineFiles(yaraResponseConfig(t), []alert.Finding{f})
					cleaned = len(actions) == 1 && actions[0].RemediationStatus == "cleaned"
					report = reported(actions)
				}
				if change == "concurrent edit" || change == "during sync" {
					if edited == nil || cleaned {
						t.Fatal("clean did not protect the displaced file")
					}
					assertResponseFile(t, path, edited)
					assertResponseFile(t, other, edited)
					return
				}
				if !cleaned || !strings.Contains(report, "hard link") {
					t.Fatalf("cleaned=%v report=%s", cleaned, report)
				}
				assertResponseFile(t, other, data)
				after, err := os.Stat(other)
				if err != nil || !sameCleanFileState(before, after) {
					t.Fatalf("other link changed: %v", err)
				}
				assertResponseFile(t, path, bytes.Replace(data, []byte("@include(\"/tmp/.x.php\");\n"), nil, 1))
			})
		}
	}
}

func TestYARAResponseKeepsSiteThroughCapture(t *testing.T) {
	for _, when := range []string{"after copy", "after captured read"} {
		for _, how := range []string{"batch", "inline", "full scan"} {
			t.Run(how+"/"+when, func(t *testing.T) {
				root, _ := redirectQuarantineForFullScan(t)
				site := filepath.Join(root, "site")
				path := filepath.Join(site, "deep", "kit.php")
				data := yaraScript(t, 2048)
				writeYARATarget(t, path, data)
				f := testYARAFinding(t, acceptedYARAMatch(), path, data, hashBytes(data))
				f.Site = diskBinding(t, site, uint32(os.Geteuid()))
				swapped := false
				swap := func() {
					replaceSiteKeepingParent(t, site)
					swapped = true
				}
				if when == "after copy" {
					quarantineSteps[3].at(t, swap)
				} else {
					prev := quarantineAfterCapturedRead
					t.Cleanup(func() { quarantineAfterCapturedRead = prev })
					quarantineAfterCapturedRead = func() {
						if !swapped {
							swap()
						}
					}
				}
				switch how {
				case "batch":
					AutoQuarantineFiles(yaraResponseConfig(t), []alert.Finding{f})
				case "inline":
					f.Check = "yara_match_realtime"
					InlineQuarantineGatedIdentified(yaraResponseConfig(t), &f, path, data, nil)
				case "full scan":
					SiteTarget{Binding: f.Site}.QuarantineFindingFile(f)
				}
				if !swapped || !exists(path) {
					t.Fatalf("site changed=%t file remains=%t", swapped, exists(path))
				}
				assertResponseFile(t, path, data)
			})
		}
	}
}

func TestYARAResponseKeepsEditedLink(t *testing.T) {
	for _, how := range []string{"batch", "inline", "full scan"} {
		for _, step := range quarantineSteps[2:] {
			t.Run(how+"/"+step.name, func(t *testing.T) {
				data := yaraScript(t, 4096)
				f := deepYARATarget(t, data)
				other := f.FilePath + ".other"
				if err := os.Link(f.FilePath, other); err != nil {
					t.Fatal(err)
				}
				edited := bytes.Clone(data)
				edited[len(edited)-1] ^= 1
				step.at(t, func() { writeYARATarget(t, other, edited) })
				switch how {
				case "batch":
					AutoQuarantineFiles(yaraResponseConfig(t), []alert.Finding{f})
				case "inline":
					f.Check = "yara_match_realtime"
					InlineQuarantineGatedIdentified(yaraResponseConfig(t), &f, f.FilePath, data[:2048], nil)
				case "full scan":
					SiteTarget{}.QuarantineFindingFile(f)
				}
				assertResponseFile(t, f.FilePath, edited)
				assertResponseFile(t, other, edited)
			})
		}
	}
}

func TestYARAResponseRejectsUnboundWindow(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	path := filepath.Join(root, "safe.php")
	data := yaraScript(t, 4096)
	safe := bytes.Clone(data)
	// Even if the new version has independent execution evidence, the
	// scanner did not match a rule on that version.
	safe[1024] ^= 1
	writeYARATarget(t, path, safe)
	for _, window := range [][]byte{data, data[:2048]} {
		f := testYARAFinding(t, acceptedYARAMatch(), path, window, hashBytes(safe))
		if actions := AutoQuarantineFiles(yaraResponseConfig(t), []alert.Finding{f}); len(actions) != 0 {
			t.Error("batch acted on an unrelated scan window")
		}
		if result, _ := (SiteTarget{}).QuarantineFindingFile(f); result.Success {
			t.Error("full scan acted on an unrelated scan window")
		}
		assertResponseFile(t, path, safe)
	}
}

func TestYARAResponseRechecksSuppressionAtAdmission(t *testing.T) {
	for _, how := range []string{"batch", "inline"} {
		t.Run(how, func(t *testing.T) {
			inline := how == "inline"
			data := yaraScript(t, 2048)
			f := deepYARATarget(t, data)
			if inline {
				f.Check = "yara_match_realtime"
			}
			cfg := yaraResponseConfig(t)
			st, err := state.Open(cfg.StatePath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			saved := false
			quarantineSteps[1].at(t, func() {
				if err := st.SaveSuppressions([]state.SuppressionRule{{Check: f.Check, PathPattern: f.FilePath}}); err != nil {
					t.Fatal(err)
				}
				saved = true
			})
			if inline {
				InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, data, nil)
			} else {
				AutoQuarantineFiles(cfg, []alert.Finding{f})
			}
			if !saved || !exists(f.FilePath) {
				t.Fatalf("inline=%t, suppression saved=%t, exists=%t", inline, saved, exists(f.FilePath))
			}
		})
	}
}

func TestYARAResponseAboveFingerprintLimit(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	path := filepath.Join(root, "large.php")
	head := yaraScript(t, 2048)
	writeYARATarget(t, path, head)
	if err := os.Truncate(path, contentFingerprintMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	cfg := yaraResponseConfig(t)
	for _, digest := range []string{"", hashBytes(head)} {
		f := testYARAFinding(t, acceptedYARAMatch(), path, head, digest)
		AutoQuarantineFiles(cfg, []alert.Finding{f})
		SiteTarget{}.QuarantineFindingFile(f)
		f.Check = "yara_match_realtime"
		InlineQuarantineGatedIdentified(cfg, &f, path, head, nil)
		if f.RuleMayQuarantine || f.AutoFileResponseEvaluated || !exists(path) {
			t.Fatal("oversized file admitted")
		}
	}
	if entries, err := os.ReadDir(cfg.StatePath); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected reservation %v: %v", entries, err)
	}
}

// An account that edits its file during a clean must not use up the failures
// that pause the automatic response for every account.
func TestYARACleanDoesNotChargeConcurrentEdits(t *testing.T) {
	for _, when := range []string{"before exchange", "after exchange", "both names", "after install"} {
		t.Run(when, func(t *testing.T) {
			root, _ := redirectQuarantineForFullScan(t)
			path := filepath.Join(root, "wp-content/plugins/plugin/index.php")
			data := injectedYARAPlugin(t)
			writeYARATarget(t, path, data)
			edit := func() {
				if err := os.WriteFile(path, []byte("<?php // edited"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			replace := func() {
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				edit()
			}
			oldExchange, oldSync := exchangeLoaderFile, syncCleanParent
			t.Cleanup(func() { exchangeLoaderFile, syncCleanParent = oldExchange, oldSync })
			ran := false
			exchangeLoaderFile = func(src *safepath.Dir, from string, dst *safepath.Dir, to string) error {
				if when == "before exchange" || when == "both names" {
					edit()
					ran = true
				}
				err := oldExchange(src, from, dst, to)
				if when == "after exchange" || when == "both names" {
					replace()
					ran = true
				}
				return err
			}
			syncCleanParent = func(dir *safepath.Dir) error {
				if when == "after install" {
					edit()
					ran = true
				}
				return oldSync(dir)
			}
			cfg := yaraResponseConfig(t)
			f := testYARAFinding(t, acceptedYARAMatch(), path, data, hashBytes(data))
			actions := AutoQuarantineFiles(cfg, []alert.Finding{f})
			if !ran {
				t.Fatalf("the clean was not reached: %s", reported(actions))
			}
			state, err := readFileResponseState(filepath.Join(cfg.StatePath, fileResponseStateName), fileResponseNow())
			if err != nil || len(state.Attempts) != 1 {
				t.Fatalf("attempts = %+v, err = %v", state, err)
			}
			if state.Attempts[0].Failed {
				t.Errorf("charged as a failure of the server: %s", reported(actions))
			}
			if len(actions) == 0 || actions[0].RemediationStatus == "cleaned" {
				t.Errorf("not reported as unfinished: %s", reported(actions))
			}
		})
	}
}
