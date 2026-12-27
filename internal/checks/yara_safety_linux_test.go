//go:build linux

package checks

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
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

// A second name costs one command and may come at any time. The detected name
// must go, and the report must say that another one is left.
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
				writeYARATarget(t, path, data)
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
					if _, moved, _ := InlineQuarantineGatedIdentified(yaraResponseConfig(t), &f, path, data, nil); !moved {
						t.Error("not moved")
					}
					report = "hard link"
				case "full scan":
					result, _ := SiteTarget{}.QuarantineFindingFile(f)
					report = result.Description
				}
				if exists(path) || !strings.Contains(report, "hard link") {
					t.Fatalf("still there = %t, report %q", exists(path), report)
				}
				if kept, err := os.ReadFile(path + ".other"); err != nil || !bytes.Equal(kept, data) {
					t.Fatalf("the other name changed: %v", err)
				}
				if copies, err := filepath.Glob(filepath.Join(qdir, "*kit.php")); err != nil || len(copies) != 1 {
					t.Fatalf("quarantine copies = %v, %v", copies, err)
				}
			})
		}
	}
}
