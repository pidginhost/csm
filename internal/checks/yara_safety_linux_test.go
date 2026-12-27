//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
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
	for _, mode := range []string{"replacement", "hardlink", "site refusal", "already handled", "old site", "ignored", "carried"} {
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
			case "hardlink":
				if err := os.Link(path, path+".other"); err != nil {
					t.Fatal(err)
				}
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
			if mode == "replacement" || mode == "hardlink" {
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
	f := deepYARATarget(t, yaraScript(t, 2048))
	linked := false
	quarantineSteps[1].at(t, func() {
		if !linked {
			if err := os.Link(f.FilePath, f.FilePath+".other"); err != nil {
				t.Fatal(err)
			}
			linked = true
		}
	})
	actions := AutoQuarantineFiles(yaraResponseConfig(t), []alert.Finding{f})
	if !linked || !exists(f.FilePath) || len(actions) != 0 {
		t.Fatalf("linked=%t, got %d actions on a changed target", linked, len(actions))
	}
}
