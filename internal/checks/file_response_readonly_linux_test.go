//go:build linux

package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

// readOnlyBelow lets the kernel's answer for a read-only mount apply to every
// directory below root.
func readOnlyBelow(t *testing.T, root string) {
	t.Helper()
	prev := siteWriteAccess
	t.Cleanup(func() { siteWriteAccess = prev })
	siteWriteAccess = func(dir *safepath.Dir) error {
		info, err := dir.Info()
		if err != nil {
			return err
		}
		under := false
		err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return err
			}
			at, err := os.Lstat(path)
			under = under || err == nil && os.SameFile(at, info)
			return err
		})
		if err == nil && under {
			return syscall.EROFS
		}
		return err
	}
}

// One account on a read-only mount must not pause the response for the others,
// on any host. It leaves no copies behind and the operator still hears of it.
func TestReadOnlySourceIsRefusedWithoutPausing(t *testing.T) {
	infected := "<?php\n@include('/tmp/payload.php');\necho 'site';\n"
	for name, panel := range map[string]platform.Panel{"panel": platform.PanelCPanel, "plain": platform.PanelNone} {
		for action, tc := range map[string]struct {
			file, body, check string
		}{
			"quarantine": {file: "source.bin", body: "test evidence", check: "backdoor_binary"},
			"clean":      {file: "wp-content/plugins/example/main.php", body: infected, check: "backdoor_binary"},
			"htaccess":   {file: ".htaccess", body: "AddHandler cgi-script .alfa\n", check: "htaccess_handler_abuse"},
			"inline":     {file: "inline.php", check: "signature_match_realtime"},
		} {
			t.Run(name+" "+action, func(t *testing.T) {
				cfg, homes := fileResponseFixture(t, "  max_file_action_failures_per_hour: 1\n")
				withInventoryPanel(t, panel)
				prev, prevBackup := fixHtaccessAllowedRoots, htaccessBackupDirRoot
				fixHtaccessAllowedRoots, htaccessBackupDirRoot = []string{homes}, filepath.Join(quarantineDir, "pre_clean")
				t.Cleanup(func() { fixHtaccessAllowedRoots, htaccessBackupDirRoot = prev, prevBackup })

				respond := func(account string) (alert.Finding, []alert.Finding) {
					f := responseFile(t, homes, account, tc.file, []byte(tc.body))
					f.Check = tc.check
					switch action {
					case "htaccess":
						return f, AutoCleanHtaccess(cfg, []alert.Finding{f})
					case "inline":
						f = realtimeDropper(t, f.FilePath)
						info, err := os.Lstat(f.FilePath)
						if err != nil {
							t.Fatal(err)
						}
						data, err := os.ReadFile(f.FilePath)
						if err != nil {
							t.Fatal(err)
						}
						_, _, paused := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, data, info)
						if paused == nil {
							return f, nil
						}
						return f, []alert.Finding{*paused}
					}
					return f, AutoQuarantineFiles(cfg, []alert.Finding{f})
				}
				readOnlyBelow(t, filepath.Join(homes, "alice"))

				f, actions := respond("alice")
				before, err := os.ReadFile(f.FilePath)
				if err != nil || tc.body != "" && string(before) != tc.body {
					t.Fatalf("file holds %q, %v", before, err)
				}
				if len(actions) != 1 || actions[0].Check != "auto_response_paused" || !strings.Contains(actions[0].Details, "no write access") {
					t.Fatalf("actions %+v, want one notice with the reason", actions)
				}
				if actions[0].DedupKey != "read_only" || actions[0].Message != "Automatic file response skipped a file in a read-only directory" {
					t.Errorf("want a read-only warning without reporting a pause, got %+v", actions[0])
				}
				if _, err := os.Lstat(quarantineDir); !os.IsNotExist(err) {
					t.Errorf("the refusal left something in quarantine: %v", err)
				}
				if _, again := respond("alice"); len(again) != 0 {
					t.Errorf("the notice is not throttled: %+v", again)
				}
				if n := fileResponseAttempts(t, cfg.StatePath); n != 0 {
					t.Errorf("%d attempts charged", n)
				}

				other, _ := respond("bob")
				if after, err := os.ReadFile(other.FilePath); err == nil && (tc.body == "" || string(after) == tc.body) {
					t.Error("the refusal stopped the response for another account")
				}
			})
		}
	}
}

// A quarantine store CSM cannot write is a broken mechanism, so it pauses.
func TestReadOnlyQuarantineStoreStillPauses(t *testing.T) {
	for name, tc := range map[string]struct{ file, body string }{
		"quarantine": {"source.bin", "test evidence"},
		"clean":      {"wp-content/plugins/example/main.php", "<?php\n@include('/tmp/payload.php');\necho 'site';\n"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "  max_file_action_failures_per_hour: 1\n")
			withInventoryPanel(t, platform.PanelCPanel)
			oldCopy, oldBackup := quarantineCopyByFD, storeQuarantineBackup
			t.Cleanup(func() { quarantineCopyByFD, storeQuarantineBackup = oldCopy, oldBackup })
			quarantineCopyByFD = func(*os.File, string, []byte, int64) error { return syscall.EROFS }
			storeQuarantineBackup = func(string, []byte, QuarantineMeta, os.FileMode) error { return syscall.EROFS }

			f := responseFile(t, homes, "alice", tc.file, []byte(tc.body))
			if actions := AutoQuarantineFiles(cfg, []alert.Finding{f}); responsePauses(actions) != 1 {
				t.Errorf("actions %+v, want a pause", actions)
			}
			assertResponseFile(t, f.FilePath, []byte(tc.body))
			other := responseFile(t, homes, "bob", tc.file, []byte(tc.body))
			AutoQuarantineFiles(cfg, []alert.Finding{other})
			assertResponseFile(t, other.FilePath, []byte(tc.body))
		})
	}
}

// The notice is limited to one per hour and names no file, so the log names
// every one.
func TestReadOnlyRefusalLogsEveryFile(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	withSiteWriteAccess(t, func() error { return syscall.EROFS })
	out, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	stderr := os.Stderr
	t.Cleanup(func() { os.Stderr = stderr; csmlog.Init() })
	os.Stderr = out
	csmlog.Init()
	for i := range 3 {
		f := responseFile(t, homes, "alice", fmt.Sprintf("bad\n%d.bin", i), []byte("test evidence"))
		AutoQuarantineFiles(cfg, []alert.Finding{f})
	}
	log, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(log)), "\n")
	if len(lines) != 3 {
		t.Fatalf("want one line per file, got %q", lines)
	}
	for i, line := range lines {
		if want := EscapeSiteText(filepath.Join(homes, "alice/public_html", fmt.Sprintf("bad\n%d.bin", i))); !strings.Contains(line, "WARN") || !strings.Contains(line, want) || !strings.Contains(line, "read-only") {
			t.Errorf("line %q, want a warning with %s", line, want)
		}
	}
}
