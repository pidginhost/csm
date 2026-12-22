//go:build linux

package checks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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

// PHP Shield and startup file responses have their own ways into the budget.
func TestReadOnlyGateCoversShieldAndStartupFiles(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T) (path string, respond func() []alert.Finding){
		"php shield": func(t *testing.T) (string, func() []alert.Finding) {
			cfg, ini, _, f := shieldResponseFixture(t, "")
			return ini, func() []alert.Finding {
				actions, _ := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
				return actions
			}
		},
		"startup file": func(t *testing.T) (string, func() []alert.Finding) {
			home := shellTestDir(t)
			withShellCleanRoots(t, home, t.TempDir())
			path := filepath.Join(home, "alice", ".bashrc")
			writeShellTestFile(t, path, testLoaderLine()+"\nalias ll='ls -l'\n", 0o640)
			cfg := shellCleanConfig(t)
			return path, func() []alert.Finding {
				return AutoCleanShellLoaders(cfg, []alert.Finding{{Check: "shell_startup_backdoor", Severity: alert.Critical, FilePath: path}})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, respond := setup(t)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			withSiteWriteAccess(t, func() error { return syscall.EROFS })
			if actions := respond(); len(actions) != 1 || actions[0].DedupKey != "read_only" {
				t.Errorf("actions %+v, want one read-only notice", actions)
			}
			assertResponseFile(t, path, before)
			withSiteWriteAccess(t, func() error { return nil })
			respond()
			if after, err := os.ReadFile(path); err != nil || string(after) == string(before) {
				t.Errorf("control: no response on a writable directory, %v", err)
			}
		})
	}
}

// Only a read-only mount makes the probe refuse. Any other answer leaves the
// decision to the write itself.
func TestOtherProbeErrorsAreNotReadOnly(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	h := newSiteActionHost(t)
	withSiteWriteAccess(t, func() error { return syscall.EACCES })
	f := responseFile(t, homes, "alice", "source.bin", []byte("test evidence"))
	if actions := AutoQuarantineFiles(cfg, []alert.Finding{f}); quarantinedActions(actions) != 1 {
		t.Errorf("automatic response: %+v", actions)
	}
	site := h.p("var/www/c")
	path := h.plant(t, site, "x.php")
	if res := h.operator(nil).ApplyFix(t.Context(), "world_writable_php", "", "", path); !res.Success {
		t.Errorf("operator fix: %+v", res)
	}
	target, err := h.operator(diskBinding(t, site, uidBob)).OpenRestoreTarget(filepath.Join(site, "back.php"), errOutsideFixRoots)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	target.Close()
}

// The notice is limited to one per hour and names no file, so the log names
// every one.
func TestReadOnlyRefusalLogsEveryFile(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			testReadOnlyLog(t, format)
		})
	}
}

func testReadOnlyLog(t *testing.T, format string) {
	cfg, homes := fileResponseFixture(t, "")
	withSiteWriteAccess(t, func() error { return syscall.EROFS })
	out, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	stderr := os.Stderr
	t.Cleanup(func() { os.Stderr = stderr; csmlog.Init() })
	t.Setenv("CSM_LOG_LEVEL", "warn")
	t.Setenv("CSM_LOG_FORMAT", format)
	os.Stderr = out
	csmlog.Init()
	var paths []string
	for i := range 3 {
		f := responseFile(t, homes, "alice", fmt.Sprintf("bad file\n%d.bin", i), []byte("test evidence"))
		paths = append(paths, EscapeSiteText(f.FilePath))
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
		if format == "json" {
			var entry struct{ Level, Path, Err string }
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Fatal(err)
			}
			if entry.Level != "WARN" || entry.Path != paths[i] || entry.Err != "read-only directory" {
				t.Errorf("entry %+v, want a warning with %s", entry, paths[i])
			}
		} else if !strings.Contains(line, "WARN") || !strings.Contains(line, "path="+strconv.Quote(paths[i])) || !strings.Contains(line, "read-only") {
			t.Errorf("line %q, want a warning with %s", line, paths[i])
		}
	}
}
