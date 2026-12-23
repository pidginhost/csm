//go:build linux

package checks

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
)

const (
	readOnlySiteAnswer = "The CSM service has no write access to this site. Nothing was changed."
	readOnlyFileAnswer = "The CSM service has no write access to this file. Nothing was changed."
	injectedPlugin     = "<?php\n@include('/tmp/payload.php');\necho 'site';\n"
)

// treeState is every name below dir, with the content of each file.
func treeState(t *testing.T, dir string) map[string]string {
	t.Helper()
	state := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			state[path] = ""
			return err
		}
		data, err := os.ReadFile(path)
		state[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// An action an operator starts on a read-only file answers before it copies
// anything, in a found site as below the fix roots, where a configured site
// without a write grant is too.
func TestOperatorActionOnReadOnlyFileLeavesNoCopy(t *testing.T) {
	const plugin = "wp-content/plugins/shop/load.php"
	scan := func(s SiteTarget, path string) (string, bool) {
		res, eligible := s.QuarantineFindingFile(siteScanFinding(path, nil))
		return res.Error, eligible && res.Refused && !res.Success
	}
	apply := func(check string) func(SiteTarget, string) (string, bool) {
		return func(s SiteTarget, path string) (string, bool) {
			res := s.ApplyFix(context.Background(), check, "", "", path)
			return res.Error, res.Refused && !res.Success
		}
	}
	for _, tc := range []struct {
		name, file, body string
		act              func(SiteTarget, string) (string, bool)
	}{
		{"scan, injected plugin", plugin, injectedPlugin, scan},
		{"scan, nothing to clean", plugin, "<?php\necho 'site';\n", scan},
		{"scan, whole plugin file", plugin, wholeFileShell, scan},
		{"scan, other file", "drop.php", wholeFileShell, scan},
		{"clean", plugin, injectedPlugin, func(_ SiteTarget, path string) (string, bool) {
			res := CleanInfectedFile(path)
			return res.Error, res.Refused && !res.Cleaned && res.BackupPath == ""
		}},
		{"quarantine", "drop.php", wholeFileShell, apply("webshell")},
		{"kill and quarantine", "drop.php", wholeFileShell, apply("backdoor_binary")},
		{"htaccess injection", ".htaccess", siteHtaccessBody, apply("htaccess_injection")},
		{"htaccess clean", ".htaccess", siteHtaccessBody, apply("htaccess_handler_abuse")},
	} {
		for _, target := range []string{"found site", "fix root", "fix root, no stored finding"} {
			t.Run(tc.name+", "+target, func(t *testing.T) {
				h := newSiteActionHost(t)
				actions, want := h.operator(nil), readOnlySiteAnswer
				if tc.name == "clean" {
					want = readOnlyFileAnswer // csm clean does not look for a site.
				}
				if target != "found site" {
					want = readOnlyFileAnswer
					roots := []string{h.p("var/www")}
					fixPermissionsAllowedRoots, fixQuarantineAllowedRoots, fixHtaccessAllowedRoots = roots, roots, roots
				}
				if target == "fix root, no stored finding" {
					actions = SiteTarget{}
				}
				path := h.plant(t, filepath.Join(h.p("var/www/c"), filepath.Dir(tc.file)), filepath.Base(tc.file))
				if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
					t.Fatal(err)
				}
				h.plant(t, filepath.Join(h.quarantine, "pre_clean"), "older")
				before, site := treeState(t, h.quarantine), treeState(t, h.p("var/www/c"))
				withSiteWriteAccess(t, func() error { return syscall.EROFS })
				if got, refused := tc.act(actions, path); got != want || !refused {
					t.Errorf("answer %q, refused %t, want %q", got, refused, want)
				}
				if after := treeState(t, h.quarantine); !maps.Equal(before, after) {
					t.Errorf("quarantine changed from\n%v\nto\n%v", before, after)
				}
				if after := treeState(t, h.p("var/www/c")); !maps.Equal(site, after) {
					t.Errorf("site changed from\n%v\nto\n%v", site, after)
				}
			})
		}
	}
}

func TestOperatorAccountFixOnReadOnlyFileLeavesNoCopy(t *testing.T) {
	_, homes := fileResponseFixture(t, "")
	quarantine, spool := quarantineDir, t.TempDir()
	withShellCleanRoots(t, homes, spool)
	htaccessBackupDirRoot = filepath.Join(quarantine, "pre_clean")
	withCrontabAllowedRoots(t, spool)
	if err := os.MkdirAll(filepath.Join(quarantine, "pre_clean"), 0o700); err != nil {
		t.Fatal(err)
	}
	for check, path := range map[string]string{
		"shell_startup_backdoor": filepath.Join(homes, "alice", ".bashrc"),
		"suspicious_crontab":     filepath.Join(spool, "alice"),
	} {
		t.Run(check, func(t *testing.T) {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			body := "# keep\n" + testLoaderLine() + "\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			before := treeState(t, quarantine)
			withSiteWriteAccess(t, func() error { return syscall.EROFS })
			res := SiteTarget{}.ApplyFix(context.Background(), check, "", "", path)
			if res.Success || !res.Refused || res.Error != readOnlyFileAnswer {
				t.Errorf("result %+v", res)
			}
			if after := treeState(t, quarantine); !maps.Equal(before, after) {
				t.Errorf("quarantine changed from\n%v\nto\n%v", before, after)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != body {
				t.Errorf("file holds %q, %v", data, err)
			}
		})
	}
}

// csm clean takes a relative path, and its refusal is on record once.
func TestCleanOfReadOnlyFileIsRecorded(t *testing.T) {
	sink := withActionSink(t)
	withQuarantineDir(t, filepath.Join(t.TempDir(), "quarantine"))
	t.Chdir(t.TempDir())
	if err := os.WriteFile("main.php", []byte(injectedPlugin), 0o644); err != nil {
		t.Fatal(err)
	}
	withSiteWriteAccess(t, func() error { return syscall.EROFS })
	res := CleanInfectedFile("main.php")
	if !res.Refused || res.Error != readOnlyFileAnswer {
		t.Errorf("result %+v", res)
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.Refused || sink.records[0].Error != readOnlyFileAnswer {
		t.Errorf("records %+v", sink.records)
	}
}

// The automatic responders share these cleaners. They answer a read-only file
// before they take a slot, so past that point the probe must change nothing:
// it is asked for by an operator's action only.
func TestAutomaticCleanersIgnoreOperatorWriteProbe(t *testing.T) {
	_, homes := fileResponseFixture(t, "")
	withShellCleanRoots(t, homes, t.TempDir())
	withFixPermissionsAllowedRoots(t, homes)
	withSiteWriteAccess(t, func() error { return syscall.EROFS })

	plugin := responseFile(t, homes, "alice", "wp-content/plugins/shop/load.php", []byte(injectedPlugin)).FilePath
	info, err := os.Lstat(plugin)
	if err != nil {
		t.Fatal(err)
	}
	if res := cleanInfectedFileIdentified(plugin, info, nil); !res.Cleaned || res.BackupPath == "" {
		t.Errorf("PHP cleaner: %+v", res)
	}

	access := responseFile(t, homes, "alice", ".htaccess", []byte(siteHtaccessBody)).FilePath
	if info, err = os.Lstat(access); err != nil {
		t.Fatal(err)
	}
	if res := (SiteTarget{}).cleanHtaccessFile(access, info, nil); !res.Success || !strings.Contains(res.Description, "backup: ") {
		t.Errorf("access-file cleaner: %+v", res)
	}

	loose := responseFile(t, homes, "alice", "loose.php", []byte("<?php\n")).FilePath
	if err = os.Chmod(loose, 0o666); err != nil {
		t.Fatal(err)
	}
	if res, mode := (SiteTarget{}).fixPermissions(loose, "world_writable_php"); !res.Success || mode != 0o666 {
		t.Errorf("permission fix: %+v, mode %o", res, mode)
	}
}

// On a read-only mount the file cannot go away, but its process can.
func TestKillOnReadOnlyMountStopsTheProcess(t *testing.T) {
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Skip(err)
	}
	const site, file = " The CSM service has no write access to this site.", " The CSM service has no write access to this file."
	for _, tc := range []struct {
		name, noAccess string
		process        string
		signal         error
		refused        bool
		want           string
	}{
		{name: "found site, live process", noAccess: site, process: "live", want: "The process was stopped, but the file is still there." + site},
		{name: "fix root, live process", noAccess: file, process: "live", want: "The process was stopped, but the file is still there." + file},
		{name: "found site, no process", noAccess: site, refused: true, want: readOnlySiteAnswer},
		{name: "fix root, no process", noAccess: file, refused: true, want: readOnlyFileAnswer},
		{name: "found site, other process", noAccess: site, process: "other", refused: true, want: readOnlySiteAnswer},
		{name: "found site, signal fails", noAccess: site, process: "live", signal: syscall.EPERM, refused: true,
			want: readOnlySiteAnswer + " The process was not stopped: operation not permitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if os.Getuid() == 0 && tc.process == "live" && tc.signal == nil {
				t.Skip("CSM stops no process of root")
			}
			h := newSiteActionHost(t)
			if tc.noAccess == file {
				fixQuarantineAllowedRoots = []string{h.p("var/www")}
			}
			path := h.plant(t, h.p("var/www/c"), "drop.php")
			if err := os.WriteFile(path, shell, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(path, "-c", "read line")
			cmd.Args[0] = "sh"
			// The open pipe keeps the shell waiting for its line.
			if _, err := cmd.StdinPipe(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			t.Cleanup(func() { _ = cmd.Process.Kill() })
			if tc.signal != nil {
				prev := signalProcess
				t.Cleanup(func() { signalProcess = prev })
				signalProcess = func(context.Context, int, syscall.Signal, func() error) error { return tc.signal }
			}
			details := map[string]string{
				"live":  fmt.Sprintf("PID: %d", cmd.Process.Pid),
				"other": fmt.Sprintf("PID: %d", os.Getpid()),
			}[tc.process]
			h.plant(t, h.quarantine, "older")
			before := treeState(t, h.quarantine)
			withSiteWriteAccess(t, func() error { return syscall.EROFS })
			res := h.operator(nil).ApplyFix(context.Background(), "backdoor_binary", "", details, path)
			if res.Success || res.Refused != tc.refused || res.Error != tc.want {
				t.Errorf("result %+v, want refused %t with %q", res, tc.refused, tc.want)
			}
			if tc.refused {
				select {
				case err := <-done:
					t.Errorf("the process ended: %v", err)
				default:
				}
			} else {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("the process is still running")
				}
				if !strings.HasPrefix(res.Action, "killed PID ") {
					t.Errorf("action %q", res.Action)
				}
			}
			if after := treeState(t, h.quarantine); !maps.Equal(before, after) {
				t.Errorf("quarantine changed from\n%v\nto\n%v", before, after)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Error(err)
			}
		})
	}
}
