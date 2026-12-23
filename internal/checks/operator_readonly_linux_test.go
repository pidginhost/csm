//go:build linux

package checks

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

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
		want             string
	}{
		{"scan, injected plugin", plugin, injectedPlugin, scan, readOnlySiteAnswer},
		{"scan, nothing to clean", plugin, "<?php\necho 'site';\n", scan, readOnlySiteAnswer},
		{"scan, whole plugin file", plugin, wholeFileShell, scan, readOnlySiteAnswer},
		{"scan, other file", "drop.php", wholeFileShell, scan, readOnlySiteAnswer},
		{"clean", plugin, injectedPlugin, func(_ SiteTarget, path string) (string, bool) {
			res := CleanInfectedFile(path)
			return res.Error, res.Refused && !res.Cleaned && res.BackupPath == ""
		}, readOnlySiteAnswer},
		{"quarantine", "drop.php", wholeFileShell, apply("webshell"), readOnlySiteAnswer},
		{"kill and quarantine", "drop.php", wholeFileShell, apply("backdoor_binary"), readOnlySiteAnswer},
		{"htaccess injection", ".htaccess", siteHtaccessBody, apply("htaccess_injection"), readOnlySiteAnswer},
		{"htaccess clean", ".htaccess", siteHtaccessBody, apply("htaccess_handler_abuse"), readOnlySiteAnswer},
	} {
		for _, target := range []string{"found site", "fix root", "fix root, no stored finding"} {
			t.Run(tc.name+", "+target, func(t *testing.T) {
				h := newSiteActionHost(t)
				actions := h.operator(nil)
				if target != "found site" {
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
				if got, refused := tc.act(actions, path); got != tc.want || !refused {
					t.Errorf("answer %q, refused %t, want %q", got, refused, tc.want)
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
			res := ApplyFix(context.Background(), check, "", "", path)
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
	if !res.Refused || res.Error != readOnlySiteAnswer {
		t.Errorf("result %+v", res)
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.Refused || sink.records[0].Error != readOnlySiteAnswer {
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
