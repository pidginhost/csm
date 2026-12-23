//go:build linux

package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/safepath"
)

// The parent can still compare equal when the root above it changed.
func replaceSiteKeepingParent(t *testing.T, root string) {
	t.Helper()
	if err := os.Rename(root, root+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root+".old", "deep"), filepath.Join(root, "deep")); err != nil {
		t.Fatal(err)
	}
}

func TestSiteWriteRechecksDeclaration(t *testing.T) {
	for _, fix := range siteFixes {
		for _, change := range []string{"root", "owner", "link"} {
			t.Run(fix.name+"/"+change, func(t *testing.T) {
				h, own, site := releaseHost(t)
				path := h.plant(t, filepath.Join(site, "deep"), fix.file)
				withFixAfterPathResolved(t, func(string) {
					switch change {
					case "root":
						replaceSiteKeepingParent(t, site)
					case "owner":
						own(uidAlice)
					case "link":
						if err := os.Rename(h.p("srv/rootsite/bob/current"), h.p("srv/rootsite/bob/previous")); err != nil {
							t.Fatal(err)
						}
					}
				})
				res := h.operator(diskBinding(t, site, uidBob)).ApplyFix(context.Background(), fix.check, "", "", path)
				if res.Success || res.Error == "" || len(h.quarantined(t)) != 0 {
					t.Errorf("changed declaration accepted: %+v", res)
				}
				assertPlanted(t, path)
			})
		}
	}
}

func TestSiteWriteAfterQuarantineCopy(t *testing.T) {
	h := newSiteActionHost(t)
	site := h.p("var/www/c")
	path := h.plant(t, filepath.Join(site, "deep"), "x.php")
	copyFile := quarantineCopyByFD
	t.Cleanup(func() { quarantineCopyByFD = copyFile })
	quarantineCopyByFD = func(f *os.File, dest string, meta []byte, size int64) error {
		err := copyFile(f, dest, meta, size)
		replaceSiteKeepingParent(t, site)
		return err
	}
	res := h.operator(nil).ApplyFix(context.Background(), "webshell", "", "", path)
	if res.Success || res.Error == "" || len(h.quarantined(t)) != 2 {
		t.Errorf("want refusal and retained copy: %+v", res)
	}
	assertPlanted(t, path)
}

func TestSiteWriteParentMovedDuringCapture(t *testing.T) {
	for _, check := range []string{"phishing_directory", "webshell", "htaccess_handler_abuse", "htaccess_injection"} {
		t.Run(check, func(t *testing.T) {
			h := newSiteActionHost(t)
			parent := h.p("var/www/c/deep")
			target := filepath.Join(parent, ".htaccess")
			if check == "phishing_directory" {
				target = filepath.Join(parent, "phish")
			}
			file := target
			if check == "phishing_directory" {
				file = filepath.Join(target, "x.php")
			}
			h.plant(t, filepath.Dir(file), filepath.Base(file))
			move := func() error { return os.Rename(parent, parent+".old") }
			rename, exchange, unlink := renameQuarantineDirectory, exchangeLoaderFile, quarantineBeforeCapturedUnlink
			t.Cleanup(func() {
				renameQuarantineDirectory, exchangeLoaderFile, quarantineBeforeCapturedUnlink = rename, exchange, unlink
			})
			renameQuarantineDirectory = func(src *safepath.Dir, from string, dst *safepath.Dir, to string) error {
				return errors.Join(move(), rename(src, from, dst, to))
			}
			exchangeLoaderFile = func(src *safepath.Dir, from string, dst *safepath.Dir, to string) error {
				return errors.Join(move(), exchange(src, from, dst, to))
			}
			quarantineBeforeCapturedUnlink = func(string) error { return move() }
			res := h.operator(nil).ApplyFix(context.Background(), check, "", "", target)
			if res.Success || !strings.Contains(res.Error, "moved or replaced") {
				t.Errorf("want a refusal explaining the move, got %+v", res)
			}
			assertPlanted(t, parent+".old"+file[len(parent):])
		})
	}
}

// A backup can share a file with the live site. In-place changes would
// change the backup too.
func TestSiteWriteLeavesLinkedBackupsAlone(t *testing.T) {
	for _, name := range []string{"x.php", "error_log"} {
		t.Run(name, func(t *testing.T) {
			h := newSiteActionHost(t)
			withPerfFixRoots(t, t.TempDir())
			path := h.plant(t, h.p("var/www/c"), name)
			backup := filepath.Join(t.TempDir(), name)
			if err := os.Link(path, backup); err != nil {
				t.Fatal(err)
			}
			fix := func() RemediationResult {
				if name == "error_log" {
					return h.operator(nil).FixErrorLogBloat(path, fixPerfAllowedRoots)
				}
				return h.operator(nil).ApplyFix(t.Context(), "world_writable_php", "", "", path)
			}
			if res := fix(); res.Success || !res.Refused || !strings.Contains(res.Error, "hard link") || !strings.Contains(res.Error, "Nothing was changed") {
				t.Errorf("want a refusal explaining the shared file, got %+v", res)
			}
			assertPlanted(t, path)
			assertPlanted(t, backup)
			if err := os.Remove(backup); err != nil {
				t.Fatal(err)
			}
			if res := fix(); !res.Success {
				t.Errorf("single link: %+v", res)
			}
			assertFixed := func() {
				t.Helper()
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if name == "error_log" && info.Size() != 0 || name == "x.php" && info.Mode().Perm() != 0o644 {
					t.Errorf("file was not fixed: %v", info)
				}
			}
			assertFixed()

			// A configured root keeps its existing behavior.
			h.plant(t, filepath.Dir(path), name)
			if err := os.Link(path, backup); err != nil {
				t.Fatal(err)
			}
			withPerfFixRoots(t, filepath.Dir(path))
			withFixPermissionsAllowedRoots(t, filepath.Dir(path))
			if res := fix(); !res.Success {
				t.Errorf("configured root: %+v", res)
			}
			assertFixed()
		})
	}
}

// A new link observed after the write needs a report of what changed.
func TestSiteWriteReportsNewHardLink(t *testing.T) {
	h := newSiteActionHost(t)
	withPerfFixRoots(t, t.TempDir())
	site := h.p("var/www/c")
	php := h.plant(t, site, "x.php")
	log := h.plant(t, site, "error_log")
	backup := t.TempDir()
	withChmodFunc(t, func(f *os.File, mode os.FileMode) error {
		if err := f.Chmod(mode); err != nil {
			return err
		}
		return os.Link(php, filepath.Join(backup, "x.php"))
	})
	prev := truncateFile
	t.Cleanup(func() { truncateFile = prev })
	truncateFile = func(f *os.File) error {
		if err := prev(f); err != nil {
			return err
		}
		return os.Link(log, filepath.Join(backup, "error_log"))
	}
	for change, res := range map[string]RemediationResult{
		"from 666 to 644":              h.operator(nil).ApplyFix(t.Context(), "world_writable_php", "", "", php),
		"the checked file was emptied": h.operator(nil).FixErrorLogBloat(log, fixPerfAllowedRoots),
	} {
		if res.Success || res.Refused || !strings.Contains(res.Error, change) || !strings.Contains(res.Error, "hard link") {
			t.Errorf("want %q and a hard link warning, got %+v", change, res)
		}
	}
}

// The pinned directory still holds the changed file, so only the path tells
// that the parent moved.
func TestSiteWriteParentMovedDuringChmodAndTruncate(t *testing.T) {
	h := newSiteActionHost(t)
	withPerfFixRoots(t, t.TempDir())
	plant := func(name string) (path string, move func()) {
		parent := h.p("var/www/c/" + name)
		return h.plant(t, parent, name), func() {
			if err := os.Rename(parent, parent+".old"); err != nil {
				t.Error(err)
			}
		}
	}
	php, movePHP := plant("x.php")
	withChmodFunc(t, func(f *os.File, mode os.FileMode) error { movePHP(); return f.Chmod(mode) })
	res := h.operator(nil).ApplyFix(t.Context(), "world_writable_php", "", "", php)
	if res.Success || !strings.Contains(res.Error, "from 666 to 644") {
		t.Errorf("chmod: result %+v, want an error that names the change", res)
	}
	log, moveLog := plant("error_log")
	prev := truncateFile
	t.Cleanup(func() { truncateFile = prev })
	truncateFile = func(f *os.File) error { moveLog(); return prev(f) }
	res = h.operator(nil).FixErrorLogBloat(log, fixPerfAllowedRoots)
	if res.Success || !strings.Contains(res.Error, "the checked file was emptied") {
		t.Errorf("truncate: result %+v, want an error that names the change", res)
	}
}

// A replacement is already installed by the time the directory is synced.
// Keep the backup and report what changed if the file is no longer there.
func TestSiteWriteChecksInstalledFile(t *testing.T) {
	for _, check := range []string{"htaccess_injection", "htaccess_handler_abuse"} {
		t.Run(check, func(t *testing.T) {
			h := newSiteActionHost(t)
			parent := h.p("var/www/c/deep")
			path := h.plant(t, parent, ".htaccess")
			syncDir := syncCleanParent
			t.Cleanup(func() { syncCleanParent = syncDir })
			syncCleanParent = func(dir *safepath.Dir) error {
				return errors.Join(os.Rename(parent, parent+".old"), syncDir(dir))
			}
			res := h.operator(nil).ApplyFix(t.Context(), check, "", "", path)
			if res.Success || !strings.Contains(res.Error, "replacement installed") || len(h.quarantined(t)) != 2 {
				t.Errorf("want an error and retained backup, got %+v", res)
			}
			if data, err := os.ReadFile(filepath.Join(parent+".old", ".htaccess")); err != nil || string(data) == siteHtaccessBody {
				t.Fatalf("want the installed file, got %q, %v", data, err)
			}
		})
	}
}

func TestSiteWriteRejectsUncleanPath(t *testing.T) {
	h := newSiteActionHost(t)
	site := h.p("var/www/c")
	path := h.plant(t, site, "x.php")
	res := h.operator(nil).ApplyFix(context.Background(), "world_writable_php", "", "", site+"/missing/../x.php")
	if res.Success || res.Error == "" {
		t.Errorf("accepted a different path after cleaning: %+v", res)
	}
	assertPlanted(t, path)
}

func TestSiteRestoreChecksDeclarationAtFinalize(t *testing.T) {
	h, own, site := releaseHost(t)
	target, err := h.operator(diskBinding(t, site, uidBob)).OpenRestoreTarget(filepath.Join(site, "x.php"), errors.New("outside"))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := target.Check(); err != nil {
		t.Fatal(err)
	}
	own(uidAlice)
	if err := target.Check(); err == nil {
		t.Error("restore accepted a change of site owner")
	}
}

func TestSiteQuarantineReportsMoveDuringSync(t *testing.T) {
	h := newSiteActionHost(t)
	parent := h.p("var/www/c/deep")
	path := h.plant(t, parent, "x.php")
	prev := quarantineBeforeSourceSync
	t.Cleanup(func() { quarantineBeforeSourceSync = prev })
	quarantineBeforeSourceSync = func(dir string) error { return os.Rename(dir, dir+".old") }
	res := h.operator(nil).ApplyFix(t.Context(), "webshell", "", "", path)
	if res.Success || !strings.Contains(res.Error, "item quarantined") || len(h.quarantined(t)) != 2 {
		t.Errorf("want an error and retained copy, got %+v", res)
	}
}

// The item is in quarantine although the operator gets an error. The records
// must say so, and the finding stays open for the original path.
func TestSiteQuarantineRecordsAnUnclearEnding(t *testing.T) {
	const refilled, moved = "cannot confirm removal", "moved or replaced"
	for _, tc := range []struct{ name, check, target, want string }{
		{"file, name filled", "webshell", "deep/x.php", refilled},
		{"file, site moved", "webshell", "deep/x.php", moved},
		{"killed file, name filled", "backdoor_binary", "deep/x.php", refilled},
		{"killed file, site moved", "backdoor_binary", "deep/x.php", moved},
		{"whole file, name filled", "", "wp-content/plugins/shop/load.php", refilled},
		{"whole file, site moved", "", "wp-content/plugins/shop/load.php", moved},
		{"directory, name filled", "phishing_directory", "deep/phish", refilled},
		{"directory, site moved", "phishing_directory", "deep/phish", moved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSiteActionHost(t)
			sink, queue := withActionSink(t), withCompanionQueue(t)
			path := h.p("var/www/c/" + tc.target)
			parent, directory := filepath.Dir(path), tc.check == "phishing_directory"
			if directory {
				h.plant(t, path, "index.php")
			} else {
				h.plant(t, parent, filepath.Base(path))
			}
			if tc.check == "" {
				if err := os.WriteFile(path, []byte(wholeFileShell), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			// A second name makes the quarantine itself end with a warning.
			linked := tc.check == "webshell" && tc.want == moved
			if linked {
				if err := os.Link(path, filepath.Join(t.TempDir(), "other")); err != nil {
					t.Fatal(err)
				}
			}
			digest := actionlog.Stat(path).Digest
			change := func() error {
				if tc.want == moved {
					return os.Rename(parent, parent+".old")
				}
				if directory {
					return os.Mkdir(path, 0o755)
				}
				return os.WriteFile(path, []byte("new file"), 0o600)
			}
			syncFile, syncDir := quarantineBeforeSourceSync, syncQuarantineDirectory
			t.Cleanup(func() { quarantineBeforeSourceSync, syncQuarantineDirectory = syncFile, syncDir })
			quarantineBeforeSourceSync = func(string) error { return change() }
			syncs := 0
			syncQuarantineDirectory = func(dir *safepath.Dir) error {
				// The destination is synced first, then the source.
				if syncs++; syncs == 2 {
					return errors.Join(change(), syncDir(dir))
				}
				return syncDir(dir)
			}
			kill := signalProcess
			t.Cleanup(func() { signalProcess = kill })
			signalProcess = func(context.Context, int, syscall.Signal, func() error) error { return nil }

			var res RemediationResult
			if tc.check == "" {
				res, _ = h.operator(nil).QuarantineFindingFile(siteScanFinding(path, nil))
			} else {
				res = h.operator(nil).ApplyFix(t.Context(), tc.check, "", "PID: 4242", path)
			}
			if res.Success || res.Refused || !strings.Contains(res.Error, "item quarantined at") || !strings.Contains(res.Error, tc.want) {
				t.Errorf("result %+v, want an error with %q", res, tc.want)
			}
			if !directory && tc.want == refilled && !strings.Contains(res.Error, "another entry now occupies that name") {
				t.Errorf("earlier warning dropped: %q", res.Error)
			}
			if linked && !strings.Contains(res.Error, "other hard link") {
				t.Errorf("earlier warning dropped: %q", res.Error)
			}
			if tc.check == "backdoor_binary" && (!strings.Contains(res.Action, "killed PID 4242 and quarantined") || strings.Contains(res.Description, "not quarantined")) {
				t.Errorf("result denies the quarantine: %+v", res)
			}

			var recs []actionlog.Record
			for _, rec := range sink.records {
				if rec.Op == "respond.quarantine_file" {
					recs = append(recs, rec)
				}
			}
			if len(recs) != 1 || recs[0].Result != actionlog.Applied || recs[0].Error != res.Error || recs[0].RecoveryPath == "" {
				t.Errorf("records %+v, want one applied with the error", recs)
			}
			removed, remembered := RemovedFileAt(path)
			if remembered == directory || remembered && (removed.SHA256 != digest || removed.Action != "quarantine") {
				t.Errorf("remembered %v %+v, want digest %q", remembered, removed, digest)
			}
			if queued := len(queue.pending) == 1 && queue.pending[0].path == path; queued == directory {
				t.Errorf("companion sweeps %+v", queue.pending)
			}
		})
	}
}

func TestSiteConfigKeepsConcurrentEdit(t *testing.T) {
	for _, name := range []string{".htaccess", ".user.ini"} {
		t.Run(name, func(t *testing.T) {
			h := newSiteActionHost(t)
			withPerfFixRoots(t, t.TempDir())
			path := h.plant(t, h.p("var/www/c"), name)
			if name == ".user.ini" {
				if err := os.WriteFile(path, []byte("display_errors = On\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			edit := strings.Repeat("#", int(info.Size()))
			withSiteWriteAccess(t, func() error {
				if err := os.WriteFile(path, []byte(edit), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
					t.Fatal(err)
				}
				return nil
			})
			var res RemediationResult
			if name == ".htaccess" {
				res = h.operator(nil).ApplyFix(t.Context(), "htaccess_injection", "", "", path)
			} else {
				res = h.operator(nil).FixDisplayErrorsOn(path, fixPerfAllowedRoots)
			}
			// Only the .htaccess fix has made a backup by then.
			if res.Success || res.Error == "" || res.Refused != (name == ".user.ini") {
				t.Errorf("want a refusal, got %+v", res)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != edit {
				t.Errorf("concurrent edit lost: %q, %v", got, err)
			}
		})
	}
}

func TestSitePermissionsChangedDuringFix(t *testing.T) {
	for _, before := range []bool{true, false} {
		t.Run(map[bool]string{true: "before", false: "after"}[before], func(t *testing.T) {
			h := newSiteActionHost(t)
			path := h.plant(t, h.p("var/www/c"), "x.php")
			want := os.FileMode(0o666)
			if before {
				want = 0o600
				withSiteWriteAccess(t, func() error {
					if err := os.Chmod(path, want); err != nil {
						t.Fatal(err)
					}
					return nil
				})
			} else {
				withChmodFunc(t, func(f *os.File, mode os.FileMode) error {
					if err := f.Chmod(mode); err != nil {
						return err
					}
					return f.Chmod(want)
				})
			}
			res := h.operator(nil).ApplyFix(t.Context(), "world_writable_php", "", "", path)
			if res.Success || res.Error == "" || res.Refused != before {
				t.Errorf("changed permissions: %+v", res)
			}
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
				t.Errorf("want mode %o, got %v, %v", want, info, err)
			}
		})
	}
}

func TestSiteQuarantineReportsRecreatedName(t *testing.T) {
	h := newSiteActionHost(t)
	path := h.plant(t, h.p("var/www/c"), "x.php")
	prev := quarantineBeforeSourceSync
	t.Cleanup(func() { quarantineBeforeSourceSync = prev })
	quarantineBeforeSourceSync = func(string) error {
		return os.WriteFile(path, []byte("new file"), 0o600)
	}
	res := h.operator(nil).ApplyFix(t.Context(), "webshell", "", "", path)
	if res.Success || !strings.Contains(res.Error, "item quarantined") || len(h.quarantined(t)) != 2 {
		t.Errorf("want a warning and retained copy, got %+v", res)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "new file" {
		t.Errorf("new file: %q, %v", data, err)
	}
}

func TestSiteDisplayErrorsKeepsLargeINI(t *testing.T) {
	h := newSiteActionHost(t)
	withPerfFixRoots(t, t.TempDir())
	path := h.plant(t, h.p("var/www/c"), ".user.ini")
	prefix := ";" + strings.Repeat("x", htaccessMaxFileBytes) + "\n"
	if err := os.WriteFile(path, []byte(prefix+"display_errors = On\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := h.operator(nil).FixDisplayErrorsOn(path, fixPerfAllowedRoots)
	if !res.Success {
		t.Fatalf("fix: %+v", res)
	}
	if data, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(data), prefix) || !strings.HasSuffix(string(data), "display_errors = Off\n") {
		t.Errorf("unexpected INI after fix, size %d, %v", len(data), err)
	}
}

func TestSiteConfigReportsEditDuringSync(t *testing.T) {
	h := newSiteActionHost(t)
	path := h.plant(t, h.p("var/www/c"), ".htaccess")
	prev := syncCleanParent
	t.Cleanup(func() { syncCleanParent = prev })
	syncCleanParent = func(dir *safepath.Dir) error {
		if err := os.WriteFile(path, []byte(siteHtaccessBody), 0o644); err != nil {
			t.Fatal(err)
		}
		return prev(dir)
	}
	res := h.operator(nil).ApplyFix(t.Context(), "htaccess_injection", "", "", path)
	if res.Success || !strings.Contains(res.Error, "replacement installed") || len(h.quarantined(t)) != 2 {
		t.Errorf("want an error and retained backup, got %+v", res)
	}
	assertPlanted(t, path)
}
