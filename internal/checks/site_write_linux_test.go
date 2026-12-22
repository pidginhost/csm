//go:build linux

package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	for _, check := range []string{"phishing_directory", "webshell", "htaccess_handler_abuse"} {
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

// A replacement is already installed by the time the directory is synced.
// Keep the backup and report what changed if the file is no longer there.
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

func TestSiteWriteChecksInstalledFile(t *testing.T) {
	h := newSiteActionHost(t)
	parent := h.p("var/www/c/deep")
	path := h.plant(t, parent, ".htaccess")
	syncDir := syncCleanParent
	t.Cleanup(func() { syncCleanParent = syncDir })
	syncCleanParent = func(dir *safepath.Dir) error {
		return errors.Join(os.Rename(parent, parent+".old"), syncDir(dir))
	}
	res := h.operator(nil).ApplyFix(t.Context(), "htaccess_injection", "", "", path)
	if res.Success || !strings.Contains(res.Error, "replacement installed") || len(h.quarantined(t)) != 2 {
		t.Errorf("want an error and retained backup, got %+v", res)
	}
	if data, err := os.ReadFile(filepath.Join(parent+".old", ".htaccess")); err != nil || string(data) == siteHtaccessBody {
		t.Fatalf("want the installed file, got %q, %v", data, err)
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
