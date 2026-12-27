package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/safepath"
)

// The account owns the patched directory, so it can put a link to another
// site there at any moment. Root must write only in the directory it checked.
func TestVirtualPatchStaysInCheckedDirectoryWhenItIsSwapped(t *testing.T) {
	for _, existing := range []string{"", "RewriteEngine On\n"} {
		root := vpTestEnv(t)
		dir := filepath.Join(root, "attacker", "d")
		victim := filepath.Join(root, "victim", "public_html")
		target := filepath.Join(dir, "dump.sql")
		mustWrite(t, target, "-- dump\n")
		mustWrite(t, filepath.Join(victim, "index.php"), "<?php\n")
		if existing != "" {
			mustWrite(t, filepath.Join(dir, ".htaccess"), existing)
		}
		swapped := false
		virtualPatchAfterBackupForTest = func() {
			swapped = true
			if err := os.Rename(dir, dir+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, dir); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { virtualPatchAfterBackupForTest = nil })

		res := VirtualPatchExposedFile(target)
		if !swapped {
			t.Fatalf("test did not reach the swap: %+v", res)
		}
		entries, err := os.ReadDir(victim)
		if err != nil || len(entries) != 1 {
			t.Errorf("patch wrote into another account: %v, error=%v, result=%+v", entries, err, res)
		}
		if res.Success || !strings.Contains(res.Error, "directory changed") {
			t.Errorf("patch of a swapped directory must be refused, got %+v", res)
		}
		// The checked directory is back in its original state.
		entries, err = os.ReadDir(dir + ".old")
		want := 1
		if existing != "" {
			want = 2
			if got := readFile(t, filepath.Join(dir+".old", ".htaccess")); got != existing {
				t.Errorf("original rules changed: %q", got)
			}
		}
		if err != nil || len(entries) != want {
			t.Errorf("rollback left files behind: %v, error=%v", entries, err)
		}
		if backups, err := os.ReadDir(htaccessBackupDirRoot); err != nil || len(backups) != 0 {
			t.Errorf("refused patch left a backup: %v, error=%v", backups, err)
		}
	}
}

// The exposed file and the .htaccess must come from one directory.
func TestVirtualPatchRefusesDirectorySwappedAfterPathCheck(t *testing.T) {
	root := vpTestEnv(t)
	dir := filepath.Join(root, "attacker", "d")
	target := filepath.Join(dir, "dump.sql")
	mustWrite(t, target, "-- dump\n")
	previous := fixAfterPathResolved
	t.Cleanup(func() { fixAfterPathResolved = previous })
	fixAfterPathResolved = func(string) {
		if err := os.Rename(dir, dir+".old"); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, target, "-- another dump\n")
	}

	if res := VirtualPatchExposedFile(target); res.Success {
		t.Errorf("patch accepted a directory that was not checked: %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".htaccess")); !os.IsNotExist(err) {
		t.Errorf("rule written in the unchecked directory: %v", err)
	}
}

func TestVirtualPatchRefusesSameFileInDifferentDirectory(t *testing.T) {
	root := vpTestEnv(t)
	dir := filepath.Join(root, "site", "public")
	target := filepath.Join(dir, "dump.sql")
	mustWrite(t, target, "-- dump\n")
	previous := fixAfterPathResolved
	t.Cleanup(func() { fixAfterPathResolved = previous })
	fixAfterPathResolved = func(string) {
		if err := os.Rename(dir, dir+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(dir+".old", "dump.sql"), target); err != nil {
			t.Fatal(err)
		}
	}
	if res := VirtualPatchExposedFile(target); res.Success || !strings.Contains(res.Error, "directory changed") {
		t.Errorf("wrong directory accepted: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(dir, ".htaccess")); !os.IsNotExist(err) {
		t.Errorf("patched replacement: %v", err)
	}
}

func TestVirtualPatchDoesNotFollowReplacedPluginParent(t *testing.T) {
	root := vpTestEnv(t)
	archive, _ := ai1wmSite(t, root)
	parent := filepath.Dir(filepath.Dir(archive))
	original := syncVirtualPatchDirectory
	t.Cleanup(func() { syncVirtualPatchDirectory = original })
	syncVirtualPatchDirectory = func(d *safepath.Dir) error {
		syncVirtualPatchDirectory = original
		if err := os.Rename(parent, parent+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(parent, 0755); err != nil {
			t.Fatal(err)
		}
		return original(d)
	}
	if res := VirtualPatchExposedFile(archive); res.Success || !strings.Contains(res.Error, "directory changed") {
		t.Errorf("replacement accepted: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(parent, ".htaccess")); !os.IsNotExist(err) {
		t.Errorf("patched replacement: %v", err)
	}
}

func TestVirtualPatchTempFailureKeepsReplacement(t *testing.T) {
	root := vpTestEnv(t)
	target := filepath.Join(root, "site", "dump.sql")
	mustWrite(t, target, "-- dump\n")
	var replacement string
	chownFunc = func(tmp *os.File, _, _ int) error {
		replacement = filepath.Join(filepath.Dir(target), filepath.Base(tmp.Name()))
		if err := os.Rename(replacement, replacement+".old"); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, replacement, "other file")
		return os.ErrPermission
	}
	res := VirtualPatchExposedFile(target)
	if res.Success || !strings.Contains(res.Error, "setting owner") {
		t.Fatalf("expected owner error: %+v", res)
	}
	if got := readFile(t, replacement); got != "other file" {
		t.Errorf("replacement changed: %q", got)
	}
}
