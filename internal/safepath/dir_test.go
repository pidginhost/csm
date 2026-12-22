package safepath

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTargetPinsParentAcrossAncestorSwap(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	parent := filepath.Join(root, "account")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{parent, outside} {
		if opErr := os.MkdirAll(dir, 0700); opErr != nil {
			t.Fatal(opErr)
		}
	}
	target, err := OpenTarget(root, "account/file", false)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if opErr := os.Rename(parent, parent+".old"); opErr != nil {
		t.Fatal(opErr)
	}
	if opErr := os.Symlink(outside, parent); opErr != nil {
		t.Fatal(opErr)
	}
	if opErr := target.Check(); opErr == nil {
		t.Fatal("replaced parent passed identity check")
	}
	file, err := target.Parent.OpenFile(target.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, opErr := file.WriteString("pinned content"); opErr != nil {
		t.Fatal(opErr)
	}
	if opErr := file.Close(); opErr != nil {
		t.Fatal(opErr)
	}
	got, err := os.ReadFile(filepath.Join(parent+".old", "file"))
	if err != nil || string(got) != "pinned content" {
		t.Fatalf("pinned write = %q, %v", got, err)
	}
	if opErr := target.Parent.RenameTo("file", target.Parent, "renamed"); opErr != nil {
		t.Fatal(opErr)
	}
	if opErr := target.Parent.Remove("renamed"); opErr != nil {
		t.Fatal(opErr)
	}
	for _, dir := range []string{parent + ".old", outside} {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Errorf("directory after pinned rename/removal: %s: %v, %v", dir, entries, err)
		}
	}
}

func TestTargetRejectsSymlinksAndCreatesMissingParents(t *testing.T) {
	root := t.TempDir()
	if opErr := os.Mkdir(filepath.Join(root, "other"), 0700); opErr != nil {
		t.Fatal(opErr)
	}
	if opErr := os.Symlink("other", filepath.Join(root, "account")); opErr != nil {
		t.Fatal(opErr)
	}
	if target, err := OpenTarget(root, "account/missing/file", true); err == nil {
		target.Close()
		t.Fatal("same-root ancestor symlink accepted")
	}
	if _, opErr := os.Stat(filepath.Join(root, "other", "missing")); !os.IsNotExist(opErr) {
		t.Fatalf("created a directory through a symlink: %v", opErr)
	}
	target, err := OpenTarget(root, "new/deep/file", true)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if opErr := target.Check(); opErr != nil {
		t.Fatal(opErr)
	}
	if opErr := os.Symlink(filepath.Join(root, "other"), filepath.Join(root, "new", "deep", "file")); opErr != nil {
		t.Fatal(opErr)
	}
	if file, err := target.Parent.OpenFile(target.Name, os.O_RDONLY, 0); err == nil {
		_ = file.Close()
		t.Fatal("final symlink accepted")
	}
}

func TestRenameDoesNotReplaceDirectory(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"source", "destination"} {
		if opErr := os.Mkdir(filepath.Join(root, name), 0700); opErr != nil {
			t.Fatal(opErr)
		}
	}
	dir, err := OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	before, err := dir.Stat("destination")
	if err != nil {
		t.Fatal(err)
	}
	if opErr := dir.RenameTo("source", dir, "destination"); !os.IsExist(opErr) {
		t.Fatalf("rename over empty directory = %v, want conflict", opErr)
	}
	after, err := dir.Stat("destination")
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("existing directory replaced: %v", err)
	}
	if opErr := dir.RenameTo("source", dir, "new"); opErr != nil {
		t.Fatal(opErr)
	}
	if _, opErr := dir.Stat("source"); !os.IsNotExist(opErr) {
		t.Fatalf("source remains after rename: %v", opErr)
	}
	if info, err := dir.Stat("new"); err != nil || !info.IsDir() {
		t.Fatalf("directory rename failed: %v, %v", info, err)
	}
}

func TestPrivateTempPinsTransactionNames(t *testing.T) {
	root := t.TempDir()
	parent, err := OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	stage, name, err := parent.CreatePrivateTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stage.Close() }()
	info, err := os.Stat(filepath.Join(root, name))
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("staging directory is not private: %v, %v", info, err)
	}
	if opErr := os.Rename(filepath.Join(root, name), filepath.Join(root, "moved")); opErr != nil {
		t.Fatal(opErr)
	}
	if opErr := os.Symlink(".", filepath.Join(root, name)); opErr != nil {
		t.Fatal(opErr)
	}
	file, err := stage.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	if opErr := file.Close(); opErr != nil {
		t.Fatal(opErr)
	}
	if _, err := os.Stat(filepath.Join(root, "moved", file.Name())); err != nil {
		t.Fatalf("staged file escaped pinned directory: %v", err)
	}
	if err := parent.RemoveDir("moved"); err == nil {
		t.Fatal("removed a nonempty recovery directory")
	}
	if opErr := stage.Remove(file.Name()); opErr != nil {
		t.Fatal(opErr)
	}
	if opErr := parent.RemoveDir("moved"); opErr != nil {
		t.Fatal(opErr)
	}
	if err := parent.RemoveDir(name); err == nil {
		t.Fatal("followed a replacement symlink during cleanup")
	}
}

func TestReplaceToOverwritesWithoutFollowingDestinationSymlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "src"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "dst")); err != nil {
		t.Fatal(err)
	}
	dir, err := OpenDir(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()

	if opErr := dir.ReplaceTo("src", dir, "dst"); opErr != nil {
		t.Fatal(opErr)
	}

	info, err := os.Lstat(filepath.Join(base, "dst"))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("destination after replace: %v, %v", info, err)
	}
	if got, err := os.ReadFile(filepath.Join(base, "dst")); err != nil || string(got) != "new" {
		t.Fatalf("destination content = %q, %v", got, err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "outside" {
		t.Fatalf("symlink target changed: %q, %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(base, "src")); !os.IsNotExist(err) {
		t.Fatalf("source name still present: %v", err)
	}
}

func TestDirReadlinkReturnsTargetWithoutFollowing(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(".elsewhere", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDirNoFollow(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if got, err := d.Readlink("link"); err != nil || got != ".elsewhere" {
		t.Fatalf("Readlink(link) = %q, %v; want the dangling target unchanged", got, err)
	}
	for _, name := range []string{"file", "missing", "../link", ""} {
		if got, err := d.Readlink(name); err == nil {
			t.Fatalf("Readlink(%q) = %q, want an error", name, got)
		}
	}
}

// The caller checks who the root belongs to before anything is created, so
// a directory swapped in at the root's path must stay untouched.
func TestOpenTargetInCreatesParentsOnlyInPinnedRoot(t *testing.T) {
	base := t.TempDir()
	rootPath := filepath.Join(base, "root")
	if err := os.Mkdir(rootPath, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := OpenDir(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if renameErr := os.Rename(rootPath, rootPath+".old"); renameErr != nil {
		t.Fatal(renameErr)
	}
	if mkdirErr := os.Mkdir(rootPath, 0700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}

	if target, openErr := OpenTargetIn(root, "missing/file", false); openErr == nil {
		target.Close()
		t.Fatal("missing parent opened without permission to create it")
	}
	for _, relative := range []string{".", "../file", "/file", "missing//file"} {
		if target, openErr := OpenTargetIn(root, relative, true); openErr == nil {
			target.Close()
			t.Fatalf("relative path %q accepted", relative)
		}
	}
	target, err := OpenTargetIn(root, "missing/deep/file", true)
	if err != nil {
		t.Fatal(err)
	}
	if info, statErr := os.Stat(filepath.Join(rootPath+".old", "missing/deep")); statErr != nil || !info.IsDir() {
		t.Fatalf("parents not created in the pinned root: %v", statErr)
	}
	if entries, readErr := os.ReadDir(rootPath); readErr != nil || len(entries) != 0 {
		t.Fatalf("replacement root changed: %v, %v", entries, readErr)
	}
	if checkErr := target.Check(); checkErr != nil {
		t.Fatal(checkErr)
	}
	// The caller keeps its own handle on the root.
	target.Close()
	if _, infoErr := root.Info(); infoErr != nil {
		t.Fatalf("target closed the caller's root: %v", infoErr)
	}
}

func TestWriteAccessReportsRefusal(t *testing.T) {
	path := t.TempDir()
	dir, err := OpenDirNoFollow(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.WriteAccess(); err != nil {
		t.Fatalf("writable directory: %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	if err := os.Chmod(path, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o700) })
	if err := dir.WriteAccess(); !errors.Is(err, unix.EACCES) {
		t.Fatalf("read-only directory: %v", err)
	}
}
