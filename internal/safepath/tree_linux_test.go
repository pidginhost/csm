//go:build linux

package safepath

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func openTestDir(t *testing.T, path string) *Dir {
	t.Helper()
	dir, err := OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	return dir
}

func TestTreeCopyMeasureLimits(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "deep", strings.Repeat("d/", maxTreeDepth)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "linked"), 0700); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(root, "linked", "a")
	if err := errors.Join(os.WriteFile(first, make([]byte, 1<<20), 0600), os.Link(first, filepath.Join(root, "linked", "b"))); err != nil {
		t.Fatal(err)
	}
	dir := openTestDir(t, root)
	for _, tc := range []struct {
		name string
		tree TreeCopy
		over bool
	}{
		{"deep", TreeCopy{}, false},
		{"deep", TreeCopy{MaxEntries: maxTreeDepth - 1}, true},
		{"linked", TreeCopy{MaxEntries: 1}, true},
		{"linked", TreeCopy{MaxEntries: 2, MaxBytes: 3 << 19}, false}, // One file with two names.
		{"linked", TreeCopy{MaxBytes: 1 << 19}, true},
	} {
		if _, err := tc.tree.Measure(dir, tc.name); errors.Is(err, ErrTreeLimit) != tc.over || !tc.over && err != nil {
			t.Errorf("%s with %d entries, %d bytes: %v, want over=%v", tc.name, tc.tree.MaxEntries, tc.tree.MaxBytes, err, tc.over)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "deep", strings.Repeat("d/", maxTreeDepth), "e"), 0700); err != nil {
		t.Fatal(err)
	}
	var tree TreeCopy
	if _, err := tree.Measure(dir, "deep"); !errors.Is(err, ErrTreeLimit) {
		t.Errorf("one level too deep: %v", err)
	}
	if err := tree.Copy(dir, "missing", dir, "copy"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing source: %v", err)
	}
}

// Remove must only ever delete the version that was copied.
func TestTreeCopyRemoveKeepsWhatHasNoCopy(t *testing.T) {
	root := t.TempDir()
	in := func(name string) string { return filepath.Join(root, "src", name) }
	if err := errors.Join(
		os.MkdirAll(in("same"), 0700), os.WriteFile(in("same/x"), []byte("x"), 0600),
		os.WriteFile(in("a"), []byte("linked"), 0600), os.Link(in("a"), in("b")),
		os.WriteFile(in("changed"), []byte("old"), 0600),
		os.MkdirAll(in("replaced"), 0700), os.WriteFile(in("replaced/y"), []byte("y"), 0600),
	); err != nil {
		t.Fatal(err)
	}
	dir := openTestDir(t, root)
	var tree TreeCopy
	if err := tree.Copy(dir, "src", dir, "dst"); err != nil {
		t.Fatal(err)
	}
	a, errA := os.Stat(filepath.Join(root, "dst", "a"))
	b, errB := os.Stat(filepath.Join(root, "dst", "b"))
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		t.Errorf("hard link not kept: %v, %v", errA, errB)
	}
	if err := errors.Join(
		os.WriteFile(in("changed"), []byte("new"), 0600),
		os.WriteFile(in("same/added"), nil, 0600),
		os.Rename(in("replaced"), filepath.Join(root, "elsewhere")),
		os.Mkdir(in("replaced"), 0700), os.WriteFile(in("replaced/y"), []byte("z"), 0600),
	); err != nil {
		t.Fatal(err)
	}
	left, err := tree.Remove(dir, "src")
	if left != 3 || err != nil {
		t.Errorf("left %d, %v; want the changed, added and replaced entry", left, err)
	}
	for name, want := range map[string]string{"changed": "new", "same/added": "", "replaced/y": "z"} {
		if data, err := os.ReadFile(in(name)); err != nil || string(data) != want {
			t.Errorf("%s = %q, %v", name, data, err)
		}
	}
	for _, name := range []string{"a", "b", "same/x"} {
		if _, err := os.Lstat(in(name)); !os.IsNotExist(err) {
			t.Errorf("%s has a copy but stays: %v", name, err)
		}
	}
}

func TestRemoveAllDoesNotFollowLinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	guard := filepath.Join(outside, "guard")
	if err := errors.Join(
		os.WriteFile(guard, []byte("keep"), 0600),
		os.MkdirAll(filepath.Join(root, "tree", "sub"), 0700),
		os.Symlink(outside, filepath.Join(root, "tree", "sub", "link")),
		os.Symlink(outside, filepath.Join(root, "link")),
	); err != nil {
		t.Fatal(err)
	}
	dir := openTestDir(t, root)
	for _, name := range []string{"tree", "link", "missing"} {
		if err := dir.RemoveAll(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if left, err := os.ReadDir(root); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
	if data, err := os.ReadFile(guard); err != nil || string(data) != "keep" {
		t.Errorf("file behind the link: %q, %v", data, err)
	}
}

// The service sandbox refuses setuid and setgid. Losing them is reported and
// does not keep the directory where it is.
func TestTreeCopyReportsWhatItCannotKeep(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := errors.Join(
		os.Mkdir(src, 0700), os.WriteFile(filepath.Join(src, "x"), nil, 0600), os.WriteFile(filepath.Join(src, "plain"), nil, 0640),
		os.Chmod(filepath.Join(src, "x"), os.ModeSetuid|0711), os.Chmod(src, os.ModeSetgid|0750),
	); err != nil {
		t.Fatal(err)
	}
	prev := fchmodat
	t.Cleanup(func() { fchmodat = prev })
	refused := unix.EPERM
	fchmodat = func(dir int, name string, mode uint32, flags int) error {
		if mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
			return refused
		}
		return prev(dir, name, mode, flags)
	}
	dir := openTestDir(t, root)
	var tree TreeCopy
	for range 2 { // The second pass must neither forget nor double the count.
		if err := tree.Copy(dir, "src", dir, "dst"); err != nil {
			t.Fatal(err)
		}
		if got := tree.NotKept(); got != "setuid or setgid permission on 2 entries" {
			t.Errorf("not kept = %q", got)
		}
	}
	for name, want := range map[string]os.FileMode{".": os.ModeDir | 0750, "x": 0711, "plain": 0640} {
		if info, err := os.Stat(filepath.Join(root, "dst", name)); err != nil || info.Mode() != want {
			t.Errorf("%s = %v, %v; want %v", name, info, err, want)
		}
	}
	refused = unix.EIO
	if err := (&TreeCopy{}).Copy(dir, "src", dir, "again"); !errors.Is(err, unix.EIO) {
		t.Errorf("storage failure lost: %v", err)
	}
}

// The filesystem of the copy can have lower limits than the source. What it
// refuses stays where it is, and nothing in the copy stands in for it.
func TestTreeCopyLeavesOutWhatDoesNotFit(t *testing.T) {
	root := t.TempDir()
	src, dst := filepath.Join(root, "src"), filepath.Join(root, "dst")
	if err := errors.Join(
		os.MkdirAll(filepath.Join(src, "sub"), 0700), os.WriteFile(filepath.Join(src, "sub", "page"), []byte("page"), 0600),
		os.WriteFile(filepath.Join(src, "sub", "big"), nil, 0600), os.Truncate(filepath.Join(src, "sub", "big"), 1<<20),
		os.Symlink(strings.Repeat("x", 2000), filepath.Join(src, "link")), os.Symlink("page", filepath.Join(src, "short")),
	); err != nil {
		t.Fatal(err)
	}
	prevTruncate, prevSymlink := truncateFile, symlinkat
	t.Cleanup(func() { truncateFile, symlinkat = prevTruncate, prevSymlink })
	refused := unix.EFBIG
	truncateFile = func(f *os.File, size int64) error {
		if size > 1<<10 {
			return &os.PathError{Op: "truncate", Path: f.Name(), Err: refused}
		}
		return prevTruncate(f, size)
	}
	symlinkat = func(target string, dir int, name string) error {
		if len(target) > 1023 {
			return unix.ENAMETOOLONG
		}
		return prevSymlink(target, dir, name)
	}
	dir := openTestDir(t, root)
	var tree TreeCopy
	for range 2 { // The second pass tries again and counts anew.
		if err := tree.Copy(dir, "src", dir, "dst"); err != nil || tree.Missed() != 2 {
			t.Fatalf("copy: %v, missed %d, want 2", err, tree.Missed())
		}
	}
	for _, name := range []string{"sub/big", "link"} {
		if _, err := os.Lstat(filepath.Join(dst, name)); !os.IsNotExist(err) {
			t.Errorf("copy holds a stand-in for %s: %v", name, err)
		}
	}
	if left, err := tree.Remove(dir, "src"); left != 2 || err != nil {
		t.Errorf("left %d, %v; want 2", left, err)
	}
	for name, want := range map[string]bool{"sub/big": true, "link": true, "sub/page": false, "short": false} {
		if _, err := os.Lstat(filepath.Join(src, name)); os.IsNotExist(err) == want {
			t.Errorf("%s stays = %v, want %v", name, !want, want)
		}
	}
	// A storage failure is no property of the file.
	refused = unix.EIO
	if err := (&TreeCopy{}).Copy(dir, "src", dir, "again"); !errors.Is(err, unix.EIO) {
		t.Errorf("storage failure lost: %v", err)
	}
}

func TestSyncTreeReportsFailedWrites(t *testing.T) {
	root := t.TempDir()
	tree := filepath.Join(root, "tree")
	if err := errors.Join(
		os.MkdirAll(filepath.Join(tree, "sub"), 0700), os.WriteFile(filepath.Join(tree, "sub", "x"), []byte("x"), 0600), os.WriteFile(filepath.Join(tree, "y"), []byte("y"), 0600),
		unix.Mkfifo(filepath.Join(tree, "pipe"), 0600), os.Symlink("/missing", filepath.Join(tree, "link")),
	); err != nil {
		t.Fatal(err)
	}
	dir := openTestDir(t, root)
	if err := dir.SyncTree("tree"); err != nil {
		t.Fatal(err)
	}
	prevAll, prevFile := syncFilesystem, fileWriteError
	t.Cleanup(func() { syncFilesystem, fileWriteError = prevAll, prevFile })
	checked := 0
	fileWriteError = func(fd int) error {
		checked++
		if checked == 2 {
			return unix.EIO
		}
		return prevFile(fd)
	}
	if err := dir.SyncTree("tree"); !errors.Is(err, unix.EIO) || checked != 2 {
		t.Errorf("failed write of one file: %v after %d files", err, checked)
	}
	syncFilesystem = func(int) error { return unix.ENOSPC }
	if err := dir.SyncTree("tree"); !errors.Is(err, unix.ENOSPC) || checked != 2 {
		t.Errorf("failed sync: %v after %d files", err, checked)
	}
}
