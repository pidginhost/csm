package safepath

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTreeCopyCountsUnchangedData(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := errors.Join(os.Mkdir(src, 0700), os.WriteFile(filepath.Join(src, "first"), make([]byte, 1<<16), 0600)); err != nil {
		t.Fatal(err)
	}
	tree := TreeCopy{MaxBytes: 1 << 16}
	dir := openTestDir(t, root)
	if err := tree.Copy(dir, "src", dir, "dst"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "second"), make([]byte, 1<<16), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tree.Copy(dir, "src", dir, "dst"); !errors.Is(err, ErrTreeLimit) {
		t.Errorf("two files over the limit: %v", err)
	}
}

func TestTreeCopyKeepsLateHardLinkWrite(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	first := filepath.Join(src, "first")
	second := filepath.Join(src, "second")
	stamp := time.Unix(1600000000, 0)
	if err := errors.Join(os.Mkdir(src, 0700), os.WriteFile(first, []byte("old"), 0600), os.Link(first, second), os.Chtimes(first, stamp, stamp)); err != nil {
		t.Fatal(err)
	}
	var tree TreeCopy
	dir := openTestDir(t, root)
	if err := tree.Copy(dir, "src", dir, "dst"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if err := errors.Join(os.WriteFile(first, []byte("new"), 0600), os.Chtimes(first, stamp, stamp)); err != nil {
		t.Fatal(err)
	}
	if left, err := tree.Remove(dir, "src"); err != nil || left != 2 {
		t.Errorf("left %d, %v", left, err)
	}
	for _, name := range []string{first, second} {
		if data, err := os.ReadFile(name); err != nil || string(data) != "new" {
			t.Errorf("lost write to %s: %v", name, err)
		}
	}
}

func TestTreeCopyKeepsLinkedSpecialFiles(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := errors.Join(os.Mkdir(src, 0700), unix.Mkfifo(filepath.Join(src, "pipe"), 0600), os.Symlink("missing", filepath.Join(src, "link"))); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pipe", "link"} {
		if err := os.Link(filepath.Join(src, name), filepath.Join(src, name+"2")); err != nil {
			t.Fatal(err)
		}
	}
	var tree TreeCopy
	dir := openTestDir(t, root)
	if err := tree.Copy(dir, "src", dir, "dst"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pipe", "link"} {
		a, e := os.Lstat(filepath.Join(root, "dst", name))
		b, f := os.Lstat(filepath.Join(root, "dst", name+"2"))
		if e != nil || f != nil || !os.SameFile(a, b) {
			t.Errorf("%s link not preserved: %v, %v", name, e, f)
		}
	}
	if left, err := tree.Remove(dir, "src"); err != nil || left != 0 {
		t.Errorf("left %d, %v", left, err)
	}
}

func TestTreeCopyCountsAllocatedBlocksOnEveryPass(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	name := filepath.Join(src, "first")
	if err := errors.Join(os.Mkdir(src, 0700), os.WriteFile(name, []byte("x"), 0600)); err != nil {
		t.Fatal(err)
	}
	dir := openTestDir(t, root)
	var tree TreeCopy
	size, err := tree.Measure(dir, "src")
	if err != nil || size <= 1 {
		t.Fatalf("allocated size %d, %v", size, err)
	}
	tree.MaxBytes = size - 1
	if err := tree.Copy(dir, "src", dir, "dst"); !errors.Is(err, ErrTreeLimit) {
		t.Errorf("allocated blocks over limit: %v", err)
	}
}
