//go:build linux

package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/safepath"
)

// treeMounts returns a phishing directory and a quarantine that no rename can
// connect. /dev/shm is a separate mount on every Linux host and container.
func treeMounts(t *testing.T) (dir, qdir string) {
	t.Helper()
	root := t.TempDir()
	qdir, err := os.MkdirTemp("/dev/shm", "csm-quarantine-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(qdir) })
	probe := filepath.Join(root, "probe")
	if err = os.Mkdir(probe, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(probe, filepath.Join(qdir, "probe")); !errors.Is(err, unix.EXDEV) {
		t.Fatalf("TMPDIR and /dev/shm must be separate mounts: %v", err)
	}
	if err = os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	prev, prevRoots := quarantineDir, fixQuarantineAllowedRoots
	quarantineDir, fixQuarantineAllowedRoots = qdir, []string{root}
	t.Cleanup(func() { quarantineDir, fixQuarantineAllowedRoots = prev, prevRoots })
	dir = filepath.Join(root, "public_html", "login-verify")
	if err = os.MkdirAll(filepath.Join(dir, "assets", "empty"), 0755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"index.php": "<?php // fake login", "assets/style.css": "body{}"} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, qdir
}

func fixTree(t *testing.T, dir string) RemediationResult {
	t.Helper()
	return SiteTarget{}.ApplyFix(t.Context(), "phishing_directory", "", "", dir)
}

// treeSnapshot describes every entry with all that a move has to keep. Hard
// links appear as the first name of their file.
func treeSnapshot(t *testing.T, root string) []string {
	t.Helper()
	var all []string
	first := map[uint64]string{}
	err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		rel, _ := filepath.Rel(root, path)
		line := fmt.Sprintf("%q %v %d:%d %d", rel, info.Mode(), st.Uid, st.Gid, info.ModTime().UnixNano())
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, linkErr := os.Readlink(path)
			line += " -> " + target
			err = linkErr
		case info.Mode().IsRegular():
			data, readErr := os.ReadFile(path)
			line += fmt.Sprintf(" %d %x", info.Size(), hashBytes(data))
			if st.Nlink > 1 {
				if first[st.Ino] == "" {
					first[st.Ino] = rel
				}
				line += " = " + first[st.Ino]
			}
			value := make([]byte, 64)
			if n, attrErr := unix.Lgetxattr(path, "user.csm-test", value); attrErr == nil {
				line += " user.csm-test=" + string(value[:n])
			}
			err = readErr
		}
		all = append(all, line)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// onlyQuarantined checks that dir is gone with nothing left next to it, and
// returns the entry in qdir.
func onlyQuarantined(t *testing.T, dir, qdir string) string {
	t.Helper()
	if left, err := os.ReadDir(filepath.Dir(dir)); err != nil || len(left) != 0 {
		t.Fatalf("left at the original place: %v, %v", left, err)
	}
	entries, err := filepath.Glob(filepath.Join(qdir, "*"))
	if err != nil || len(entries) != 2 || entries[1] != entries[0]+".meta" {
		t.Fatalf("quarantine holds %v, %v; want the directory and its record", entries, err)
	}
	return entries[0]
}

func requireUntouched(t *testing.T, dir, qdir string, before []string) {
	t.Helper()
	if got := treeSnapshot(t, dir); !slices.Equal(got, before) {
		t.Errorf("directory changed:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(before, "\n"))
	}
	if left, err := os.ReadDir(filepath.Dir(dir)); err != nil || len(left) != 1 {
		t.Errorf("next to the directory: %v, %v", left, err)
	}
	if left, err := os.ReadDir(qdir); err != nil || len(left) != 0 {
		t.Errorf("refused move left %v, %v in the quarantine", left, err)
	}
}

func TestQuarantineDirectoryAcrossMounts(t *testing.T) {
	dir, qdir := treeMounts(t)
	in := func(name string) string { return filepath.Join(dir, name) }
	odd := "assets/odd \n\xffname"
	steps := []error{
		os.WriteFile(in(odd), []byte("odd"), 0600),
		os.Symlink("/etc/passwd", in("assets/passwd")),
		os.Symlink("missing", in("dangling")),
		os.Symlink("/etc", in("etc")),
		unix.Mkfifo(in("pipe"), 0622),
		unix.Mknod(in("socket"), unix.S_IFSOCK|0600, 0),
		os.WriteFile(in("shared"), []byte("two names"), 0640),
		os.Link(in("shared"), in("assets/shared-again")),
		os.WriteFile(in("noread"), []byte("secret"), 0600),
		unix.Setxattr(in("shared"), "user.csm-test", []byte("kept"), 0),
		os.Chmod(in("assets/empty"), os.ModeSticky|0777),
		os.Chmod(in("assets"), os.ModeSetgid|0750),
		os.Chmod(in("shared"), os.ModeSetuid|0640),
	}
	// A file that is mostly a hole takes no space, whatever its size says.
	sparse, err := os.Create(in("sparse"))
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := sparse.WriteAt([]byte("tail"), 64<<20)
	steps = append(steps, writeErr, sparse.Truncate(65<<20), sparse.Close())
	if err = errors.Join(steps...); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2024, 2, 3, 4, 5, 6, 123456789, time.UTC)
	for i, name := range []string{"index.php", "dangling", "pipe", "shared", "assets/style.css", "assets/empty", "assets", "."} {
		ts := unix.NsecToTimespec(stamp.Add(time.Duration(i) * time.Hour).UnixNano())
		if err = unix.UtimesNanoAt(unix.AT_FDCWD, in(name), []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			t.Fatal(err)
		}
	}
	prev := quarantineTreeMaxBytes
	quarantineTreeMaxBytes = 1 << 20
	t.Cleanup(func() { quarantineTreeMaxBytes = prev })
	before := treeSnapshot(t, dir)

	res := fixTree(t, dir)
	if !res.Success || strings.Contains(res.Description, "Warning") {
		t.Fatalf("fix = %+v", res)
	}
	item := onlyQuarantined(t, dir, qdir)
	if got := treeSnapshot(t, item); !slices.Equal(got, before) {
		t.Errorf("quarantined tree:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(before, "\n"))
	}
	info, err := os.Stat(filepath.Join(item, "sparse"))
	if err != nil {
		t.Fatal(err)
	}
	if used := info.Sys().(*syscall.Stat_t).Blocks * 512; used > 1<<20 {
		t.Errorf("sparse file takes %d bytes in the quarantine", used)
	}
}

func TestQuarantineDirectoryAcrossMountsRefusesOverLimit(t *testing.T) {
	for _, limit := range []string{"entries", "bytes", "free space"} {
		t.Run(limit, func(t *testing.T) {
			dir, qdir := treeMounts(t)
			entries, size, free := quarantineTreeMaxEntries, quarantineTreeMaxBytes, quarantineFreeSpace
			t.Cleanup(func() {
				quarantineTreeMaxEntries, quarantineTreeMaxBytes, quarantineFreeSpace = entries, size, free
			})
			switch limit {
			case "entries":
				quarantineTreeMaxEntries = 3
			case "bytes":
				quarantineTreeMaxBytes = 1 << 20
				if err := os.WriteFile(filepath.Join(dir, "big"), make([]byte, 2<<20), 0600); err != nil {
					t.Fatal(err)
				}
			case "free space":
				quarantineFreeSpace = func(string) (uint64, error) { return 1, nil }
			}
			before := treeSnapshot(t, dir)
			res := fixTree(t, dir)
			if res.Success || res.Refused != (limit != "free space") || !strings.Contains(res.Error, "Nothing was moved") {
				t.Errorf("fix = %+v, want a refusal before the move", res)
			}
			requireUntouched(t, dir, qdir, before)
		})
	}
}

func onTreeHook(t *testing.T, hook *func(string), fn func(path string)) {
	t.Helper()
	prev := *hook
	ran := false
	*hook = func(path string) { ran = true; fn(path) }
	t.Cleanup(func() {
		*hook = prev
		if !ran {
			t.Error("the hook never ran")
		}
	})
}

func TestQuarantineDirectoryAcrossMountsSwappedName(t *testing.T) {
	for _, with := range []string{"symlink", "directory"} {
		t.Run(with, func(t *testing.T) {
			dir, qdir := treeMounts(t)
			outside := t.TempDir()
			guard := filepath.Join(outside, "index.php")
			if err := os.WriteFile(guard, []byte("not yours"), 0600); err != nil {
				t.Fatal(err)
			}
			moved := filepath.Join(t.TempDir(), "moved")
			onTreeHook(t, &quarantineTreeCopied, func(string) {
				err := os.Rename(dir, moved)
				if with == "symlink" {
					err = errors.Join(err, os.Symlink(outside, dir))
				} else {
					err = errors.Join(err, os.Mkdir(dir, 0700), os.WriteFile(filepath.Join(dir, "index.php"), []byte("other"), 0600))
				}
				if err != nil {
					t.Error(err)
				}
			})
			res := fixTree(t, dir)
			if res.Success || !res.Refused || !strings.Contains(res.Error, "changed during capture") {
				t.Errorf("fix = %+v, want a refusal", res)
			}
			if data, err := os.ReadFile(guard); err != nil || string(data) != "not yours" {
				t.Errorf("file behind the link: %q, %v", data, err)
			}
			info, err := os.Lstat(dir)
			if err != nil || (info.Mode()&os.ModeSymlink != 0) != (with == "symlink") {
				t.Errorf("replacement was not put back: %v, %v", info, err)
			}
			if left, err := os.ReadDir(filepath.Dir(dir)); err != nil || len(left) != 1 {
				t.Errorf("next to the replacement: %v, %v", left, err)
			}
			if left, err := os.ReadDir(qdir); err != nil || len(left) != 0 {
				t.Errorf("quarantine holds %v, %v", left, err)
			}
		})
	}
}

// Until the name is taken away the account can change everything inside.
func TestQuarantineDirectoryAcrossMountsTakesTheLastVersion(t *testing.T) {
	dir, qdir := treeMounts(t)
	outside := t.TempDir()
	guard := filepath.Join(outside, "style.css")
	if err := os.WriteFile(guard, []byte("not yours"), 0600); err != nil {
		t.Fatal(err)
	}
	in := func(name string) string { return filepath.Join(dir, name) }
	if err := errors.Join(
		os.WriteFile(in("one"), []byte("linked"), 0600), os.Link(in("one"), in("two")),
		os.Mkdir(in("was-dir"), 0700), os.WriteFile(in("was-dir/x"), nil, 0600),
		os.WriteFile(in("was-file"), nil, 0600),
	); err != nil {
		t.Fatal(err)
	}
	var want []string
	onTreeHook(t, &quarantineTreeCopied, func(string) {
		err := errors.Join(
			os.WriteFile(in("index.php"), []byte("<?php // CHANGED?? "), 0644),
			os.WriteFile(in("added.php"), []byte("added"), 0644),
			// The copy already has a real directory under this name.
			os.RemoveAll(in("assets")), os.Symlink(outside, in("assets")),
			os.Remove(in("one")), os.WriteFile(in("one"), []byte("other!"), 0600),
			os.RemoveAll(in("was-dir")), os.WriteFile(in("was-dir"), []byte("file"), 0600),
			os.Remove(in("was-file")), os.Mkdir(in("was-file"), 0700), os.WriteFile(in("was-file/x"), nil, 0600),
		)
		if err != nil {
			t.Error(err)
		}
		want = treeSnapshot(t, dir)
	})
	if res := fixTree(t, dir); !res.Success {
		t.Fatalf("fix = %+v", res)
	}
	item := onlyQuarantined(t, dir, qdir)
	if got := treeSnapshot(t, item); !slices.Equal(got, want) {
		t.Errorf("quarantined tree:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if data, err := os.ReadFile(guard); err != nil || string(data) != "not yours" {
		t.Errorf("file behind the link: %q, %v", data, err)
	}
}

// A process with the tree open keeps its access after the capture. What it
// changes past the last copy must stay, off the site.
func TestQuarantineDirectoryAcrossMountsKeepsLateWrites(t *testing.T) {
	dir, qdir := treeMounts(t)
	writer, err := os.OpenFile(filepath.Join(dir, "index.php"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	sync := syncQuarantineDirectory
	t.Cleanup(func() { syncQuarantineDirectory = sync })
	syncQuarantineDirectory = func(d *safepath.Dir) error {
		syncQuarantineDirectory = sync
		if _, writeErr := writer.WriteString("late"); writeErr != nil {
			t.Error(writeErr)
		}
		return sync(d)
	}
	res := fixTree(t, dir)
	if res.Success || res.Refused || res.Action == "" || !strings.Contains(res.Error, "1 entries changed") {
		t.Errorf("fix = %+v, want a move that names the entry left behind", res)
	}
	kept, err := filepath.Glob(filepath.Join(filepath.Dir(dir), ".csm-restore-*", safepath.StagedTree, "*"))
	if err != nil || len(kept) != 1 || !strings.Contains(res.Error, filepath.Dir(filepath.Dir(kept[0]))) {
		t.Fatalf("kept %v, %v; want only the changed file in the directory of %q", kept, err, res.Error)
	}
	if data, readErr := os.ReadFile(kept[0]); readErr != nil || !strings.HasSuffix(string(data), "late") {
		t.Errorf("late write lost: %q, %v", data, readErr)
	}
	if info, statErr := os.Stat(filepath.Dir(filepath.Dir(kept[0]))); statErr != nil || info.Mode().Perm() != 0700 {
		t.Errorf("remaining entries are not private: %v, %v", info, statErr)
	}
	if _, statErr := os.Lstat(dir); !os.IsNotExist(statErr) {
		t.Errorf("directory is still online: %v", statErr)
	}
	items, err := filepath.Glob(filepath.Join(qdir, "*", "index.php"))
	if err != nil || len(items) != 1 {
		t.Errorf("quarantined copy: %v, %v", items, err)
	}
}

// An account can hold a file back with a lease. That must not keep the rest
// of the directory online.
func TestQuarantineDirectoryAcrossMountsWithLeasedFile(t *testing.T) {
	dir, _ := treeMounts(t)
	leased, err := os.OpenFile(filepath.Join(dir, "index.php"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer leased.Close()
	if err := acquireQuarantineLease(leased); err != nil {
		t.Skipf("filesystem without leases: %v", err)
	}
	res := fixTree(t, dir)
	if res.Success || res.Action == "" || !strings.Contains(res.Error, "1 entries") {
		t.Errorf("fix = %+v, want a move that names the entry left behind", res)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Errorf("directory is still online: %v", err)
	}
	if kept, err := filepath.Glob(filepath.Join(filepath.Dir(dir), ".csm-restore-*", safepath.StagedTree, "index.php")); err != nil || len(kept) != 1 {
		t.Errorf("leased file lost: %v, %v", kept, err)
	}
}

// A sparse file takes no space, so an account can make one that the
// filesystem of the quarantine cannot hold. The rest must still go offline.
func TestQuarantineDirectoryAcrossMountsWithOversizedFile(t *testing.T) {
	treeMounts(t)
	qdir := t.TempDir()
	quarantineDir = qdir
	root, err := os.MkdirTemp("/dev/shm", "csm-oversized-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	fixQuarantineAllowedRoots = []string{root}
	const size = 17 << 40
	probe := filepath.Join(qdir, "probe")
	if err = os.WriteFile(probe, nil, 0600); err != nil {
		t.Fatal(err)
	}
	probeErr := os.Truncate(probe, size)
	if err = os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "public_html", "login-verify")
	big := filepath.Join(dir, "big")
	if err = errors.Join(os.MkdirAll(dir, 0755), os.WriteFile(filepath.Join(dir, "index.php"), []byte("page"), 0644), os.WriteFile(big, nil, 0644), os.Truncate(big, size)); err != nil {
		t.Fatal(err)
	}
	res := fixTree(t, dir)
	if _, statErr := os.Lstat(dir); !os.IsNotExist(statErr) {
		t.Fatalf("directory is still online: %v, fix = %+v", statErr, res)
	}
	if page, globErr := filepath.Glob(filepath.Join(qdir, "*", "index.php")); globErr != nil || len(page) != 1 {
		t.Errorf("quarantined page: %v, %v", page, globErr)
	}
	if probeErr == nil {
		return // This filesystem holds it. TestTreeCopyLeavesOutWhatDoesNotFit covers the rest.
	}
	if res.Success || res.Action == "" || !strings.Contains(res.Error, "1 entries") {
		t.Errorf("fix = %+v, want a move that names the entry left behind", res)
	}
	if left, globErr := filepath.Glob(filepath.Join(qdir, "*", "big")); globErr != nil || len(left) != 0 {
		t.Errorf("quarantine holds an empty stand-in: %v, %v", left, globErr)
	}
	kept, err := filepath.Glob(filepath.Join(filepath.Dir(dir), ".csm-restore-*", safepath.StagedTree, "*"))
	if err != nil || len(kept) != 1 || filepath.Base(kept[0]) != "big" {
		t.Errorf("kept %v, %v; want only the oversized file", kept, err)
	}
}

func TestQuarantineDirectoryAcrossMountsPutsTheOriginalBack(t *testing.T) {
	for _, phase := range []string{"limit", "copy-sync", "destination-sync", "source-sync", "recreated name"} {
		t.Run(phase, func(t *testing.T) {
			dir, qdir := treeMounts(t)
			before := treeSnapshot(t, dir)
			sync, syncCopy, entries := syncQuarantineDirectory, syncQuarantineCopy, quarantineTreeMaxEntries
			t.Cleanup(func() {
				syncQuarantineDirectory, syncQuarantineCopy, quarantineTreeMaxEntries = sync, syncCopy, entries
			})
			copySyncs := 0
			syncQuarantineCopy = func(d *safepath.Dir, name string) error {
				copySyncs++
				// With many files this takes long, so the page must be gone.
				if _, err := os.Lstat(dir); phase != "recreated name" && !os.IsNotExist(err) {
					t.Errorf("synced while the directory is online: %v", err)
				}
				if phase == "copy-sync" {
					return syscall.EIO
				}
				return syncCopy(d, name)
			}
			syncs := 0
			syncQuarantineDirectory = func(d *safepath.Dir) error {
				syncs++
				if phase == "destination-sync" || phase == "source-sync" && syncs == 2 {
					return syscall.EIO
				}
				return sync(d)
			}
			onTreeHook(t, &quarantineTreeCaptured, func(path string) {
				if phase == "recreated name" {
					syncQuarantineDirectory = func(*safepath.Dir) error { return syscall.EIO }
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Error(err)
					}
				}
				if got := treeSnapshot(t, path); !slices.Equal(got, before) {
					t.Errorf("captured tree changed: %v", got)
				}
			})
			if phase == "limit" {
				quarantineTreeMaxEntries = len(before) - 1
				onTreeHook(t, &quarantineTreeCopied, func(string) {
					if err := os.WriteFile(filepath.Join(dir, "one-more"), nil, 0600); err != nil {
						t.Error(err)
					}
					before = treeSnapshot(t, dir)
				})
			}
			res := fixTree(t, dir)
			if res.Success || res.Refused != (phase == "limit") {
				t.Fatalf("fix = %+v, want a failure", res)
			}
			if want := 1; phase != "limit" && copySyncs != want {
				t.Errorf("copy synced %d times, want %d", copySyncs, want)
			}
			if phase != "recreated name" {
				requireUntouched(t, dir, qdir, before)
				return
			}
			kept, err := filepath.Glob(filepath.Join(filepath.Dir(dir), ".csm-restore-*", safepath.StagedTree))
			if err != nil || len(kept) != 1 || !strings.Contains(res.Error, filepath.Dir(kept[0])) {
				t.Fatalf("captured directory %v, %v is not named in %q", kept, err, res.Error)
			}
			if got := treeSnapshot(t, kept[0]); !slices.Equal(got, before) {
				t.Errorf("captured directory changed: %v", got)
			}
		})
	}
}

func TestQuarantineDirectoryAcrossMountsReportsOutsideLinks(t *testing.T) {
	dir, qdir := treeMounts(t)
	other := filepath.Join(t.TempDir(), "kept-name")
	if err := os.Link(filepath.Join(dir, "index.php"), other); err != nil {
		t.Fatal(err)
	}
	res := fixTree(t, dir)
	if !res.Success || !strings.Contains(res.Description, "1 files of the directory have other hard links") {
		t.Errorf("fix = %+v, want a warning about the other name", res)
	}
	item := onlyQuarantined(t, dir, qdir)
	// The copy must not share the file the account can still write.
	if err := os.WriteFile(other, []byte("rewritten"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(item, "index.php")); err != nil || string(data) == "rewritten" {
		t.Errorf("quarantined content follows the account: %q, %v", data, err)
	}
}

func TestQuarantineDirectoryRecordsWhatItCouldNotKeep(t *testing.T) {
	qdir := t.TempDir()
	metadata := []byte(`{"original_path":"/x"}`)
	qPath := filepath.Join(qdir, "item")
	if err := os.WriteFile(qPath+".meta", metadata, 0600); err != nil {
		t.Fatal(err)
	}
	if err := recordQuarantineLoss(qPath, metadata, "extended attributes on 1 entries"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(qPath + ".meta")
	var meta QuarantineMeta
	if err != nil || json.Unmarshal(data, &meta) != nil || meta.NotKept != "extended attributes on 1 entries" || meta.OriginalPath != "/x" {
		t.Errorf("record = %s, %v", data, err)
	}
	if err := recordQuarantineLoss(qPath, metadata, "again"); err == nil {
		t.Error("replaced a record of another move")
	}
}

// Files on a nested mount belong to more than this directory.
func TestQuarantineDirectoryAcrossMountsRefusesNestedMount(t *testing.T) {
	dir, qdir := treeMounts(t)
	shared := t.TempDir()
	guard := filepath.Join(shared, "guard")
	if err := os.WriteFile(guard, []byte("shared"), 0600); err != nil {
		t.Fatal(err)
	}
	mountpoint := filepath.Join(dir, "assets", "empty")
	if err := unix.Mount(shared, mountpoint, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("bind mount unavailable: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(mountpoint, unix.MNT_DETACH) })
	before := treeSnapshot(t, dir)
	if res := fixTree(t, dir); res.Success || !res.Refused || !strings.Contains(res.Error, "mount point") {
		t.Errorf("fix = %+v, want a refusal", res)
	}
	requireUntouched(t, dir, qdir, before)
}
