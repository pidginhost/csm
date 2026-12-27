//go:build linux

package webui

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/safepath"
)

// newMountedQuarantine stores a directory in a quarantine that no rename can
// connect with the returned restore root.
func newMountedQuarantine(t *testing.T, notKept string) (item, destination string) {
	t.Helper()
	qdir, err := os.MkdirTemp("/dev/shm", "csm-restore-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(qdir) })
	root := t.TempDir()
	withQuarantineDir(t, qdir)
	withQuarantineRestoreRoots(t, root)
	item, destination = filepath.Join(qdir, "item"), filepath.Join(root, "account", "login-verify")
	stamp := time.Date(2024, 2, 3, 4, 5, 6, 123456789, time.UTC)
	data, err := json.Marshal(checks.QuarantineMeta{
		OriginalPath: destination, Owner: os.Getuid(), Group: os.Getgid(), Mode: "drwxr-x---", OriginalModTime: stamp, NotKept: notKept,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(
		os.Mkdir(filepath.Dir(destination), 0755),
		os.MkdirAll(filepath.Join(item, "sub"), 0700),
		os.WriteFile(filepath.Join(item, "sub", "page.php"), []byte("page"), 0640),
		os.Link(filepath.Join(item, "sub", "page.php"), filepath.Join(item, "again.php")),
		os.Symlink("/etc/passwd", filepath.Join(item, "link")),
		unix.Mkfifo(filepath.Join(item, "pipe"), 0600),
		os.Chtimes(filepath.Join(item, "sub", "page.php"), stamp, stamp),
		os.Chmod(filepath.Join(item, "sub"), 0711),
		os.Chtimes(filepath.Join(item, "sub"), stamp, stamp),
		os.WriteFile(item+".meta", data, 0600),
	); err != nil {
		t.Fatal(err)
	}
	src, dst := openMountDir(t, qdir), openMountDir(t, root)
	if src.SameMount(dst) {
		t.Fatal("TMPDIR and /dev/shm must be separate mounts")
	}
	return item, destination
}

func openMountDir(t *testing.T, path string) *safepath.Dir {
	t.Helper()
	dir, err := safepath.OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	return dir
}

func restoreItem(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	newRestoreServer(t).apiQuarantineRestore(w, newRestoreRequest(t, map[string]string{"id": "item"}))
	return w
}

func TestQuarantineRestoreDirectoryAcrossMounts(t *testing.T) {
	item, destination := newMountedQuarantine(t, "setuid or setgid permission on 1 entries")
	// user::rwx, user:65534:rwx, group::rwx, mask::rwx, other::rwx. A rename
	// would not give this ACL to the directory, so the copy must not have it.
	acl := []byte{2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 2, 0, 7, 0, 254, 255, 0, 0,
		4, 0, 7, 0, 255, 255, 255, 255, 16, 0, 7, 0, 255, 255, 255, 255, 32, 0, 7, 0, 255, 255, 255, 255}
	if err := unix.Setxattr(filepath.Dir(destination), "system.posix_acl_default", acl, 0); err != nil && !errors.Is(err, unix.ENOTSUP) {
		t.Fatal(err)
	}
	w := restoreItem(t)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"not_kept":"setuid or setgid permission on 1 entries"`) {
		t.Fatalf("restore = %d %s", w.Code, w.Body.String())
	}
	stamp := time.Date(2024, 2, 3, 4, 5, 6, 123456789, time.UTC)
	for name, mode := range map[string]os.FileMode{".": os.ModeDir | 0750, "sub": os.ModeDir | 0711, "sub/page.php": 0640} {
		path := filepath.Join(destination, name)
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != mode || !info.ModTime().Equal(stamp) {
			t.Errorf("%s = %v, %v", name, info, err)
		}
		for _, attr := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
			if n, err := unix.Lgetxattr(path, attr, nil); err == nil {
				t.Errorf("%s inherited %s with %d bytes", name, attr, n)
			}
		}
	}
	first, err := os.Stat(filepath.Join(destination, "sub", "page.php"))
	second, againErr := os.Stat(filepath.Join(destination, "again.php"))
	if err != nil || againErr != nil || !os.SameFile(first, second) {
		t.Errorf("hard link lost: %v, %v", err, againErr)
	}
	if link, err := os.Readlink(filepath.Join(destination, "link")); err != nil || link != "/etc/passwd" {
		t.Errorf("link = %q, %v", link, err)
	}
	if info, err := os.Lstat(filepath.Join(destination, "pipe")); err != nil || info.Mode() != os.ModeNamedPipe|0600 {
		t.Errorf("pipe = %v, %v", info, err)
	}
	for _, dir := range []string{filepath.Dir(item), filepath.Dir(destination)} {
		want := 0
		if dir == filepath.Dir(destination) {
			want = 1
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != want {
			t.Errorf("%s holds %v, %v", dir, left, err)
		}
	}
}

func TestQuarantineRestoreDirectoryAcrossMountsKeepsEvidence(t *testing.T) {
	for _, phase := range []string{"destination exists", "replaced after the move", "parent replaced", "copy sync", "sync"} {
		t.Run(phase, func(t *testing.T) {
			item, destination := newMountedQuarantine(t, "")
			root := filepath.Dir(destination)
			want := 0 // Entries left in the account directory.
			hook, sync, syncCopy := quarantineRestoreAfterDirectoryMoveForTest, syncQuarantineRestoredParent, syncRestoredCopy
			t.Cleanup(func() {
				quarantineRestoreAfterDirectoryMoveForTest, syncQuarantineRestoredParent, syncRestoredCopy = hook, sync, syncCopy
			})
			switch phase {
			case "destination exists":
				want = 1
				if err := os.Mkdir(destination, 0700); err != nil {
					t.Fatal(err)
				}
			case "replaced after the move":
				want = 2
				quarantineRestoreAfterDirectoryMoveForTest = func() {
					if err := errors.Join(os.Rename(destination, destination+".moved"), os.Symlink("/etc", destination)); err != nil {
						t.Error(err)
					}
				}
			case "parent replaced":
				root += ".old"
				quarantineRestoreAfterDirectoryMoveForTest = func() {
					if err := errors.Join(os.Rename(filepath.Dir(destination), root), os.Symlink("/etc", filepath.Dir(destination))); err != nil {
						t.Error(err)
					}
				}
			case "copy sync":
				syncRestoredCopy = func(_ *safepath.Dir, _ string) error {
					if _, err := os.Lstat(destination); !os.IsNotExist(err) {
						t.Errorf("restored before the copy is on disk: %v", err)
					}
					return syscall.EIO
				}
			case "sync":
				syncQuarantineRestoredParent = func(*safepath.Dir) error { return syscall.EIO }
			}
			if w := restoreItem(t); w.Code != http.StatusConflict {
				t.Errorf("restore = %d %s", w.Code, w.Body.String())
			}
			left, err := os.ReadDir(root)
			if err != nil || len(left) != want {
				t.Errorf("account directory holds %v, %v; want %d entries", left, err, want)
			}
			if data, err := os.ReadFile(filepath.Join(item, "sub", "page.php")); err != nil || string(data) != "page" {
				t.Errorf("quarantined file: %q, %v", data, err)
			}
			if _, err := os.Stat(item + ".meta"); err != nil {
				t.Errorf("quarantine record: %v", err)
			}
		})
	}
}

func TestQuarantineRestoreDirectoryKeepsLateEvidence(t *testing.T) {
	item, destination := newMountedQuarantine(t, "")
	sync := syncQuarantineRestoredParent
	t.Cleanup(func() { syncQuarantineRestoredParent = sync })
	late := filepath.Join(item, "sub", "late")
	syncQuarantineRestoredParent = func(parent *safepath.Dir) error {
		if err := os.WriteFile(late, []byte("late"), 0600); err != nil {
			t.Fatal(err)
		}
		return sync(parent)
	}
	w := restoreItem(t)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "metadata retained") {
		t.Errorf("restore = %d %s", w.Code, w.Body.String())
	}
	if data, err := os.ReadFile(late); err != nil || string(data) != "late" {
		t.Errorf("late evidence lost: %v", err)
	}
	if _, err := os.Stat(item + ".meta"); err != nil {
		t.Errorf("recovery record lost: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(destination, "sub", "page.php")); err != nil || string(data) != "page" {
		t.Errorf("restored copy: %v", err)
	}
}

func TestQuarantineRestoreReportsBothLosses(t *testing.T) {
	const previous = "extended attributes on 1 entries"
	item, destination := newMountedQuarantine(t, previous)
	data, err := json.Marshal(checks.QuarantineMeta{
		OriginalPath: destination, Owner: os.Getuid(), Group: os.Getgid(),
		Mode: (os.ModeDir | os.ModeSetgid | 0750).String(), NotKept: previous,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(item+".meta", data, 0600); err != nil {
		t.Fatal(err)
	}
	chmod := chmodRestoredDirectory
	t.Cleanup(func() { chmodRestoredDirectory = chmod })
	chmodRestoredDirectory = func(dir *os.File, mode os.FileMode) error {
		if mode&os.ModeSetgid != 0 {
			return unix.EPERM
		}
		return chmod(dir, mode)
	}
	w := restoreItem(t)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), previous+", setuid or setgid permission on the directory") {
		t.Fatalf("restore = %d %s", w.Code, w.Body.String())
	}
}

func TestQuarantineRestoreRollbackKeepsNewFiles(t *testing.T) {
	item, destination := newMountedQuarantine(t, "")
	sync := syncQuarantineRestoredParent
	t.Cleanup(func() { syncQuarantineRestoredParent = sync })
	syncQuarantineRestoredParent = func(*safepath.Dir) error {
		if err := os.WriteFile(filepath.Join(destination, "late"), []byte("late"), 0600); err != nil {
			t.Fatal(err)
		}
		return syscall.EIO
	}
	w := restoreItem(t)
	if w.Code != http.StatusConflict {
		t.Errorf("restore = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(item + ".meta"); err != nil {
		t.Errorf("recovery record lost: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(destination), ".csm-restore-*", "discard", "late"))
	if err != nil || len(matches) != 1 || !strings.Contains(w.Body.String(), filepath.Base(filepath.Dir(filepath.Dir(matches[0])))) {
		t.Fatalf("new file not retained and reported: %v, %v, %s", matches, err, w.Body.String())
	}
	if data, err := os.ReadFile(matches[0]); err != nil || string(data) != "late" {
		t.Errorf("new file: %v", err)
	}
}
