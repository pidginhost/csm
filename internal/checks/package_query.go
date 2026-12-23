package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const maxQueryOutput = 16 << 20

var errQuerySize = errors.New("package query exceeds size limit")

type packageOutput struct {
	buf       bytes.Buffer
	oversized bool
}

type packageDiagnostics bool

func (d *packageDiagnostics) Write(data []byte) (int, error) {
	*d = true
	return len(data), nil
}

func (w *packageOutput) Write(b []byte) (int, error) {
	if len(b) > maxQueryOutput-w.buf.Len() {
		w.oversized = true
		return 0, errQuerySize
	}
	return w.buf.Write(b)
}

// Do not retain stderr or put it in diagnostics. Even a warning from a
// successful command may include credentials from the repository URL.
func runPackageQuery(ctx context.Context, root *rpmRoot, name string, args ...string) ([]byte, error) {
	if _, production := cmdExec.(realCmd); !production {
		return cmdExec.RunContextStdout(ctx, "env", append([]string{"LC_ALL=C", name}, args...)...)
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	// #nosec G204 -- fixed package tools, validated package names, no shell.
	cmd := exec.CommandContext(ctx, resolveSystemCommand(name), args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "PYTHONDONTWRITEBYTECODE=1")
	if root != nil {
		// Keep the lock until the query exits even if the scanner dies.
		cmd.ExtraFiles = []*os.File{root.lock}
		dir := root.path
		cmd.Dir = dir
		cmd.Env = append(cmd.Env, "HOME="+dir, "TMPDIR="+dir, "XDG_CACHE_HOME="+dir)
	}
	var out packageOutput
	var diagnostics packageDiagnostics
	cmd.Stderr = &diagnostics
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if out.oversized {
		return nil, errQuerySize
	}
	if err == nil && diagnostics {
		return nil, errors.New("package tool reported a warning")
	}
	return out.buf.Bytes(), err
}

func queryError(tool string, err error) error {
	if code := packageExitCode(err); code > 0 {
		return fmt.Errorf("%s: exit status %d", tool, code)
	}
	for _, safe := range []error{context.DeadlineExceeded, context.Canceled, errQuerySize} {
		if errors.Is(err, safe) {
			return fmt.Errorf("%s: %w", tool, safe)
		}
	}
	return errors.New(tool + " failed")
}

// All rpm users, including dnf, open a private database. Even a query
// against the live database can create locks and auxiliary files.
var rpmDBDirs = []string{"/usr/lib/sysimage/rpm", "/var/lib/rpm"}

type rpmRoot struct {
	path      string
	lock      *os.File
	remaining int64
}

func (r *rpmRoot) close() {
	_ = os.RemoveAll(r.path)
	_ = os.Remove(filepath.Dir(r.path))
	_ = r.lock.Close()
}

// A killed daemon leaves a snapshot. Reclaim it on the next query, but
// only after locking the same private directory and checking its owner.
func privateRPMRoot(ctx context.Context, check string) (*rpmRoot, error) {
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("csm-%s-%d", check, os.Geteuid()))
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errors.New("cannot create private package directory")
	}
	lock, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("cannot open private package directory")
	}
	ok := false
	defer func() {
		if !ok {
			_ = lock.Close()
		}
	}()
	info, err := lock.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errors.New("private package directory is unsafe or busy")
	}
	current, err := os.Lstat(dir)
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("private package directory changed")
	}
	root := &rpmRoot{path: filepath.Join(dir, "root"), lock: lock, remaining: 2 << 30}
	if os.RemoveAll(root.path) != nil || os.Mkdir(root.path, 0700) != nil {
		return nil, errors.New("cannot prepare private package directory")
	}
	ok = true
	for _, src := range rpmDBDirs {
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			continue
		}
		dst := filepath.Join(root.path, src)
		if err := root.copyDir(ctx, src, dst, true); err != nil {
			break
		}
		return root, nil
	}
	root.close()
	return nil, errors.New("cannot snapshot the rpm database")
}

func (r *rpmRoot) copyDir(ctx context.Context, src, dst string, db bool) error {
	snapshot, err := os.Stat(src)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dst, 0700); err != nil {
		return err
	}
	files := make(map[string]os.FileInfo, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if db && (strings.HasPrefix(name, "__db.") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "-shm") || entry.IsDir()) {
			continue
		}
		if entry.Type()&os.ModeType != 0 {
			return errNonRegularFile
		}
		info, statErr := entry.Info()
		if statErr != nil {
			return statErr
		}
		files[filepath.Join(src, name)] = info
	}
	for path, info := range files {
		if err := r.copyFile(ctx, path, filepath.Join(dst, info.Name()), info); err != nil {
			return err
		}
	}
	// Fail closed if a transaction replaced a file while we were copying
	// another one, including an SQLite WAL created after enumeration.
	files[src] = snapshot
	for path, info := range files {
		after, statErr := os.Stat(path)
		if statErr != nil || !sameFileSnapshot(info, after) {
			return errFileChanged
		}
	}
	return nil
}

func (r *rpmRoot) copyFile(ctx context.Context, src, dst string, before os.FileInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	in, err := (realOS{}).openRegularFile(src, unix.O_NOFOLLOW)
	if err != nil {
		return err
	}
	defer in.Close()
	if opened, statErr := in.Stat(); statErr != nil || !sameFileSnapshot(before, opened) {
		return errFileChanged
	}
	if before.Size() > r.remaining {
		return errQuerySize
	}
	r.remaining -= before.Size()
	// #nosec G304 -- destination is inside the locked private root.
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	// Copy in bounded chunks so cancellation stops a large snapshot promptly.
	for n := before.Size(); n > 0 && err == nil; {
		if err = ctx.Err(); err != nil {
			break
		}
		var copied int64
		copied, err = io.CopyN(out, in, min(n, 4<<20))
		n -= copied
	}
	return errors.Join(err, out.Close())
}
