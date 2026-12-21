//go:build linux

package checks

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/safepath"
)

// webConfigTrust judges one entry of a discovery path: each directory from
// the root down, each link and the file read. Tests replace it so a
// temporary tree can model root-owned configuration.
var webConfigTrust = webConfigRootOwned

func webConfigRootOwned(_ string, st *syscall.Stat_t) error {
	if st.Uid != 0 {
		return fmt.Errorf("owned by uid %d", st.Uid)
	}
	// The kernel ignores a link's own mode bits.
	if st.Mode&syscall.S_IFMT != syscall.S_IFLNK && st.Mode&0o022 != 0 {
		return errors.New("group or other writable")
	}
	return nil
}

// The kernel's own limit on links followed in one lookup.
const webConfigMaxLinks = 40

// trustedWebConfigInput reads only configuration a tenant cannot steer:
// root-owned regular files under root-owned directories, none writable by
// group or other. The one link it follows is a root-owned final component,
// such as an enabled-site link, whose target path passes the same checks.
type trustedWebConfigInput struct{}

func newTrustedWebConfigInput() webConfigInput { return trustedWebConfigInput{} }

func (trustedWebConfigInput) ReadFile(path string) ([]byte, error) {
	dir, file, err := openTrustedWebConfig(path)
	if err != nil {
		return nil, err
	}
	if dir != nil {
		_ = dir.Close()
		return nil, &os.PathError{Op: "read", Path: path, Err: syscall.EISDIR}
	}
	defer file.Close()
	return io.ReadAll(file)
}

func (trustedWebConfigInput) Stat(path string) (os.FileInfo, error) {
	dir, file, err := openTrustedWebConfig(path)
	if err != nil {
		return nil, err
	}
	if dir != nil {
		defer func() { _ = dir.Close() }()
		return dir.Info()
	}
	defer file.Close()
	return file.Stat()
}

// ReadDir lists a directory reached without any link.
func (trustedWebConfigInput) ReadDir(path string) ([]os.DirEntry, error) {
	dir, _, err := walkTrustedWebConfigDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir()
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, err
}

func (trustedWebConfigInput) Glob(pattern string, syntax pathGlobSyntax) ([]string, error) {
	var walk trustedWebConfigGlob
	syntax.discovery = true
	matches, listed := checkedPathGlob(pattern, 0, syntax, &walk)
	switch {
	case walk.refused != nil:
		return matches, walk.refused
	case !listed:
		return matches, errWebConfigUnlisted
	}
	return matches, nil
}

// trustedWebConfigGlob keeps the first refusal, which checkedPathGlob would
// otherwise reduce to an incomplete listing.
type trustedWebConfigGlob struct{ refused error }

func (g *trustedWebConfigGlob) note(err error) error {
	var refused *webConfigUntrusted
	if g.refused == nil && errors.As(err, &refused) {
		g.refused = err
	}
	return err
}

// Both lookups are for glob parents. Following a link here could turn a
// refused directory into a successful absence if the target is missing.
func (g *trustedWebConfigGlob) Lstat(name string) (os.FileInfo, error) { return g.Stat(name) }

func (g *trustedWebConfigGlob) Stat(name string) (os.FileInfo, error) {
	dir, _, err := walkTrustedWebConfigDir(name)
	if err != nil {
		return nil, g.note(err)
	}
	defer func() { _ = dir.Close() }()
	return dir.Info()
}

func (g *trustedWebConfigGlob) ReadDir(name string) ([]os.DirEntry, error) {
	entries, err := trustedWebConfigInput{}.ReadDir(name)
	return entries, g.note(err)
}

// openTrustedWebConfig resolves path to a pinned directory or an open
// regular file. Exactly one is non-nil on success.
func openTrustedWebConfig(path string) (*safepath.Dir, *os.File, error) {
	current := path
	for hops := range webConfigMaxLinks + 1 {
		parentPath, name := filepath.Split(current)
		if name == "" || name == "." || name == ".." {
			if hops > 0 {
				return nil, nil, &webConfigUntrusted{path, "linked directory"}
			}
			dir, _, err := walkTrustedWebConfigDir(current)
			return dir, nil, err
		}
		parent, canonical, err := walkTrustedWebConfigDir(parentPath)
		if err != nil {
			return nil, nil, err
		}
		dir, file, target, _, err := openPinnedEntry(parent, filepath.Join(canonical, name), name, judgeWebConfig)
		_ = parent.Close()
		if hops > 0 && dir != nil {
			_ = dir.Close()
			return nil, nil, &webConfigUntrusted{path, "linked directory"}
		}
		if err != nil || target == "" {
			return dir, file, err
		}
		// A relative target resolves from the link's directory, which
		// holds no link itself, so joining it there is exact.
		if !filepath.IsAbs(target) {
			target = canonical + string(filepath.Separator) + target
		}
		current = target
	}
	return nil, nil, &webConfigUntrusted{path, "link loop"}
}

// walkTrustedWebConfigDir pins the directory at path from the filesystem
// root, judging every component and refusing links. It also returns the
// directory's path with "." and ".." resolved.
func walkTrustedWebConfigDir(path string) (*safepath.Dir, string, error) {
	if !filepath.IsAbs(path) {
		return nil, "", &webConfigUntrusted{path, "relative path"}
	}
	root, err := safepath.OpenDirNoFollow("/")
	if err != nil {
		return nil, "", err
	}
	stack := []*safepath.Dir{root}
	closeAll := func() {
		for _, d := range stack {
			_ = d.Close()
		}
	}
	info, err := root.Info()
	if err == nil {
		err = judgeWebConfig("/", info)
	}
	if err != nil {
		closeAll()
		return nil, "", err
	}
	var names []string
	for _, name := range strings.Split(path, string(filepath.Separator)) {
		switch name {
		case "", ".":
			continue
		case "..":
			// No component is a link, so the parent is the previous one.
			if len(stack) > 1 {
				_ = stack[len(stack)-1].Close()
				stack, names = stack[:len(stack)-1], names[:len(names)-1]
			}
			continue
		}
		current := "/" + strings.Join(append(names, name), "/")
		dir, file, target, _, err := openPinnedEntry(stack[len(stack)-1], current, name, judgeWebConfig)
		switch {
		case err != nil:
		case target != "":
			err = &webConfigUntrusted{current, "linked directory"}
		case file != nil:
			_ = file.Close()
			err = &os.PathError{Op: "open", Path: current, Err: syscall.ENOTDIR}
		}
		if err != nil {
			closeAll()
			return nil, "", err
		}
		stack, names = append(stack, dir), append(names, name)
	}
	top := stack[len(stack)-1]
	stack = stack[:len(stack)-1]
	closeAll()
	return top, "/" + strings.Join(names, "/"), nil
}

// openPinnedEntry opens name in parent, judging the entry as found and the
// object opened, and refusing one replaced in between. A link is not
// followed: its target is returned instead. info is the opened object's
// metadata, for a link the link's own.
func openPinnedEntry(parent *safepath.Dir, path, name string, judge func(string, os.FileInfo) error) (dir *safepath.Dir, file *os.File, target string, info os.FileInfo, err error) {
	before, err := parent.Lstat(name)
	if err != nil {
		if pathErr := (*os.PathError)(nil); errors.As(err, &pathErr) {
			pathErr.Path = path
		}
		return nil, nil, "", nil, err
	}
	if err = judge(path, before); err != nil {
		return nil, nil, "", nil, err
	}
	var opened os.FileInfo
	mode := before.Mode()
	link := mode&os.ModeSymlink != 0
	switch {
	case mode.IsDir():
		if dir, err = parent.Walk(name); err == nil {
			opened, err = dir.Info()
		}
	case mode.IsRegular(), link:
		flags := os.O_RDONLY
		if link {
			flags = unix.O_PATH
		}
		if file, err = parent.OpenFile(name, flags, 0); err == nil {
			opened, err = file.Stat()
		}
	default:
		return nil, nil, "", nil, &webConfigUntrusted{path, "special file"}
	}
	switch {
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ENOENT):
		err = &webConfigUntrusted{path, "replaced during open"}
	case err != nil:
	case !sameWebConfigInode(before, opened):
		err = &webConfigUntrusted{path, "replaced during open"}
	default:
		err = judge(path, opened)
	}
	if err != nil {
		if dir != nil {
			_ = dir.Close()
		}
		if file != nil {
			_ = file.Close()
		}
		return nil, nil, "", nil, err
	}
	if link {
		defer file.Close()
		target, err = readPinnedWebConfigLink(file, path)
		if err != nil {
			return nil, nil, "", nil, err
		}
		return nil, nil, target, opened, nil
	}
	return dir, file, "", opened, nil
}

// An empty readlinkat path reads the O_PATH link itself. Looking up its
// name again would let a replacement supply the target after validation.
func readPinnedWebConfigLink(file *os.File, path string) (string, error) {
	var buf [unix.PathMax]byte
	// #nosec G115 -- an open Linux file descriptor fits in int.
	n, err := unix.Readlinkat(int(file.Fd()), "", buf[:])
	runtime.KeepAlive(file)
	if err == nil && n == len(buf) {
		err = syscall.ENAMETOOLONG
	}
	if err != nil {
		return "", &os.PathError{Op: "readlinkat", Path: path, Err: err}
	}
	return string(buf[:n]), nil
}

func judgeWebConfig(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return &webConfigUntrusted{path, "no ownership data"}
	}
	if err := webConfigTrust(path, st); err != nil {
		return &webConfigUntrusted{path, err.Error()}
	}
	return nil
}

// os.SameFile accepts only os's own FileInfo, not safepath's lstat result.
func sameWebConfigInode(a, b os.FileInfo) bool {
	x, okX := a.Sys().(*syscall.Stat_t)
	y, okY := b.Sys().(*syscall.Stat_t)
	return okX && okY && x.Dev == y.Dev && x.Ino == y.Ino
}
