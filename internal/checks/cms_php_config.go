package checks

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/cmsconfig"
	"golang.org/x/sys/unix"
)

// configReadReason names why a configuration gave no database login.
func configReadReason(err error) string {
	if errors.Is(err, cmsconfig.ErrUndecidable) {
		return "undecidable_config"
	}
	return "unreadable_config"
}

// evalCMSConfig reads a PHP configuration file the way PHP does.
func evalCMSConfig(ctx context.Context, path string, opts cmsconfig.Options) (*cmsconfig.Result, error) {
	var snapshot cmsSnapshot
	return snapshot.eval(ctx, path, opts)
}

// Keep negative lookups too. A later include must not silently combine
// settings from two versions of the site.
type cmsSnapshot struct {
	paths []string
	seen  map[string]os.FileInfo // nil for a missing name
	// Only these folders relied on the group and other bits for traversal.
	checkACL map[string]bool
	// A release switch can change __DIR__ without changing either file.
	configDir string
}

func (s *cmsSnapshot) record(path string, info os.FileInfo) error {
	if s.seen == nil {
		s.seen = make(map[string]os.FileInfo)
	}
	if before, ok := s.seen[path]; ok {
		if !sameCMSEntry(before, info) {
			return errFileChanged
		}
		return nil
	}
	s.paths = append(s.paths, path)
	s.seen[path] = info
	return nil
}

// sameCMSEntry compares the stat fields that decide what PHP reads.
// Any file created in a folder changes its size and times, and sites do that
// all the time. The names that matter in it are recorded on their own.
func sameCMSEntry(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if a.IsDir() && b.IsDir() {
		as, aok := a.Sys().(*syscall.Stat_t)
		bs, bok := b.Sys().(*syscall.Stat_t)
		return aok && bok && sameFileIdentity(a, b) && a.Mode() == b.Mode() && as.Uid == bs.Uid && as.Gid == bs.Gid
	}
	return SameFileVersion(a, b) && a.Mode() == b.Mode()
}

func (s *cmsSnapshot) stat(path string) (os.FileInfo, error) {
	info, err := osFS.Lstat(path)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		if changed := s.record(path, info); changed != nil {
			return nil, changed
		}
	}
	return info, err
}

func (s *cmsSnapshot) verify() error {
	// Recheck the most recent lookups first, back to the original configuration.
	for _, path := range slices.Backward(s.paths) {
		now, err := osFS.Lstat(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) || !sameCMSEntry(s.seen[path], now) {
			return errFileChanged
		}
		if s.checkACL[path] && !cmsModeSufficient(path) {
			return errFileChanged
		}
	}
	return nil
}

// cmsConfigFolder resolves the folder PHP uses for __DIR__ before opening
// anything in it. A folder discovered under one home may now point elsewhere.
func cmsConfigFolder(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if _, production := osFS.(realOS); production {
		if home := wpInstallAccountRoot(abs); home != "" {
			rel, relErr := filepath.Rel(home, filepath.Dir(abs))
			if relErr != nil {
				return "", relErr
			}
			_, dir, resolveErr := resolveCMSSite(home, rel)
			if errors.Is(resolveErr, errCMSOutsideHome) {
				return "", cmsconfig.ErrUndecidable
			}
			return dir, resolveErr
		}
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		// Injected filesystems can supply files with no directory on disk.
		if _, real := osFS.(realOS); !real && errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		if _, ok := err.(*os.PathError); ok {
			return "", err
		}
		// EvalSymlinks reports a loop without an errno. Keep the kernel's
		// error so a tenant link cannot make the whole check incomplete.
		if _, statErr := osFS.Stat(filepath.Dir(abs)); statErr != nil {
			return "", statErr
		}
		return "", err
	}
	if !insideAccountHome(abs, dir) {
		return "", cmsconfig.ErrUndecidable
	}
	return dir, nil
}

func insideAccountHome(path, folder string) bool {
	home := wpInstallAccountRoot(path)
	if home == "" {
		return true
	}
	// The home itself can be a link set up by the administrator.
	realHome, err := filepath.EvalSymlinks(home)
	return err == nil && isPathWithinOrEqual(folder, realHome)
}

func (s *cmsSnapshot) eval(ctx context.Context, path string, opts cmsconfig.Options) (*cmsconfig.Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := cmsConfigFolder(path)
	if err != nil {
		return nil, err
	}
	if s.configDir != "" && dir != s.configDir {
		return nil, errFileChanged
	}
	var main os.FileInfo
	check := func(info os.FileInfo) error {
		main = info
		return nil
	}
	var data []byte
	if dir != "" {
		data, err = readCMSConfigIn(ctx, dir, path, check)
	} else {
		data, err = readCMSConfigIf(ctx, path, check)
	}
	if err != nil {
		return nil, err
	}
	var changed bool
	opts.Path = path
	if dir != "" {
		opts.Path = filepath.Join(dir, filepath.Base(path))
		if err := s.record(path, main); err != nil {
			return nil, err
		}
		if err := s.record(opts.Path, main); err != nil {
			return nil, err
		}
		opts.Read = func(name string) ([]byte, error) {
			included, readErr := s.readInclude(ctx, opts.Path, name)
			changed = changed || errors.Is(readErr, errFileChanged)
			return included, readErr
		}
	}
	result := cmsconfig.Eval(data, opts)
	if changed {
		return nil, errFileChanged
	}
	if err := s.verify(); err != nil {
		return nil, err
	}
	if dir != "" {
		if now, err := cmsConfigFolder(path); err != nil || now != dir {
			return nil, errFileChanged
		}
	}
	return result, ctx.Err()
}

// configText turns values into strings. A value never set becomes its default.
type configText struct{ err error }

func (c *configText) get(v cmsconfig.Value, unset string) string {
	if !v.Defined() {
		return unset
	}
	s, err := v.Text()
	if err != nil {
		c.err = err
	}
	return s
}

// These prefixes become part of SQL identifiers. An explicit empty
// prefix selects plain table names.
func (c *configText) prefix(v cmsconfig.Value, unset string) string {
	prefix := c.get(v, unset)
	if prefix != "" && !validTablePrefix.MatchString(prefix) {
		c.err = cmsconfig.ErrUndecidable
	}
	return prefix
}

// host joins a separately configured port. PHP reaches localhost through its
// socket whatever the port says.
func (c *configText) host(host, port cmsconfig.Value) string {
	h, p := c.get(host, ""), c.get(port, "")
	switch {
	case h == "":
		return "localhost"
	case p == "" || p == "0" || strings.EqualFold(h, "localhost"):
		return h
	case !isAllDigits(p):
		c.err = cmsconfig.ErrUndecidable
	}
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		h = "[" + h + "]"
	}
	return h + ":" + p
}

// unparsedHost is host for a CMS that gives PHP the setting as it is. PHP then
// takes localhost:port as a TCP address; brackets keep it one.
func (c *configText) unparsedHost(host, port cmsconfig.Value) string {
	name, p, inside := strings.Cut(c.get(host, ""), ":")
	if !inside || !strings.EqualFold(name, "localhost") {
		return c.host(host, port)
	}
	if !isAllDigits(p) {
		c.err = cmsconfig.ErrUndecidable
	}
	return "[" + name + "]:" + p
}

// readCMSInclude returns a file that the configuration at config includes. It
// reports fs.ErrNotExist only when PHP would not find the file either. CSM
// reads as root, so a file or folder PHP may be refused is undecidable, and so
// is anything the account can point elsewhere.
func readCMSInclude(ctx context.Context, config, name string) ([]byte, error) {
	var snapshot cmsSnapshot
	data, err := snapshot.readInclude(ctx, config, name)
	if changed := snapshot.verify(); changed != nil {
		return nil, changed
	}
	return data, err
}

func (s *cmsSnapshot) readInclude(ctx context.Context, config, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(name) || len(name) >= unix.PathMax {
		return nil, cmsconfig.ErrUndecidable
	}
	site, err := s.newSiteReaders(config)
	if err != nil {
		return nil, err
	}
	file, listed, err := site.find(config, name)
	if err != nil {
		return nil, err
	}
	if !listed.Mode().IsRegular() || !site.canOpen(file, listed, 4) {
		return nil, cmsconfig.ErrUndecidable
	}
	// Pin the entire path. O_NOFOLLOW on the file alone still follows a
	// link swapped in for a parent directory.
	dir, err := openTenantDirectory(filepath.Dir(file))
	if err != nil {
		return nil, errFileChanged
	}
	defer func() { _ = dir.Close() }()
	f, err := dir.open(filepath.Base(file))
	if err != nil {
		return nil, errFileChanged
	}
	defer f.Close()
	data, err := readOpenedCMSConfig(ctx, f, func(info os.FileInfo) error {
		if !sameCMSEntry(info, listed) {
			return errFileChanged
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errFileChanged
	}
	return data, err
}

// find follows name inside the account's own folder. PHP can have its own /tmp
// or run in a cage, so nothing outside that folder tells what PHP sees. It
// records every entry on the way, up to the first that is missing.
func (r siteReaders) find(config, name string) (string, os.FileInfo, error) {
	inside, ok := strings.CutPrefix(name, r.folder+"/")
	if !ok {
		return "", nil, cmsconfig.ErrUndecidable
	}
	dir := r.folder
	parts := strings.Split(inside, "/")
	// Depending on the function, PHP resolves ".." before it looks at the disk
	// or while it does. That matters after a missing folder.
	up := slices.Contains(parts, "..")
	for i, part := range parts {
		last := i == len(parts)-1
		if part == "" || part == "." || part == ".." {
			if last || part == ".." && dir == r.folder {
				return "", nil, cmsconfig.ErrUndecidable
			}
			if part == ".." {
				dir = filepath.Dir(dir)
			}
			continue
		}
		dir = filepath.Join(dir, part)
		info, err := r.snapshot.stat(dir)
		if errors.Is(err, syscall.ENOTDIR) {
			// We just checked that every ancestor was a directory.
			return "", nil, errFileChanged
		}
		if errors.Is(err, fs.ErrNotExist) {
			if up && !last {
				return "", nil, cmsconfig.ErrUndecidable
			}
			return "", nil, fs.ErrNotExist
		}
		if err != nil {
			return "", nil, err
		}
		switch {
		case last:
			return dir, info, nil
		case info.Mode().IsRegular() && !up:
			return "", nil, fs.ErrNotExist
		case !info.IsDir():
			// Behind a link one file has two names, and PHP loads it once.
			return "", nil, cmsconfig.ErrUndecidable
		case !strings.HasPrefix(config, dir+"/") && !r.canOpen(dir, info, 1):
			return "", nil, cmsconfig.ErrUndecidable
		}
	}
	return "", nil, cmsconfig.ErrUndecidable
}

// siteReaders tells which users PHP may run as, from who can read the
// configuration: the owner alone, or also a shared web server user.
type siteReaders struct {
	snapshot *cmsSnapshot
	// folder is the topmost one above the configuration that its owner owns.
	folder string
	uid    uint32
	shared bool
}

// readers returns who PHP may run as, without the account's folder.
func (s *cmsSnapshot) readers(config string) (siteReaders, error) {
	info, err := s.stat(config)
	if err != nil {
		return siteReaders{}, errFileChanged
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return siteReaders{}, cmsconfig.ErrUndecidable
	}
	return siteReaders{snapshot: s, uid: st.Uid, shared: info.Mode().Perm()&0o044 != 0}, nil
}

func (s *cmsSnapshot) newSiteReaders(config string) (siteReaders, error) {
	r, err := s.readers(config)
	if err != nil {
		return siteReaders{}, err
	}
	dir := filepath.Dir(config)
	if real, err := filepath.EvalSymlinks(dir); err != nil || !filepath.IsAbs(dir) || real != dir {
		return siteReaders{}, cmsconfig.ErrUndecidable
	}
	// The folder containing the configuration need not belong to its
	// owner. A file in a shared folder establishes no account boundary.
	for dir != "/" {
		parent, err := osFS.Lstat(dir)
		if err != nil {
			return siteReaders{}, errFileChanged
		}
		if st, ok := parent.Sys().(*syscall.Stat_t); !ok || st.Uid != r.uid || !parent.IsDir() {
			break
		}
		if err := s.record(dir, parent); err != nil {
			return siteReaders{}, err
		}
		r.folder = dir
		if r.uid == 0 {
			break
		}
		dir = filepath.Dir(dir)
	}
	if r.folder == "" {
		return siteReaders{}, cmsconfig.ErrUndecidable
	}
	return r, nil
}

// canOpen reports whether the entry belongs to the account or root and every
// such user has the permission bit: 4 to read a file, 1 to enter a folder.
func (r siteReaders) canOpen(path string, info os.FileInfo, bit os.FileMode) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == r.uid || st.Uid == 0) && r.permitted(path, info, bit)
}

func (r siteReaders) permitted(path string, info os.FileInfo, bit os.FileMode) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	need := bit << 6
	if r.shared || st.Uid != r.uid {
		// Group bits are only a mask when an extended ACL is present.
		if !cmsModeSufficient(path) {
			return false
		}
		// File ctime catches a new ACL. Folder ctime also changes on
		// unrelated writes, so recheck the access decision directly.
		if info.IsDir() {
			if r.snapshot.checkACL == nil {
				r.snapshot.checkACL = make(map[string]bool)
			}
			r.snapshot.checkACL[path] = true
		}
		need |= bit<<3 | bit
	}
	return info.Mode().Perm()&need == need
}

// A missing sibling allows WordPress to live below its configuration.
// An existing but uncertain bootstrap must not end evaluation early.
func (s *cmsSnapshot) wordPressBeside(path string) (string, error) {
	dir, err := cmsConfigFolder(path)
	if err != nil {
		return "", err
	}
	if dir != "" {
		folder, statErr := s.stat(dir)
		if statErr != nil || !folder.IsDir() {
			return "", errFileChanged
		}
		s.configDir = dir
	} else {
		dir = filepath.Dir(path)
	}
	bootstrap := filepath.Join(dir, "wp-settings.php")
	info, err := s.stat(bootstrap)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if s.configDir == "" {
		return "", errFileChanged
	}
	// Only whether PHP loads the file matters here, not whose it is: an
	// administrator may own the configuration, the folder or WordPress.
	site, err := s.readers(filepath.Join(dir, filepath.Base(path)))
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || !site.permitted(bootstrap, info, 4) {
		if err := s.verify(); err != nil {
			return "", err
		}
		return "", cmsconfig.ErrUndecidable
	}
	return dir, nil
}
