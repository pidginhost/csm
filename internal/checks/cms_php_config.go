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
	if ctx == nil {
		ctx = context.Background()
	}
	var main os.FileInfo
	data, err := readCMSConfigIf(ctx, path, func(info os.FileInfo) error {
		main = info
		return nil
	})
	if err != nil {
		return nil, err
	}
	opts.Path = path
	// PHP names a file by its real folder, so paths built from it need one too.
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		opts.Path = filepath.Join(dir, filepath.Base(path))
		opts.Read = func(name string) ([]byte, error) {
			included, readErr := readCMSInclude(ctx, opts.Path, name)
			info, statErr := osFS.Lstat(opts.Path)
			if statErr != nil || !SameFileVersion(main, info) {
				return nil, errFileChanged
			}
			return included, readErr
		}
	}
	return cmsconfig.Eval(data, opts), ctx.Err()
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
	case p == "" || p == "0" || h == "localhost":
		return h
	case !isAllDigits(p):
		c.err = cmsconfig.ErrUndecidable
	}
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		h = "[" + h + "]"
	}
	return h + ":" + p
}

// readCMSInclude returns a file that the configuration at config includes. It
// reports fs.ErrNotExist only when PHP would not find the file either. CSM
// reads as root, so a file or folder PHP may be refused is undecidable, and so
// is anything the account can point elsewhere.
func readCMSInclude(ctx context.Context, config, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(name) || len(name) >= unix.PathMax {
		return nil, cmsconfig.ErrUndecidable
	}
	site, err := newSiteReaders(config)
	if err != nil {
		return nil, err
	}
	file, before, err := site.find(config, name)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return nil, err
	}
	var data []byte
	if !missing {
		data, err = readCMSConfigIf(ctx, file, func(info os.FileInfo) error {
			if !SameFileVersion(info, before[len(before)-1]) {
				return errFileChanged
			}
			if !site.canOpen(info, 4) {
				return cmsconfig.ErrUndecidable
			}
			return nil
		})
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errFileChanged
		}
		if err != nil {
			return nil, err
		}
	}
	// The account may have moved a folder in the meantime.
	_, after, again := site.find(config, name)
	current, statErr := osFS.Lstat(config)
	if statErr != nil || !SameFileVersion(site.config, current) {
		return nil, errFileChanged
	}
	if errors.Is(again, fs.ErrNotExist) != missing || !missing && again != nil || !slices.EqualFunc(before, after, SameFileVersion) {
		return nil, errFileChanged
	}
	return data, err
}

// find follows name inside the account's own folder. PHP can have its own /tmp
// or run in a cage, so nothing outside that folder tells what PHP sees. It
// returns the path and every file or folder on the way, up to the first that is
// missing.
func (r siteReaders) find(config, name string) (string, []os.FileInfo, error) {
	inside, ok := strings.CutPrefix(name, r.folder+"/")
	if !ok {
		return "", nil, cmsconfig.ErrUndecidable
	}
	var trail []os.FileInfo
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
		info, err := osFS.Lstat(dir)
		if errors.Is(err, syscall.ENOTDIR) {
			// We just checked that every ancestor was a directory.
			return "", nil, errFileChanged
		}
		if errors.Is(err, fs.ErrNotExist) {
			if up && !last {
				return "", nil, cmsconfig.ErrUndecidable
			}
			return "", trail, fs.ErrNotExist
		}
		if err != nil {
			return "", nil, err
		}
		trail = append(trail, info)
		switch {
		case last:
		case info.Mode().IsRegular() && !up:
			return "", trail, fs.ErrNotExist
		case !info.IsDir():
			// Behind a link one file has two names, and PHP loads it once.
			return "", nil, cmsconfig.ErrUndecidable
		case !strings.HasPrefix(config, dir+"/") && !r.canOpen(info, 1):
			return "", nil, cmsconfig.ErrUndecidable
		}
	}
	return dir, trail, nil
}

// siteReaders tells which users PHP may run as, from who can read the
// configuration: the owner alone, or also a shared web server user.
type siteReaders struct {
	config os.FileInfo
	// folder is the topmost one above the configuration that its owner owns.
	folder string
	uid    uint32
	shared bool
}

func newSiteReaders(config string) (siteReaders, error) {
	info, err := osFS.Lstat(config)
	if err != nil {
		return siteReaders{}, errFileChanged
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return siteReaders{}, cmsconfig.ErrUndecidable
	}
	r := siteReaders{config: info, folder: filepath.Dir(config), uid: st.Uid, shared: info.Mode().Perm()&0o044 != 0}
	// Root owns the folders above every account.
	for r.uid != 0 {
		parent, err := osFS.Lstat(filepath.Dir(r.folder))
		if err != nil {
			return siteReaders{}, err
		}
		if st, ok := parent.Sys().(*syscall.Stat_t); !ok || st.Uid != r.uid || !parent.IsDir() {
			break
		}
		r.folder = filepath.Dir(r.folder)
	}
	return r, nil
}

// canOpen reports whether every such user has the permission bit: 4 to read a
// file, 1 to enter a folder.
func (r siteReaders) canOpen(info os.FileInfo, bit os.FileMode) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != r.uid && st.Uid != 0 {
		return false
	}
	need := bit << 6
	if r.shared || st.Uid != r.uid {
		need |= bit<<3 | bit
	}
	return info.Mode().Perm()&need == need
}

// wordPressBeside returns the folder of the configuration at path if WordPress
// is there. It is empty when PHP could see no wp-settings.php to load.
func wordPressBeside(path string) (string, error) {
	info, err := osFS.Lstat(filepath.Join(filepath.Dir(path), "wp-settings.php"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", nil //nolint:nilerr // The configuration is read next and reports it.
	}
	site, err := newSiteReaders(filepath.Join(dir, filepath.Base(path)))
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || !site.canOpen(info, 4) {
		return "", nil
	}
	return dir, nil
}
