package phpshield

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// maxPoolFiles bounds the files read for one PHP-FPM, include loops too.
const maxPoolFiles = 4096

// LoadsShield reports whether every pool of m sets auto_prepend_file to
// script, m started after its configuration last changed, and the script it
// opens is the installed Shield. Everything is read below the root directory
// of the process, so it also holds for one in a container.
//
// shortcut: absolute links are not followed below that root, so pools behind
// one do not count. Resolve them inside the root if hosts link their pools.
func (m FPMMaster) LoadsShield(procRoot string, shield []byte, script string) bool {
	root, err := os.OpenRoot(filepath.Join(procRoot, strconv.Itoa(m.PID), "root"))
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	if own, _, err := readRootFile(root, script); err != nil || !bytes.Equal(own, shield) {
		return false
	}
	// PHP 7 and PHP 8 read some quotes differently. Both have to agree.
	for _, old := range []bool{false, true} {
		c := poolConfig{root: root, prefix: path.Dir(path.Dir(m.Config)), script: script, old: old, pools: map[string]bool{}}
		if !c.read(m.Config) || !m.Started.After(c.changed) || len(c.pools) == 0 {
			return false
		}
		for _, loads := range c.pools {
			if !loads {
				return false
			}
		}
	}
	return true
}

type poolConfig struct {
	root    *os.Root
	prefix  string // where a relative include starts, as in PHP's own layout
	script  string
	old     bool
	files   int
	changed time.Time
	pool    string          // the section in effect, which includes inherit
	pools   map[string]bool // whether each pool loads the script
}

// read reports whether name and all it includes were read and no pool in them
// sets another prepend file.
func (c *poolConfig) read(name string) bool {
	if c.files++; c.files > maxPoolFiles {
		return false
	}
	data, changed, err := readRootFile(c.root, name)
	if err != nil {
		return false
	}
	if changed.After(c.changed) {
		c.changed = changed
	}
	for raw, malformed := range INIStatements(data, c.old) {
		if malformed {
			return false
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] == ';' {
			continue
		}
		if raw[0] == '[' {
			c.pool = strings.ToLower(strings.Trim(string(raw), "[] \t"))
			if c.pool != "global" && !c.pools[c.pool] {
				c.pools[c.pool] = false
			}
			continue
		}
		key, rest, ok := bytes.Cut(raw, []byte("="))
		if !ok {
			continue
		}
		value, expression := prependValue(bytes.TrimSpace(INIValue(rest, c.old)), c.old)
		switch key := strings.TrimSpace(string(key)); key {
		case "include":
			if expression || !c.include(value) {
				return false
			}
		case "php_value[auto_prepend_file]", "php_admin_value[auto_prepend_file]":
			// PHP-FPM refuses to start with one outside a pool.
			if expression || value != c.script || c.pool == "" || c.pool == "global" {
				return false
			}
			c.pools[c.pool] = true
		default:
			// Another spelling of the name may still be the one PHP uses.
			if strings.Contains(key, "auto_prepend_file") {
				return false
			}
		}
	}
	return true
}

func (c *poolConfig) include(pattern string) bool {
	relative := !path.IsAbs(pattern)
	if relative {
		pattern = path.Join(c.prefix, pattern)
	}
	pattern = strings.TrimPrefix(path.Clean(pattern), "/")
	dir := path.Dir(pattern)
	if strings.ContainsAny(dir, "*?[") {
		return false
	}
	// Glob ignores a directory it cannot read, and pools there would be missed.
	if _, err := fs.ReadDir(c.root.FS(), dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	names, err := fs.Glob(c.root.FS(), pattern)
	// The prefix is a guess, and one that finds nothing may be wrong.
	if err != nil || relative && len(names) == 0 {
		return false
	}
	for _, name := range names {
		if !c.read("/" + name) {
			return false
		}
	}
	return true
}

// readRootFile reads the file at the absolute path name below root.
func readRootFile(root *os.Root, name string) ([]byte, time.Time, error) {
	f, err := root.OpenFile(strings.TrimPrefix(name, "/"), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	return readConfig(f, maxPHPConfig)
}
