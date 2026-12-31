package phpshield

import (
	"bytes"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/platform"
)

// maxPoolFiles bounds the number of files read across all includes.
const maxPoolFiles = 4096

// containerSetup is how long after its start a container's settings may still
// change before PHP-FPM reads them. The runtime creates mount points in the
// started process, and an entrypoint can write files before it becomes PHP-FPM.
//
// shortcut: a change PHP-FPM missed in that time counts as read. Compare with
// the time of the exec instead if the kernel ever reports it.
const containerSetup = 10 * time.Second

// LoadsShield reports whether every pool of m sets auto_prepend_file to
// script, m started after its configuration last changed, and the script it
// opens is the installed Shield. Everything is read below the root directory
// of the process, so it also holds for one in a container.
func (m FPMMaster) LoadsShield(procRoot string, shield []byte, script string) bool {
	if m.Started.IsZero() || len(shield) == 0 || !path.IsAbs(script) || !path.IsAbs(m.Config) {
		return false
	}
	proc := filepath.Join(procRoot, strconv.Itoa(m.PID))
	root, err := os.OpenRoot(filepath.Join(proc, "root"))
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	if current, err := os.Stat(proc); err != nil || !os.SameFile(current, m.procDir) {
		return false
	}
	if current, err := root.Stat("."); err != nil || !os.SameFile(current, m.rootDir) || current.Mode().Perm()&0o111 != 0o111 {
		return false
	}
	name := strings.TrimPrefix(script, "/")
	if info, err := root.Lstat(name); err != nil || !workerReadableScript(info) {
		return false
	}
	// A root master can read through a directory its workers cannot enter.
	// A link could introduce more such directories outside this path.
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		if info, err := root.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0o111 != 0o111 {
			return false
		}
	}
	if own, _, err := readRootFile(root, script); err != nil || !bytes.Equal(own, shield) {
		return false
	}
	started := m.Started
	if m.IniDir == "" {
		started = started.Add(containerSetup)
	}
	// PHP 7 and PHP 8 read some quotes differently. Both have to agree.
	for _, old := range []bool{false, true} {
		c := poolConfig{root: root, started: started, script: script, old: old, pools: map[string]bool{}}
		if !c.read(m.Config, 1) || len(c.pools) == 0 {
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
	started time.Time
	script  string
	old     bool
	files   int
	pool    string          // the section in effect, which includes inherit
	pools   map[string]bool // whether each pool loads the script
}

// read reports whether name and all it includes were read and no pool in them
// sets another prepend file.
func (c *poolConfig) read(name string, depth int) bool {
	// PHP-FPM allows at most five files on its include stack.
	if c.files++; depth > 5 || c.files > maxPoolFiles {
		return false
	}
	data, changed, err := readRootFile(c.root, name)
	if err != nil || !c.started.After(changed) || !c.unchangedLinks(name) {
		return false
	}
	// FPM passes each LF-delimited line to the ini parser separately. A BOM
	// can therefore precede any line, and a NUL ends the input for that line.
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		// Older PHP-FPM starts a new statement every 1024 bytes, even
		// inside a comment. The process title does not tell us which parser ran.
		if len(line) > 1024 {
			return false
		}
		line = bytes.TrimPrefix(bytes.TrimSuffix(line, []byte{'\r'}), []byte("\ufeff"))
		if bytes.ContainsAny(line, "\x00\r") {
			return false
		}
		for raw, malformed := range INIStatements(line, c.old) {
			if malformed || !c.statement(bytes.Trim(raw, " \t"), depth) {
				return false
			}
		}
	}
	return true
}

// A link anywhere in the chain can select an older file after startup.
// Expand each target before resolving any ".." that follows it.
func (c *poolConfig) unchangedLinks(name string) bool {
	dir, rest := ".", strings.TrimPrefix(name, "/")
	for links := 0; rest != ""; {
		part, tail, _ := strings.Cut(rest, "/")
		next := path.Join(dir, part)
		info, err := c.root.Lstat(next)
		if err != nil {
			return false
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			dir, rest = next, tail
			continue
		}
		// Linux follows at most 40 links during a single lookup.
		if links++; links > 40 || !c.started.After(platform.FileChanged(info)) {
			return false
		}
		target, err := c.root.Readlink(next)
		if err != nil || path.IsAbs(target) {
			return false
		}
		rest = target + "/" + tail
	}
	return true
}

func (c *poolConfig) statement(raw []byte, depth int) bool {
	if len(raw) == 0 || raw[0] == ';' {
		return true
	}
	if raw[0] == '[' {
		// FPM folds ASCII case but preserves spaces and opening brackets in
		// pool names. Never merge two pools based on a guessed expansion.
		name, ok := strings.CutSuffix(string(raw[1:]), "]")
		if !ok || name == "" || strings.ContainsAny(name, "'\"$\\") {
			return false
		}
		for i := range len(name) {
			if name[i] >= 0x80 {
				return false
			}
		}
		c.pool = strings.ToLower(name)
		if c.pool != "global" && !c.pools[c.pool] {
			c.pools[c.pool] = false
		}
		return true
	}
	key, rest, ok := bytes.Cut(raw, []byte{'='})
	// Quoted fragments and variables in an array index can resolve to an
	// earlier conflicting setting. FPM does not simply take the last value.
	if !ok || bytes.ContainsAny(key, "'\"$\\") {
		return false
	}
	name := string(bytes.TrimRight(key, " \t"))
	prepend := name == "php_value[auto_prepend_file]" || name == "php_admin_value[auto_prepend_file]"
	restriction := strings.EqualFold(name, "chroot") || strings.Contains(name, "open_basedir")
	if name != "include" && !prepend && !restriction {
		return !strings.Contains(name, "auto_prepend_file")
	}
	literal := INIValue(rest, c.old)
	if len(literal) < len(rest) && rest[len(literal)] != ';' {
		return false
	}
	// Even a path list ending in the Shield directory can be an integer
	// expression in PHP's ini syntax.
	value, expression := prependValue(bytes.Trim(literal, " \t"), c.old)
	if expression {
		return false
	}
	if name == "include" {
		return c.include(value, depth)
	}
	if restriction {
		return !parseINIRefusal(raw, c.script, true)
	}
	if value != c.script || c.pool == "" || c.pool == "global" {
		return false
	}
	c.pools[c.pool] = true
	return true
}

func (c *poolConfig) include(pattern string, depth int) bool {
	// The build prefix or -p resolves a relative include. Neither can be
	// inferred from the configuration filename. Cleaning .. can cross a link.
	if !path.IsAbs(pattern) || path.Clean(pattern) != pattern || strings.ContainsAny(pattern, "?[\\$") {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return c.read(pattern, depth+1)
	}
	pattern = strings.TrimPrefix(pattern, "/")
	dir := path.Dir(pattern)
	if strings.Contains(dir, "*") {
		return false
	}
	// Go's Glob ignores read errors and includes dotfiles. FPM's glob(3)
	// skips hidden files unless the pattern starts with a literal dot.
	entries, err := fs.ReadDir(c.root.FS(), dir)
	if err != nil {
		return false
	}
	base := path.Base(pattern)
	matched := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") && !strings.HasPrefix(base, ".") {
			continue
		}
		if ok, _ := path.Match(base, entry.Name()); !ok {
			continue
		}
		matched = true
		if !c.read(path.Join("/", dir, entry.Name()), depth+1) {
			return false
		}
	}
	// A removed pool file can still be active in the running master.
	info, err := c.root.Stat(dir)
	return matched && err == nil && c.started.After(platform.FileChanged(info))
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
