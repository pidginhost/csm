package webserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

// ApacheShieldStatus describes the configuration Apache tested. A running
// service may still have old workers until the next graceful reload.
type ApacheShieldStatus struct {
	Module                               string
	Installed, Loaded, Running, Reloaded bool
}

// ConfigureApacheShield installs a lock for Apache's PHP module. Empty dirs
// remove it, including when Apache has since changed its PHP handler.
func ConfigureApacheShield(info platform.Info, dirs []string) (ApacheShieldStatus, error) {
	return newApacheShield(info, realCmdRunner{}).apply(dirs)
}

// InspectApacheShield asks Apache which files and modules it would load.
func InspectApacheShield(info platform.Info, dirs []string) (ApacheShieldStatus, error) {
	return newApacheShield(info, realCmdRunner{}).inspect(dirs)
}

// ApacheShieldPresent also counts partial or unreadable installs. The
// plugin list must stay until an explicit unlock has succeeded.
func ApacheShieldPresent(info platform.Info) bool {
	return newApacheShield(info, realCmdRunner{}).present()
}

type apacheShield struct {
	info                    platform.Info
	apache                  *apacheHandler
	dir, socketDir, procDir string
}

func newApacheShield(info platform.Info, r cmdRunner) *apacheShield {
	h := newApacheHandler(info, r)
	return &apacheShield{info: info, apache: h, dir: filepath.Dir(h.snippetPath), socketDir: lsapiSocketDir, procDir: "/proc"}
}

func (s *apacheShield) usesApache() bool {
	return s.info.WebServer == platform.WSApache || s.info.WebServer == platform.WSNginx && s.info.ApacheState != platform.ServiceInactive
}

func (s *apacheShield) present() bool {
	files, _ := s.files("", nil)
	for _, file := range files {
		if _, err := os.Lstat(file.path); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// The inner file appears in DUMP_INCLUDES only when the guard actually
// passed. An unconditional php_admin_value breaks Apache after a PHP switch.
func (s *apacheShield) files(module string, dirs []string) ([]managedFile, error) {
	files := []managedFile{{path: filepath.Join(s.dir, "csm-php-shield.inc")}, {path: filepath.Join(s.dir, "csm-php-shield.conf")}}
	if len(dirs) == 0 || module == "" {
		return files, nil
	}
	var b strings.Builder
	for _, dir := range dirs {
		if !phpshield.ValidPinDir(dir) {
			return nil, errors.New("invalid Apache PHP Shield directory")
		}
		fmt.Fprintf(&b, "<Directory %q>\n    php_admin_value auto_prepend_file %q\n</Directory>\n", dir, phpshield.ScriptPath)
	}
	files[0].data = apacheShieldFile(b.String())
	files[1].data = apacheShieldFile(fmt.Sprintf("<IfModule %s>\n    Include %q\n</IfModule>\n", module, files[0].path))
	files[0].exists, files[1].exists = true, true
	return files, nil
}

// A marker alone would survive edits made by an operator.
func apacheShieldFile(body string) []byte {
	return []byte(fmt.Sprintf("# csm-managed-version: 1\n# CSM PHP Shield %x\n%s", sha256.Sum256([]byte(body)), body))
}

func apacheShieldOwned(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && fi.Mode().Perm()&0022 == 0
}

func (s *apacheShield) installed() ([]managedFile, error) {
	d, err := safepath.OpenDirNoFollow(s.dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	fi, err := d.Info()
	if err != nil {
		return nil, err
	}
	if !apacheShieldOwned(fi) {
		return nil, fmt.Errorf("%w: %s", ErrManualEdits, s.dir)
	}
	files, _ := s.files("", nil)
	for i := range files {
		f := &files[i]
		name := filepath.Base(f.path)
		fi, err := d.Stat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !fi.Mode().IsRegular() || !apacheShieldOwned(fi) {
			return nil, fmt.Errorf("%w: %s", ErrManualEdits, f.path)
		}
		in, err := d.OpenFile(name, os.O_RDONLY, 0)
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(in, 1<<20))
		if err := errors.Join(readErr, in.Close()); err != nil {
			return nil, err
		}
		_, rest, _ := bytes.Cut(data, []byte("\n"))
		_, body, ok := bytes.Cut(rest, []byte("\n"))
		if !ok || int64(len(data)) != fi.Size() || !bytes.Equal(data, apacheShieldFile(string(body))) {
			return nil, fmt.Errorf("%w: %s", ErrManualEdits, f.path)
		}
		f.exists, f.data, f.mode = true, data, fi.Mode().Perm()
	}
	return files, nil
}

func apacheModules(dump string) []string {
	var modules []string
	var header bool
	for line := range strings.Lines(dump) {
		if !header {
			header = strings.TrimSpace(line) == "Loaded Modules:"
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || (fields[1] != "(shared)" && fields[1] != "(static)") {
			continue
		}
		modules = append(modules, fields[0])
	}
	return modules
}

func parseApachePHPModule(dump string) (string, error) {
	modules := apacheModules(dump)
	if len(modules) == 0 {
		return "", errors.New("missing Apache module list")
	}
	var module string
	for _, name := range modules {
		switch name {
		case "php_module", "php7_module", "php8_module":
			if module != "" {
				return "", errors.New("the Apache module list contains multiple PHP modules")
			}
			module = name
		}
	}
	return module, nil
}

func (s *apacheShield) standardTree() bool {
	root := filepath.Dir(s.dir)
	if s.info.ApacheConfigDir == "" || filepath.Clean(s.info.ApacheConfigDir) == root {
		return true
	}
	configured, err := os.Stat(s.info.ApacheConfigDir)
	if err != nil || !configured.IsDir() {
		return false
	}
	standard, err := os.Stat(root)
	if err == nil && os.SameFile(configured, standard) {
		return true
	}
	// EasyApache also advertises its conf subdirectory through a legacy alias.
	if s.info.IsCPanel() {
		standard, err = os.Stat(filepath.Join(root, "conf"))
		return err == nil && os.SameFile(configured, standard)
	}
	return false
}

func (s *apacheShield) probe(files []managedFile, dirs []string) (ApacheShieldStatus, error) {
	st := ApacheShieldStatus{Installed: files[0].exists || files[1].exists}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := s.apache.ctlBinary
	if !s.info.IsCPanel() && !s.info.IsDebianFamily() {
		cmd = "httpd" // RHEL 9 apachectl does not pass arguments to httpd.
	}
	out, err := s.apache.cmdRunner.Run(ctx, cmd, "-t", "-D", "DUMP_MODULES", "-D", "DUMP_INCLUDES")
	if err != nil {
		return st, errors.New("cannot verify Apache PHP Shield settings with the Apache configuration test")
	}
	st.Module, err = parseApachePHPModule(string(out))
	if err != nil {
		return st, err
	}
	if st.Module == "" && !st.Installed {
		return st, nil
	}
	if len(dirs) > 0 && s.info.WebServer == platform.WSApache && !s.standardTree() {
		return st, errors.New("cannot verify the Apache PHP Shield lock in a custom configuration tree")
	}
	st.Running, err = unitRunning(ctx, s.apache.cmdRunner, s.apache.unit)
	if err != nil {
		return st, errors.New("cannot verify Apache service state")
	}
	if !st.Installed || st.Module == "" || len(dirs) == 0 {
		return st, nil
	}
	want, err := s.files(st.Module, dirs)
	if err != nil {
		return st, err
	}
	if !sameFiles(files, want) {
		return st, nil
	}
	root, err := parseApacheIncludeTree(string(out), true)
	if err != nil {
		return st, errors.New("cannot verify Apache PHP Shield includes")
	}
	for _, guard := range root.children {
		if guard.path == files[1].path && len(guard.children) == 1 && guard.children[0].path == files[0].path {
			st.Loaded, err = root.serverWide(guard)
			if err != nil {
				return st, errors.New("cannot verify the Apache PHP Shield include at server scope")
			}
			break
		}
	}
	return st, nil
}

func (s *apacheShield) inspect(dirs []string) (ApacheShieldStatus, error) {
	if !s.usesApache() {
		return ApacheShieldStatus{Installed: s.present()}, nil
	}
	files, err := s.installed()
	if errors.Is(err, os.ErrNotExist) && s.info.WebServer != platform.WSApache {
		return ApacheShieldStatus{}, nil
	}
	if err != nil {
		return ApacheShieldStatus{}, err
	}
	return s.probe(files, dirs)
}

func (s *apacheShield) unchanged(files []managedFile) error {
	current, err := s.installed()
	if err != nil {
		return err
	}
	if !sameFiles(files, current) {
		return ErrManualEdits
	}
	return nil
}

// A service can be inactive while a manually started Apache still
// requires the script. Keep the include as well so retries cannot mistake
// a missing file for a successful reload.
func (s *apacheShield) checkStopped() error {
	unknown := errors.New("cannot verify that Apache has stopped. Check access to /proc before retrying")
	if _, err := os.Readlink(filepath.Join(s.procDir, "self", "exe")); err != nil {
		return unknown
	}
	processes, err := os.ReadDir(s.procDir)
	if err != nil {
		return unknown
	}
	for _, entry := range processes {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		exe, err := os.Readlink(filepath.Join(s.procDir, entry.Name(), "exe"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue // Exited processes and kernel threads have no executable.
		}
		if err != nil {
			return unknown
		}
		name := filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
		if name == "apache2" || name == "httpd" || name == filepath.Base(s.info.ApacheBinary) {
			return errors.New("found Apache processes outside the service. Stop Apache manually and retry before starting it again")
		}
	}
	return nil
}

var errApacheShieldNotLoaded = errors.New("cannot verify the PHP Shield lock at Apache server scope")

func (s *apacheShield) apply(dirs []string) (ApacheShieldStatus, error) {
	var st ApacheShieldStatus
	if len(dirs) > 0 && !s.usesApache() {
		return st, nil
	}
	lock, err := modsec.LockConfig(filepath.Join(s.dir, "csm-php-shield.conf"))
	if errors.Is(err, os.ErrNotExist) && (len(dirs) == 0 || s.info.WebServer != platform.WSApache) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	defer func() { _ = lock.Close() }()
	if len(dirs) == 0 && !s.present() {
		return st, nil
	}
	prev, err := s.installed()
	if err != nil {
		return st, err
	}
	st, err = s.probe(prev, dirs)
	if err != nil || len(dirs) > 0 && st.Module == "" {
		return st, err
	}
	if len(dirs) == 0 && !st.Running {
		if stopErr := s.checkStopped(); stopErr != nil {
			return st, stopErr
		}
	}
	next, err := s.files(st.Module, dirs)
	if err != nil {
		return st, err
	}
	if sameFiles(prev, next) {
		if !st.Loaded {
			return st, errApacheShieldNotLoaded
		}
		return st, nil
	}
	if checkErr := s.unchanged(prev); checkErr != nil {
		return st, checkErr
	}
	if writeErr := putAll(next); writeErr != nil {
		return st, errors.Join(writeErr, s.rollback(prev, next, false))
	}
	checked, err := s.probe(next, dirs)
	if err == nil && len(dirs) > 0 && !checked.Loaded {
		err = errApacheShieldNotLoaded
	}
	if err == nil {
		err = s.unchanged(next)
	}
	if err != nil {
		return st, errors.Join(err, s.rollback(prev, next, false))
	}
	checked.Reloaded, err = reloadApache(s.info, s.apache.cmdRunner, s.socketDir)
	if err != nil {
		return st, errors.Join(errors.New("could not reload Apache after changing PHP Shield settings"), s.rollback(prev, next, true))
	}
	if len(dirs) == 0 && !checked.Reloaded {
		if stopErr := s.checkStopped(); stopErr != nil {
			return st, errors.Join(stopErr, s.rollback(prev, next, false))
		}
	}
	return checked, nil
}

// A write can fail after changing only one of the files. Restore only if
// each file still matches one of the two states CSM put there.
func (s *apacheShield) rollback(prev, next []managedFile, reload bool) error {
	current, err := s.installed()
	if err != nil {
		return fmt.Errorf("cannot restore Apache PHP Shield: %w", err)
	}
	for i := range current {
		if !sameFiles(current[i:i+1], prev[i:i+1]) && !sameFiles(current[i:i+1], next[i:i+1]) {
			return fmt.Errorf("cannot restore Apache PHP Shield: %w", ErrManualEdits)
		}
	}
	if err := putAll(prev); err != nil {
		return fmt.Errorf("cannot restore Apache PHP Shield: %w", err)
	}
	if reload {
		if _, err := reloadRunningApache(s.info, s.apache.cmdRunner); err != nil {
			return errors.New("restored the prior Apache PHP Shield settings but could not reload Apache")
		}
	}
	return nil
}
