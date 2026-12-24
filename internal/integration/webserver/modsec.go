package webserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/systemdrun"
)

// ErrModSecUnsupported is returned where CSM installs no ModSecurity rules of
// its own through a managed include: cPanel, which has its shared user file,
// LiteSpeed without cPanel, and hosts without a web server.
var ErrModSecUnsupported = errors.New("CSM installs its ModSecurity rules on Apache and Nginx, and on cPanel")

// ErrModSecRefused marks an install the web server turned down after CSM's
// files were in place, so the same rules would fail again.
var ErrModSecRefused = errors.New("the web server refused the CSM ModSecurity rules")

const (
	modSecTimeout = time.Minute
	modSecHeader  = templateHeaderPrefix + "1\n" +
		"# CSM ModSecurity rules. CSM rewrites this file; disable single rules on\n" +
		"# the ModSec Rules page of the CSM Web UI.\n"
)

// ModSec installs CSM's ModSecurity rules on Apache and Nginx outside cPanel,
// as files of its own in the web server's drop-in directory. It never changes
// an operator or vendor file, and never the engine mode.
type ModSec struct {
	Paths modsec.Paths
	Rules []byte // the shipped rules

	nginx    bool
	unit     string
	dump     []string // configuration test that also lists what was loaded
	runner   cmdRunner
	lookPath systemdrun.LookPathFunc
}

// NewModSec returns the installer for this host, or ErrModSecUnsupported.
func NewModSec(info platform.Info, rules []byte) (*ModSec, error) {
	paths, ok := modsec.DefaultPaths(info)
	if !ok || info.IsCPanel() {
		return nil, ErrModSecUnsupported
	}
	m := &ModSec{Paths: paths, Rules: rules, runner: realCmdRunner{}, lookPath: exec.LookPath}
	switch {
	case info.WebServer == platform.WSNginx:
		m.nginx, m.unit, m.dump = true, "nginx", []string{"nginx", "-T"}
	case info.IsDebianFamily():
		m.unit, m.dump = "apache2", []string{"apache2ctl", "-t", "-D", "DUMP_MODULES", "-D", "DUMP_INCLUDES"}
	default:
		// RHEL 9's apachectl refuses arguments for httpd.
		m.unit, m.dump = "httpd", []string{"httpd", "-t", "-D", "DUMP_MODULES", "-D", "DUMP_INCLUDES"}
	}
	return m, nil
}

// modSecState is what the web server itself reports about its configuration.
type modSecState struct {
	active bool // ModSecurity is loaded and, on Nginx, some site uses it
	dump   string
}

var nginxModSecOn = regexp.MustCompile(`(?m)^[^#\n]*\bmodsecurity\s+on\s*;`)

// inspect runs the configuration test. ModSecurity opens its log files during
// the test, which the daemon's read-only service sandbox refuses, so it runs
// outside.
func (m *ModSec) inspect() (modSecState, error) {
	out, err := systemdrun.Run(context.Background(), m.lookPath, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, modSecTimeout)
		defer cancel()
		return m.runner.Run(ctx, name, args...)
	}, systemdrun.Options{Pipe: true, RuntimeMax: modSecTimeout}, m.dump[0], m.dump[1:]...)
	if err != nil {
		return modSecState{}, fmt.Errorf("web server configuration test failed: %w\n%s", err, tail(out, 2048))
	}
	s := modSecState{dump: string(out)}
	if m.nginx {
		s.active = nginxModSecOn.Match(out)
	} else {
		s.active = bytes.Contains(out, []byte(" security2_module "))
	}
	return s, nil
}

func tail(out []byte, limit int) []byte {
	return out[max(0, len(out)-limit):]
}

// loaded reports whether the web server read path.
func (m *ModSec) loaded(s modSecState, path string) bool {
	if m.nginx {
		return strings.Contains(s.dump, "# configuration file "+path+":\n")
	}
	return strings.Contains(s.dump, ") "+path+"\n")
}

// Reload makes a running web server read the installed rules again.
func (m *ModSec) Reload() error { return m.reload() }

// Digest identifies the installed rule files.
func (m *ModSec) Digest() (string, error) {
	files, err := m.installed()
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	for _, f := range files {
		part := sha256.Sum256(f.data)
		sum.Write(part[:])
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// reload makes a running web server read its configuration again. A stopped
// one reads it when it starts.
func (m *ModSec) reload() error {
	ctx, cancel := context.WithTimeout(context.Background(), modSecTimeout)
	defer cancel()
	running, err := unitRunning(ctx, m.runner, m.unit)
	if err != nil || !running {
		return err
	}
	if out, err := m.runner.Run(ctx, "systemctl", "reload", m.unit); err != nil {
		return fmt.Errorf("%s reload failed: %w\n%s", m.unit, err, tail(out, 2048))
	}
	return nil
}

// render returns the files to install, in write order: the web server reads
// the include, so it comes last.
func (m *ModSec) render() []managedFile {
	rules := string(withoutCPanelRules(m.Rules)) + "\n# Rules disabled in CSM\nInclude " + m.Paths.Overrides + "\n"
	if m.nginx {
		return []managedFile{
			{path: m.Paths.Rules, data: []byte(modSecHeader + rules), exists: true},
			{path: m.Paths.Include, data: []byte(modSecHeader + "modsecurity_rules_file " + m.Paths.Rules + ";\n"), exists: true},
		}
	}
	return []managedFile{{
		path:   m.Paths.Include,
		data:   []byte(modSecHeader + "<IfModule security2_module>\n" + rules + "</IfModule>\n"),
		exists: true,
	}}
}

// withoutCPanelRules drops the blocks the shipped file marks as cPanel only.
func withoutCPanelRules(rules []byte) []byte {
	var kept []byte
	skip := false
	for line := range bytes.Lines(rules) {
		switch {
		case bytes.HasPrefix(line, []byte("# BEGIN cPanel only")):
			skip = true
		case bytes.HasPrefix(line, []byte("# END cPanel only")):
			skip = false
		case !skip:
			kept = append(kept, line...)
		}
	}
	return kept
}

type managedFile struct {
	path   string
	data   []byte
	exists bool
}

func (f managedFile) put() error {
	if f.exists {
		return atomicWrite(f.path, f.data, 0o644)
	}
	if err := os.Remove(f.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func putAll(files []managedFile) error {
	var errs []error
	for _, f := range files {
		errs = append(errs, f.put())
	}
	return errors.Join(errs...)
}

// installed returns the files on disk in render's order. A file without CSM's
// header belongs to someone else and stops every change.
func (m *ModSec) installed() ([]managedFile, error) {
	files := m.render()
	for i := range files {
		data, err := os.ReadFile(files[i].path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			files[i].data, files[i].exists = nil, false
		case err != nil:
			return nil, err
		case parseHeaderVersion(data) == 0:
			return nil, fmt.Errorf("%w: %s", ErrManualEdits, files[i].path)
		default:
			files[i].data = data
		}
	}
	return files, nil
}

func sameFiles(a, b []managedFile) bool {
	for i := range a {
		if a[i].exists != b[i].exists || !bytes.Equal(a[i].data, b[i].data) {
			return false
		}
	}
	return true
}

func (m *ModSec) result(action string) Result {
	kind := "apache"
	if m.nginx {
		kind = "nginx"
	}
	return Result{Action: "modsec " + action, Webserver: kind, SnippetPath: m.Paths.Include}
}

func failed(res Result, err error) (Result, error) {
	res.Status, res.Message = "fail", err.Error()
	return res, err
}

const modSecUnused = "ModSecurity is not in use on this web server"

// Install puts the current rules in place and reloads the web server. It does
// nothing where ModSecurity is not in use, takes CSM's files out again once it
// no longer is, and restores the previous files when the web server refuses
// the new ones or does not read them.
func (m *ModSec) Install() (Result, error) {
	res := m.result("install")
	prev, err := m.installed()
	if err != nil {
		return failed(res, err)
	}
	include := &prev[len(prev)-1]
	state, err := m.inspect()
	if err != nil && include.exists {
		// Uninstalling the Nginx module leaves CSM's own directive as an
		// error. Take the include out for good only if that repairs the test.
		saved := *include
		if putErr := (managedFile{path: include.path}).put(); putErr != nil {
			return failed(res, errors.Join(err, putErr))
		}
		var retryErr error
		if state, retryErr = m.inspect(); retryErr != nil {
			return failed(res, errors.Join(err, saved.put()))
		}
		*include, err = managedFile{path: include.path}, nil
	}
	if err != nil {
		return failed(res, err)
	}
	if !state.active {
		if _, err = m.takeOut(prev); err != nil {
			return failed(res, err)
		}
		res.Status, res.Message = "skipped", modSecUnused
		return res, nil
	}
	next := m.render()
	if sameFiles(prev, next) {
		if !m.loaded(state, m.Paths.Include) {
			return failed(res, m.notRead())
		}
		res.Status, res.Message = "no-op", "rules already current"
		return res, nil
	}
	if err = modsec.EnsureOverrides(m.Paths.Overrides); err != nil {
		return failed(res, err)
	}
	if err = putAll(next); err != nil {
		return failed(res, errors.Join(err, putAll(prev)))
	}
	state, err = m.inspect()
	if err == nil && !m.loaded(state, m.Paths.Include) {
		err = m.notRead()
	}
	if err != nil {
		return failed(res, errors.Join(ErrModSecRefused, err, putAll(prev)))
	}
	if err := m.reloadOrRestore(prev); err != nil {
		return failed(res, errors.Join(ErrModSecRefused, err))
	}
	res.Status, res.Message = "ok", "rules installed"
	return res, nil
}

func (m *ModSec) notRead() error {
	return fmt.Errorf("the web server does not read %s", m.Paths.Include)
}

// reloadOrRestore reloads after a change that passed the configuration test.
// On failure it puts prev back and reloads that.
func (m *ModSec) reloadOrRestore(prev []managedFile) error {
	err := m.reload()
	if err == nil {
		return nil
	}
	if restoreErr := putAll(prev); restoreErr != nil {
		return errors.Join(err, fmt.Errorf("restore: %w", restoreErr))
	}
	if _, testErr := m.inspect(); testErr != nil {
		return errors.Join(err, fmt.Errorf("after restore: %w", testErr))
	}
	if reloadErr := m.reload(); reloadErr != nil {
		return errors.Join(err, fmt.Errorf("recovery reload: %w", reloadErr))
	}
	return err
}

// takeOut removes the rule files prev lists, reloads without them and reports
// whether there were any.
func (m *ModSec) takeOut(prev []managedFile) (bool, error) {
	if !slices.ContainsFunc(prev, func(f managedFile) bool { return f.exists }) {
		return false, nil
	}
	// The include goes first, so the web server never misses the rules.
	for _, f := range slices.Backward(prev) {
		if err := (managedFile{path: f.path}).put(); err != nil {
			return true, errors.Join(err, putAll(prev))
		}
	}
	if _, err := m.inspect(); err != nil {
		return true, errors.Join(err, putAll(prev))
	}
	return true, m.reloadOrRestore(prev)
}

// Remove deletes the files CSM created, disabled rules included.
func (m *ModSec) Remove() (Result, error) {
	res := m.result("remove")
	prev, err := m.installed()
	if err != nil {
		return failed(res, err)
	}
	removed, err := m.takeOut(prev)
	if err != nil {
		return failed(res, err)
	}
	switch err := os.Remove(m.Paths.Overrides); {
	case err == nil:
		removed = true
	case !errors.Is(err, os.ErrNotExist):
		return failed(res, err)
	}
	res.Status, res.Message = "no-op", "no rules installed"
	if removed {
		res.Status, res.Message = "ok", "rules removed"
	}
	return res, nil
}

// Status compares the files on disk and the web server's configuration with
// the current rules, without changing anything.
func (m *ModSec) Status() (Result, error) {
	res := m.result("status")
	files, err := m.installed()
	if errors.Is(err, ErrManualEdits) {
		res.Status, res.Message = "manual", err.Error()
		return res, nil
	}
	if err != nil {
		return failed(res, err)
	}
	state, err := m.inspect()
	if err != nil {
		return failed(res, err)
	}
	switch {
	case !state.active:
		res.Status, res.Message = "skipped", modSecUnused
	case !files[len(files)-1].exists:
		res.Status, res.Message = "missing", "ModSecurity runs without the CSM rules"
	case !m.loaded(state, m.Paths.Include):
		res.Status, res.Message = "fail", m.notRead().Error()
	case !sameFiles(files, m.render()):
		res.Status, res.Message = "stale", "the installed CSM rules are not the current ones"
	default:
		mode, err := m.engineMode(state)
		if err != nil {
			return failed(res, err)
		}
		switch mode {
		case "on":
			res.Status, res.Message = "ok", "rules installed"
		case "detectiononly":
			res.Status, res.Message = "log-only", "SecRuleEngine is DetectionOnly: the CSM rules log attacks and block none"
		default:
			res.Status, res.Message = "engine-off", "SecRuleEngine is not set to On: the CSM rules are installed and do nothing"
		}
	}
	return res, nil
}

var (
	apacheLoadedFile = regexp.MustCompile(`(?m)^ *\((?:\*|\d+)\) (/.+)$`)
	nginxRulesFile   = regexp.MustCompile(`(?m)^[^#\n]*\bmodsecurity_rules_file\s+["']?([^"';\s]+)`)
	secInclude       = regexp.MustCompile(`(?im)^\s*Include\s+["']?([^"'\s]+)`)
	secRuleEngine    = regexp.MustCompile(`(?im)^[^#\n]*\bSecRuleEngine\s+["']?(On|Off|DetectionOnly)\b`)
)

// engineMode returns the strongest SecRuleEngine value in the files the web
// server loaded, in lower case. Single sites may still differ.
func (m *ModSec) engineMode(s modSecState) (string, error) {
	modes := map[string]bool{}
	note := func(conf []byte) {
		for _, match := range secRuleEngine.FindAllSubmatch(conf, -1) {
			modes[strings.ToLower(string(match[1]))] = true
		}
	}
	var files []string
	if m.nginx {
		note([]byte(s.dump)) // rules written inline
		for _, match := range nginxRulesFile.FindAllStringSubmatch(s.dump, -1) {
			files = append(files, underDir("/etc/nginx", match[1]))
		}
	} else {
		for _, match := range apacheLoadedFile.FindAllStringSubmatch(s.dump, -1) {
			files = append(files, match[1])
		}
	}
	seen := map[string]bool{}
	for len(files) > 0 {
		path := files[0]
		files = files[1:]
		if seen[path] {
			continue
		}
		seen[path] = true
		// #nosec G304 G703 -- a file the root-owned web server configuration names.
		conf, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		note(conf)
		if !m.nginx {
			continue // Apache already listed every include
		}
		for _, match := range secInclude.FindAllSubmatch(conf, -1) {
			included, err := filepath.Glob(underDir(filepath.Dir(path), string(match[1])))
			if err != nil {
				return "", err
			}
			files = append(files, included...)
		}
	}
	for _, mode := range []string{"on", "detectiononly"} {
		if modes[mode] {
			return mode, nil
		}
	}
	return "off", nil
}

func underDir(dir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}

// Run performs one command line verb. There is no remove: the daemon would
// install the rules again.
func (m *ModSec) Run(verb string) (Result, error) {
	switch verb {
	case "install":
		return m.Install()
	case "status":
		return m.Status()
	}
	return Result{Action: "modsec " + verb, Status: "fail"}, fmt.Errorf("webserver integration: unknown modsec verb %q", verb)
}
