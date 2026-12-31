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

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/nginxconf"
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
	// Files are recognized by this exact text, here and in postremove.sh: a
	// changed header must keep accepting this one.
	modSecHeader = templateHeaderPrefix + "1\n" +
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
	active     bool // ModSecurity is loaded and, on Nginx, some site uses it
	dump       string
	directives []nginxconf.Directive
}

// ModSecurity opens its logs during the test, outside the daemon's read-only
// sandbox. A successful test can lose its output under SELinux. Missing
// output alone must never cause us to detach a working include.
func (m *ModSec) configTest() ([]byte, error) {
	out, err := systemdrun.Run(context.Background(), m.lookPath, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, modSecTimeout)
		defer cancel()
		return m.runner.Run(ctx, name, args...)
	}, systemdrun.Options{Pipe: true, RuntimeMax: modSecTimeout}, m.dump[0], m.dump[1:]...)
	if err != nil {
		return nil, fmt.Errorf("web server configuration test failed: %w%s", err, modSecDiagnostic(out))
	}
	return out, nil
}

func (m *ModSec) inspect() (modSecState, error) {
	out, err := m.configTest()
	if err != nil {
		return modSecState{}, err
	}
	return m.report(out)
}

var (
	errModSecNoReport     = errors.New("the web server did not report its configuration")
	errModSecUndecided    = errors.New("CSM cannot read enough of the Nginx configuration to tell whether ModSecurity is in use")
	errModSecUsageChanged = errors.New("ModSecurity use changed during the configuration test")
)

func (m *ModSec) report(out []byte) (modSecState, error) {
	s := modSecState{dump: string(out)}
	if !m.nginx {
		modules := apacheModules(s.dump)
		if len(modules) == 0 {
			return modSecState{}, errModSecNoReport
		}
		s.active = slices.Contains(modules, "security2_module")
		return s, nil
	}

	// Skip diagnostics before the first file header. The dump already
	// contains the included files, so do not expand includes again.
	header := nginxDumpHeader.FindStringIndex(s.dump)
	if header == nil {
		return modSecState{}, errModSecNoReport
	}
	s.dump = s.dump[header[0]:]
	next := 0
	var reliable bool
	s.directives, reliable = nginxconf.ParseBlocks(s.dump, "", nil, &next, nil)
	if len(s.directives) == 0 {
		return modSecState{}, errModSecNoReport
	}
	for _, d := range s.directives {
		if d.Name == "modsecurity" && len(d.Args) == 1 && strings.EqualFold(d.Args[0], "on") {
			s.active = true
			return s, nil
		}
		// Lua's # operator can look like a comment and hide a directive
		// even when the remaining braces balance.
		if d.Block && strings.HasSuffix(d.Name, "_by_lua_block") {
			reliable = false
		}
	}
	// A possible setting is enough to prevent removal, never to install.
	if !reliable && nginxModSecOn.MatchString(s.dump) {
		return modSecState{}, errModSecUndecided
	}
	return s, nil
}

var (
	apacheSyntax = regexp.MustCompile(`^(?:AH[0-9]+: )?Syntax error(?: on line [0-9]+(?: of /[a-zA-Z0-9_./+-]+)?)?`)
	// Match at a directive boundary. Nginx allows quotes around either
	// word and comments between the name and its argument.
	nginxModSecOn = regexp.MustCompile(`(?im)(?:^|[;{}])\s*(?:modsecurity|"modsecurity"|'modsecurity')` +
		`\s+(?:#[^\n]*\n\s*)*(?:on|"on"|'on')(?:\s|;|$)`)
	nginxDumpHeader = regexp.MustCompile(`(?m)^# configuration file /[^\n]+:\n`)
	// nginx prints log format when its default error log is stderr, as
	// Debian and Ubuntu build it.
	nginxPrefix   = regexp.MustCompile(`^(?:nginx: \[emerg\]|[0-9/]+ [0-9:]+ \[emerg\] [0-9]+#[0-9]+:) `)
	rulesError    = regexp.MustCompile(`^(?:"modsecurity_rules(?:_file)?" directive )?Rules error\. File: (/[a-zA-Z0-9_./+-]+)\. Line: ([0-9]+)\.`)
	nginxCause    = regexp.MustCompile(`^(?:unknown directive|invalid parameter|invalid number of arguments|unexpected end of file|duplicate directive)\b`)
	nginxLocation = regexp.MustCompile(` in (/[a-zA-Z0-9_./+-]+:[0-9]+)$`)
)

// Diagnostics can quote directive arguments even before the nginx -T dump.
// Report only known error labels and locations, never the surrounding text.
func modSecDiagnostic(out []byte) string {
	before, _, _ := bytes.Cut(out, []byte("# configuration file "))
	for line := range bytes.Lines(before) {
		line = bytes.TrimSpace(line)
		message := string(apacheSyntax.Find(line))
		if prefix := nginxPrefix.Find(line); prefix != nil {
			message = nginxDiagnostic(line[len(prefix):])
		}
		if message != "" && len(message) < 2048 {
			return "\n" + message
		}
	}
	return ""
}

func nginxDiagnostic(line []byte) string {
	if match := rulesError.FindSubmatch(line); match != nil {
		return fmt.Sprintf("Rules error in %s:%s", match[1], match[2])
	}
	cause := "nginx: [emerg]"
	if match := nginxCause.Find(line); match != nil {
		cause += " " + string(match)
	}
	return cause + string(nginxLocation.Find(line))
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
func (m *ModSec) Reload() error {
	lock, err := modsec.LockConfig(m.Paths.Include)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = ValidateModSecFiles(m.Paths); err != nil {
		return err
	}
	state, err := m.inspect()
	if err != nil {
		return err
	}
	if !state.active || !m.loaded(state, m.Paths.Include) {
		return m.notRead()
	}
	return m.reload()
}

// Digest identifies the installed rule files.
func (m *ModSec) Digest() (string, error) {
	files, _, err := m.installed()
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
func (m *ModSec) render(o modsec.Overrides) []managedFile {
	overrides := managedFile{path: m.Paths.Overrides, data: o.Render(modsec.OverrideIDs(nil, o.Disabled)), exists: true, mode: 0640}
	rules := string(WithoutRequestLimits(m.Rules)) + "\n# Rules disabled in CSM\nInclude " + m.Paths.Overrides + "\n"
	if m.nginx {
		return []managedFile{
			overrides,
			{path: m.Paths.Rules, data: []byte(modSecHeader + rules), exists: true},
			{path: m.Paths.Include, data: []byte(modSecHeader + "modsecurity_rules_file " + m.Paths.Rules + ";\n"), exists: true},
		}
	}
	return []managedFile{overrides, {
		path:   m.Paths.Include,
		data:   []byte(modSecHeader + "<IfModule security2_module>\n" + rules + "</IfModule>\n"),
		exists: true,
	}}
}

// WithoutRequestLimits drops the blocks the shipped file marks as cPanel only:
// the request limits, which are proven to work only with Apache there.
func WithoutRequestLimits(rules []byte) []byte {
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
	mode   os.FileMode
}

func (f managedFile) put() error {
	if f.exists {
		if f.mode == 0 {
			f.mode = 0644
		}
		return atomicio.AtomicWrite(f.path, f.mode, f.data)
	}
	if err := os.Remove(f.path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return atomicio.SyncParentDir(filepath.Dir(f.path))
}

// Restore an absent include before removing its dependencies. Publish a
// present include only after all dependencies have been written successfully.
func putAll(files []managedFile) error {
	for _, f := range slices.Backward(files) {
		if !f.exists {
			if err := f.put(); err != nil {
				return err
			}
		}
	}
	for _, f := range files {
		if f.exists {
			if err := f.put(); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateModSecFiles also protects the Web UI, which can run before the
// daemon has had a chance to check ownership.
func ValidateModSecFiles(paths modsec.Paths) error {
	m := &ModSec{Paths: paths, nginx: paths.Rules != paths.Include}
	files, _, err := m.installed()
	if err != nil {
		return err
	}
	for _, f := range files {
		if !f.exists {
			return fmt.Errorf("%s: %w", f.path, os.ErrNotExist)
		}
	}
	return nil
}

// Keep dependencies first and the include last in both snapshots. This
// gives rollback the same publication order as installation.
func (m *ModSec) installed() ([]managedFile, modsec.Overrides, error) {
	var o modsec.Overrides
	files := []managedFile{{path: m.Paths.Overrides, mode: 0640}}
	if m.nginx {
		files = append(files, managedFile{path: m.Paths.Rules})
	}
	files = append(files, managedFile{path: m.Paths.Include})
	for i := range files {
		f := &files[i]
		info, err := os.Lstat(f.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, o, err
		}
		if !info.Mode().IsRegular() {
			return nil, o, fmt.Errorf("%w: %s", ErrManualEdits, f.path)
		}
		// #nosec G304 -- managed file under the server's configuration directory.
		data, err := os.ReadFile(f.path)
		if err != nil {
			return nil, o, err
		}
		if f.path == m.Paths.Overrides {
			o, err = modsec.ParseOverrides(data)
			if err != nil {
				return nil, o, err
			}
			if !o.Managed() {
				return nil, o, fmt.Errorf("%w: %s", ErrManualEdits, f.path)
			}
		} else if !bytes.HasPrefix(data, []byte(modSecHeader)) {
			return nil, o, fmt.Errorf("%w: %s", ErrManualEdits, f.path)
		}
		f.data, f.exists, f.mode = data, true, info.Mode().Perm()
	}
	return files, o, nil
}

func (m *ModSec) unchanged(files []managedFile) error {
	current, _, err := m.installed()
	if err != nil {
		return err
	}
	if !sameFiles(current, files) {
		return fmt.Errorf("%w: ModSecurity files changed during configuration test", ErrManualEdits)
	}
	return nil
}

// If a dependency changed during a failed test or reload, take only our
// own include out. Never restore a snapshot over the operator's edit.
func (m *ModSec) verifyCandidate(next []managedFile) error {
	err := m.unchanged(next)
	if err == nil {
		return nil
	}
	include := next[len(next)-1]
	info, statErr := os.Lstat(include.path)
	if statErr == nil && info.Mode().IsRegular() {
		// #nosec G304 -- managed file under the server's configuration directory.
		data, readErr := os.ReadFile(include.path)
		if readErr == nil && bytes.Equal(data, include.data) {
			return errors.Join(err, (managedFile{path: include.path}).put())
		}
	}
	return err
}

// prepare isolates a failing include before deciding whether it is safe to
// restore. Never restore one known to refer to a missing dependency.
func (m *ModSec) prepare(prev []managedFile) ([]byte, bool, error) {
	out, testErr := m.configTest()
	if err := m.unchanged(prev); err != nil {
		return nil, false, err
	}
	include := &prev[len(prev)-1]
	missing := slices.ContainsFunc(prev[:len(prev)-1], func(f managedFile) bool { return !f.exists })
	if !include.exists || testErr == nil && !missing {
		return out, false, testErr
	}
	saved := *include
	absent := managedFile{path: saved.path}
	if err := absent.put(); err != nil {
		return nil, false, errors.Join(testErr, err)
	}
	*include = absent
	out, retryErr := m.configTest()
	if err := m.unchanged(prev); err != nil {
		return nil, true, errors.Join(testErr, retryErr, err)
	}
	if retryErr != nil {
		if !missing {
			// The operator's configuration fails even without our include.
			retryErr = errors.Join(retryErr, saved.put())
		}
		return nil, true, errors.Join(testErr, retryErr)
	}
	return out, true, nil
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
	lock, err := modsec.LockConfig(m.Paths.Include)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if state, testErr := m.inspect(); testErr == nil && !state.active {
				res.Status, res.Message = "skipped", modSecUnused
				return res, nil
			}
		}
		return failed(res, err)
	}
	defer lock.Close()
	prev, o, err := m.installed()
	if err != nil {
		return failed(res, err)
	}
	out, detached, err := m.prepare(prev)
	if err != nil {
		return failed(res, err)
	}
	state, err := m.report(out)
	if err != nil {
		return failed(res, err)
	}
	if !state.active {
		if _, err = m.takeOut(prev[1:], detached, m.confirmUnused); err != nil {
			return failed(res, err)
		}
		res.Status, res.Message = "skipped", modSecUnused
		return res, nil
	}
	next := m.render(o)
	if sameFiles(prev, next) {
		if !m.loaded(state, m.Paths.Include) {
			return failed(res, m.notRead())
		}
		res.Status, res.Message = "no-op", "rules already current"
		return res, nil
	}
	var save, write []managedFile
	for i, f := range next {
		if !prev[i].exists || !bytes.Equal(prev[i].data, f.data) {
			save, write = append(save, prev[i]), append(write, f)
		}
	}
	restore := func() error {
		if restoreErr := putAll(save); restoreErr != nil {
			// Even a failed rollback must not leave a rejected configuration live.
			return errors.Join(restoreErr, (managedFile{path: m.Paths.Include}).put())
		}
		return nil
	}
	if err = putAll(write); err != nil {
		return failed(res, errors.Join(err, restore()))
	}
	state, err = m.inspect()
	if checkErr := m.verifyCandidate(next); checkErr != nil {
		return failed(res, errors.Join(err, checkErr))
	}
	if err == nil && !state.active {
		return failed(res, errors.Join(errModSecUsageChanged, restore()))
	}
	if err == nil && !m.loaded(state, m.Paths.Include) {
		err = m.notRead()
	}
	if err != nil {
		// A lost report says nothing about the rules. Retry on the next scan.
		if restoreErr := restore(); restoreErr != nil || errors.Is(err, errModSecNoReport) || errors.Is(err, errModSecUndecided) {
			return failed(res, errors.Join(err, restoreErr))
		}
		return failed(res, errors.Join(ErrModSecRefused, err))
	}
	if err := m.reloadOrRestore(func() error {
		if err := m.verifyCandidate(next); err != nil {
			return err
		}
		return restore()
	}); err != nil {
		return failed(res, err)
	}
	res.Status, res.Message = "ok", "rules installed"
	return res, nil
}

func (m *ModSec) notRead() error {
	return fmt.Errorf("the web server does not read %s", m.Paths.Include)
}

// reloadOrRestore reloads after a change that passed the configuration test.
// On failure it puts prev back and reloads that.
func (m *ModSec) reloadOrRestore(restore func() error) error {
	err := m.reload()
	if err == nil {
		return nil
	}
	if restoreErr := restore(); restoreErr != nil {
		return errors.Join(err, fmt.Errorf("restore: %w", restoreErr))
	}
	if _, testErr := m.configTest(); testErr != nil {
		return errors.Join(err, fmt.Errorf("after restore: %w", testErr))
	}
	if reloadErr := m.reload(); reloadErr != nil {
		return errors.Join(err, fmt.Errorf("recovery reload: %w", reloadErr))
	}
	return err
}

// The operator can change the configuration between tests. Before reloading
// without our rules, automatic removal needs a fresh "not in use" report.
func (m *ModSec) confirmUnused() error {
	state, err := m.inspect()
	if err != nil {
		return err
	}
	if state.active {
		return errModSecUsageChanged
	}
	return nil
}

// takeOut removes the rule files prev lists, tests the configuration without
// them before reloading and reports whether there were any.
func (m *ModSec) takeOut(prev []managedFile, detached bool, test func() error) (bool, error) {
	if !detached && !slices.ContainsFunc(prev, func(f managedFile) bool { return f.exists }) {
		return false, nil
	}
	// The include goes first, so the web server never misses the rules.
	for _, f := range slices.Backward(prev) {
		if !f.exists {
			continue
		}
		if err := (managedFile{path: f.path}).put(); err != nil {
			return true, errors.Join(err, putAll(prev))
		}
	}
	restore := func() error {
		for _, f := range prev {
			if _, err := os.Lstat(f.path); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: cannot restore %s", ErrManualEdits, f.path)
			}
		}
		return putAll(prev)
	}
	if err := test(); err != nil {
		return true, errors.Join(err, restore())
	}
	return true, m.reloadOrRestore(restore)
}

// Remove deletes the files CSM created, disabled rules included.
func (m *ModSec) Remove() (Result, error) {
	res := m.result("remove")
	lock, err := modsec.LockConfig(m.Paths.Include)
	if errors.Is(err, os.ErrNotExist) {
		res.Status, res.Message = "no-op", "no rules installed"
		return res, nil
	}
	if err != nil {
		return failed(res, err)
	}
	defer lock.Close()
	prev, _, err := m.installed()
	if err != nil {
		return failed(res, err)
	}
	var detached bool
	if prev[len(prev)-1].exists {
		if _, detached, err = m.prepare(prev); err != nil {
			return failed(res, err)
		}
	}
	removed, err := m.takeOut(prev, detached, func() error {
		_, testErr := m.configTest()
		return testErr
	})
	if err != nil {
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
	files, o, err := m.installed()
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
	case !sameFiles(files, m.render(o)):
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
	secInclude       = regexp.MustCompile(`(?im)^\s*Include\s+["']?([^"'\s]+)`)
	secRuleEngine    = regexp.MustCompile(`(?im)^[ \t]*SecRuleEngine\s+["']?(On|Off|DetectionOnly)\b`)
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
		for _, d := range s.directives {
			if len(d.Args) != 1 {
				continue
			}
			switch d.Name {
			case "modsecurity_rules":
				note([]byte(d.Args[0]))
			case "modsecurity_rules_file":
				files = append(files, underDir(filepath.Dir(filepath.Dir(m.Paths.Include)), d.Args[0]))
			}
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
