package hostfacts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/antispam/dovecot"
	"github.com/pidginhost/csm/internal/ipmap"
	"github.com/pidginhost/csm/internal/platform"
)

// commandTimeout bounds the collector's runCommand calls.
const commandTimeout = 10 * time.Second

// maxConfigBytes bounds each configuration file the collector reads; cPanel's
// generated exim.conf is under 100 KiB.
const maxConfigBytes = antispam.MaxEximConfigBytes

// Layout holds the host files Collect reads.
type Layout struct {
	GeneratedConf string
	// IncludeRoot prefixes the files GeneratedConf includes; "" on a host.
	IncludeRoot   string
	LocalConf     string
	SpamdDisabled string
	GlobalEnable  string
	Record        string
	ResolvConf    string
	// Targets are the files CSM writes on a cPanel host, PostfixTargets
	// those on a Postfix host.
	Targets        []antispam.Target
	PostfixTargets []antispam.Target
	// IPMap is the CSM IP map file rspamd reads.
	IPMap string
	// RspamdLocalDir holds the operator's group files.
	RspamdLocalDir string
	// Learning fact sources.
	ProcNetUDP        string
	ProcNetUDP6       string
	CageFSSkeletonLog string
	RoundcubeConfig   string
	CPanelPHP         string
	CPanelUsers       string
}

type collector struct {
	layout   Layout
	stack    func() antispam.MailStack
	run      func(ctx context.Context, name string, args ...string) antispam.CommandResult
	lookPath func(string) (string, error)
	uid      func(name string) (int, error)
	gid      func(name string) (int, error)
	userName func(uid string) (string, error)
	// primaryGID is a user's primary group.
	primaryGID func(user string) (int, error)
	// interfaceAddrs, readGroup and readPasswd feed controller exposure.
	interfaceAddrs func() ([]net.Addr, error)
	readGroup      func() ([]byte, error)
	readPasswd     func() ([]byte, error)
	// redisProbe reads the live Redis values learning depends on.
	redisProbe func(ctx context.Context, endpoint string, password antispam.Secret, peer int) antispam.RedisFacts
	// controllerGet reads one path from rspamd's private controller socket.
	controllerGet func(ctx context.Context, socket, path string, limit int64, peer int) ([]byte, error)
	// dovecot lists a Postfix host's mailboxes for learning.
	dovecot func(context.Context) (dovecot.Snapshot, error)
}

func live() collector {
	return collector{
		layout: Layout{
			GeneratedConf:     antispam.GeneratedEximConfPath,
			LocalConf:         antispam.LocalEximConfPath,
			SpamdDisabled:     "/etc/spamddisable",
			GlobalEnable:      "/etc/global_spamassassin_enable",
			Record:            antispam.RecordPath,
			ResolvConf:        "/etc/resolv.conf",
			Targets:           antispam.MutationTargets(antispam.StackExim),
			PostfixTargets:    antispam.MutationTargets(antispam.StackPostfix),
			IPMap:             ipmap.DefaultPath,
			RspamdLocalDir:    antispam.RspamdLocalDir,
			ProcNetUDP:        procNetUDP,
			ProcNetUDP6:       procNetUDP6,
			CageFSSkeletonLog: cageFSSkeletonLog,
			RoundcubeConfig:   roundcubeConfig,
			CPanelPHP:         cpanelPHP,
			CPanelUsers:       cpanelUsers,
		},
		redisProbe:     RedisProbe,
		controllerGet:  ControllerGet,
		dovecot:        dovecot.Dovecot{}.Snapshot,
		stack:          DetectStack,
		run:            runCommand,
		lookPath:       exec.LookPath,
		uid:            lookupUID,
		gid:            lookupGID,
		userName:       lookupUserName,
		primaryGID:     lookupPrimaryGID,
		interfaceAddrs: net.InterfaceAddrs,
		readGroup:      func() ([]byte, error) { return readAccountFile("/etc/group") },
		readPasswd:     func() ([]byte, error) { return readAccountFile("/etc/passwd") },
	}
}

// DetectStack reports the mail stack antispam integrates with: Exim on a
// cPanel host, Postfix on a host without cPanel, else none.
func DetectStack() antispam.MailStack {
	return stackFor(platform.Detect().IsCPanel(), platform.DetectMTA())
}

func stackFor(cpanel bool, mta platform.MTAKind) antispam.MailStack {
	switch {
	case cpanel && mta == platform.MTAExim:
		return antispam.StackExim
	case !cpanel && mta == platform.MTAPostfix:
		return antispam.StackPostfix
	}
	return antispam.StackNone
}

// RspamdGroup is rspamd's service group, or -1 when unknown (a root-started
// rspamd, or systemctl failing).
func RspamdGroup(ctx context.Context) int {
	c := live()
	return c.serviceGroup(c.run(ctx, "systemctl", antispam.UnitShowArgs(antispam.RspamdUnit)...))
}

// postfixService reads the unit running postfix's master: the Debian
// instance unit where it exists, else postfix.service.
func (c collector) postfixService(ctx context.Context) antispam.CommandResult {
	show := func(unit string) antispam.CommandResult {
		return c.run(ctx, "systemctl", "show", "-p", "LoadState", "-p", "ActiveState", unit)
	}
	r := show(antispam.PostfixInstanceUnit)
	if r.Err == nil && antispam.ParseUnitShow(r.Stdout)["LoadState"] == "not-found" {
		return show(antispam.PostfixUnit)
	}
	return r
}

// Collect reads every fact antispam.CheckHost evaluates for the scan socket.
// It changes nothing on the host.
func Collect(ctx context.Context, socket string) antispam.HostFacts {
	return live().collect(ctx, socket)
}

func (c collector) collect(ctx context.Context, socket string) antispam.HostFacts {
	f := antispam.HostFacts{Stack: c.stack()}
	exim := f.Stack == antispam.StackExim
	if exim {
		f.MonitoredLog = platform.EximMainLog
		f.EximVersion = c.run(ctx, "exim", "-bV")
		f.EximOptions = c.run(ctx, "exim", "-bP", "prdr_enable", "chunking_advertise_hosts")
		f.EximSettings = c.run(ctx, "exim", append([]string{"-bP"}, antispam.EximSettingNames()...)...)
		for _, probe := range antispam.NamedListProbes() {
			f.NamedLists = append(f.NamedLists, c.run(ctx, "exim", "-C", c.layout.GeneratedConf, "-be", probe))
		}
	}
	f.RspamdVersion = c.run(ctx, "rspamd", "--version")
	f.RspamadmVersion = c.run(ctx, "rspamadm", "--version")
	f.RspamdOptions = c.run(ctx, "rspamadm", "configdump", "-j", "options")
	f.RspamdActions = c.run(ctx, "rspamadm", "configdump", "-j", "actions")
	f.RspamdModules = c.run(ctx, "rspamadm", "configdump", "-m")
	f.RspamdPhishing = c.run(ctx, "rspamadm", "configdump", "-j", "phishing")
	f.RspamdRBL = c.run(ctx, "rspamadm", "configdump", "-j", "rbl")
	f.RspamdConfig = c.run(ctx, "rspamadm", "configdump", "-j")
	f.RspamdLog = rspamdLog(f.RspamdConfig)
	f.IPMap = fileFacts(c.layout.IPMap)
	f.GroupFiles = groupFiles(c.layout.RspamdLocalDir)
	f.RspamdService = c.run(ctx, "systemctl", antispam.UnitShowArgs(antispam.RspamdUnit)...)
	switch f.Stack {
	case antispam.StackExim:
		f.EximService = c.run(ctx, "systemctl", antispam.UnitShowArgs(antispam.EximUnit)...)
	case antispam.StackPostfix:
		// -x expands $name references, so the values are the ones postfix uses.
		f.Postconf = c.run(ctx, "postconf", append([]string{"-x", "-h"}, antispam.PostconfNames()...)...)
		f.PostfixMaster = c.run(ctx, "postconf", append([]string{"-F"}, antispam.SmtpdChrootFields()...)...)
		f.PostfixService = c.postfixService(ctx)
		f.RspamdWorkers = c.run(ctx, "rspamadm", "configdump", "-j", "worker")
	}
	_, f.SystemdRunErr = c.lookPath("systemd-run")

	if exim {
		f.GeneratedConf, f.GeneratedErr = readText(c.layout.GeneratedConf)
		f.EximIncludes = ReadEximIncludes(c.layout.IncludeRoot, f.GeneratedConf)
		if f.LocalConf, f.LocalErr = readText(c.layout.LocalConf); errors.Is(f.LocalErr, fs.ErrNotExist) {
			f.LocalConf, f.LocalErr = "", nil
		}
		f.SpamdDisabled, f.SpamdDisabledErr = exists(c.layout.SpamdDisabled)
		f.GlobalEnable, f.GlobalEnableErr = exists(c.layout.GlobalEnable)
	}
	f.ResolvConf, f.ResolvConfErr = readText(c.layout.ResolvConf)
	servers, err := antispam.Nameservers([]byte(f.RspamdOptions.Stdout), f.ResolvConf)
	if f.RspamdOptions.Err == nil && err == nil && slices.ContainsFunc(servers, antispam.ResolvedStub) {
		f.ResolvedDNS, f.ResolvedDNSErr = c.resolvedDNS(ctx)
	}

	settings := map[string]string{}
	if exim {
		if f.EximSettings.Err == nil {
			settings = antispam.ParseEximOptions(f.EximSettings.Stdout)
		}
		name, known := settings["system_filter"]
		switch {
		case !known && f.EximSettings.Err == nil:
			f.SystemFilterErr = errors.New("exim -bP did not report system_filter")
		case name != "" && (!filepath.IsAbs(name) || strings.Contains(name, "$")):
			// The collector cannot reproduce Exim's delivery-time expansion
			// or working directory.
			f.SystemFilterErr = errors.New("system_filter is not a literal absolute path")
		case name != "":
			f.SystemFilter, f.SystemFilterErr = readText(name)
		}
	}
	f.Targets = Targets(c.targets(f.Stack))
	f.Record = c.record()

	f.Socket = socketFacts(ctx, socket)
	f.Socket.RspamdUID = c.serviceUser(f.RspamdService)
	f.RspamdGID = c.serviceGroup(f.RspamdService)
	f.Socket.EximUID = id(settings["exim_user"], c.uid)
	f.Socket.EximGID = id(settings["exim_group"], c.gid)
	c.controllerFacts(&f)
	return f
}

// CollectInstalled reads only what shows whether CSM's integration is on
// the host: its mail stack, the files CSM writes on that stack, the
// generated Exim configuration and the completion record. Detecting the
// stack is the only step that can run commands. Other facts stay unset.
func CollectInstalled() antispam.HostFacts {
	return live().installed()
}

func (c collector) installed() antispam.HostFacts {
	f := antispam.HostFacts{Stack: c.stack()}
	f.GeneratedConf, f.GeneratedErr = readText(c.layout.GeneratedConf)
	f.Targets = Targets(c.targets(f.Stack))
	f.Record = c.record()
	return f
}

// targets are the files CSM writes on a host of stack.
func (c collector) targets(stack antispam.MailStack) []antispam.Target {
	if stack == antispam.StackPostfix {
		return c.layout.PostfixTargets
	}
	return c.layout.Targets
}

func (c collector) record() antispam.RecordFacts {
	content, err := readRegularContent(c.layout.Record, antispam.MaxRecordBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return antispam.RecordFacts{Missing: true}
	}
	return antispam.RecordFacts{Content: content, Err: err}
}

// serviceUser returns the scanner uid, or -1 when it cannot be inferred.
// A root-started rspamd can select a different worker user with -u.
func (c collector) serviceUser(show antispam.CommandResult) int {
	props := antispam.ParseUnitShow(show.Stdout)
	if show.Err != nil || props["LoadState"] != "loaded" {
		return -1
	}
	uid := id(props["User"], c.uid)
	if uid == 0 {
		return -1
	}
	return uid
}

// serviceGroup returns the rspamd service's group: the unit's Group, else
// the primary group of its User, else -1. A root-started rspamd drops to a
// user and group of its own choosing, so its group is unknown.
func (c collector) serviceGroup(show antispam.CommandResult) int {
	if c.serviceUser(show) < 0 {
		return -1
	}
	props := antispam.ParseUnitShow(show.Stdout)
	if g := props["Group"]; g != "" {
		return id(g, c.gid)
	}
	// A numeric User is a uid, not its primary gid.
	gid, err := c.primaryGID(props["User"])
	if err != nil || gid < 0 {
		return -1
	}
	return gid
}

func lookupPrimaryGID(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		u, err = user.LookupId(name)
	}
	if err != nil {
		return -1, err
	}
	return strconv.Atoi(u.Gid)
}

// id resolves a user or group given by name or number, or returns -1.
func id(value string, lookup func(string) (int, error)) int {
	if value == "" {
		return -1
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		n, err = lookup(value)
	}
	if err != nil || n < 0 {
		return -1
	}
	return n
}

func lookupUID(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return -1, err
	}
	return strconv.Atoi(u.Uid)
}

func lookupUserName(uid string) (string, error) {
	u, err := user.LookupId(uid)
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

func lookupGID(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return -1, err
	}
	return strconv.Atoi(g.Gid)
}

func runCommand(ctx context.Context, name string, args ...string) antispam.CommandResult {
	return RunCommand(ctx, commandTimeout, name, args...)
}

// RunCommand runs one command with its own time limit. Standard input is
// /dev/null and output goes to fresh pipes, never the caller's streams.
func RunCommand(ctx context.Context, limit time.Duration, name string, args ...string) antispam.CommandResult {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var stdout, stderr strings.Builder
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed tool names; arguments are constants, the validated config path or fixed probe expressions
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// A timed-out rebuild must not leave children writing during rollback.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if err != nil && cmd.Process != nil {
		// A failing parent can exit while descendants still hold its pipes.
		if stopErr := cmd.Cancel(); stopErr != nil && !errors.Is(stopErr, os.ErrProcessDone) {
			err = errors.Join(err, stopErr)
		}
	}
	if err != nil && ctx.Err() != nil {
		err = fmt.Errorf("%s: %w", name, ctx.Err())
	}
	return antispam.CommandResult{Stdout: stdout.String(), Stderr: stderr.String(), Err: err}
}

// groupFiles also checks other groups: rspamd symbol names are global, so
// an operator can define a symbol outside its stock group.
func groupFiles(dir string) map[string]antispam.GroupFile {
	out := make(map[string]antispam.GroupFile)
	groups := antispam.ScoreGroups()
	entries, listErr := os.ReadDir(dir)
	for _, entry := range entries {
		if group, ok := strings.CutSuffix(entry.Name(), "_group.conf"); ok && !slices.Contains(groups, group) {
			groups = append(groups, group)
		}
	}
	for _, group := range groups {
		if listErr != nil && !errors.Is(listErr, fs.ErrNotExist) {
			out[group] = antispam.GroupFile{Err: listErr}
			continue
		}
		content, err := readText(filepath.Join(dir, group+"_group.conf"))
		if errors.Is(err, fs.ErrNotExist) {
			content, err = "", nil
		}
		out[group] = antispam.GroupFile{Content: content, Err: err}
	}
	return out
}

// ReadEximIncludes reads the files conf includes in a way CSM can follow; a
// missing file reads as empty. One that cannot be read is left out, so its
// include stays unverifiable.
func ReadEximIncludes(root, conf string) antispam.EximIncludes {
	var dir *os.Root
	if root != "" {
		var err error
		dir, err = os.OpenRoot(root)
		if err != nil {
			return nil
		}
		defer func() { _ = dir.Close() }()
	}
	inc := antispam.EximIncludes{}
	remaining := int64(maxConfigBytes)
	for _, p := range antispam.EximIncludePaths(conf) {
		content, err := readLimitedText(dir, p, remaining)
		if errors.Is(err, fs.ErrNotExist) {
			content, err = "", nil
		}
		if err != nil {
			// The first unread path already makes this configuration unverifiable.
			break
		}
		inc[p] = antispam.NewSecret(content)
		remaining -= int64(len(content))
	}
	return inc
}

func readText(p string) (string, error) {
	return readLimitedText(nil, p, maxConfigBytes)
}

func readLimitedText(dir *os.Root, p string, limit int64) (string, error) {
	// Opening a FIFO must not stall collection before its type is checked.
	open := os.OpenFile
	if dir != nil {
		open = dir.OpenFile
		p = strings.TrimPrefix(p, "/")
	}
	file, err := open(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("configuration is not a regular file")
	}
	return readConfigContent(file, limit)
}

func readConfigContent(r io.Reader, maxBytes int64) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	switch {
	case err != nil:
		return "", err
	case int64(len(data)) > maxBytes:
		return "", fmt.Errorf("file is larger than %d bytes", maxBytes)
	}
	return string(data), nil
}

// exists reports whether p exists, following symlinks as cPanel's own -e test does.
func exists(p string) (bool, error) {
	_, err := os.Stat(p)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// rspamdLog reads rspamd's log destination from `rspamadm configdump -j`
// and, for a file, the file and its directories.
func rspamdLog(dump antispam.CommandResult) antispam.LogFacts {
	var out antispam.LogFacts
	var d struct {
		Logging struct {
			Type     string `json:"type"`
			Filename string `json:"filename"`
		} `json:"logging"`
	}
	if dump.Err != nil || json.Unmarshal([]byte(dump.Stdout), &d) != nil || d.Logging.Type == "" {
		out.Err = errors.New("rspamd's logging settings are not readable")
		return out
	}
	out.Type, out.Path = d.Logging.Type, d.Logging.Filename
	if out.Type != "file" {
		return out
	}
	if !filepath.IsAbs(out.Path) {
		out.Err = errors.New("rspamd's log file is not an absolute path")
		return out
	}
	if out.Parents, out.Err = chain(filepath.Dir(out.Path)); out.Err != nil {
		return out
	}
	switch facts, err := pathFacts(out.Path); {
	case errors.Is(err, fs.ErrNotExist):
		out.Missing = true
	case err != nil:
		out.Err = err
	default:
		out.File = facts
	}
	return out
}

// fileFacts records the file and its directories without following links.
func fileFacts(p string) antispam.FileFacts {
	var out antispam.FileFacts
	if out.Parents, out.Err = chain(filepath.Dir(p)); out.Err != nil {
		if errors.Is(out.Err, fs.ErrNotExist) {
			out.Missing, out.Err = true, nil
		}
		return out
	}
	if last := out.Parents[len(out.Parents)-1]; !last.Mode.IsDir() {
		out.Err = fmt.Errorf("%s is not a directory", last.Path)
		return out
	}
	switch facts, err := pathFacts(p); {
	case errors.Is(err, fs.ErrNotExist):
		out.Missing = true
	case err != nil:
		out.Err = err
	default:
		out.File = facts
	}
	return out
}
