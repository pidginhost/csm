package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/processctx"
)

// haproxyProcPath is the process table haproxy is looked for in; a variable
// for tests.
var haproxyProcPath = "/proc"

// HAProxyHost is what the running haproxy says about the client addresses it
// logs.
type HAProxyHost struct {
	// Running: haproxy runs in its packaged service.
	Running bool
	// Outside: haproxy runs outside that service, in a container or a unit
	// of its own, where CSM does not read its log.
	Outside bool
	Configs []string
	// Rewrite names the setting that can replace the connecting address in
	// the log, or what could not be read. Empty: the log names the address
	// that connected.
	Rewrite string
	workers map[int]time.Duration
	boot    time.Time
	changed time.Time
}

// RewriteFor checks that this particular sender loaded the configuration
// we read. Old workers can drain alongside new ones during a reload.
func (h HAProxyHost) RewriteFor(line maillog.Line) string {
	if !h.Running {
		return "the running haproxy was not found"
	}
	if h.Rewrite != "" {
		return h.Rewrite
	}
	pid, err := strconv.Atoi(line.PID)
	started, ok := h.workers[pid]
	if err != nil || !ok || line.Position.ObservedAt.Before(h.boot.Add(started)) {
		return "the logging process could not be matched to the configuration"
	}
	if at, alive := haproxyStart(pid); !alive || at != started {
		return "the logging process has changed"
	}
	return ""
}

// The whole-second boot time in /proc/stat cannot distinguish an edit
// from a reload in the same second. Sample wall time first and round
// uptime up one tick to get a lower bound on process start times.
func haproxyBootTime() time.Time {
	now := time.Now()
	data, err := osFS.ReadFile(filepath.Join(haproxyProcPath, "uptime"))
	if err != nil {
		return time.Time{}
	}
	seconds, _, _ := strings.Cut(string(data), " ")
	uptime, err := time.ParseDuration(seconds + "s")
	if err != nil || uptime < 0 {
		return time.Time{}
	}
	return now.Add(-uptime - 10*time.Millisecond)
}

func haproxyStart(pid int) (time.Duration, bool) {
	stat, err := osFS.ReadFile(filepath.Join(haproxyProcPath, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	return processctx.ProcStartOffset(stat)
}

// A custom format must delimit the entire peer field. A colon alone
// cannot end an unbracketed IPv6 address.
var haproxyPeerFormats = []string{"%ci:%cp [", "%ci - - [", "%{+Q}o %{-Q}ci - - ["}

var haproxyFormatVars = []string{"HAPROXY_HTTP_LOG_FMT", "HAPROXY_HTTPS_LOG_FMT", "HAPROXY_HTTP_CLF_LOG_FMT", "HAPROXY_TCP_LOG_FMT"}

// Keep track across configuration fragments. Changing a format variable
// matters only when a later log format actually expands it.
type haproxyOverrides map[string]bool

func (overrides haproxyOverrides) peerFormat(w haproxyWord) bool {
	for _, prefix := range haproxyPeerFormats {
		if strings.HasPrefix(w.text, prefix) {
			return true
		}
	}
	if w.env {
		for _, name := range haproxyFormatVars {
			if strings.HasPrefix(w.text, "${"+name+"}") || w.text == "$"+name || strings.HasPrefix(w.text, "$"+name+" ") {
				return !overrides[name]
			}
		}
	}
	return false
}

// DetectHAProxy finds the running haproxy and reads the configuration files
// its root process was started with. Detection is by process, not package, so
// a haproxy in a container is seen too.
func DetectHAProxy() HAProxyHost {
	host := findHAProxy()
	if !host.Running {
		return host
	}
	overrides := make(haproxyOverrides)
	for _, path := range host.Configs {
		if rewrite := overrides.fileRewrite(path); rewrite != "" {
			host.Rewrite = rewrite
			return host
		}
		// #nosec G703 -- a configuration path haproxy's root process names.
		if info, err := os.Stat(path); err != nil {
			host.Rewrite = "haproxy configuration changed during read"
			return host
		} else if info.ModTime().After(host.changed) {
			host.changed = info.ModTime()
		}
	}
	host.retainCurrentWorkers()
	return host
}

// findHAProxy discovers service processes and configuration paths without
// applying the separate rules for trusting client addresses in logs.
func findHAProxy() HAProxyHost {
	return findHAProxyFrom(auditWebConfigInput{})
}

func findHAProxyFrom(in webConfigInput) HAProxyHost {
	host := HAProxyHost{workers: make(map[int]time.Duration), boot: haproxyBootTime()}
	root, unread := false, ""
	procs, _ := filepath.Glob(filepath.Join(haproxyProcPath, "[0-9]*"))
	for _, proc := range procs {
		exe, err := os.Readlink(filepath.Join(proc, "exe"))
		if err != nil || filepath.Base(strings.TrimSuffix(exe, " (deleted)")) != "haproxy" {
			continue
		}
		unit, err := maillog.ProcessUnit(proc)
		if err != nil {
			continue
		}
		if unit != haproxyUnit {
			host.Outside = true
			continue
		}
		host.Running = true
		pid, err := strconv.Atoi(filepath.Base(proc))
		if err == nil && !host.boot.IsZero() {
			if started, ok := haproxyStart(pid); ok {
				host.workers[pid] = started
			}
		}
		// A worker's user can rewrite its own command line.
		isRoot, rootErr := maillog.RootProcess(proc)
		if rootErr != nil {
			unread = "haproxy process owner unknown"
			continue
		}
		if !isRoot {
			continue
		}
		// #nosec G304 -- procfs command line of a numeric process directory.
		cmdline, err := os.ReadFile(filepath.Join(proc, "cmdline"))
		if err != nil {
			unread = "haproxy command line unreadable"
			continue
		}
		root = true
		files, problem := host.configFiles(in, strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00"))
		if unread == "" {
			unread = problem
		}
		for _, f := range files {
			if !slices.Contains(host.Configs, f) {
				host.Configs = append(host.Configs, f)
			}
		}
	}
	switch {
	case !host.Running:
		return host
	case !root:
		host.Rewrite = "no haproxy process runs as root, so its configuration files are unknown"
	case unread != "":
		host.Rewrite = unread
	}
	return host
}

func (host *HAProxyHost) retainCurrentWorkers() {
	for pid, start := range host.workers {
		if !host.boot.Add(start).After(host.changed) {
			delete(host.workers, pid)
		}
	}
	if len(host.workers) == 0 && host.Rewrite == "" {
		host.Rewrite = "no haproxy process is known to have started after the configuration last changed"
	}
}

// configFiles lists the files haproxy loads for args: each -f file or
// directory, and everything after --. From a directory it loads *.cfg except
// hidden files, in name order.
func (h *HAProxyHost) configFiles(in webConfigInput, args []string) (files []string, problem string) {
	var named []string
	for i := 1; i < len(args); i++ {
		if args[i] == "--" {
			named = append(named, args[i+1:]...)
			break
		}
		if args[i] == "-f" {
			if i+1 == len(args) {
				return nil, "haproxy configuration argument missing"
			}
			i++
			named = append(named, args[i])
		}
	}
	if len(named) == 0 {
		return nil, "haproxy's command line names no configuration file"
	}
	for _, path := range named {
		if !filepath.IsAbs(path) {
			return files, "haproxy's configuration path " + path + " is relative"
		}
		info, err := in.Stat(path)
		if err != nil {
			return files, fmt.Sprintf("haproxy configuration not readable: %v", err)
		}
		if !info.IsDir() {
			files = append(files, path)
			continue
		}
		// Removing a fragment also changes the effective configuration.
		if info.ModTime().After(h.changed) {
			h.changed = info.ModTime()
		}
		entries, err := in.ReadDir(path)
		if err != nil {
			return files, fmt.Sprintf("haproxy configuration not readable: %v", err)
		}
		after, err := in.Stat(path)
		if err != nil || !sameFileSnapshot(info, after) {
			return files, "haproxy configuration directory changed during read"
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".cfg") && !strings.HasPrefix(e.Name(), ".") {
				files = append(files, joinWebConfigPath(path, e.Name()))
			}
		}
	}
	if len(files) == 0 {
		return nil, "haproxy configuration directory contains no files"
	}
	return files, ""
}

// fileRewrite names the first setting in path that can replace the
// logged client address, or why the file could not be judged.
func (overrides haproxyOverrides) fileRewrite(path string) string {
	data, err := readSensitiveRegularFile(path)
	if err != nil {
		return fmt.Sprintf("haproxy configuration not readable: %v", err)
	}
	n := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		n++
		if setting := overrides.lineRewrite(line); setting != "" {
			return fmt.Sprintf("%s in %s:%d", setting, path, n)
		}
	}
	return ""
}

func (overrides haproxyOverrides) lineRewrite(line string) string {
	words, ok := haproxyWords(line)
	if !ok {
		return "an invalid quote or escape"
	}
	if len(words) == 0 {
		return ""
	}
	if words[0].env {
		return "an environment variable in a directive name"
	}
	directive := words[0].text
	variable := "an environment variable in a " + directive + " line"
	switch directive {
	case "log-profile", "log-forward":
		// A log relay can send another service's messages under this unit.
		return directive
	case "log-format", "error-log-format":
		if len(words) > 1 && overrides.peerFormat(words[1]) {
			return ""
		}
		return directive + " not starting with the client address"
	case "log-format-sd":
		// Only a bracketed field or a single dash leaves the following
		// RFC 5424 message boundary unambiguous.
		if len(words) != 2 || (words[1].text != "-" && !strings.HasPrefix(words[1].text, "[")) {
			return directive
		}
	case "log-tag":
		if len(words) != 2 || words[1].env || strings.ContainsAny(words[1].text, " \t\n\r") {
			return directive
		}
	case "resetenv":
		for _, name := range haproxyFormatVars {
			if !slices.Contains(words[1:], haproxyWord{text: name}) {
				overrides[name] = true
			}
		}
	case "setenv", "unsetenv":
		for _, w := range words[1:] {
			if w.env {
				return variable
			}
			if slices.Contains(haproxyFormatVars, w.text) {
				overrides[w.text] = true
			}
			if directive == "setenv" {
				break
			}
		}
	case "bind":
		for i := 1; i < len(words); i++ {
			w := words[i]
			if w.env && (i != 1 || strings.Contains(w.text, "[*]")) {
				return variable
			}
			if i == 1 {
				continue
			}
			if i == 2 && w.text == "name" && i+1 < len(words) && !words[i+1].env {
				i++
				continue
			}
			if w.text == "accept-proxy" || w.text == "accept-netscaler-cip" {
				return w.text
			}
		}
	case "tcp-request", "http-request":
		// Only the action changes the peer. ACL values and header contents
		// are data even when they spell an action name.
		action := 1
		if directive == "tcp-request" {
			action = 2
		}
		for i := 1; i <= action && i < len(words); i++ {
			if words[i].env {
				return variable
			}
			if i == action {
				switch words[i].text {
				case "expect-proxy", "expect-netscaler-cip", "set-src":
					return words[i].text
				}
			}
		}
	}
	return ""
}

type haproxyWord struct {
	text string
	// env: haproxy expands an environment variable in this word.
	env bool
}

// haproxyWords splits a configuration line as haproxy does: single quotes
// keep everything, double quotes expand variables, unknown escapes retain the
// backslash and # starts a comment outside quotes.
func haproxyWords(line string) (words []haproxyWord, ok bool) {
	var (
		text   strings.Builder
		quote  byte
		inWord bool
		env    bool
	)
	end := func() {
		if inWord {
			words = append(words, haproxyWord{text.String(), env})
		}
		text.Reset()
		inWord, env = false, false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
			continue
		case quote == 0 && (c == '"' || c == '\''):
			quote, inWord = c, true
			continue
		case c == '\\' && quote != '\'' && i+1 < len(line):
			switch next := line[i+1]; next {
			case 'x':
				if len(line)-i < 4 {
					return nil, false
				}
				n, err := strconv.ParseUint(line[i+2:i+4], 16, 8)
				if err != nil || n == 0 {
					return nil, false
				}
				c = byte(n)
				i += 3
			case 't', 'n', 'r':
				c = map[byte]byte{'t': '\t', 'n': '\n', 'r': '\r'}[next]
				i++
			case ' ', '\\', '#', '\'', '"':
				c = next
				i++
			case '$':
				if quote == '"' {
					c = next
					i++
				}
			}
		case c == 0:
			return nil, false
		case c == '\r' || c == '\n' || quote == 0 && c == '#':
			end()
			return words, quote == 0
		case quote == 0 && (c == ' ' || c == '\t' || c == '\v' || c == '\f'):
			end()
			continue
		case quote == '"' && c == '$' && i+1 < len(line) && haproxyVariableStart(line[i+1]):
			env = true
		}
		inWord = true
		text.WriteByte(c)
	}
	end()
	return words, quote == 0
}

func haproxyVariableStart(c byte) bool {
	return c == '.' || c == '{' || c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}
