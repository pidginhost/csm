package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/maillog"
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
}

// haproxyAddressKeywords take the client address from PROXY protocol, a
// NetScaler header or an expression.
var haproxyAddressKeywords = []string{"accept-proxy", "expect-proxy", "accept-netscaler-cip", "expect-netscaler-cip", "set-src"}

// haproxyPeerFormats begin with the connecting address. Any other log format
// may put a header a client wrote where CSM reads the address. haproxy sets
// the variables to its own httplog, httpslog, clf and tcplog formats.
var haproxyPeerFormats = []string{"%ci:", "%ci ", "%{+Q}o %{-Q}ci ",
	"${HAPROXY_HTTP_LOG_FMT}", "${HAPROXY_HTTPS_LOG_FMT}", "${HAPROXY_HTTP_CLF_LOG_FMT}", "${HAPROXY_TCP_LOG_FMT}"}

// DetectHAProxy finds the running haproxy and reads the configuration files
// its root process was started with. Detection is by process, not package, so
// a haproxy in a container is seen too.
//
// shortcut: a file edited after haproxy last loaded it is judged by its new
// text; compare with the workers' start time if that window ever matters.
func DetectHAProxy() HAProxyHost {
	var host HAProxyHost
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
		// A worker's user can rewrite its own command line.
		if isRoot, rootErr := maillog.RootProcess(proc); rootErr != nil || !isRoot {
			continue
		}
		// #nosec G304 -- procfs command line of a numeric process directory.
		cmdline, err := os.ReadFile(filepath.Join(proc, "cmdline"))
		if err != nil {
			continue
		}
		root = true
		files, problem := haproxyConfigFiles(strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00"))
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
	for _, path := range host.Configs {
		if rewrite := haproxyFileRewrite(path); rewrite != "" {
			host.Rewrite = rewrite
			break
		}
	}
	return host
}

// haproxyConfigFiles lists the files haproxy loads for args: each -f file or
// directory, and everything after --. From a directory it loads *.cfg except
// hidden files, in name order.
func haproxyConfigFiles(args []string) (files []string, problem string) {
	var named []string
	for i := 1; i < len(args); i++ {
		if args[i] == "--" {
			named = append(named, args[i+1:]...)
			break
		}
		if args[i] == "-f" && i+1 < len(args) {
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
		info, err := os.Stat(path)
		if err != nil {
			return files, fmt.Sprintf("haproxy configuration not readable: %v", err)
		}
		if !info.IsDir() {
			files = append(files, path)
			continue
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return files, fmt.Sprintf("haproxy configuration not readable: %v", err)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".cfg") && !strings.HasPrefix(e.Name(), ".") {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
	}
	return files, ""
}

// haproxyFileRewrite names the first setting in path that can replace the
// logged client address, or why the file could not be judged.
func haproxyFileRewrite(path string) string {
	// #nosec G304 -- a configuration file haproxy's root process names.
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("haproxy configuration not readable: %v", err)
	}
	n := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		n++
		if setting := haproxyLineRewrite(line); setting != "" {
			return fmt.Sprintf("%s in %s:%d", setting, path, n)
		}
	}
	return ""
}

func haproxyLineRewrite(line string) string {
	words, ok := haproxyWords(line)
	if !ok {
		return "an unterminated quote"
	}
	if len(words) == 0 {
		return ""
	}
	for _, w := range words {
		if slices.Contains(haproxyAddressKeywords, w.text) {
			return w.text
		}
	}
	// keywords is how many leading words can name a setting of those above;
	// a variable there can expand to one.
	keywords := 1
	switch words[0].text {
	case "log-profile":
		return "log-profile"
	case "log-format", "error-log-format":
		if len(words) > 1 && slices.ContainsFunc(haproxyPeerFormats, func(p string) bool { return strings.HasPrefix(words[1].text, p) }) {
			return ""
		}
		return words[0].text + " not starting with the client address"
	case "bind":
		keywords = len(words)
	case "http-request":
		keywords = 2
	case "tcp-request":
		keywords = 3
	}
	for i, w := range words[:min(keywords, len(words))] {
		// A bind address is one word unless the variable is a list.
		if w.env && (words[0].text != "bind" || i != 1 || strings.Contains(w.text, "[*]")) {
			return "an environment variable in a " + words[0].text + " line"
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
// keep everything, double quotes expand variables, a backslash keeps the next
// character and # starts a comment. ok is false when a quote never closes.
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
			i++
			c = line[i]
		case quote == 0 && c == '#':
			end()
			return words, true
		case quote == 0 && (c == ' ' || c == '\t' || c == '\r'):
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
	return c == '{' || c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}
