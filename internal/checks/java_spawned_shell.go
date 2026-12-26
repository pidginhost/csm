package checks

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/processctx"
	"github.com/pidginhost/csm/internal/state"
)

// JavaSpawnedShellCheck reports a Java process that starts a shell, a
// downloader or a network tool: the usual first step after remote code
// execution in a Java application. Build servers start shells too, so a
// plain shell is a Warning; a payload shape or a network tool is High.
const JavaSpawnedShellCheck = "java_spawned_shell"

// javaToolFamily maps each network tool a Java child is judged by, as a
// program or a BusyBox applet, to the family that keys and names it.
var javaToolFamily = map[string]string{
	"curl": "curl",
	"wget": "wget", "wget2": "wget",
	"nc": "nc", "ncat": "nc", "netcat": "nc", "nc.openbsd": "nc", "nc.traditional": "nc",
	"socat": "socat", "socat1": "socat",
	"telnet": "telnet", "telnet.netkit": "telnet", "inetutils-telnet": "telnet",
	"tftp": "tftp",
}

// javaPrefixWords run the command that follows them, so the word after them
// is the command a script runs.
var javaPrefixWords = map[string]bool{
	"{": true, "!": true, "if": true, "then": true, "else": true, "elif": true,
	"do": true, "while": true, "until": true, "time": true,
	"command": true, "builtin": true,
}

// javaWrappers run the command that follows their own options and operands,
// by name or by path. values are the short options that take a value and
// operands the words before the command, such as the duration of timeout.
// Long options count in their --name=value form.
var javaWrappers = map[string]struct {
	values   string
	operands int
}{
	"env":     {values: "uC"},
	"exec":    {values: "a"},
	"nice":    {values: "n"},
	"nohup":   {},
	"setsid":  {},
	"timeout": {values: "sk", operands: 1},
}

// javaStdinPaths name the standard input, so a shell given one as its script
// reads its commands from the process that feeds it.
var javaStdinPaths = map[string]bool{"/dev/stdin": true, "/dev/fd/0": true, "/proc/self/fd/0": true}

const (
	javaShellMessage     = "Java process started a shell"
	javaPayloadMessage   = "Java process started a reverse shell or exploit payload"
	javaToolMessage      = "Java process started a network tool"
	javaShellToolMessage = "Java process started a shell running a network tool"
	javaShellReview      = "Build servers and some applications start shells as part of their work. Check whether this application should."
	javaReadsInput       = "shell reads its commands from the Java process"
)

// JavaChildStart is one program start whose parent may be a JVM.
type JavaChildStart struct {
	PID, PPID, UID int
	// Program is the execve name on the live path, the /proc executable in
	// the poller.
	Program string
	// Comm is the kernel name of this start. Its command line counts only
	// while /proc still shows that name.
	Comm string
	// Thread is the JVM thread that started it. Live only; may be empty.
	Thread string
	// JVMAtExec is the parent executable observed by the kernel on this
	// start, with just its basename when the launch path is unavailable.
	JVMAtExec string
}

type javaVerdict struct {
	severity alert.Severity
	class    string // shell, payload or tool:<family>
	message  string
	reason   string // High only
}

func javaPayload(reason string) javaVerdict {
	return javaVerdict{severity: alert.High, class: "payload", message: javaPayloadMessage, reason: reason}
}

func programBase(program string) string {
	return filepath.Base(strings.TrimSuffix(program, " (deleted)"))
}

func isJavaShellName(name string) bool {
	return name == "rbash" || isShellCommand(name, nil)
}

// IsJavaChildCandidate reports whether a started program is one this check
// judges. It runs on the exec event loop, so it is name work only.
func IsJavaChildCandidate(program string) bool {
	if isJavaChildProgram(program) {
		return true
	}
	// A cut exec path falls back to the kernel comm, itself limited to
	// 15 bytes. Only the worker can distinguish longer names from peers
	// with that same prefix.
	if len(program) == 15 {
		for tool := range javaToolFamily {
			if strings.HasPrefix(tool, program) {
				return true
			}
		}
	}
	return false
}

func isJavaChildProgram(program string) bool {
	base := programBase(program)
	return base == "busybox" || javaToolFamily[base] != "" || isJavaShellName(base)
}

// A live parent supplies the resolved path. The kernel observation still
// identifies the parent if it exits or replaces its image before inspection.
func javaParentExe(s JavaChildStart, cachedParentExe func() string) string {
	exe, err := osFS.Readlink(procExePath(s.PPID))
	if errors.Is(err, fs.ErrNotExist) && cachedParentExe != nil {
		exe = cachedParentExe()
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	if filepath.Base(exe) == "java" {
		return exe
	}
	return s.JVMAtExec
}

// InspectJavaChild judges one shell or network tool started by a JVM.
func InspectJavaChild(s JavaChildStart, cachedParentExe func() string) *alert.Finding {
	if s.UID < 0 || s.PID <= 1 || s.PPID <= 1 || !IsJavaChildCandidate(s.Program) {
		return nil
	}
	jvm := javaParentExe(s, cachedParentExe)
	if filepath.Base(jvm) != "java" {
		return nil
	}
	resolvingComm := !isJavaChildProgram(s.Program)
	if resolvingComm {
		exe := getProcessExe(strconv.Itoa(s.PID))
		base := programBase(exe)
		if s.Comm != s.Program || !strings.HasPrefix(base, s.Comm) || javaToolFamily[base] == "" {
			return nil
		}
		s.Program = exe
	}
	cmdline, matches := javaChildCmdline(s)
	if resolvingComm && !matches {
		return nil
	}
	v, ok := javaChildVerdict(s.Program, cmdline)
	if !ok {
		return nil
	}
	return javaChildFinding(s, jvm, cmdline, v)
}

// Recheck the process identity after reading argv. The child may have
// replaced itself, or its PID may now belong to another account.
func javaChildCmdline(s JavaChildStart) ([]byte, bool) {
	id := strconv.Itoa(s.PID)
	cmdline, readErr := osFS.ReadFile(filepath.Join("/proc", id, "cmdline"))
	status, err := osFS.ReadFile(filepath.Join("/proc", id, "status"))
	uid, ok := processStatusUID(status)
	if err != nil || !ok || uid != s.UID || !strings.HasPrefix(string(status), "Name:\t"+s.Comm+"\n") {
		return nil, false
	}
	if readErr != nil || len(cmdline) == 0 {
		return nil, true
	}
	return cmdline, true
}

// javaChildVerdict classifies a start by the program the kernel ran and, when
// it was captured, its raw command line. ok is false for a program this check
// does not report.
func javaChildVerdict(program string, cmdline []byte) (javaVerdict, bool) {
	if !isJavaChildProgram(program) {
		return javaVerdict{}, false
	}
	warning := javaVerdict{severity: alert.Warning, class: "shell", message: javaShellMessage}
	name := programBase(program)
	var args []string
	if cmdline != nil {
		args = splitArgv(cmdline)
		if len(args) > 0 {
			args = args[1:]
		}
	}
	if name == "busybox" {
		applet, rest, ok := busyboxApplet(cmdline)
		if !ok {
			// Its applet is unknown. A shell started this way that exits
			// before its command line is read must not go unreported.
			return warning, true
		}
		if !isBusyboxShellApplet(applet) && javaToolFamily[applet] == "" {
			return javaVerdict{}, false
		}
		name, args = applet, splitArgv([]byte(rest))
	}
	if family := javaToolFamily[name]; family != "" {
		if reason := javaCommandShape(name, args); reason != "" {
			return javaPayload(reason), true
		}
		return javaVerdict{severity: alert.High, class: "tool:" + family, message: javaToolMessage, reason: "network tool " + name}, true
	}
	if cmdline == nil {
		return warning, true
	}
	readsInput, _, script := shellInvocation(args)
	if readsInput {
		return javaPayload(javaReadsInput), true
	}
	if len(script) > 0 {
		reason, tool := javaScriptShape(script[0])
		if reason != "" {
			return javaPayload(reason), true
		}
		if tool != "" {
			return javaVerdict{severity: alert.High, class: "tool:" + javaToolFamily[tool], message: javaShellToolMessage, reason: "command runs " + tool}, true
		}
	}
	return warning, true
}

func splitArgv(b []byte) []string {
	s := strings.TrimSuffix(string(b), "\x00")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

// shellInvocation reads a shell's arguments: whether it takes its commands
// from its input (no -c, and no script operand or an -s option), and
// with -c its operands, the script first.
func shellInvocation(args []string) (readsInput, interactive bool, script []string) {
	commandString, inputOption := false, false
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		if a == "-" || a == "--" {
			i++
			break
		}
		if len(a) < 2 || (a[0] != '-' && a[0] != '+') {
			break
		}
		switch {
		case a == "--help" || a == "--version":
			return false, false, nil
		case a == "--rcfile" || a == "--init-file":
			i++
		case a[1] != '-':
			if a[0] == '-' {
				commandString = commandString || strings.ContainsRune(a, 'c')
				inputOption = inputOption || strings.ContainsRune(a, 's')
				interactive = interactive || strings.ContainsRune(a, 'i')
			}
			// Each o or O in a cluster takes the next word, as in -eo pipefail.
			i += strings.Count(a, "o") + strings.Count(a, "O")
		}
	}
	operands := len(args) - min(i, len(args))
	if commandString {
		if operands == 0 {
			return false, interactive, nil
		}
		return false, interactive, args[i:]
	}
	return operands == 0 || inputOption || javaStdinPaths[args[i]], interactive, nil
}

// javaCommandShape finds a network tool that runs a program, in one simple
// command's unquoted words after its command word.
func javaCommandShape(name string, args []string) string {
	switch {
	case javaToolFamily[name] == "nc":
		for _, a := range args {
			if netcatRunsProgram(a) {
				return "netcat runs a program"
			}
		}
	case javaToolFamily[name] == "socat":
		for _, a := range args {
			// socat reads address types in any case.
			if a = lowerASCII(a); strings.HasPrefix(a, "exec:") || strings.HasPrefix(a, "system:") {
				return "socat runs a program"
			}
		}
	}
	return ""
}

// netcatValueOptions are the short options of the netcat family that take a
// value, so the letters after one in a cluster are that value.
const netcatValueOptions = "dgGHIiKMmOoPpqRsTVWwXxZ"

// netcatRunsProgram reports a netcat option that runs a program: -e or -c,
// alone or in a cluster, or a long exec option.
func netcatRunsProgram(a string) bool {
	if long, ok := strings.CutPrefix(a, "--"); ok {
		long, _, _ = strings.Cut(long, "=")
		return long == "exec" || long == "sh-exec" || long == "lua-exec"
	}
	if len(a) < 2 || a[0] != '-' {
		return false
	}
	for i := 1; i < len(a); i++ {
		c := a[i]
		switch {
		case c == 'e' || c == 'c':
			return true
		case strings.IndexByte(netcatValueOptions, c) >= 0 || !isNameByte(c) || c == '_':
			return false
		}
	}
	return false
}

// The classifier reads shell syntax without executing it or expanding data.
// Only literal command words, input sources and tool arguments affect severity.
type javaScriptEvidence struct {
	rank         int
	reason, tool string
}

// More specific evidence wins when a script contains several indicators.
const (
	javaDisguised = iota + 1
	javaShellInput
	javaSocatExec
	javaNetcatExec
	javaReverseTool
	javaNetworkRedirect
)

func (e *javaScriptEvidence) record(rank int, reason string) {
	if rank > e.rank {
		e.rank, e.reason = rank, reason
	}
}

func javaScriptShape(script string) (reason, tool string) {
	var e javaScriptEvidence
	e.scan(script, 0, 0, false)
	return e.reason, e.tool
}

const javaMaxNesting = 4

// $IFS is significant only when it separates a literal command from its arguments.
var javaIFSCommand = regexp.MustCompile(`^[a-zA-Z0-9_./-]+\$(?:IFS(?:[^a-zA-Z0-9_]|$)|\{IFS(?:\}|:))`)

type javaWord struct {
	text    string
	literal bool // no shell quotes or escapes
}

type javaCommand struct {
	words         []javaWord
	redirect      string
	stdinRedirect bool
	piped         bool
}

func (c *javaCommand) add(w javaWord, e *javaScriptEvidence) {
	if c.redirect == "" {
		c.words = append(c.words, w)
		return
	}
	fd := strings.TrimRight(c.redirect, "<>&|-")
	op := c.redirect[len(fd):]
	if (fd == "" || fd == "0") && strings.HasPrefix(op, "<") {
		inherited := javaStdinPaths[w.text] || op == "<&" && w.text == "0"
		c.stdinRedirect = !strings.HasPrefix(op, "<<") && !inherited
	}
	switch {
	case strings.HasPrefix(w.text, "/dev/tcp/"):
		e.record(javaNetworkRedirect, "network redirect /dev/tcp")
	case strings.HasPrefix(w.text, "/dev/udp/"):
		e.record(javaNetworkRedirect, "network redirect /dev/udp")
	}
	c.redirect = ""
}

type javaHereDoc struct {
	delimiter         string
	quoted, stripTabs bool
}

// A here-document is input data. Only substitutions in an unquoted body
// execute in the enclosing shell.
func (e *javaScriptEvidence) hereDoc(s string, h javaHereDoc, depth int, redirected bool) int {
	end, consumed := 0, len(s)
	for end < len(s) {
		line, _, newline := strings.Cut(s[end:], "\n")
		next := end + len(line)
		if newline {
			next++
		}
		if h.stripTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == h.delimiter {
			consumed = next
			break
		}
		end = next
	}
	if !h.quoted {
		body := s[:end]
		for i := 0; i < len(body); {
			switch body[i] {
			case '\\':
				i += 2
			case '$', '`':
				i += max(1, e.substitution(body[i:], depth, redirected))
			default:
				i++
			}
		}
	}
	return consumed
}

func (e *javaScriptEvidence) substitution(s string, depth int, redirected bool) int {
	if strings.HasPrefix(s, "$(") {
		return 2 + e.scan(s[2:], depth+1, ')', redirected)
	}
	if s[0] == '`' {
		return 1 + e.scan(s[1:], depth+1, '`', redirected)
	}
	return 0
}

// scan returns the number of bytes consumed, including the closing delimiter
// of a substitution when present. Its caller resumes in the original quote.
func (e *javaScriptEvidence) scan(s string, depth int, closeByte byte, redirected bool) int {
	if depth > javaMaxNesting {
		return len(s)
	}
	var c javaCommand
	var docs []javaHereDoc
	var word strings.Builder
	var quote byte
	started, literal := false, true
	flush := func() {
		if started {
			if strings.HasSuffix(c.redirect, "<<") && !strings.HasSuffix(c.redirect, "<<<") || strings.HasSuffix(c.redirect, "<<-") {
				docs = append(docs, javaHereDoc{word.String(), !literal, strings.HasSuffix(c.redirect, "-")})
			}
			c.add(javaWord{word.String(), literal}, e)
			word.Reset()
			started, literal = false, true
		}
	}
	end := func(piped bool) {
		flush()
		e.judge(c, depth, redirected)
		c = javaCommand{piped: piped}
	}
	for i := 0; i < len(s); {
		ch := s[i]
		i++
		if quote == 0 && ch == closeByte && closeByte != 0 {
			end(false)
			return i
		}
		switch {
		case ch == quote && quote != 0:
			quote = 0
		case quote == 0 && (ch == '\'' || ch == '"'):
			quote, started, literal = ch, true, false
		case quote != '\'' && ch == '\\' && i < len(s):
			next := s[i]
			if quote == '"' && !strings.ContainsRune("\\`$\"\n", rune(next)) {
				word.WriteByte(ch)
			} else {
				i++
				if next != '\n' {
					word.WriteByte(next)
					started, literal = true, false
				}
			}
		case quote != '\'' && (ch == '`' || ch == '$' && strings.HasPrefix(s[i:], "(")):
			i += e.substitution(s[i-1:], depth, redirected) - 1
			// Its output is unknown and cannot establish a literal name.
			word.WriteByte('$')
			started, literal = true, false
		case quote != 0:
			word.WriteByte(ch)
		case ch == '#' && !started:
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				i += n
			} else {
				i = len(s)
			}
		case ch == ' ' || ch == '\t':
			flush()
		case ch == '<' || ch == '>' || ch == '&' && strings.HasPrefix(s[i:], ">"):
			fd := ""
			if started && literal && strings.Trim(word.String(), "0123456789") == "" {
				fd = word.String()
				word.Reset()
				started = false
			}
			flush()
			start := i - 1
			for i < len(s) && strings.ContainsRune("<>&|", rune(s[i])) {
				i++
			}
			if s[start:i] == "<<" && strings.HasPrefix(s[i:], "-") {
				i++
			}
			c.redirect = fd + s[start:i]
		case strings.ContainsRune("|;&()\n", rune(ch)):
			piped := ch == '|'
			if (ch == '|' || ch == '&') && i < len(s) && (ch == s[i] || s[i] == '&') {
				piped = ch == '|' && s[i] == '&'
				i++
			}
			end(piped)
			if ch == '\n' {
				for _, doc := range docs {
					i += e.hereDoc(s[i:], doc, depth, redirected)
				}
				docs = nil
			}
		default:
			word.WriteByte(ch)
			started = true
		}
	}
	end(false)
	return len(s)
}

func (e *javaScriptEvidence) judge(c javaCommand, depth int, parentRedirect bool) {
	words := c.words
	for len(words) > 0 {
		w := words[0]
		words = words[1:]
		if isAssignmentWord(w.text) || w.literal && javaPrefixWords[w.text] {
			continue
		}
		name := filepath.Base(w.text)
		if spec, ok := javaWrappers[name]; ok {
			for len(words) > 0 && strings.HasPrefix(words[0].text, "-") {
				opt := words[0].text
				words = words[1:]
				if opt == "--" {
					break
				}
				if at := strings.IndexAny(opt[1:], spec.values); !strings.HasPrefix(opt, "--") && at >= 0 && at == len(opt)-2 && len(words) > 0 {
					words = words[1:]
				}
			}
			words = words[min(spec.operands, len(words)):]
			continue
		}
		if w.literal {
			// A splice disguises a literal command, not two variable values.
			if javaIFSCommand.MatchString(w.text) {
				e.record(javaDisguised, "disguised command ($IFS)")
			}
			// Only command-position lists matter. Never multiply a suffix by
			// the number of elements: the disguise itself is already evidence.
			if inner, tail, ok := strings.Cut(strings.TrimPrefix(w.text, "{"), "}"); strings.HasPrefix(w.text, "{") && ok && strings.Contains(inner, ",") && !strings.Contains(inner, "{") {
				e.record(javaDisguised, "disguised command (brace list)")
				if tail != "" {
					return
				}
				first, rest, _ := strings.Cut(inner, ",")
				name = filepath.Base(first)
				if name == "busybox" {
					// The disguise already establishes a payload. Do not copy
					// the remaining argv repeatedly through nested applets.
					return
				}
				var args []javaWord
				for field := range strings.SplitSeq(rest, ",") {
					args = append(args, javaWord{text: field})
				}
				words = append(args, words...)
			}
		}
		if name == "eval" {
			args := make([]string, len(words))
			for i, arg := range words {
				args[i] = arg.text
			}
			e.scan(strings.Join(args, " "), depth+1, 0, c.stdinRedirect || parentRedirect)
			return
		}
		if name == "busybox" {
			continue
		}
		for _, tool := range []string{"gsocket", "semutmerah"} {
			if strings.Contains(name, tool) {
				e.record(javaReverseTool, "reverse shell tool "+tool)
			}
		}
		if javaToolFamily[name] == "" && !isJavaShellName(name) && !isBusyboxShellApplet(name) {
			return
		}
		args := make([]string, len(words))
		for i, word := range words {
			args[i] = word.text
		}
		if javaToolFamily[name] != "" {
			e.tool = cmp.Or(e.tool, name)
			if reason := javaCommandShape(name, args); reason != "" {
				if name == "socat" {
					e.record(javaSocatExec, reason)
				} else {
					e.record(javaNetcatExec, reason)
				}
			}
			return
		}
		redirected := c.stdinRedirect || parentRedirect && !c.piped
		readsInput, _, script := shellInvocation(args)
		if len(script) > 0 {
			e.scan(script[0], depth+1, 0, redirected)
		} else if readsInput && !redirected {
			if c.piped {
				e.record(javaShellInput, "code piped into "+name)
			} else {
				e.record(javaShellInput, javaReadsInput)
			}
		}
		return
	}
}

func isNameByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isAssignmentWord(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 || w[0] >= '0' && w[0] <= '9' {
		return false
	}
	for i := 0; i < eq; i++ {
		if !isNameByte(w[i]) {
			return false
		}
	}
	return true
}

func javaChildFinding(s JavaChildStart, jvm string, cmdline []byte, v javaVerdict) *alert.Finding {
	shown := "not captured"
	if cmdline != nil {
		shown = redactProcCommandLine(cmdline)
	}
	parent := fmt.Sprintf("Java process: PID %d, exe: %s", s.PPID, jvm)
	if s.Thread != "" {
		parent += ", thread: " + s.Thread
	}
	last := javaShellReview
	if v.severity == alert.High {
		last = "Reason: " + v.reason
	}
	user, _ := processIdentityForUID(s.UID)
	var account string
	if s.UID != 0 {
		account = HostingAccountForUser(user)
	}
	return &alert.Finding{
		Severity: v.severity,
		Check:    JavaSpawnedShellCheck,
		Message:  fmt.Sprintf("%s: %s (PID %d)", v.message, s.Program, s.PID),
		Details: strings.Join([]string{
			fmt.Sprintf("PID: %d, UID: %d, program: %s, cmdline: %s", s.PID, s.UID, s.Program, shown),
			parent,
			last,
		}, "\n"),
		PID:       s.PID,
		TenantID:  account,
		DedupKey:  "uid:" + strconv.Itoa(s.UID) + ":" + v.class,
		Process:   &processctx.ProcessContext{PID: s.PID, PPID: s.PPID, UID: s.UID, User: user, Account: account},
		Timestamp: time.Now(),
	}
}

// CheckJavaSpawnedShells judges the running processes the way the live exec
// monitor judges each start, for hosts without it. Each account and class is
// reported once per poll.
func CheckJavaSpawnedShells(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	if ctx.Err() != nil {
		return nil
	}
	exes, _ := osFS.Glob("/proc/[0-9]*/exe")
	var findings []alert.Finding
	seen := make(map[string]bool)
	for _, exePath := range exes {
		id := filepath.Base(filepath.Dir(exePath))
		pid, ok := parseProcessPID(id)
		if !ok {
			continue
		}
		exe := getProcessExe(id)
		if ctx.Err() != nil {
			return nil
		}
		if !IsJavaChildCandidate(exe) {
			continue
		}
		status, err := osFS.ReadFile(filepath.Join("/proc", id, "status"))
		if err != nil {
			continue
		}
		uid, ok := processStatusUID(status)
		if !ok {
			continue
		}
		ppid, _, ok := procParentAndTTY(id)
		if !ok {
			continue
		}
		comm, err := osFS.ReadFile(filepath.Join("/proc", id, "comm"))
		if err != nil {
			continue
		}
		f := InspectJavaChild(JavaChildStart{PID: pid, PPID: ppid, UID: uid, Program: exe, Comm: strings.TrimSuffix(string(comm), "\n")}, nil)
		if f == nil || seen[f.DedupKey] {
			continue
		}
		seen[f.DedupKey] = true
		findings = append(findings, *f)
	}
	return findings
}
