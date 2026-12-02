package checks

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/processctx"
	"github.com/pidginhost/csm/internal/state"
)

// JavaSpawnedShellCheck reports a non-root Java process that starts a shell,
// a downloader or a network tool: the usual first step after remote code
// execution in a Java application. Build servers start shells too, so a
// plain shell is a Warning; a payload shape or a network tool is High.
const JavaSpawnedShellCheck = "java_spawned_shell"

// javaToolFamily maps each network tool a Java child is judged by, as a
// program or a BusyBox applet, to the family that keys and names it.
var javaToolFamily = map[string]string{
	"curl": "curl",
	"wget": "wget", "wget2": "wget",
	"nc": "nc", "ncat": "nc", "netcat": "nc", "nc.openbsd": "nc", "nc.traditional": "nc",
	"socat":  "socat",
	"telnet": "telnet", "telnet.netkit": "telnet", "inetutils-telnet": "telnet",
	"tftp": "tftp",
}

// javaPrefixWords run the command that follows them, so the word after them
// is the command a script runs.
var javaPrefixWords = map[string]bool{
	"{": true, "!": true, "if": true, "then": true, "else": true, "elif": true,
	"do": true, "while": true, "until": true, "time": true,
	"command": true, "builtin": true, "eval": true,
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
	base := programBase(program)
	return base == "busybox" || javaToolFamily[base] != "" || isJavaShellName(base)
}

// InspectJavaChild judges one start. The parent counts as a JVM when its
// executable is named java: /proc decides while the parent lives, and
// cachedParentExe, when given, only after the parent has exited. The cache can
// hold a stale entry for a reused PID, so it must never override /proc.
func InspectJavaChild(s JavaChildStart, cachedParentExe func() string) *alert.Finding {
	if s.UID <= 0 || s.PID <= 1 || s.PPID <= 1 || !IsJavaChildCandidate(s.Program) {
		return nil
	}
	jvm, err := osFS.Readlink(procExePath(s.PPID))
	if err != nil {
		jvm = ""
		if cachedParentExe != nil {
			jvm = cachedParentExe()
		}
	}
	jvm = strings.TrimSuffix(jvm, " (deleted)")
	if filepath.Base(jvm) != "java" {
		return nil
	}
	cmdline := javaChildCmdline(s.PID, s.Comm)
	v, ok := javaChildVerdict(s.Program, cmdline)
	if !ok {
		return nil
	}
	return javaChildFinding(s, jvm, cmdline, v)
}

// javaChildCmdline reads the start's command line, then its name. A shell
// execs in place, so the command line counts only while the name still
// matches the start: otherwise it describes the next program.
func javaChildCmdline(pid int, comm string) []byte {
	id := strconv.Itoa(pid)
	cmdline, err := osFS.ReadFile(filepath.Join("/proc", id, "cmdline"))
	if err != nil || len(cmdline) == 0 {
		return nil
	}
	current, err := osFS.ReadFile(filepath.Join("/proc", id, "comm"))
	if err != nil || strings.TrimSuffix(string(current), "\n") != comm {
		return nil
	}
	return cmdline
}

// javaChildVerdict classifies a start by the program the kernel ran and, when
// it was captured, its raw command line. ok is false for a program this check
// does not report.
func javaChildVerdict(program string, cmdline []byte) (javaVerdict, bool) {
	if !IsJavaChildCandidate(program) {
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
	if cmdline != nil {
		if reason := javaAnywhereShape(cmdline); reason != "" {
			return javaPayload(reason), true
		}
	}
	if family := javaToolFamily[name]; family != "" {
		if reason := javaCommandShape(name, unquoteJavaWords(args)); reason != "" {
			return javaPayload(reason), true
		}
		return javaVerdict{severity: alert.High, class: "tool:" + family, message: javaToolMessage, reason: "network tool " + name}, true
	}
	if cmdline == nil {
		return warning, true
	}
	readsInput, script := shellInvocation(args)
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
	s := strings.TrimRight(string(b), "\x00")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

// shellInvocation reads a shell's arguments: whether it takes its commands
// from its input (no -c, and no script operand or an -s or -i option), and
// with -c its operands, the script first.
func shellInvocation(args []string) (readsInput bool, script []string) {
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
		case a == "--rcfile" || a == "--init-file":
			i++
		case a[1] != '-':
			if a[0] == '-' {
				commandString = commandString || strings.ContainsRune(a, 'c')
				inputOption = inputOption || strings.ContainsAny(a, "si")
			}
			// Each o or O in a cluster takes the next word, as in -eo pipefail.
			i += strings.Count(a, "o") + strings.Count(a, "O")
		}
	}
	operands := len(args) - min(i, len(args))
	if commandString {
		if operands == 0 {
			return false, nil
		}
		return false, args[i:]
	}
	return operands == 0 || inputOption || javaStdinPaths[args[i]], nil
}

// javaAnywhereShape finds a reverse-shell marker anywhere in a command line.
func javaAnywhereShape(cmdline []byte) string {
	s := lowerASCII(string(deleteShellQuotes(bytes.ReplaceAll(cmdline, []byte{0}, []byte{' '}))))
	switch {
	case strings.Contains(s, "/dev/tcp/"):
		return "network redirect /dev/tcp"
	case strings.Contains(s, "/dev/udp/"):
		return "network redirect /dev/udp"
	case strings.Contains(s, "gsocket"):
		return "reverse shell tool gsocket"
	case strings.Contains(s, "semutmerah"):
		return "reverse shell tool semutmerah"
	}
	return ""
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
	case name == "socat":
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

func unquoteJavaWords(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = string(deleteShellQuotes([]byte(w)))
	}
	return out
}

// javaScriptShape finds a payload shape in a shell's -c script, ranking
// netcat, socat, a shell that reads its input, then a disguised command.
// Without one, tool is the first network tool the script runs.
func javaScriptShape(script string) (reason, tool string) {
	s, ifs := normalizeJavaScript(script)
	var netcat, socat, shell, disguised string
	if ifs {
		disguised = "disguised command ($IFS)"
	}
	for _, c := range splitSimpleCommands(s) {
		name, args, brace := javaSimpleCommand(c.words)
		if name == "" {
			continue
		}
		if brace && disguised == "" {
			disguised = "disguised command (brace list)"
		}
		if reason := javaCommandShape(name, args); reason != "" {
			if name == "socat" {
				socat = cmp.Or(socat, reason)
			} else {
				netcat = cmp.Or(netcat, reason)
			}
			continue
		}
		if tool == "" && javaToolFamily[name] != "" {
			tool = name
		}
		if shell == "" && (isJavaShellName(name) || isBusyboxShellApplet(name)) {
			if readsInput, _ := shellInvocation(args); readsInput {
				shell = javaReadsInput
				if c.piped {
					shell = "code piped into " + name
				}
			}
		}
	}
	for _, reason := range []string{netcat, socat, shell, disguised} {
		if reason != "" {
			return reason, ""
		}
	}
	return "", tool
}

// javaMaxNesting bounds the BusyBox and shell -c layers opened to find what
// a simple command runs, so attacker text cannot make the lexer quadratic.
const javaMaxNesting = 4

// javaSimpleCommand returns the program a simple command runs and its
// arguments, through BusyBox and the -c script of a nested shell, whose
// quotes normalization already removed. brace reports a brace list in
// command position.
func javaSimpleCommand(raw []string) (name string, args []string, brace bool) {
	words, brace := commandWords(raw)
	for depth := 0; len(words) > 0; depth++ {
		name, args = filepath.Base(words[0]), words[1:]
		if depth == javaMaxNesting {
			break
		}
		switch {
		case name == "busybox" && len(args) > 0:
			words = args
		case isJavaShellName(name) || isBusyboxShellApplet(name):
			_, script := shellInvocation(args)
			if len(script) == 0 {
				return name, args, brace
			}
			var nested bool
			words, nested = commandWords(script)
			brace = brace || nested
		default:
			return name, args, brace
		}
	}
	return name, args, brace
}

// normalizeJavaScript deletes quotes and backslashes and replaces each $IFS
// splice with a space. Case stays: shell words and option letters are case
// sensitive. ifs reports a splice glued to a command word, the way payloads
// avoid spaces.
func normalizeJavaScript(script string) (string, bool) {
	s := deleteShellQuotes([]byte(script))
	var b strings.Builder
	b.Grow(len(s))
	ifs := false
	for i := 0; i < len(s); {
		n := ifsSpliceLen(s[i:])
		if n == 0 {
			b.WriteByte(s[i])
			i++
			continue
		}
		if i > 0 && isCommandWordByte(s[i-1]) {
			ifs = true
		}
		b.WriteByte(' ')
		i += n
	}
	return b.String(), ifs
}

// ifsSpliceLen returns the length of a $IFS or ${IFS...} expansion at the
// start of s, or 0.
func ifsSpliceLen(s []byte) int {
	switch {
	case bytes.HasPrefix(s, []byte("${IFS")):
		if len(s) > 5 && isNameByte(s[5]) {
			return 0
		}
		if end := bytes.IndexByte(s, '}'); end > 0 {
			return end + 1
		}
	case bytes.HasPrefix(s, []byte("$IFS")):
		if len(s) > 4 && isNameByte(s[4]) {
			return 0
		}
		return 4
	}
	return 0
}

func deleteShellQuotes(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c != '\'' && c != '"' && c != '\\' {
			out = append(out, c)
		}
	}
	return out
}

func isNameByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isCommandWordByte(c byte) bool {
	return isNameByte(c) || c == '/' || c == '.' || c == '-'
}

type simpleCommand struct {
	words []string
	piped bool // follows a single |
}

// splitSimpleCommands splits a normalized script at |, ||, &&, ;, &, (, ),
// backtick, $( and newline. & inside a redirection (>&, <&, &>) and | after >
// stay in their word.
func splitSimpleCommands(s string) []simpleCommand {
	var cmds []simpleCommand
	var cur simpleCommand
	var word strings.Builder
	flush := func() {
		if word.Len() > 0 {
			cur.words = append(cur.words, word.String())
			word.Reset()
		}
	}
	end := func(piped bool) {
		flush()
		if len(cur.words) > 0 {
			cmds = append(cmds, cur)
		}
		cur = simpleCommand{piped: piped}
	}
	wordEnds := func(c byte) bool {
		w := word.String()
		return w != "" && w[len(w)-1] == c
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		next := byte(0)
		if i+1 < len(s) {
			next = s[i+1]
		}
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f':
			flush()
		case c == '\n' || c == ';' || c == '(' || c == ')' || c == '`':
			end(false)
		case c == '$' && next == '(':
			end(false)
			i++
		case c == '|' && wordEnds('>'):
			word.WriteByte(c)
		case c == '|':
			if next == '|' {
				end(false)
				i++
				continue
			}
			if next == '&' {
				i++
			}
			end(true)
		case c == '&' && (wordEnds('>') || wordEnds('<') || next == '>'):
			word.WriteByte(c)
		case c == '&':
			if next == '&' {
				i++
			}
			end(false)
		default:
			word.WriteByte(c)
		}
	}
	end(false)
	return cmds
}

// commandWords drops a simple command's redirections and, before its command
// word, the assignments, prefix words and wrappers with their options and
// operands. It expands brace lists; brace reports one in command position.
func commandWords(raw []string) (words []string, brace bool) {
	skipTarget, skipValue, wrapperOptions := false, false, false
	values, operands := "", 0
	for _, w := range raw {
		if skipTarget {
			skipTarget = false
			continue
		}
		if op := strings.TrimLeft(w, "0123456789"); strings.HasPrefix(op, "<") || strings.HasPrefix(op, ">") || strings.HasPrefix(w, "&>") {
			skipTarget = strings.Trim(op, "<>&|") == ""
			continue
		}
		if len(words) == 0 {
			switch {
			case skipValue:
				skipValue = false
				continue
			case wrapperOptions && w == "--":
				wrapperOptions = false
				continue
			case wrapperOptions && w[0] == '-':
				// A cluster whose first value option ends it takes the next word.
				at := strings.IndexAny(w[1:], values)
				skipValue = !strings.HasPrefix(w, "--") && at >= 0 && at == len(w)-2
				continue
			case operands > 0:
				operands--
				wrapperOptions = false
				continue
			}
			wrapperOptions = false
			if javaPrefixWords[w] || isAssignmentWord(w) {
				continue
			}
			if spec, ok := javaWrappers[filepath.Base(w)]; ok {
				values, operands, wrapperOptions = spec.values, spec.operands, true
				continue
			}
		}
		if items, ok := expandBraceList(w); ok {
			if len(items) > 0 && len(words) == 0 {
				brace = true
			}
			words = append(words, items...)
			continue
		}
		words = append(words, w)
	}
	return words, brace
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

// expandBraceList expands a word that starts with a brace list, {a,b}x, into
// ax and bx.
func expandBraceList(w string) ([]string, bool) {
	if !strings.HasPrefix(w, "{") {
		return nil, false
	}
	end := strings.IndexByte(w, '}')
	if end < 0 {
		return nil, false
	}
	inner, suffix := w[1:end], w[end+1:]
	if !strings.Contains(inner, ",") || strings.Contains(inner, "{") {
		return nil, false
	}
	var out []string
	for _, item := range strings.Split(inner, ",") {
		if item+suffix != "" {
			out = append(out, item+suffix)
		}
	}
	return out, true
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
	user, account := processIdentityForUID(s.UID)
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
		TenantID:  HostingAccountForUser(user),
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
		if !ok || uid == 0 {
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
