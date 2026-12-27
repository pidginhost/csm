package yara

import (
	"bytes"
	"path"
	"regexp"
	"strings"
)

// MatchRefuted reports whether a rule match on content is disproved. The
// systemd rules only select candidates: which argument a unit command starts,
// and which one is a socket or a log file, takes a parser, not a pattern.
// Both engines call this, so they give the same verdict.
func MatchRefuted(rule string, content []byte) bool {
	switch rule {
	case "backdoor_systemd_service", "backdoor_systemd_service_malicious":
		return !suspiciousUnit(content)
	}
	return false
}

const (
	unitTemp     = `(?:/tmp/|/(?:dev|run)/+shm/|(?:^|[^%])(?:%%)*%[TV]/)`
	unitLauncher = `(?:(?:ba|da|a|z|k|c|tc|fi)?sh|python[\d.]*|perl[\d.]*|php[\d.]*|ruby[\d.]*|lua[\d.]*|node|nodejs|deno|bun|java|tclsh[\d.]*|busybox|env|nohup|setsid|nice|ionice|taskset|chrt|timeout|stdbuf|unshare|nsenter|chroot|setpriv|capsh|prlimit|numactl|runuser|su|sudo|doas|start-stop-daemon|daemonize|systemd-run|flock|xargs|strace|ltrace|gdb|script|screen|tmux|unbuffer|expect|firejail|proot|cgexec|[gm]?awk|ld[\w.-]*\.so[\d.]*)`
	unitNetcat   = `(?:ncat|netcat|nc(?:\.(?:traditional|openbsd))?)`
)

var (
	unitExecStart = regexp.MustCompile(`ExecStart[ \t]*=`)
	unitExecOther = regexp.MustCompile(`^[ \t]*Exec[A-Z][A-Za-z]*[ \t]*=`)
	unitComment   = regexp.MustCompile(`^[ \t]*[#;][ \t#;]*Exec`)
	unitTempRef   = regexp.MustCompile(unitTemp)
	unitDownload  = regexp.MustCompile("\\b(?:curl|wget)(?:[\\s;\"'`|&<>$)]|$)")
	unitNetcatRef = regexp.MustCompile(`\b` + unitNetcat + "(?:[\\s;\"'`|&<>$)]|$)")
	// The whole command is one netcat on a local socket, at most fed by echo
	// and read by a shell. Numbers are short: a long one can be an address.
	unitLocalSocket = regexp.MustCompile(`^[-@:+!|]*(?:(?:/usr)?/bin/)?(?:(?:ba|da)?sh +-c +['"])?(?:echo +(?:"[\w -]*"|'[\w -]*'|[\w-]+) *\| *)?(?:(?:/usr)?/bin/)?` +
		unitNetcat + `(?: +-[46NklnuvwzqW]+ *\d{0,5})* +-[46NklnuvwzqW]*U[46NklnuvzqW]*\d{0,5}(?: +-[46NklnuvwzqW]+ *\d{0,5})* +/[\w./%-]+(?: +-[46NklnuvwzqW]+ *\d{0,5}| +-s +/[\w./%-]+)*(?: *\| *(?:(?:/usr)?/bin/)?(?:ba|da)?sh)? *['"]?$`)

	unitPlain    = regexp.MustCompile(`^[A-Za-z0-9_./:,=%-]+$`)
	unitTempFile = regexp.MustCompile(`^/[A-Za-z0-9_./:%-]*$`)
	// Options that name a file the program keeps its data in. Every other
	// option counts as evidence: a launcher may run what it names.
	unitDataOption  = regexp.MustCompile(`^--(?:(?:unix-)?socket(?:-path|-file)?|sock|pid-?file|lock-?file|(?:error-|access-)?log-?file|error-log|access-log|te?mp-?dir)$`)
	unitEqualOption = regexp.MustCompile(`^(?:--(?:pid|lock|log)|-Djava\.io\.tmpdir|-XX:(?:HeapDumpPath|ErrorFile)|TMPDIR|TMP|TEMP)$`)
	unitListen      = regexp.MustCompile(`^(?:-b|--(?:bind|listen|(?:http-)?socket))$`)
	// "sudo --log" is short for --login, and V8 has a --log switch: with these
	// the next word is a program or a script, not a log file.
	unitLogSwitch = regexp.MustCompile(`(?:^|/)(?:su|runuser|login|doas|run0|node|d8|chrom|electron)`)
	unitRedirect  = regexp.MustCompile(`(^|[\s\d])>>?[ \t]*/[A-Za-z0-9_./:%-]*(?:[ \t]*2>&1)?[ \t]*$`)
	unitShell     = regexp.MustCompile(`^(?:/usr)?(?:/bin/)?(?:ba|da)?sh$`)

	unitLauncherName = regexp.MustCompile(`^` + unitLauncher + `$`)
	unitOptionValue  = regexp.MustCompile(`^[\w.:,]+$`)
	// A temporary file where a shell script starts a command.
	unitTempCommand = regexp.MustCompile("(?:^|[;&|(`]|\\b(?:exec|then|do|else|source|" + unitLauncher + ")(?:[ \\t]+-\\S*)*[ \\t]|(?:^|[\\s;&|])\\.[ \\t])[ \\t]*[\"']?[^\\s\"'`;|&<>()=]*" + unitTemp + `/*[^\s/]`)
)

// suspiciousUnit judges every command a unit, or a script that writes one,
// holds. An ExecStart command is suspicious when it names a temporary file,
// downloads or opens a connection, unless each such argument is known to be
// harmless. The other Exec lines often only prepare a directory, so there a
// temporary program has to be started.
func suspiciousUnit(content []byte) bool {
	for len(content) > 0 {
		var line string
		line, content = unitLine(content)
		if unitComment.MatchString(line) {
			continue
		}
		// A script can hold ExecStart anywhere on a line. The rest of the line is
		// judged with it, also when another directive comes first.
		if at := unitExecStart.FindStringIndex(line); at != nil {
			if suspiciousStart(line[at[1]:]) {
				return true
			}
		} else if at := unitExecOther.FindStringIndex(line); at != nil && startsTemporary(line[at[1]:]) {
			return true
		}
	}
	return false
}

// unitLine returns the first line of content as systemd reads it: a backslash
// continues it, and comment lines in between are skipped.
func unitLine(content []byte) (string, []byte) {
	var line []byte
	for {
		physical, rest := physicalLine(content)
		content = rest
		trimmed := bytes.TrimLeft(physical, " \t")
		comment := len(trimmed) > 0 && (trimmed[0] == '#' || trimmed[0] == ';')
		if comment && line != nil && len(content) > 0 {
			continue
		}
		body := bytes.TrimRight(physical, `\`)
		if (len(physical)-len(body))%2 == 0 || (comment && unitComment.Match(physical)) || len(content) == 0 {
			return string(append(line, physical...)), content
		}
		line = append(append(line, physical[:len(physical)-1]...), ' ')
	}
}

func physicalLine(content []byte) (line, rest []byte) {
	end := bytes.IndexAny(content, "\r\n")
	if end < 0 {
		return content, nil
	}
	next := end + 1
	if next < len(content) && content[next] != content[end] && (content[next] == '\r' || content[next] == '\n') {
		next++
	}
	return content[:end], content[next:]
}

func suspiciousStart(command string) bool {
	command = strings.TrimSpace(command)
	if unitDownload.MatchString(command) {
		return true
	}
	if unitNetcatRef.MatchString(command) && !unitLocalSocket.MatchString(command) {
		return true
	}
	if !unitTempRef.MatchString(command) {
		return false
	}
	words := unitWords(command)
	lock, logSwitch := -1, false
	if path.Base(words[0]) == "flock" {
		lock = flockFile(words)
	}
	for i, word := range words {
		logSwitch = logSwitch || unitLogSwitch.MatchString(word)
		if unitTempRef.MatchString(word) {
			lockFile := i == lock && i+1 < len(words) && unitTempFile.MatchString(word)
			if i == 0 || !lockFile && !harmlessTemporary(words, i, logSwitch) {
				return true
			}
			continue
		}
		// Inline code can run any other argument, and a descriptor path can
		// reopen the file.
		if !plainWord(word) {
			return true
		}
	}
	return false
}

func plainWord(word string) bool {
	return unitPlain.MatchString(word) && !strings.Contains(word, "/proc/") &&
		(word == "/dev/null" || !strings.Contains(word, "/dev/"))
}

// harmlessTemporary reports whether word i names a temporary file that the
// command only stores data in. logSwitch says that a log option may take no
// value here.
func harmlessTemporary(words []string, i int, logSwitch bool) bool {
	word, before, program := words[i], words[i-1], path.Base(words[0])
	if len(words) == 3 && i == 2 && before == "-c" && unitShell.MatchString(words[0]) {
		return redirectsOnly(word)
	}
	if name, value, ok := strings.Cut(word, "="); ok {
		return dataFile(name, value) || (unitEqualOption.MatchString(name) && unitTempFile.MatchString(value))
	}
	if logSwitch && strings.HasPrefix(before, "--log") {
		return false
	}
	if dataFile(before, word) {
		return true
	}
	if !unitTempFile.MatchString(word) {
		return false
	}
	switch {
	case before == "--log":
		return strings.HasSuffix(word, ".log")
	case program == "xfs_scrub":
		return before == "-M"
	case program == "dlt-receive":
		return before == "-o"
	}
	return false
}

func dataFile(option, value string) bool {
	if socket, ok := strings.CutPrefix(value, "unix:"); ok {
		return unitListen.MatchString(option) && unitTempFile.MatchString(socket)
	}
	return unitDataOption.MatchString(option) && unitTempFile.MatchString(value)
}

// flockFile returns the index of the lock file of a flock command.
func flockFile(words []string) int {
	i := 1
	for i < len(words) && strings.HasPrefix(words[i], "-") {
		switch words[i] {
		case "-w", "--wait", "--timeout", "-E", "--conflict-exit-code":
			i++
		}
		i++
	}
	return i
}

// redirectsOnly reports whether a shell script is one plain command that
// writes its output to a temporary file.
func redirectsOnly(script string) bool {
	at := unitRedirect.FindStringSubmatchIndex(script)
	if at == nil || unitTempRef.MatchString(script[:at[0]]) {
		return false
	}
	for _, word := range strings.Fields(script[:at[3]]) {
		if !plainWord(word) {
			return false
		}
	}
	return true
}

// startsTemporary reports whether a command runs a temporary file, itself or
// through a shell, an interpreter or a wrapper.
func startsTemporary(command string) bool {
	if !unitTempRef.MatchString(command) {
		return false
	}
	words := unitWords(command)
	for start := 0; start < len(words); start++ {
		end := start
		for end < len(words) && words[end] != ";" {
			end++
		}
		if commandStartsTemporary(words[start:end]) {
			return true
		}
		start = end
	}
	return false
}

func commandStartsTemporary(words []string) bool {
	for i := 0; i < len(words); i++ {
		word := words[i]
		temporary := unitTempRef.MatchString(word)
		switch {
		case i == 0 && temporary:
			return true
		case i > 0 && strings.HasPrefix(word, "-"):
			// An option may take a value of its own.
			if i+1 < len(words) && unitOptionValue.MatchString(words[i+1]) && !unitLauncherName.MatchString(words[i+1]) {
				i++
			}
		case strings.ContainsAny(word, " \t;&|<"):
			return i > 0 && unitTempCommand.MatchString(word)
		case i > 0 && strings.Contains(word, "="):
			// An assignment for env.
		case temporary && path.Base(words[0]) == "flock" && i == flockFile(words):
		case temporary:
			return true
		case !unitLauncherName.MatchString(path.Base(word)):
			return false
		}
	}
	return false
}

// unitWords splits a command as systemd does, without the prefixes of the
// program and without quotes.
func unitWords(command string) []string {
	command = strings.TrimLeft(strings.TrimLeft(command, " \t"), "-@:+!|")
	var words []string
	var word strings.Builder
	var quote rune
	open, escaped := false, false
	for _, r := range command {
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case r == '\\':
			// Kept, so an escaped word is never taken for a plain one.
			word.WriteRune(r)
			open, escaped = true, true
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, open = r, true
		case quote == 0 && (r == ' ' || r == '\t'):
			if open {
				words = append(words, word.String())
				word.Reset()
				open = false
			}
		default:
			word.WriteRune(r)
			open = true
		}
	}
	if open {
		words = append(words, word.String())
	}
	return words
}
