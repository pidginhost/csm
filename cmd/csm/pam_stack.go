package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// pamFailureHookArg makes pam_csm.so report the authentication attempt as
// failed. The module cannot see the verdict of the modules before it, so the
// line has to sit where only a failed attempt arrives: directly before the
// terminal pam_deny.so of the shared auth stack.
const pamFailureHookArg = "authfail"

const pamFailureHookLine = "auth     optional   pam_csm.so " + pamFailureHookArg + " " + pamMarker

var (
	errPAMNoDenyLine        = errors.New("no required or requisite pam_deny.so auth line")
	errPAMSeveralDenyLines  = errors.New("more than one required or requisite pam_deny.so auth line")
	errPAMJumpAcrossInclude = errors.New("a jump may cross an included stack, so its target cannot be counted")
	errPAMDenyCanReset      = errors.New("a later auth directive can reset the required pam_deny.so failure")
	errPAMLineContinuation  = errors.New("the file uses line continuations")
	errPAMMalformedLine     = errors.New("the file has a line this editor cannot parse")
	errPAMSymlinkedStack    = errors.New("the file is a symlink; authselect-managed stacks are rewritten by authselect and need a custom profile")
	errPAMNoSharedStack     = errors.New("no shared auth stack found")
	errPAMHookRefusesLogins = errors.New("a success jump skips the failed-login hook but lands on pam_deny.so, so correct passwords are refused; correct the jump by hand")
)

// pamStackRefusals are the reasons the failure hook cannot be placed safely.
var pamStackRefusals = []error{
	errPAMNoDenyLine,
	errPAMSeveralDenyLines,
	errPAMJumpAcrossInclude,
	errPAMDenyCanReset,
	errPAMLineContinuation,
	errPAMMalformedLine,
	errPAMSymlinkedStack,
	errPAMHookRefusesLogins,
	errPAMProfileNotApplied,
}

func pamStackRefusal(err error) bool {
	for _, refusal := range pamStackRefusals {
		if errors.Is(err, refusal) {
			return true
		}
	}
	return false
}

var pamTypes = map[string]bool{"auth": true, "account": true, "password": true, "session": true}

// pamLine is one active directive of a PAM configuration file.
type pamLine struct {
	// kind is the PAM type without the "-" prefix. Empty for @include,
	// which pulls in every type.
	kind string
	// opaque marks include, substack and @include: they stand for a number
	// of modules that cannot be counted from this file.
	opaque  bool
	control string
	// ctlStart and ctlEnd bound the contents of a bracketed control in the
	// raw line; ctlStart is -1 for a simple control.
	ctlStart int
	ctlEnd   int
	module   string
	args     []string
}

func (l *pamLine) hasArg(arg string) bool {
	for _, a := range l.args {
		if a == arg {
			return true
		}
	}
	return false
}

func (l *pamLine) isFailureHook() bool {
	return l != nil && l.kind == "auth" && filepath.Base(l.module) == "pam_csm.so" && l.hasArg(pamFailureHookArg)
}

// isDeny reports a pam_deny.so line that fails the login.
func (l *pamLine) isDeny() bool {
	if l == nil || l.kind != "auth" || l.opaque || filepath.Base(l.module) != "pam_deny.so" {
		return false
	}
	return strings.EqualFold(l.control, "required") || strings.EqualFold(l.control, "requisite")
}

// A conditional success can deliberately target a denial.
func (l *pamLine) loginSuccess(action string) bool {
	name, _, _ := strings.Cut(action, "=")
	return strings.TrimSpace(name) == "success" && filepath.Base(l.module) != "pam_succeed_if.so"
}

// parsePAMLine parses one line. It returns nil for blank and comment lines.
// libpam drops everything after '#', so a trailing comment such as the
// managed-by marker is not part of the directive.
func parsePAMLine(raw string) (*pamLine, error) {
	text := raw
	if i := strings.IndexByte(text, '#'); i >= 0 {
		text = text[:i]
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return nil, nil
	}
	if fields[0] == "@include" {
		if len(fields) != 2 {
			return nil, errPAMMalformedLine
		}
		return &pamLine{opaque: true, ctlStart: -1}, nil
	}
	kind := strings.ToLower(strings.TrimPrefix(fields[0], "-"))
	if !pamTypes[kind] {
		return nil, errPAMMalformedLine
	}
	line := &pamLine{kind: kind, ctlStart: -1}
	typeEnd := strings.Index(text, fields[0]) + len(fields[0])
	rest := strings.TrimLeft(text[typeEnd:], " \t")
	restStart := len(text) - len(rest)
	var tail string
	if strings.HasPrefix(rest, "[") {
		closeAt := strings.IndexByte(rest, ']')
		if closeAt < 0 {
			return nil, errPAMMalformedLine
		}
		line.ctlStart = restStart + 1
		line.ctlEnd = restStart + closeAt
		line.control = text[line.ctlStart:line.ctlEnd]
		tail = rest[closeAt+1:]
	} else {
		parts := strings.Fields(rest)
		if len(parts) == 0 {
			return nil, errPAMMalformedLine
		}
		line.control = parts[0]
		tail = strings.TrimLeft(rest, " \t")[len(parts[0]):]
	}
	operands := pamOperands(tail)
	if len(operands) == 0 {
		return nil, errPAMMalformedLine
	}
	line.module = operands[0]
	line.args = operands[1:]
	if control := strings.ToLower(line.control); line.ctlStart < 0 && (control == "include" || control == "substack") {
		line.opaque = true
	}
	return line, nil
}

// PAM strips bracket delimiters from module arguments and keeps the grouped
// contents as one argument. In particular, [authfail] is the authfail option,
// whereas [unused authfail] is a single, unrelated option.
func pamOperands(text string) []string {
	var operands []string
	for {
		text = strings.TrimLeft(text, " \t")
		if text == "" {
			return operands
		}
		if text[0] != '[' {
			end := strings.IndexAny(text, " \t")
			if end < 0 {
				end = len(text)
			}
			operands = append(operands, text[:end])
			text = text[end:]
			continue
		}
		var token strings.Builder
		text = text[1:]
		for len(text) > 0 && text[0] != ']' {
			if strings.HasPrefix(text, `\]`) {
				text = text[1:]
			}
			token.WriteByte(text[0])
			text = text[1:]
		}
		if len(text) > 0 {
			text = text[1:]
		}
		operands = append(operands, token.String())
	}
}

// pamStack is a PAM file split into lines, with each line's directive.
type pamStack struct {
	raw    []string
	parsed []*pamLine
	// trailingNewline records whether the file ended with a newline, so an
	// edit writes the rest of the file back byte for byte.
	trailingNewline bool
}

func parsePAMStack(data []byte) (*pamStack, error) {
	text := string(data)
	stack := &pamStack{trailingNewline: strings.HasSuffix(text, "\n")}
	text = strings.TrimSuffix(text, "\n")
	for i, raw := range strings.Split(text, "\n") {
		if strings.HasSuffix(strings.TrimRight(raw, " \t"), `\`) {
			return nil, errPAMLineContinuation
		}
		line, err := parsePAMLine(raw)
		if err != nil {
			return nil, fmt.Errorf("%w at line %d", err, i+1)
		}
		stack.raw = append(stack.raw, raw)
		stack.parsed = append(stack.parsed, line)
	}
	return stack, nil
}

func (s *pamStack) bytes() []byte {
	if len(s.raw) == 0 {
		return nil
	}
	out := strings.Join(s.raw, "\n")
	if s.trailingNewline {
		out += "\n"
	}
	return []byte(out)
}

func (s *pamStack) refuseEscapingIncludes(pivot int) error {
	for _, line := range s.parsed[:pivot] {
		if line != nil && (line.kind == s.parsed[pivot].kind || line.kind == "") &&
			line.opaque && !strings.EqualFold(line.control, "substack") {
			return errPAMJumpAcrossInclude
		}
	}
	return nil
}

// jumpOutcome reports where a jump of n modules from line from lands relative
// to line pivot: whether pivot is among the skipped modules, and whether the
// jump then runs past the last module of the stack.
func (s *pamStack) jumpOutcome(kind string, from, n, pivot int) (skipsPivot, pastEnd bool, err error) {
	for x := from + 1; x < len(s.parsed); x++ {
		line := s.parsed[x]
		// @include has no type of its own and pulls in every type.
		if line == nil || (line.kind != kind && line.kind != "") {
			continue
		}
		if n == 0 {
			return skipsPivot, false, nil
		}
		if line.opaque {
			return false, false, errPAMJumpAcrossInclude
		}
		if x == pivot {
			skipsPivot = true
		}
		n--
	}
	return skipsPivot, true, nil
}

// denyAfter returns the pam_deny.so line that directly follows line hook in
// the auth stack, or -1.
func (s *pamStack) denyAfter(hook int) int {
	for i := hook + 1; i < len(s.parsed); i++ {
		if line := s.parsed[i]; line != nil && (line.kind == "auth" || line.kind == "") {
			if line.isDeny() {
				return i
			}
			return -1
		}
	}
	return -1
}

// jumpLandsOnDeny reports whether a jump from line from skips the failure
// hook and then runs the pam_deny.so after it.
func (s *pamStack) jumpLandsOnDeny(from int, count string, hook int) bool {
	n, err := strconv.ParseInt(count, 10, 32)
	if err != nil {
		return false
	}
	// A later profile may have moved between the hook and pam_deny.
	// Count to the actual destination, stopping at an opaque include.
	for i := from + 1; i < len(s.parsed); i++ {
		line := s.parsed[i]
		if line == nil || (line.kind != "auth" && line.kind != "") {
			continue
		}
		if n == 0 {
			return i > hook && line.isDeny()
		}
		if line.opaque || line.isDeny() {
			return false
		}
		n--
	}
	return false
}

var (
	pamJumpAction  = regexp.MustCompile(`([A-Za-z_]+[[:space:]]*=[[:space:]]*)([0-9]+)`)
	pamResetAction = regexp.MustCompile(`[A-Za-z_]+[[:space:]]*=[[:space:]]*reset`)
)

// shiftJumps adds delta to every jump of line i that skips line pivot. On
// removal, narrow jumps widened for the failure hook, including jumps
// to or past the end. The plain hooks were appended without widening jumps,
// so their removal leaves end jumps alone to restore the original count.
func (s *pamStack) shiftJumps(i, pivot, delta int) error {
	line := s.parsed[i]
	removed := s.parsed[pivot]
	if line == nil || line.ctlStart < 0 || removed == nil || line.kind != removed.kind {
		return nil
	}
	var shiftErr error
	control := pamJumpAction.ReplaceAllStringFunc(line.control, func(action string) string {
		parts := pamJumpAction.FindStringSubmatch(action)
		// PAM stores actions in a signed C int, including on 64-bit hosts.
		value, err := strconv.ParseInt(parts[2], 10, 32)
		if err != nil || value == 0 {
			shiftErr = errPAMMalformedLine
			return action
		}
		n := int(value)
		skips, pastEnd, err := s.jumpOutcome(line.kind, i, n, pivot)
		if err != nil {
			shiftErr = err
			return action
		}
		if !skips || (delta < 0 && pastEnd && !removed.hasArg(pamFailureHookArg)) {
			return action
		}
		// Only a password provider's success jump can be a reset. Keeping
		// the count on a failure or policy branch would skip the denial.
		if delta < 0 && removed.isFailureHook() && line.loginSuccess(parts[1]) && s.jumpLandsOnDeny(i, parts[2], pivot) {
			switch filepath.Base(line.module) {
			case "pam_unix.so", "pam_sss.so", "pam_ldap.so", "pam_winbind.so", "pam_krb5.so":
				return action
			default:
				// We cannot infer whether this module checked credentials.
				shiftErr = errPAMHookRefusesLogins
				return action
			}
		}
		if delta > 0 && n == 1<<31-1 {
			shiftErr = errPAMMalformedLine
			return action
		}
		if n+delta == 0 {
			// Linux-PAM rejects numeric zero rather than treating it as ignore.
			return parts[1] + "ignore"
		}
		return parts[1] + strconv.Itoa(n+delta)
	})
	if shiftErr != nil {
		return shiftErr
	}
	raw := s.raw[i][:line.ctlStart] + control + s.raw[i][line.ctlEnd:]
	parsed, err := parsePAMLine(raw)
	if err != nil {
		return err
	}
	s.raw[i], s.parsed[i] = raw, parsed
	return nil
}

// pamInsertFailureHook places the failure hook directly before the shared
// stack's terminal pam_deny.so. Every path that reaches pam_deny.so fails the
// login, and every success path either returns before it or jumps over it;
// widening the jumps over it by one keeps successes off the hook.
func pamInsertFailureHook(data []byte) ([]byte, error) {
	stack, err := parsePAMStack(data)
	if err != nil {
		return nil, err
	}
	deny := -1
	for i, line := range stack.parsed {
		if !line.isDeny() {
			continue
		}
		if deny >= 0 {
			return nil, errPAMSeveralDenyLines
		}
		deny = i
	}
	if deny < 0 {
		return nil, errPAMNoDenyLine
	}
	for i := 0; i < deny; i++ {
		if err = stack.shiftJumps(i, deny, 1); err != nil {
			return nil, err
		}
	}
	if err = stack.refuseEscapingIncludes(deny); err != nil {
		return nil, err
	}
	for i, line := range stack.parsed {
		if line == nil || (line.kind != "auth" && line.kind != "") {
			continue
		}
		// A required failure can be cleared by reset, including one in an
		// expanded include. A substack cannot reset its parent's failure.
		include := line.opaque && !strings.EqualFold(line.control, "substack")
		if i > deny && strings.EqualFold(stack.parsed[deny].control, "required") &&
			(include || (line.ctlStart >= 0 && pamResetAction.MatchString(line.control))) {
			return nil, errPAMDenyCanReset
		}
	}
	hook, err := parsePAMLine(pamFailureHookLine)
	if err != nil {
		return nil, err
	}
	stack.raw = append(stack.raw[:deny], append([]string{pamFailureHookLine}, stack.raw[deny:]...)...)
	stack.parsed = append(stack.parsed[:deny], append([]*pamLine{hook}, stack.parsed[deny:]...)...)
	return stack.bytes(), nil
}

// pamRemoveManagedLines drops every line install wrote and narrows the jumps
// that skipped them, so uninstall restores the stack's original control flow.
func pamRemoveManagedLines(data []byte) ([]byte, int, error) {
	return pamRemoveMatchingLines(data, pamManagedLine)
}

// pamRemoveManagedFailureHook drops only the failure hook install wrote.
func pamRemoveManagedFailureHook(data []byte) ([]byte, int, error) {
	return pamRemoveMatchingLines(data, func(raw string) bool {
		line, err := parsePAMLine(raw)
		return err == nil && line.isFailureHook() && pamManagedLine(raw)
	})
}

func pamRemoveMatchingLines(data []byte, match func(string) bool) ([]byte, int, error) {
	managedLine := false
	for _, raw := range strings.Split(string(data), "\n") {
		if match(raw) {
			managedLine = true
			break
		}
	}
	if !managedLine {
		return data, 0, nil
	}
	stack, err := parsePAMStack(data)
	if err != nil {
		return nil, 0, err
	}
	removed := 0
	for {
		managed := -1
		for i, raw := range stack.raw {
			if match(raw) {
				managed = i
				break
			}
		}
		if managed < 0 {
			return stack.bytes(), removed, nil
		}
		if line := stack.parsed[managed]; line != nil && line.hasArg(pamFailureHookArg) {
			if err := stack.refuseEscapingIncludes(managed); err != nil {
				return nil, 0, err
			}
		}
		for i := 0; i < managed; i++ {
			if err := stack.shiftJumps(i, managed, -1); err != nil {
				return nil, 0, err
			}
		}
		stack.raw = append(stack.raw[:managed], stack.raw[managed+1:]...)
		stack.parsed = append(stack.parsed[:managed], stack.parsed[managed+1:]...)
		removed++
	}
}

// pamHasFailureHook reports an active auth line that already runs pam_csm.so
// in failure mode, whoever wrote it. A second one would report every failed
// login twice.
func pamHasFailureHook(data []byte) bool {
	for _, raw := range strings.Split(string(data), "\n") {
		line, err := parsePAMLine(raw)
		if err == nil && line.isFailureHook() {
			return true
		}
	}
	return false
}

// pamEnsureFailureHook adds or repairs the failure hook in a shared auth stack.
func pamEnsureFailureHook(path string, dryRun bool) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, errPAMSymlinkedStack
	}
	data, err := os.ReadFile(path) // #nosec G304 -- path is one of pamSharedAuthStacks.
	if err != nil {
		return false, err
	}
	if pamProfileManaged(path, data) {
		return pamEnsureProfile(path, data, dryRun)
	}
	stack := data
	if pamHasFailureHook(data) {
		if !pamHookRefusesLogins(data) {
			if !pamHookBeforeDeny(data) {
				return false, errPAMProfileNotApplied
			}
			return false, nil
		}
		// Placing the hook again repairs the jump.
		if stack, _, err = pamRemoveManagedFailureHook(data); err != nil {
			return false, err
		}
		if pamHasFailureHook(stack) {
			return false, errPAMHookRefusesLogins
		}
	}
	out, err := pamInsertFailureHook(stack)
	if err != nil {
		return false, err
	}
	if dryRun {
		return true, nil
	}
	backup, err := writePAMBackup(path, data)
	if err != nil {
		return false, err
	}
	// #nosec G306 -- /etc/pam.d files are standard 0644; see pamEnsureLines.
	if err := writeFileAtomic(path, out, 0o644); err != nil {
		return false, fmt.Errorf("writing %s after backup %s: %w", path, backup, err)
	}
	return true, nil
}

// pamFailureHookState describes whether failed logins through a shared auth
// stack reach the daemon.
func pamFailureHookState(path string) string {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "absent"
		}
		return fmt.Sprintf("error reading: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "not reported (" + errPAMSymlinkedStack.Error() + ")"
	}
	data, err := os.ReadFile(path) // #nosec G304 -- path is one of pamSharedAuthStacks.
	if err != nil {
		return fmt.Sprintf("error reading: %v", err)
	}
	if pamHookRefusesLogins(data) {
		return "BROKEN, correct passwords are refused (run csm pam install)"
	}
	if pamHasFailureHook(data) {
		if !pamHookBeforeDeny(data) {
			return "BROKEN, check the failed-login hook placement"
		}
		return "reported"
	}
	return "not reported (run csm pam install)"
}
