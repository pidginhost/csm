package checks

import (
	"io"
	"strconv"
	"strings"
)

// Reason texts never quote a token: options and the environment can hold
// secrets.
const (
	jvmReasonArgFile     = "JVM options come from an argument file"
	jvmReasonOptionsFile = "JVM options come from an options file"
	jvmReasonFlagForm    = "a JVM option sets a workaround flag in a form CSM cannot read"
)

// jvmOptionEnv holds the three Java option variables of a JVM's initial
// environment and nothing else from it.
type jvmOptionEnv struct {
	ToolOptions string // JAVA_TOOL_OPTIONS
	JDKOptions  string // JDK_JAVA_OPTIONS
	Options     string // _JAVA_OPTIONS
	Unknown     string // reason when the environment could not be read in full
}

// jvmOptionToken is one HotSpot -XX setting, or an unknown source that could
// set any flag.
type jvmOptionToken struct {
	unknown string // reason; set for an unknown source only
	name    string
	form    byte // '+', '-' or '='
	value   string
}

// jvmOptions is the ordered option list of one JVM, in the order HotSpot
// applies its sources; a later setting wins.
type jvmOptions struct {
	Tokens []jvmOptionToken
}

// jvmTwoTokenOptions take their value as the next argument, so that value
// is neither an option nor the main class.
var jvmTwoTokenOptions = map[string]bool{
	"-cp": true, "-classpath": true, "--class-path": true, "-p": true, "--module-path": true,
	"--upgrade-module-path": true, "--add-modules": true, "--limit-modules": true,
	"--add-exports": true, "--add-opens": true, "--add-reads": true, "--patch-module": true,
	"--enable-native-access": true, "--source": true, "-d": true, "--describe-module": true,
}

const jvmReasonEnvPrivate = "the JVM's remaining environment cannot be checked without reading unrelated values"

// Procfs has no named environment lookup. Reading ahead to find a NUL could
// copy another variable's value. Stop at the first unrecognised key, or as
// soon as all three first occurrences (the ones getenv uses) are known.
func readJVMOptionEnv(r io.Reader) (env jvmOptionEnv, empty bool, err error) {
	fields := map[string]*string{
		"JAVA_TOOL_OPTIONS=": &env.ToolOptions,
		"JDK_JAVA_OPTIONS=":  &env.JDKOptions,
		"_JAVA_OPTIONS=":     &env.Options,
	}
	seen := map[string]bool{}
	var key, value strings.Builder
	var dst *string
	var buf [1]byte
	// Each byte can require a procfs syscall. Bound both work and storage.
	const probeLimit = 4096
	for i := 0; i < probeLimit; i++ {
		_, err := io.ReadFull(r, buf[:])
		if err == io.EOF {
			if dst != nil && !seen[key.String()] {
				*dst = value.String()
			}
			if dst == nil && key.Len() != 0 {
				env.Unknown = jvmReasonEnvPrivate
			}
			return env, i == 0, nil
		}
		if err != nil {
			return jvmOptionEnv{Unknown: jvmReasonOptsRead}, false, err
		}
		ch := buf[0]
		if dst != nil {
			if ch != 0 {
				if !seen[key.String()] {
					value.WriteByte(ch)
				}
				continue
			}
			if !seen[key.String()] {
				*dst = value.String()
				seen[key.String()] = true
				if len(seen) == len(fields) {
					return env, false, nil
				}
			}
			dst = nil
			key.Reset()
			value.Reset()
			continue
		}
		key.WriteByte(ch)
		dst = fields[key.String()]
		if dst != nil {
			continue
		}
		matches := false
		for name := range fields {
			if strings.HasPrefix(name, key.String()) {
				matches = true
				break
			}
		}
		if !matches {
			env.Unknown = jvmReasonEnvPrivate
			return env, false, nil
		}
	}
	env.Unknown = jvmReasonEnvLarge
	return env, false, nil
}

// jvmTokeniseOptions builds the option list once per JVM: JAVA_TOOL_OPTIONS,
// JDK_JAVA_OPTIONS (the java launcher only), the command line, then
// _JAVA_OPTIONS. argvUnknown marks a command line that was not read in full.
func jvmTokeniseOptions(launcher string, argv []string, argvUnknown string, env jvmOptionEnv) jvmOptions {
	var o jvmOptions
	o.addEnv(env.ToolOptions)
	var args []string
	if len(argv) > 0 {
		args = argv[1:]
	}
	if launcher == "java" && env.JDKOptions != "" {
		// The launcher prepends these tokens before consuming operands.
		prefix, ok := jvmSplitEnv(env.JDKOptions)
		if !ok {
			o.addUnknown(jvmReasonFlagForm)
		}
		args = append(prefix, args...)
	}
	if !o.addArgv(launcher, args) {
		o.addUnknown(argvUnknown)
	}
	o.addUnknown(env.Unknown)
	// Only a complete first _JAVA_OPTIONS value is retained. It wins even
	// when other environment variables could not be inspected.
	o.addEnv(env.Options)
	return o
}

func (o *jvmOptions) addUnknown(reason string) {
	if reason != "" {
		o.Tokens = append(o.Tokens, jvmOptionToken{unknown: reason})
	}
}

func (o *jvmOptions) addEnv(value string) {
	args, ok := jvmSplitEnv(value)
	for _, arg := range args {
		o.addToken(arg)
	}
	if !ok {
		o.addUnknown(jvmReasonFlagForm)
	}
}

func jvmSplitEnv(value string) ([]string, bool) {
	var args []string
	for i := 0; i < len(value); {
		if isASCIISpace(rune(value[i])) {
			i++
			continue
		}
		var token strings.Builder
		var quote byte
		for ; i < len(value); i++ {
			ch := value[i]
			if quote == 0 && isASCIISpace(rune(ch)) {
				break
			}
			switch {
			case quote != 0 && ch == quote:
				quote = 0
			case quote == 0 && (ch == '\'' || ch == '"'):
				quote = ch
			default:
				token.WriteByte(ch)
			}
		}
		if quote != 0 {
			return args, false
		}
		args = append(args, token.String())
	}
	return args, true
}

var jsvcTwoTokenOptions = map[string]bool{
	"-cp": true, "-classpath": true, "-jvm": true, "-home": true, "-java-home": true,
	"-user": true, "-cwd": true, "-wait": true, "-restarts": true, "-umask": true,
	"-pidfile": true, "-outfile": true, "-errfile": true, "-procname": true,
}

// addArgv returns true once all launcher options have been consumed. An
// argument file can supply the main class itself, making later arguments
// application data.
func (o *jvmOptions) addArgv(launcher string, args []string) bool {
	twoToken := jvmTwoTokenOptions
	if launcher == "jsvc" {
		twoToken = jsvcTwoTokenOptions
	}
	operand := false
	for _, tok := range args {
		switch {
		case launcher == "java" && strings.HasPrefix(tok, "@"):
			o.addUnknown(jvmReasonArgFile)
			return true
		case operand:
			operand = false
		case !strings.HasPrefix(tok, "-"),
			launcher == "java" && (tok == "-jar" || tok == "-m" || tok == "--module" || strings.HasPrefix(tok, "--module=")):
			return true
		case twoToken[tok]:
			operand = true
		default:
			o.addToken(tok)
		}
	}
	return false
}

func (o *jvmOptions) addToken(tok string) {
	rest, ok := strings.CutPrefix(tok, "-XX:")
	if !ok || rest == "" {
		return
	}
	switch {
	case strings.HasPrefix(rest, "VMOptionsFile="), strings.HasPrefix(rest, "Flags="):
		o.addUnknown(jvmReasonOptionsFile)
	case rest[0] == '+' || rest[0] == '-':
		if len(rest) > 1 {
			o.Tokens = append(o.Tokens, jvmOptionToken{name: rest[1:], form: rest[0]})
		}
	default:
		if name, value, found := strings.Cut(rest, "="); found {
			o.Tokens = append(o.Tokens, jvmOptionToken{name: name, form: '=', value: value})
		}
	}
}

func isASCIISpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r'
}

// jvmEffectiveFlags resolves one CVE's workarounds from the option list. A
// flag is known only when its last explicit setting follows the last unknown
// source. In effect wins; otherwise any unknown flag makes the state unknown.
func jvmEffectiveFlags(opts jvmOptions, workarounds []jvmWorkaround) jvmFlagState {
	var unknown string
	for _, w := range workarounds {
		lastUnknown, lastSet := -1, -1
		reason, inEffect := "", false
		for i, tok := range opts.Tokens {
			if tok.unknown != "" {
				lastUnknown, reason = i, tok.unknown
				continue
			}
			if tok.name != w.Flag {
				continue
			}
			effect, ok := jvmWorkaroundSetting(w, tok)
			if !ok {
				lastUnknown, reason = i, jvmReasonFlagForm
				continue
			}
			lastSet, inEffect = i, effect
		}
		if lastUnknown < 0 || lastSet > lastUnknown {
			if inEffect {
				return jvmFlagState{InEffect: true}
			}
			continue
		}
		if unknown == "" {
			unknown = reason
		}
	}
	return jvmFlagState{Unknown: unknown}
}

// jvmWorkaroundSetting reports whether one setting of a workaround flag puts
// the workaround in effect, and false for ok when its form is not readable.
func jvmWorkaroundSetting(w jvmWorkaround, tok jvmOptionToken) (effect, ok bool) {
	if w.Max == nil {
		switch tok.form {
		case '+':
			return false, true
		case '-':
			return true, true
		}
		return false, false
	}
	if tok.form != '=' {
		return false, false
	}
	n, err := strconv.Atoi(tok.value)
	if err != nil || n < 0 {
		return false, false
	}
	return n <= *w.Max, true
}
