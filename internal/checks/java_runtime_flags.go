package checks

import (
	"bytes"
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

// parseJVMOptionEnv keeps the first entry of each Java option variable, as
// glibc getenv returns it, and copies the value out of the blob.
func parseJVMOptionEnv(environ []byte) jvmOptionEnv {
	var env jvmOptionEnv
	var tool, jdk, opts bool
	for len(environ) > 0 {
		var entry []byte
		entry, environ, _ = bytes.Cut(environ, []byte{0})
		name, value, ok := bytes.Cut(entry, []byte{'='})
		if !ok {
			continue
		}
		switch string(name) {
		case "JAVA_TOOL_OPTIONS":
			if !tool {
				env.ToolOptions, tool = string(value), true
			}
		case "JDK_JAVA_OPTIONS":
			if !jdk {
				env.JDKOptions, jdk = string(value), true
			}
		case "_JAVA_OPTIONS":
			if !opts {
				env.Options, opts = string(value), true
			}
		}
	}
	return env
}

// jvmTokeniseOptions builds the option list once per JVM: JAVA_TOOL_OPTIONS,
// JDK_JAVA_OPTIONS (the java launcher only), the command line, then
// _JAVA_OPTIONS. argvUnknown marks a command line that was not read in full.
func jvmTokeniseOptions(launcher string, argv []string, argvUnknown string, env jvmOptionEnv) jvmOptions {
	var o jvmOptions
	o.addEnv(env.ToolOptions, false)
	if launcher == "java" {
		o.addEnv(env.JDKOptions, true)
	}
	if len(argv) > 0 {
		o.addArgv(launcher, argv[1:])
	}
	o.addUnknown(argvUnknown)
	o.addEnv(env.Options, false)
	o.addUnknown(env.Unknown)
	return o
}

func (o *jvmOptions) addUnknown(reason string) {
	if reason != "" {
		o.Tokens = append(o.Tokens, jvmOptionToken{unknown: reason})
	}
}

func (o *jvmOptions) addEnv(value string, argFiles bool) {
	for _, tok := range strings.FieldsFunc(value, isASCIISpace) {
		if len(tok) >= 2 && (tok[0] == '"' || tok[0] == '\'') && tok[len(tok)-1] == tok[0] {
			tok = tok[1 : len(tok)-1]
		}
		if argFiles && strings.HasPrefix(tok, "@") {
			o.addUnknown(jvmReasonArgFile)
			continue
		}
		o.addToken(tok)
	}
}

// addArgv reads the java command line up to the end of JVM options: the
// main class or source file, or the operand of -jar or -m. jsvc has no
// argument files and its whole command line is scanned.
func (o *jvmOptions) addArgv(launcher string, args []string) {
	if launcher != "java" {
		for _, tok := range args {
			o.addToken(tok)
		}
		return
	}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		switch {
		case strings.HasPrefix(tok, "@"):
			o.addUnknown(jvmReasonArgFile)
		case !strings.HasPrefix(tok, "-"),
			tok == "-jar", tok == "-m", tok == "--module", strings.HasPrefix(tok, "--module="):
			return
		case jvmTwoTokenOptions[tok]:
			i++
		default:
			o.addToken(tok)
		}
	}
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
	if err != nil {
		return false, false
	}
	return n <= *w.Max, true
}
