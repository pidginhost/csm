package checks

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestJVMEffectiveFlags(t *testing.T) {
	c := shippedJVMCVE(t, java4ShellID)
	type want int
	const (
		none want = iota
		inEffect
		unknown
	)
	cases := []struct {
		name     string
		launcher string
		argv     string // space-separated after the launcher path
		env      jvmOptionEnv
		want     want
		reason   string
	}{
		{name: "cmdline off", launcher: "java", argv: "-XX:-UseBASE64Intrinsics -jar app.jar", want: inEffect},
		{name: "UseAVX 2", launcher: "java", argv: "-XX:UseAVX=2 -cp app.jar Main", want: inEffect},
		{name: "negative UseAVX", launcher: "java", argv: "-XX:UseAVX=-1 Main", want: unknown, reason: jvmReasonFlagForm},
		{name: "UseAVX 0", launcher: "java", argv: "-XX:UseAVX=0 Main", want: inEffect},
		{name: "UseAVX 3", launcher: "java", argv: "-XX:UseAVX=3 Main", want: none},
		{name: "last wins", launcher: "java", argv: "-XX:-UseBASE64Intrinsics -XX:+UseBASE64Intrinsics Main", want: none},
		{name: "cmdline beats tool options", launcher: "java", argv: "-XX:+UseBASE64Intrinsics Main", env: jvmOptionEnv{ToolOptions: "-XX:-UseBASE64Intrinsics"}, want: none},
		{name: "tool options alone", launcher: "java", argv: "Main", env: jvmOptionEnv{ToolOptions: "-XX:-UseBASE64Intrinsics"}, want: inEffect},
		{name: "_JAVA_OPTIONS last", launcher: "java", argv: "-XX:-UseBASE64Intrinsics Main", env: jvmOptionEnv{Options: "-XX:+UseBASE64Intrinsics"}, want: none},
		{name: "JDK_JAVA_OPTIONS java", launcher: "java", argv: "Main", env: jvmOptionEnv{JDKOptions: "-XX:-UseBASE64Intrinsics"}, want: inEffect},
		{name: "JDK_JAVA_OPTIONS ignored by jsvc", launcher: "jsvc", argv: "-user tomcat org.example.Daemon", env: jvmOptionEnv{JDKOptions: "-XX:-UseBASE64Intrinsics"}, want: none},
		{name: "jsvc class argument", launcher: "jsvc", argv: "-user alice org.example.Daemon -XX:UseAVX=2", want: none},
		{name: "property containing a flag", launcher: "java", argv: "Main", env: jvmOptionEnv{Options: `-Dmessage="one -XX:UseAVX=2 two"`}, want: none},
		{name: "quoted value inside flag", launcher: "java", argv: "Main", env: jvmOptionEnv{Options: `-XX:UseAVX="2"`}, want: inEffect},
		{name: "argument file may contain main", launcher: "java", argv: "@args -XX:UseAVX=2", want: unknown, reason: "argument file"},
		{name: "JDK option takes cmdline operand", launcher: "java", argv: "-XX:UseAVX=2 Main", env: jvmOptionEnv{JDKOptions: "-cp"}, want: none},
		{name: "JDK class path operand", launcher: "java", argv: "Main", env: jvmOptionEnv{JDKOptions: "-cp -XX:UseAVX=2"}, want: none},
		{name: "jsvc cmdline", launcher: "jsvc", argv: "-user tomcat -XX:-UseBASE64Intrinsics org.example.Daemon", want: inEffect},
		{name: "quoted env token", launcher: "java", argv: "Main", env: jvmOptionEnv{ToolOptions: `"-XX:UseAVX=2"`}, want: inEffect},
		{name: "single-quoted env token", launcher: "java", argv: "Main", env: jvmOptionEnv{ToolOptions: "-Xmx1g\t'-XX:-UseBASE64Intrinsics'"}, want: inEffect},
		{name: "argfile", launcher: "java", argv: "@/opt/app/jvm.args Main", want: unknown, reason: "argument file"},
		{name: "argfile in JDK_JAVA_OPTIONS", launcher: "java", argv: "Main", env: jvmOptionEnv{JDKOptions: "@/opt/app/jvm.args"}, want: unknown, reason: "argument file"},
		{name: "app arg after main", launcher: "java", argv: "-jar app.jar @user -XX:-UseBASE64Intrinsics", want: none},
		{name: "app arg after module", launcher: "java", argv: "--module=app/org.example.Main -XX:-UseBASE64Intrinsics", want: none},
		{name: "app arg after -m", launcher: "java", argv: "-m app/org.example.Main -XX:-UseBASE64Intrinsics", want: none},
		{name: "two-token value", launcher: "java", argv: "-cp @lib Main", want: unknown, reason: "argument file"},
		{name: "two-token value hides no flag", launcher: "java", argv: "--add-opens java.base/java.lang=ALL-UNNAMED -XX:-UseBASE64Intrinsics Main", want: inEffect},
		{name: "options file", launcher: "java", argv: "-XX:VMOptionsFile=/opt/app/vm.opts Main", want: unknown, reason: "options file"},
		{name: "hotspotrc", launcher: "java", argv: "-XX:Flags=.hotspotrc Main", want: unknown, reason: "options file"},
		{name: "bool with equals", launcher: "java", argv: "-XX:UseBASE64Intrinsics=false Main", want: unknown, reason: jvmReasonFlagForm},
		{name: "bad integer", launcher: "java", argv: "-XX:UseAVX=two Main", want: unknown, reason: jvmReasonFlagForm},
		{name: "unknown then later fix", launcher: "java", argv: "@/opt/app/jvm.args Main", env: jvmOptionEnv{Options: "-XX:-UseBASE64Intrinsics"}, want: inEffect},
		{name: "fix then later unknown", launcher: "java", argv: "@/opt/app/jvm.args Main", env: jvmOptionEnv{ToolOptions: "-XX:-UseBASE64Intrinsics"}, want: unknown, reason: "argument file"},
		{name: "nothing", launcher: "java", argv: "-Xmx1g -jar app.jar", want: none},
		{name: "not a recognised workaround", launcher: "java", argv: "-Xint -XX:TieredStopAtLevel=1 Main", want: none},
		{name: "argfile is not read from JAVA_TOOL_OPTIONS", launcher: "java", argv: "Main", env: jvmOptionEnv{ToolOptions: "@/opt/app/jvm.args"}, want: none},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argv := append([]string{"/opt/jdk-17/bin/" + tc.launcher}, strings.Fields(tc.argv)...)
			opts := jvmTokeniseOptions(tc.launcher, argv, "", tc.env)
			got := jvmEffectiveFlags(opts, c.Workarounds)
			switch tc.want {
			case none:
				if got.InEffect || got.Unknown != "" {
					t.Fatalf("got %+v, want no workaround", got)
				}
			case inEffect:
				if !got.InEffect || got.Unknown != "" {
					t.Fatalf("got %+v, want workaround in effect", got)
				}
			case unknown:
				if got.InEffect || got.Unknown == "" || !strings.Contains(got.Unknown, tc.reason) {
					t.Fatalf("got %+v, want unknown naming %q", got, tc.reason)
				}
			}
		})
	}
}

// A truncated command line hides what followed it, but _JAVA_OPTIONS still
// comes later and decides on its own.
func TestJVMTokeniseOptionsArgvUnknown(t *testing.T) {
	c := shippedJVMCVE(t, java4ShellID)
	argv := []string{"/opt/jdk-17/bin/java", "-XX:-UseBASE64Intrinsics"}
	got := jvmEffectiveFlags(jvmTokeniseOptions("java", argv, "the JVM's command line is too long to read its options", jvmOptionEnv{}), c.Workarounds)
	if got.InEffect || !strings.Contains(got.Unknown, "too long") {
		t.Fatalf("truncated command line: %+v", got)
	}
	got = jvmEffectiveFlags(jvmTokeniseOptions("java", argv, "the JVM's command line is too long to read its options", jvmOptionEnv{Options: "-XX:UseAVX=2"}), c.Workarounds)
	if !got.InEffect {
		t.Fatalf("_JAVA_OPTIONS after a truncated command line: %+v", got)
	}
	got = jvmEffectiveFlags(jvmTokeniseOptions("java", argv, "", jvmOptionEnv{ToolOptions: "-XX:UseAVX=2", Unknown: "the JVM's environment is too large to read its options"}), c.Workarounds)
	if got.InEffect || !strings.Contains(got.Unknown, "environment") {
		t.Fatalf("unreadable environment: %+v", got)
	}
}

func TestJVMEffectiveFlagsPerCVE(t *testing.T) {
	maxAVX := 2
	base64Off := []jvmWorkaround{{Flag: "UseBASE64Intrinsics", Off: true, Text: "-XX:-UseBASE64Intrinsics"}}
	avx := []jvmWorkaround{{Flag: "UseAVX", Max: &maxAVX, Text: "-XX:UseAVX=2"}}
	opts := jvmTokeniseOptions("java", []string{"/opt/jdk-17/bin/java", "-XX:-UseBASE64Intrinsics", "Main"}, "", jvmOptionEnv{})
	if got := jvmEffectiveFlags(opts, base64Off); !got.InEffect {
		t.Fatalf("Base64 workaround: %+v", got)
	}
	if got := jvmEffectiveFlags(opts, avx); got.InEffect || got.Unknown != "" {
		t.Fatalf("AVX workaround from a Base64 flag: %+v", got)
	}
	if got := jvmEffectiveFlags(opts, base64Off); !got.InEffect {
		t.Fatalf("Base64 workaround after another CVE: %+v", got)
	}
}

func parseJVMOptionEnv(data []byte) jvmOptionEnv {
	env, _, _ := readJVMOptionEnv(bytes.NewReader(data))
	return env
}

func TestJVMOptionEnvKeepsOnlyJavaOptions(t *testing.T) {
	environ := "JAVA_TOOL_OPTIONS=-XX:UseAVX=2\x00" +
		"JDK_JAVA_OPTIONS=\x00_JAVA_OPTIONS=-Xmx1g\x00PATH=/usr/bin\x00DB_PASSWORD=synthetic-secret-value\x00AWS_SECRET_ACCESS_KEY=synthetic-secret-value\x00"
	got := parseJVMOptionEnv([]byte(environ))
	want := jvmOptionEnv{ToolOptions: "-XX:UseAVX=2", JDKOptions: "", Options: "-Xmx1g"}
	if got != want {
		t.Fatalf("parseJVMOptionEnv = %+v, want %+v", got, want)
	}
	rendered := fmt.Sprintf("%+v %#v", got, got)
	for _, leak := range []string{"synthetic-secret-value", "DB_PASSWORD", "PATH", "AWS_SECRET"} {
		if strings.Contains(rendered, leak) {
			t.Fatalf("%q leaks into %s", leak, rendered)
		}
	}

	cases := []struct {
		name, environ string
		want          jvmOptionEnv
	}{
		{"prefix is not the name", "JAVA_TOOL_OPTIONS_EXTRA=-XX:UseAVX=2\x00", jvmOptionEnv{}},
		{"suffix is not the name", "MY_JAVA_TOOL_OPTIONS=-XX:UseAVX=2\x00", jvmOptionEnv{}},
		{"entry without equals", "JAVA_TOOL_OPTIONS\x00_JAVA_OPTIONS=-Xint\x00", jvmOptionEnv{Options: "-Xint"}},
		{"empty blob", "", jvmOptionEnv{}},
		{"first entry wins", "JAVA_TOOL_OPTIONS=-XX:-UseBASE64Intrinsics\x00JAVA_TOOL_OPTIONS=-XX:+UseBASE64Intrinsics\x00", jvmOptionEnv{ToolOptions: "-XX:-UseBASE64Intrinsics"}},
		{"first empty entry wins", "JDK_JAVA_OPTIONS=\x00JDK_JAVA_OPTIONS=-XX:UseAVX=2", jvmOptionEnv{}},
		{"no trailing NUL", "_JAVA_OPTIONS=-XX:UseAVX=2", jvmOptionEnv{Options: "-XX:UseAVX=2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseJVMOptionEnv([]byte(tc.environ)); got != tc.want {
				t.Fatalf("parseJVMOptionEnv = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// The kept values are copies: changing the blob afterwards must not change
// them, so no substring keeps the environment alive.
func TestJVMOptionEnvCopiesValues(t *testing.T) {
	blob := []byte("JAVA_TOOL_OPTIONS=-XX:UseAVX=2\x00")
	got := parseJVMOptionEnv(blob)
	for i := range blob {
		blob[i] = 'x'
	}
	if got.ToolOptions != "-XX:UseAVX=2" {
		t.Fatalf("value changed with the blob: %q", got.ToolOptions)
	}
}

func TestJVMEnvironmentSkipsUnrelatedValues(t *testing.T) {
	data := "PATH=/usr/bin\x00JAVA_TOOL_OPTIONS_EXTRA=fixture-marker\x00_JAVA_OPTIONS=-XX:UseAVX=2\x00"
	env, empty, err := readJVMOptionEnv(strings.NewReader(data))
	if err != nil || empty || env.Unknown != "" || env.Options != "-XX:UseAVX=2" {
		t.Fatalf("readJVMOptionEnv = %+v, empty %v, err %v", env, empty, err)
	}
	if rendered := fmt.Sprintf("%#v", env); strings.Contains(rendered, "fixture-marker") || strings.Contains(rendered, "/usr/bin") {
		t.Fatalf("unrelated value kept: %s", rendered)
	}
}

func TestJVMEnvironmentOverLimitIsUnknown(t *testing.T) {
	data := strings.Repeat("A", jvmOptionsLimit) + "\x00_JAVA_OPTIONS=-XX:UseAVX=2\x00"
	env, _, err := readJVMOptionEnv(strings.NewReader(data))
	if err != nil || env.Unknown != jvmReasonEnvLarge {
		t.Fatalf("readJVMOptionEnv = %+v, err %v", env, err)
	}
}
