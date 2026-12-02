package checks

import (
	"slices"
	"strings"
	"testing"
)

const java4ShellID = "CVE-2026-114938"

func shippedJVMCVE(t *testing.T, id string) jvmCVE {
	t.Helper()
	cves, err := loadJVMCVEs(jvmCVEData)
	if err != nil {
		t.Fatalf("shipped JVM CVE data does not load: %v", err)
	}
	for _, c := range cves {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("shipped JVM CVE data has no %s", id)
	return jvmCVE{}
}

func TestJVMCVEDataShipsClean(t *testing.T) {
	cves, err := loadJVMCVEs(jvmCVEData)
	if err != nil {
		t.Fatalf("loadJVMCVEs: %v", err)
	}
	for _, c := range cves {
		fixed := map[int]bool{}
		for _, l := range c.Lines {
			if len(l.Sources) == 0 {
				t.Errorf("%s Java %d has no source", c.ID, l.Feature)
			}
			fixed[l.Feature] = l.Fixed != ""
		}
		for _, v := range c.Vendors {
			if len(v.Sources) == 0 {
				t.Errorf("%s vendor %q has no source", c.ID, v.Implementor)
			}
			for _, f := range v.Confirmed {
				if !fixed[f] {
					t.Errorf("%s vendor %q confirmed for Java %d, which has no fix", c.ID, v.Implementor, f)
				}
			}
		}
		for _, u := range c.UnaffectedJVMs {
			if u.Source == "" {
				t.Errorf("%s unaffected JVM %q has no source", c.ID, u.Variant)
			}
		}
	}

	c := shippedJVMCVE(t, java4ShellID)
	type line struct {
		introduced, fixed, marker string
		verify                    bool
	}
	want := map[int]line{
		8:  {marker: "perf", verify: true},
		17: {introduced: "17.0.6", fixed: "17.0.21.1"},
		18: {introduced: "18"},
		19: {introduced: "19"},
		20: {introduced: "20"},
		21: {introduced: "21", fixed: "21.0.13.1"},
		22: {introduced: "22"},
		23: {introduced: "23"},
		24: {introduced: "24"},
		25: {introduced: "25", fixed: "25.0.5.1"},
		26: {introduced: "26"},
		27: {introduced: "27", fixed: "27.0.1.1"},
	}
	got := map[int]line{}
	for _, l := range c.Lines {
		got[l.Feature] = line{introduced: l.Introduced, fixed: l.Fixed, marker: l.Marker, verify: l.Verify}
	}
	if len(got) != len(want) {
		t.Errorf("Java4Shell lists %d Java releases, want %d", len(got), len(want))
	}
	for f, w := range want {
		if got[f] != w {
			t.Errorf("Java4Shell Java %d = %+v, want %+v", f, got[f], w)
		}
	}
	if !slices.Equal(c.Arch, []string{"x86_64"}) {
		t.Errorf("arch = %v", c.Arch)
	}
	if !slices.Equal(c.CPUFlags, []string{"avx512f", "avx512bw", "avx512vbmi", "bmi2"}) {
		t.Errorf("cpu_flags = %v", c.CPUFlags)
	}
	if len(c.UnaffectedJVMs) != 1 || c.UnaffectedJVMs[0].Variant != "openj9" {
		t.Errorf("unaffected_jvms = %+v", c.UnaffectedJVMs)
	}
	if len(c.Workarounds) != 2 || c.Workarounds[0].Flag != "UseBASE64Intrinsics" || !c.Workarounds[0].Off ||
		c.Workarounds[1].Flag != "UseAVX" || c.Workarounds[1].Max == nil || *c.Workarounds[1].Max != 2 {
		t.Errorf("workarounds = %+v", c.Workarounds)
	}
	confirmed := map[string][]int{}
	for _, v := range c.Vendors {
		confirmed[v.Implementor] = v.Confirmed
	}
	wantConfirmed := map[string][]int{
		"Eclipse Adoptium":   {17, 21, 25, 27},
		"Red Hat, Inc.":      {17, 21, 25},
		"Microsoft":          {17, 21, 25},
		"Debian":             {17, 21, 25, 27},
		"Ubuntu":             {17, 21},
		"Amazon.com Inc.":    {17, 21, 25, 27},
		"Oracle Corporation": {},
		"Azul Systems, Inc.": {},
		"SAP SE":             {},
		"BellSoft":           {},
	}
	if len(confirmed) != len(wantConfirmed) {
		t.Errorf("vendors = %v", confirmed)
	}
	for name, w := range wantConfirmed {
		got, ok := confirmed[name]
		if !ok || !slices.Equal(got, w) && (len(got) != 0 || len(w) != 0) {
			t.Errorf("vendor %q confirmed = %v (listed %v), want %v", name, got, ok, w)
		}
	}
}

// validJVMCVEYAML is the smallest file the strict loader accepts; every
// rejection case below changes exactly one thing in it.
const validJVMCVEYAML = `cves:
  - id: CVE-2026-114938
    name: Java4Shell
    summary: "Test summary."
    reference: "https://example.org/advisory"
    arch: [x86_64]
    cpu_flags: [avx512f]
    cpu_source: "https://example.org/cpu"
    unaffected_jvms:
      - variant: openj9
        source: "https://example.org/openj9"
    workarounds:
      - flag: UseBASE64Intrinsics
        off: true
        text: "-XX:-UseBASE64Intrinsics"
        source: "https://example.org/wa"
    lines:
      - feature: 17
        introduced: "17.0.6"
        fixed: "17.0.21.1"
        sources: ["https://example.org/17"]
      - feature: 26
        introduced: "26"
        sources: ["https://example.org/26"]
    vendors:
      - implementor: "Debian"
        confirmed: [17]
        sources: ["https://example.org/debian"]
`

func TestLoadJVMCVEsAcceptsMinimalFile(t *testing.T) {
	cves, err := loadJVMCVEs([]byte(validJVMCVEYAML))
	if err != nil {
		t.Fatalf("valid file rejected: %v", err)
	}
	if len(cves) != 1 || len(cves[0].Lines) != 2 || len(cves[0].Vendors) != 1 {
		t.Fatalf("loaded %+v", cves)
	}
}

func TestLoadJVMCVEsRejects(t *testing.T) {
	cveBlock := validJVMCVEYAML[len("cves:\n"):]
	cases := []struct {
		name, old, new, want string
	}{
		{"second document", validJVMCVEYAML, validJVMCVEYAML + "---\ncves: []\n", "document"},
		{"invalid trailing document", validJVMCVEYAML, validJVMCVEYAML + "---\n[", "document"},
		{"bad id", "id: CVE-2026-114938", "id: CVE-26-1", "id"},
		{"duplicate id", validJVMCVEYAML, validJVMCVEYAML + cveBlock, "duplicate"},
		{"http source", `sources: ["https://example.org/17"]`, `sources: ["http://example.org/17"]`, "https"},
		{"line without sources", `sources: ["https://example.org/17"]`, `sources: []`, "source"},
		{"no arch", "arch: [x86_64]", "arch: []", "arch"},
		{"unknown arch", "arch: [x86_64]", "arch: [sparc]", "arch"},
		{"flag charset", "cpu_flags: [avx512f]", `cpu_flags: ["avx512f;rm"]`, "cpu flag"},
		{"unaffected JVM charset", "variant: openj9", `variant: "Open J9"`, "variant"},
		{"unaffected JVM duplicate", "      - variant: openj9\n        source: \"https://example.org/openj9\"\n",
			"      - variant: openj9\n        source: \"https://example.org/openj9\"\n      - variant: openj9\n        source: \"https://example.org/openj9\"\n", "variant"},
		{"workaround both forms", "        off: true\n", "        off: true\n        max: 2\n", "workaround"},
		{"workaround neither form", "        off: true\n", "", "workaround"},
		{"workaround text", `text: "-XX:-UseBASE64Intrinsics"`, "text: UseAVX=2", "text"},
		{"duplicate feature", "      - feature: 26\n        introduced: \"26\"\n",
			"      - feature: 17\n        introduced: \"17.0.6\"\n", "duplicate"},
		{"fixed not above introduced", `introduced: "17.0.6"`, `introduced: "17.0.21.1"`, "above"},
		{"feature mismatch", "      - feature: 17\n", "      - feature: 21\n", "feature"},
		{"pre-release bound", `introduced: "26"`, `introduced: "26-ea"`, "pre-release"},
		{"pre-release fix", `fixed: "17.0.21.1"`, `fixed: "17.0.21.1-ea"`, "pre-release"},
		// Bounds are compared as plain numbers; a build suffix or the legacy
		// 1.N.0_U form would compare against the wrong digits.
		{"build suffix on bound", `fixed: "17.0.21.1"`, `fixed: "17.0.21.1+2"`, "plain"},
		{"removed field", "        introduced: \"26\"\n", "        introduced: \"26\"\n        verify_from: 17.0.21\n", "verify_from"},
		{"verify without note", "        introduced: \"26\"\n", "        introduced: \"26\"\n        verify: true\n", "note"},
		{"duplicate vendor", "    vendors:\n", "    vendors:\n      - implementor: \"debian\"\n        sources: [\"https://example.org/debian\"]\n", "duplicate"},
		{"confirmed line without fix", "confirmed: [17]", "confirmed: [26]", "confirmed"},
		{"confirmed unknown line", "confirmed: [17]", "confirmed: [16]", "confirmed"},
		{"vendor without source", `sources: ["https://example.org/debian"]`, "sources: []", "source"},
		{"no lines", validJVMCVEYAML[strings.Index(validJVMCVEYAML, "    lines:"):strings.Index(validJVMCVEYAML, "    vendors:")], "    lines: []\n", "line"},
		{"no CVEs", validJVMCVEYAML, "cves: []\n", "no CVE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(validJVMCVEYAML, tc.old) {
				t.Fatalf("mutation anchor %q not in the valid file", tc.old)
			}
			data := strings.Replace(validJVMCVEYAML, tc.old, tc.new, 1)
			_, err := loadJVMCVEs([]byte(data))
			if err == nil {
				t.Fatalf("accepted:\n%s", data)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %q", err, tc.want)
			}
		})
	}
}

func TestParseJavaVersion(t *testing.T) {
	type want struct {
		num     string
		feature int
		pre, ok bool
	}
	cases := []struct {
		in   string
		want want
	}{
		{"17.0.13", want{"17.0.13", 17, false, true}},
		{"17", want{"17", 17, false, true}},
		{"17.0.21.1", want{"17.0.21.1", 17, false, true}},
		{"17.0.21.0.3", want{"17.0.21.0.3", 17, false, true}},
		{"21.0.13.1+2-LTS", want{"21.0.13.1", 21, false, true}},
		{"21.0.13+9-Ubuntu-0ubuntu1~24.04", want{"21.0.13", 21, false, true}},
		{"17.0.13+-LTS", want{"17.0.13", 17, false, true}},
		{"27-ea", want{"27", 27, true, true}},
		{"26-ea+5", want{"26", 26, true, true}},
		{"1.8.0_412", want{"8.0.412", 8, false, true}},
		{"1.8.0_412-b08", want{"8.0.412", 8, false, true}},
		{"1.8.0", want{"8.0.0", 8, false, true}},
		{"1.7.0_80", want{"7.0.80", 7, false, true}},
		{"1.6.0_45-b06", want{"6.0.45", 6, false, true}},
		{"1.9.0", want{}},
		{"17.0.20.1.201", want{"17.0.20.1.201", 17, false, true}},
		{"21.0.14-ea+2-Debian-1", want{"21.0.14", 21, true, true}},
		{"17.0.14-internal+0-adhoc.user.jdk", want{"17.0.14", 17, true, true}},
		{"", want{}},
		{"abc", want{}},
		{"0", want{}},
		{"017.0.5", want{}},
		{"17.0.21.1+", want{}},
		{"17.0.21.1+broken", want{}},
		{"17..0", want{}},
		{"17.0.x", want{}},
		{"-17", want{}},
		{"1234567890.0", want{}},
		{"1.2.3.4.5.6.7.8.9", want{}},
		{"17.0.13+-" + strings.Repeat("a", 56), want{}},
		{"17.0.13\n", want{}},
		{"1.8.0_", want{}},
		{"17.", want{}},
	}
	if n := len("17.0.13+-" + strings.Repeat("a", 56)); n != 65 {
		t.Fatalf("long case is %d bytes, want 65", n)
	}
	for _, tc := range cases {
		num, feature, pre, ok := parseJavaVersion(tc.in)
		got := want{num, feature, pre, ok}
		if !tc.want.ok {
			if ok {
				t.Errorf("parseJavaVersion(%q) = %+v, want not ok", tc.in, got)
			}
			continue
		}
		if got != tc.want {
			t.Errorf("parseJavaVersion(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
	// A 64-byte input is still accepted; only longer ones are refused.
	if _, _, _, ok := parseJavaVersion("17.0.13+-" + strings.Repeat("a", 55)); !ok {
		t.Error("64-byte version refused")
	}
}

func TestJavaVersionOrdering(t *testing.T) {
	norm := func(s string) string {
		num, _, _, ok := parseJavaVersion(s)
		if !ok {
			t.Fatalf("parseJavaVersion(%q) not ok", s)
		}
		return num
	}
	cases := []struct {
		a, b string
		want int
	}{
		{"17.0.10", "17.0.9", 1},
		{"17.0.21.0.3", "17.0.21.1", -1},
		{"17.0.21", "17.0.21.1", -1},
		{"17.0.21.1", "17.0.21.1.0", 0},
		{"21", "21.0.0", 0},
		{"1.8.0_412", "1.8.0_513", -1},
		// Azul's security-only line carries the fix under a lower number.
		{"17.0.20.1.201", "17.0.21.1", -1},
	}
	for _, tc := range cases {
		got, ok := comparePluginVersions(norm(tc.a), norm(tc.b))
		if !ok || got != tc.want {
			t.Errorf("compare(%s, %s) = %d, %v; want %d", tc.a, tc.b, got, ok, tc.want)
		}
	}
}

func TestParseJavaRelease(t *testing.T) {
	long := strings.Repeat("a", 129)
	cases := []struct {
		name string
		in   string
		want jvmRelease
	}{
		{"quoted", `JAVA_VERSION="17.0.13"`, jvmRelease{JavaVersion: "17.0.13"}},
		{"unquoted", `JAVA_VERSION=17.0.13`, jvmRelease{JavaVersion: "17.0.13"}},
		{"CRLF", "JAVA_VERSION=\"17.0.13\"\r\nIMPLEMENTOR=\"Debian\"\r\n", jvmRelease{JavaVersion: "17.0.13", Implementor: "Debian"}},
		{"last wins", "IMPLEMENTOR=\"First\"\nIMPLEMENTOR=\"Second\"\n", jvmRelease{Implementor: "Second"}},
		{"comment", "# JAVA_VERSION=\"9\"\n", jvmRelease{}},
		{"unknown key", "MODULES=\"java.base " + strings.Repeat("java.xml ", 230) + "\"\nJAVA_VERSION=\"21\"\n", jvmRelease{JavaVersion: "21"}},
		{"control byte", "IMPLEMENTOR=\"Acme\x1b[31m\"\nJAVA_VERSION=\"21\"\n", jvmRelease{JavaVersion: "21"}},
		{"too long", "IMPLEMENTOR=\"" + long + "\"\n", jvmRelease{}},
		{"128 bytes kept", "IMPLEMENTOR=\"" + long[:128] + "\"\n", jvmRelease{Implementor: long[:128]}},
		{"non-ASCII", "IMPLEMENTOR=\"Acm\xc3\xa9\"\n", jvmRelease{}},
		{"invalid last occurrence clears", "IMPLEMENTOR=\"Acme\"\nIMPLEMENTOR=\"Acme\x07\"\n", jvmRelease{}},
		{"OS_ARCH", `OS_ARCH="x86_64"`, jvmRelease{OSArch: "x86_64"}},
		{"JVM_VARIANT", `JVM_VARIANT="Openj9"`, jvmRelease{JVMVariant: "Openj9"}},
		{"all keys", "JAVA_VERSION=\"21.0.13.1\"\nJAVA_RUNTIME_VERSION=\"21.0.13.1+2-LTS\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n" +
			"IMPLEMENTOR_VERSION=\"Temurin-21.0.13.1+2\"\nFULL_VERSION=\"21.0.13.1+2-LTS\"\nOS_ARCH=\"x86_64\"\nJVM_VARIANT=\"Hotspot\"\n",
			jvmRelease{JavaVersion: "21.0.13.1", RuntimeVersion: "21.0.13.1+2-LTS", Implementor: "Eclipse Adoptium",
				ImplementorVersion: "Temurin-21.0.13.1+2", FullVersion: "21.0.13.1+2-LTS", OSArch: "x86_64", JVMVariant: "Hotspot"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseJavaRelease([]byte(tc.in)); got != tc.want {
				t.Fatalf("parseJavaRelease = %+v, want %+v", got, tc.want)
			}
		})
	}
}

type jvmEvalCase struct {
	name       string
	rel        *jvmRelease // nil: no readable release file
	replaced   bool
	unplaced   string
	cpuUnknown bool
	flags      jvmFlagState
	want       jvmVerdict
	reason     string // substring of the JVM reason
	remedy     string // substring of the remediation
}

func jvmRel(implementor, version string) *jvmRelease {
	return &jvmRelease{Implementor: implementor, JavaVersion: version}
}

func evalJVMCase(c jvmCVE, tc jvmEvalCase) jvmDecision {
	p := &jvmProcess{PID: 4242, UID: 1001, Launcher: "java", Replaced: tc.replaced, Unplaced: tc.unplaced, Display: "/opt/jdk-17"}
	if tc.unplaced == "" {
		p.Runtime = &jvmRuntime{Home: "/opt/jdk-17", Release: tc.rel}
	}
	return evaluateJVM(&c, p, !tc.cpuUnknown, tc.flags)
}

func TestEvaluateJVM(t *testing.T) {
	c := shippedJVMCVE(t, java4ShellID)
	const adoptium, azul, oracle = "Eclipse Adoptium", "Azul Systems, Inc.", "Oracle Corporation"
	argfile := jvmFlagState{Unknown: "JVM options come from an argument file"}
	cases := []jvmEvalCase{
		{name: "Temurin affected", rel: jvmRel(adoptium, "17.0.13"), want: jvmExposed, reason: "no workaround flag", remedy: "Update this runtime to 17.0.21.1 or later"},
		{name: "Temurin just below fix", rel: jvmRel(adoptium, "17.0.21"), want: jvmExposed},
		{name: "Temurin fixed", rel: jvmRel(adoptium, "17.0.21.1"), want: jvmNone},
		{name: "below lower bound", rel: jvmRel(adoptium, "17.0.5"), want: jvmNone},
		{name: "Red Hat 21", rel: jvmRel("Red Hat, Inc.", "21.0.13"), want: jvmExposed},
		{name: "Debian forky five-part", rel: jvmRel("Debian", "21.0.13.0.3"), want: jvmExposed},
		{name: "Corretto 25", rel: jvmRel("Amazon.com Inc.", "25.0.5"), want: jvmExposed},
		{name: "Azul old PSU", rel: jvmRel(azul, "17.0.13"), want: jvmVerify, reason: "has not confirmed"},
		{name: "Azul fixed security-only build", rel: jvmRel(azul, "17.0.20.1.201"), want: jvmVerify},
		{name: "Azul unfixed security-only build", rel: jvmRel(azul, "17.0.20.1.103"), want: jvmVerify},
		{name: "Azul October PSU", rel: jvmRel(azul, "17.0.21.0.3"), want: jvmVerify},
		{name: "Azul fixed PSU", rel: jvmRel(azul, "17.0.21.1"), want: jvmNone},
		{name: "Azul end-of-life line", rel: jvmRel(azul, "24.0.2"), want: jvmExposed, remedy: "gets no fix"},
		{name: "Oracle at open-17u lower bound", rel: jvmRel(oracle, "17.0.6"), want: jvmVerify},
		{name: "Oracle below lower bound", rel: jvmRel(oracle, "17.0.5"), want: jvmNone},
		{name: "Oracle BPR", rel: jvmRel(oracle, "21.0.13.0.3"), want: jvmVerify},
		{name: "Oracle old", rel: jvmRel(oracle, "21.0.10"), want: jvmVerify},
		{name: "unknown vendor", rel: jvmRel("N/A", "21.0.3"), want: jvmVerify, reason: "not in CSM's data"},
		{name: "no implementor", rel: &jvmRelease{JavaVersion: "21.0.3"}, want: jvmVerify, reason: "names no vendor"},
		{name: "Java 11", rel: jvmRel(adoptium, "11.0.20"), want: jvmNone},
		{name: "Java 8", rel: jvmRel(adoptium, "1.8.0_412"), want: jvmNone},
		{name: "Java 7", rel: jvmRel(oracle, "1.7.0_80"), want: jvmNone},
		{name: "Java 8 perf", rel: &jvmRelease{JavaVersion: "1.8.0_511", FullVersion: "1.8.0_511-perf-b33"}, want: jvmVerify, reason: "Performance Pack", remedy: "vendor's fixed build"},
		{name: "Java 8 perf in implementor version", rel: &jvmRelease{JavaVersion: "1.8.0_511", ImplementorVersion: "1.8.0_511-perf-b33"}, want: jvmVerify, reason: "Performance Pack"},
		{name: "EOL line listed vendor", rel: jvmRel(adoptium, "26.0.2.1"), want: jvmExposed, remedy: "Java 26 gets no fix. Move to Java 17.0.21.1, 21.0.13.1, 25.0.5.1 or 27.0.1.1 or later"},
		{name: "EOL line unknown vendor", rel: jvmRel("N/A", "24.0.2"), want: jvmVerify},
		{name: "newer than data", rel: jvmRel(adoptium, "28.0.1"), want: jvmVerify, reason: "Java 28 is newer than CSM's data", remedy: "fixed update of its Java release (17.0.21.1, 21.0.13.1, 25.0.5.1 or 27.0.1.1)"},
		{name: "early access above fix", rel: &jvmRelease{Implementor: "Debian", JavaVersion: "21.0.14", RuntimeVersion: "21.0.14-ea+2-Debian-1"}, want: jvmVerify, reason: "pre-release"},
		{name: "early access in range", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.13", RuntimeVersion: "17.0.13-ea+5"}, want: jvmVerify, reason: "pre-release"},
		{name: "early access below lower bound", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.5", RuntimeVersion: "17.0.5-ea+3"}, want: jvmNone},
		{name: "version mismatch", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.13", RuntimeVersion: "17.0.19+7"}, want: jvmVerify, reason: "cannot be read with confidence"},
		{name: "runtime fallback", rel: &jvmRelease{Implementor: adoptium, RuntimeVersion: "17.0.13+11"}, want: jvmExposed},
		{name: "no version", rel: &jvmRelease{Implementor: adoptium}, want: jvmVerify, reason: "cannot be read", remedy: "fixed update of its Java release"},
		{name: "unrecognised arch", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.13", OSArch: "unknown"}, want: jvmVerify, reason: "architecture"},
		{name: "32-bit runtime", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.13", OSArch: "x86"}, want: jvmNone},
		{name: "amd64 spelling", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.13", OSArch: "amd64"}, want: jvmExposed},
		{name: "aarch64 runtime", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.13", OSArch: "aarch64"}, want: jvmNone},
		{name: "OpenJ9", rel: &jvmRelease{Implementor: "IBM Corporation", JavaVersion: "17.0.13", JVMVariant: "Openj9"}, want: jvmNone},
		{name: "HotSpot variant named", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.13", JVMVariant: "Hotspot"}, want: jvmExposed},
		{name: "no release, Java 9+", want: jvmVerify, reason: "release file"},
		{name: "replaced, on disk fixed", replaced: true, rel: jvmRel(adoptium, "17.0.21.1"), want: jvmVerify, reason: "restart", remedy: "Restart each JVM listed"},
		{name: "replaced, on disk affected", replaced: true, rel: jvmRel(adoptium, "17.0.13"), want: jvmVerify, reason: "restart", remedy: "fixed build"},
		{name: "replaced, on disk Java 11", replaced: true, rel: jvmRel(adoptium, "11.0.20"), want: jvmVerify},
		{name: "replaced, on disk below lower bound", replaced: true, rel: jvmRel(adoptium, "17.0.5"), want: jvmVerify},
		{name: "replaced, release gone", replaced: true, want: jvmVerify, reason: "restart"},
		{name: "workaround on", rel: jvmRel(adoptium, "17.0.13"), flags: jvmFlagState{InEffect: true}, want: jvmNone},
		{name: "workaround unknown", rel: jvmRel(adoptium, "17.0.13"), flags: argfile, want: jvmVerify, reason: "argument file"},
		{name: "CPU unknown", rel: jvmRel(adoptium, "17.0.13"), cpuUnknown: true, want: jvmVerify, reason: "CPU flags"},
		{name: "unplaced, maps too large", unplaced: "the JVM's memory map is too large to read", want: jvmVerify, reason: "memory map"},
		{name: "unplaced, outside root", unplaced: "the JVM's executable lies outside its root directory", want: jvmVerify, reason: "outside its root"},
	}
	inEffect := jvmFlagState{InEffect: true}
	for _, beat := range []jvmEvalCase{
		{name: "beats replaced", replaced: true, rel: jvmRel(adoptium, "17.0.13")},
		{name: "beats release nil"},
		{name: "beats unplaced", unplaced: "the JVM's memory map is too large to read"},
		{name: "beats unknown vendor", rel: jvmRel("N/A", "21.0.3")},
		{name: "beats Azul", rel: jvmRel(azul, "17.0.13")},
		{name: "beats pre-release", rel: &jvmRelease{Implementor: adoptium, JavaVersion: "17.0.13", RuntimeVersion: "17.0.13-ea+5"}},
		{name: "beats Java 28", rel: jvmRel(adoptium, "28.0.1")},
		{name: "beats CPU unknown", rel: jvmRel(adoptium, "17.0.13"), cpuUnknown: true},
	} {
		beat.name = "workaround " + beat.name
		beat.flags = inEffect
		beat.want = jvmNone
		cases = append(cases, beat)
	}

	confirmedFor := func(implementor string, feature int) bool {
		for _, v := range c.Vendors {
			if strings.EqualFold(v.Implementor, implementor) {
				return slices.Contains(v.Confirmed, feature)
			}
		}
		return false
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := evalJVMCase(c, tc)
			if d.verdict != tc.want {
				t.Fatalf("verdict = %v (%q), want %v", d.verdict, d.reason, tc.want)
			}
			if !strings.Contains(d.reason, tc.reason) {
				t.Errorf("reason %q does not contain %q", d.reason, tc.reason)
			}
			if !strings.Contains(d.remedy, tc.remedy) {
				t.Errorf("remedy %q does not contain %q", d.remedy, tc.remedy)
			}
			switch d.verdict {
			case jvmExposed:
				if d.reason != "no workaround flag" {
					t.Errorf("exposed with reason %q", d.reason)
				}
				if d.remedy == "" {
					t.Error("exposed without remediation")
				}
				num, feature, _, _ := parseJavaVersion(tc.rel.JavaVersion)
				if num == "" {
					_, feature, _, _ = parseJavaVersion(tc.rel.RuntimeVersion)
				}
				for _, l := range c.Lines {
					if l.Feature == feature && l.Fixed != "" && !confirmedFor(tc.rel.Implementor, feature) {
						t.Errorf("exposed for %q on Java %d, which has a fix and no confirmation", tc.rel.Implementor, feature)
					}
				}
			case jvmVerify:
				if d.reason == "" || d.remedy == "" {
					t.Errorf("verify without reason or remediation: %+v", d)
				}
			}
		})
	}
}

// The runtime-only rows decide whether options are read at all.
func TestJVMRuntimeRulesOut(t *testing.T) {
	c := shippedJVMCVE(t, java4ShellID)
	rt := func(rel *jvmRelease) *jvmProcess {
		return &jvmProcess{PID: 4242, Runtime: &jvmRuntime{Home: "/opt/jdk", Release: rel}}
	}
	if !jvmRuntimeRulesOut(&c, rt(jvmRel("Eclipse Adoptium", "11.0.20"))) {
		t.Error("Java 11 not ruled out")
	}
	if jvmRuntimeRulesOut(&c, rt(jvmRel("Eclipse Adoptium", "17.0.13"))) {
		t.Error("affected Temurin ruled out")
	}
	replaced := rt(jvmRel("Eclipse Adoptium", "17.0.21.1"))
	replaced.Replaced = true
	if jvmRuntimeRulesOut(&c, replaced) {
		t.Error("replaced runtime ruled out by its on-disk fixed version")
	}
	if jvmRuntimeRulesOut(&c, &jvmProcess{PID: 4242, Unplaced: "the JVM's memory map is too large to read"}) {
		t.Error("unplaced JVM ruled out")
	}
}
