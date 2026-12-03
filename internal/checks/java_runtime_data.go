package checks

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Curated JVM vulnerability data for java_runtime_exposure. A new JVM CVE is
// a data change plus tests; the decision order below stays the same.

//go:embed embed/jvm_cves.yaml
var jvmCVEData []byte

type jvmCVEFile struct {
	CVEs []jvmCVE `yaml:"cves"`
}

type jvmCVE struct {
	ID             string          `yaml:"id"`
	Name           string          `yaml:"name"`
	Summary        string          `yaml:"summary"`
	Reference      string          `yaml:"reference"`
	Arch           []string        `yaml:"arch"`      // x86_64, aarch64
	CPUFlags       []string        `yaml:"cpu_flags"` // all required; empty = no CPU condition
	CPUSource      string          `yaml:"cpu_source"`
	UnaffectedJVMs []jvmVariant    `yaml:"unaffected_jvms"`
	Workarounds    []jvmWorkaround `yaml:"workarounds"`
	Lines          []jvmCVELine    `yaml:"lines"`
	Vendors        []jvmVendor     `yaml:"vendors"`
}

type jvmVariant struct {
	Variant string `yaml:"variant"` // release JVM_VARIANT, compared case-insensitively
	Source  string `yaml:"source"`
}

type jvmWorkaround struct {
	Flag   string `yaml:"flag"` // HotSpot flag name
	Off    bool   `yaml:"off"`  // in effect when the boolean flag is false
	Max    *int   `yaml:"max"`  // in effect when the value flag is at most this
	Text   string `yaml:"text"` // shown to the operator
	Source string `yaml:"source"`
}

type jvmCVELine struct {
	Feature    int      `yaml:"feature"`
	Introduced string   `yaml:"introduced"` // first affected version
	Fixed      string   `yaml:"fixed"`      // first fixed version; empty = no fix (end of life)
	Marker     string   `yaml:"marker"`     // only builds whose version strings contain it
	Verify     bool     `yaml:"verify"`     // every matching build is a Warning
	Note       string   `yaml:"note"`       // reason text when Verify is set
	Sources    []string `yaml:"sources"`
}

type jvmVendor struct {
	Implementor string   `yaml:"implementor"` // exact release-file IMPLEMENTOR
	Confirmed   []int    `yaml:"confirmed"`   // releases whose fixed builds the vendor's own source names, all at or above fixed
	Sources     []string `yaml:"sources"`
}

// jvmRelease keeps the only release-file keys the check reads.
type jvmRelease struct {
	JavaVersion, RuntimeVersion, Implementor, ImplementorVersion, FullVersion, OSArch, JVMVariant string
}

// jvmRuntime holds installation facts. Per-process facts stay on jvmProcess
// so one JVM's state never moves onto another that shares the installation.
type jvmRuntime struct {
	Home    string
	Release *jvmRelease // nil when unreadable
}

type jvmProcess struct {
	matchingCredentials bool
	libMapped           bool // only confirmed JVMs may have their options inspected
	PID                 int
	UID                 int    // -1 when status is unreadable
	Launcher            string // "java" or "jsvc"
	Replaced            bool   // java exe or libjvm mapping ends in " (deleted)"
	OwnRoot             bool   // root differs from CSM's "/"
	Unplaced            string // reason when no home could be derived; Runtime is then nil
	Display             string // home, or exe path when unplaced, after the root strip
	Runtime             *jvmRuntime
}

type jvmFlagState struct {
	InEffect bool
	Unknown  string // reason; empty when known
}

type jvmVerdict int

const (
	jvmNone jvmVerdict = iota
	jvmVerify
	jvmExposed
)

type jvmDecision struct {
	verdict jvmVerdict
	reason  string
	remedy  string
}

var (
	// Build metadata may include a distribution revision (for example Ubuntu's tilde).
	jvmVersionSuffix   = regexp.MustCompile(`^(-[a-zA-Z0-9]+)?(\+([0-9]+(-[A-Za-z0-9._~+-]+)?|-[A-Za-z0-9._~+-]+))?$`)
	jvmCVEIDPattern    = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	jvmDataWordPattern = regexp.MustCompile(`^[a-z0-9_]+$`)
	jvmFlagNamePattern = regexp.MustCompile(`^[A-Za-z0-9]+$`)
)

const jvmReleaseValueMax = 128

// loadJVMCVEs rejects the whole file on any invalid entry. Dropping one line
// would make that Java release look unlisted, which reads as unaffected.
func loadJVMCVEs(data []byte) ([]jvmCVE, error) {
	var file jvmCVEFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("JVM CVE data: %w", err)
	}
	if err := dec.Decode(&yaml.Node{}); err != io.EOF {
		return nil, errors.New("JVM CVE data: expected exactly one YAML document")
	}
	if len(file.CVEs) == 0 {
		return nil, errors.New("JVM CVE data: no CVEs")
	}
	seen := map[string]bool{}
	for i := range file.CVEs {
		c := &file.CVEs[i]
		if err := validateJVMCVE(c); err != nil {
			return nil, fmt.Errorf("JVM CVE data: %s: %w", c.ID, err)
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("JVM CVE data: duplicate id %s", c.ID)
		}
		seen[c.ID] = true
	}
	return file.CVEs, nil
}

func jvmHTTPS(s string) bool {
	return strings.HasPrefix(s, "https://") && len(s) > len("https://")
}

func jvmAllHTTPS(sources []string) bool {
	for _, s := range sources {
		if !jvmHTTPS(s) {
			return false
		}
	}
	return true
}

func validateJVMCVE(c *jvmCVE) error {
	if !jvmCVEIDPattern.MatchString(c.ID) {
		return errors.New("invalid id")
	}
	if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Summary) == "" {
		return errors.New("name and summary are required")
	}
	if !jvmHTTPS(c.Reference) || !jvmHTTPS(c.CPUSource) {
		return errors.New("reference and cpu_source must be https URLs")
	}
	if len(c.Arch) == 0 {
		return errors.New("no arch")
	}
	for _, a := range c.Arch {
		if a != "x86_64" && a != "aarch64" {
			return fmt.Errorf("unknown arch %q", a)
		}
	}
	for _, f := range c.CPUFlags {
		if !jvmDataWordPattern.MatchString(f) {
			return fmt.Errorf("invalid cpu flag %q", f)
		}
	}
	variants := map[string]bool{}
	for _, u := range c.UnaffectedJVMs {
		if !jvmDataWordPattern.MatchString(u.Variant) || variants[u.Variant] {
			return fmt.Errorf("invalid or duplicate unaffected JVM variant %q", u.Variant)
		}
		variants[u.Variant] = true
		if !jvmHTTPS(u.Source) {
			return fmt.Errorf("unaffected JVM variant %s source must be an https URL", u.Variant)
		}
	}
	for _, w := range c.Workarounds {
		if !jvmFlagNamePattern.MatchString(w.Flag) {
			return fmt.Errorf("invalid workaround flag %q", w.Flag)
		}
		if w.Off == (w.Max != nil) {
			return fmt.Errorf("workaround %s needs exactly one of off and max", w.Flag)
		}
		if !strings.HasPrefix(w.Text, "-XX:") {
			return fmt.Errorf("workaround %s text must be a -XX: option", w.Flag)
		}
		if !jvmHTTPS(w.Source) {
			return fmt.Errorf("workaround %s source must be an https URL", w.Flag)
		}
	}
	if len(c.Lines) == 0 {
		return errors.New("no lines")
	}
	fixedLines := map[int]bool{}
	for i := range c.Lines {
		l := &c.Lines[i]
		if _, dup := fixedLines[l.Feature]; dup {
			return fmt.Errorf("duplicate line %d", l.Feature)
		}
		if err := validateJVMCVELine(l); err != nil {
			return err
		}
		fixedLines[l.Feature] = l.Fixed != ""
	}
	vendors := map[string]bool{}
	for _, v := range c.Vendors {
		key := strings.ToLower(strings.TrimSpace(v.Implementor))
		if key == "" || vendors[key] {
			return fmt.Errorf("empty or duplicate vendor %q", v.Implementor)
		}
		vendors[key] = true
		if len(v.Sources) == 0 || !jvmAllHTTPS(v.Sources) {
			return fmt.Errorf("vendor %q needs https sources", v.Implementor)
		}
		for _, f := range v.Confirmed {
			if !fixedLines[f] {
				return fmt.Errorf("vendor %q confirmed for line %d, which has no fix", v.Implementor, f)
			}
		}
	}
	return nil
}

func validateJVMCVELine(l *jvmCVELine) error {
	if l.Feature < 8 {
		return fmt.Errorf("line %d is below Java 8", l.Feature)
	}
	if len(l.Sources) == 0 || !jvmAllHTTPS(l.Sources) {
		return fmt.Errorf("line %d needs https sources", l.Feature)
	}
	if l.Verify && strings.TrimSpace(l.Note) == "" {
		return fmt.Errorf("line %d is verify-only and needs a note", l.Feature)
	}
	if !l.Verify && l.Introduced == "" {
		return fmt.Errorf("line %d needs introduced", l.Feature)
	}
	for _, bound := range []struct{ name, version string }{{"introduced", l.Introduced}, {"fixed", l.Fixed}} {
		if bound.version == "" {
			continue
		}
		num, feature, pre, ok := parseJavaVersion(bound.version)
		switch {
		case !ok:
			return fmt.Errorf("line %d %s %q does not parse", l.Feature, bound.name, bound.version)
		case pre:
			return fmt.Errorf("line %d %s is a pre-release", l.Feature, bound.name)
		case num != bound.version:
			return fmt.Errorf("line %d %s must be a plain version number", l.Feature, bound.name)
		case feature != l.Feature:
			return fmt.Errorf("line %d %s belongs to feature %d", l.Feature, bound.name, feature)
		}
	}
	if l.Introduced != "" && l.Fixed != "" && !versionLess(l.Introduced, l.Fixed) {
		return fmt.Errorf("line %d fixed must be above introduced", l.Feature)
	}
	return nil
}

// parseJavaVersion reads a JEP 322 version ("21.0.13.1+2-LTS", "27-ea") or
// the legacy "1.N.0_U" form of Java 6 to 8. num is the dotted number with
// the legacy form rewritten as "N.0.U"; compare it with comparePluginVersions.
func parseJavaVersion(s string) (num string, feature int, pre bool, ok bool) {
	if len(s) == 0 || len(s) > 64 || s[0] == '0' {
		return "", 0, false, false
	}
	if strings.HasPrefix(s, "1.") {
		return parseLegacyJavaVersion(s[len("1."):])
	}
	i, elements := 0, 0
	for {
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if digits := i - start; digits == 0 || digits > 9 || digits > 1 && s[start] == '0' {
			return "", 0, false, false
		}
		if elements++; elements > 8 {
			return "", 0, false, false
		}
		if i < len(s) && s[i] == '.' {
			i++
			continue
		}
		break
	}
	num, rest := s[:i], s[i:]
	if !jvmVersionSuffix.MatchString(rest) {
		return "", 0, false, false
	}
	pre = strings.HasPrefix(rest, "-")
	first, _, _ := strings.Cut(num, ".")
	feature, err := strconv.Atoi(first)
	if err != nil {
		return "", 0, false, false
	}
	return num, feature, pre, true
}

func parseLegacyJavaVersion(rest string) (string, int, bool, bool) {
	if len(rest) < 1 || rest[0] < '2' || rest[0] > '8' {
		return "", 0, false, false
	}
	feature := int(rest[0] - '0')
	rest = rest[1:]
	if !strings.HasPrefix(rest, ".0") {
		return "", 0, false, false
	}
	rest = rest[len(".0"):]
	update := "0"
	if strings.HasPrefix(rest, "_") {
		rest = rest[1:]
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 0 || i > 9 {
			return "", 0, false, false
		}
		update, rest = rest[:i], rest[i:]
	}
	if rest != "" && rest[0] != '-' {
		return "", 0, false, false
	}
	return strconv.Itoa(feature) + ".0." + update, feature, false, true
}

// parseJavaRelease keeps seven keys of a runtime release file. Values longer
// than 128 bytes or holding a byte outside printable ASCII count as absent;
// the last occurrence of a key decides.
func parseJavaRelease(data []byte) jvmRelease {
	var r jvmRelease
	for len(data) > 0 {
		var line []byte
		line, data, _ = bytes.Cut(data, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		key, value, found := bytes.Cut(line, []byte{'='})
		if !found {
			continue
		}
		var dst *string
		switch string(key) {
		case "JAVA_VERSION":
			dst = &r.JavaVersion
		case "JAVA_RUNTIME_VERSION":
			dst = &r.RuntimeVersion
		case "IMPLEMENTOR":
			dst = &r.Implementor
		case "IMPLEMENTOR_VERSION":
			dst = &r.ImplementorVersion
		case "FULL_VERSION":
			dst = &r.FullVersion
		case "OS_ARCH":
			dst = &r.OSArch
		case "JVM_VARIANT":
			dst = &r.JVMVariant
		default:
			continue
		}
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		*dst = ""
		if len(value) <= jvmReleaseValueMax && printableASCII(value) {
			*dst = string(value)
		}
	}
	return r
}

func printableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// jvmArchName maps Go and release-file spellings to the data's names.
func jvmArchName(arch string) string {
	switch arch {
	case "amd64", "x86_64":
		return "x86_64"
	case "arm64", "aarch64":
		return "aarch64"
	case "x86", "i386", "i486", "i586", "i686", "386", "arm", "ppc", "ppc64", "ppc64le", "s390", "s390x", "riscv64", "sparc", "sparcv9", "mips", "mips64", "loongarch64":
		return arch
	}
	return ""
}

type jvmPlacement struct {
	placed  bool
	num     string
	feature int
	pre     bool
	line    *jvmCVELine // nil unless placed and the feature is listed
}

// placeJVM picks JAVA_VERSION, else the number of JAVA_RUNTIME_VERSION. jlink
// drops $PRE from JAVA_VERSION, so a pre-release shows in either value.
func placeJVM(c *jvmCVE, rel *jvmRelease) jvmPlacement {
	var pl jvmPlacement
	jv, jf, jpre, jok := parseJavaVersion(rel.JavaVersion)
	rv, rf, rpre, rok := parseJavaVersion(rel.RuntimeVersion)
	pl.pre = jok && jpre || rok && rpre
	switch {
	case rel.JavaVersion != "":
		same := true
		if rel.RuntimeVersion != "" {
			cmp, ok := comparePluginVersions(jv, rv)
			same = rok && ok && cmp == 0
		}
		pl.placed, pl.num, pl.feature = jok && same, jv, jf
	case rel.RuntimeVersion != "":
		pl.placed, pl.num, pl.feature = rok, rv, rf
	}
	if pl.placed {
		for i := range c.Lines {
			if c.Lines[i].Feature == pl.feature {
				pl.line = &c.Lines[i]
			}
		}
	}
	return pl
}

func jvmHighestFeature(c *jvmCVE) int {
	highest := 0
	for _, l := range c.Lines {
		highest = max(highest, l.Feature)
	}
	return highest
}

func jvmReleaseHasMarker(rel *jvmRelease, marker string) bool {
	for _, v := range []string{rel.JavaVersion, rel.RuntimeVersion, rel.ImplementorVersion, rel.FullVersion} {
		if strings.Contains(v, marker) {
			return true
		}
	}
	return false
}

// jvmRuntimeRulesOut applies decision rows 1 to 7: the runtime and the
// process's Replaced bit alone show the JVM is not exposed. Options are read
// only when this is false.
func jvmRuntimeRulesOut(c *jvmCVE, p *jvmProcess) bool {
	// A replacement's release file cannot identify the running JVM.
	if p.Replaced || p.Runtime == nil || p.Runtime.Release == nil {
		return false
	}
	rel := p.Runtime.Release
	if arch := jvmArchName(rel.OSArch); arch != "" && !slices.Contains(c.Arch, arch) {
		return true
	}
	for _, u := range c.UnaffectedJVMs {
		if rel.JVMVariant != "" && strings.EqualFold(u.Variant, rel.JVMVariant) {
			return true
		}
	}
	pl := placeJVM(c, rel)
	switch {
	case !pl.placed:
		return false
	case pl.line == nil:
		return pl.feature <= jvmHighestFeature(c)
	case pl.line.Marker != "" && !jvmReleaseHasMarker(rel, pl.line.Marker):
		return true
	case pl.line.Introduced != "" && versionLess(pl.num, pl.line.Introduced):
		return true
	}
	if pl.pre || pl.line.Fixed == "" {
		return false
	}
	cmp, ok := comparePluginVersions(pl.num, pl.line.Fixed)
	return ok && cmp >= 0
}

// evaluateJVM applies the whole decision order for one JVM and one CVE.
// Exposed needs every fact known; anything CSM cannot place is a verify.
func evaluateJVM(c *jvmCVE, p *jvmProcess, cpuKnown bool, flags jvmFlagState) jvmDecision {
	// A known workaround closes the code path on every HotSpot build, so it
	// comes before every verify row.
	if jvmRuntimeRulesOut(c, p) || flags.InEffect {
		return jvmDecision{}
	}
	var rel *jvmRelease
	if p.Runtime != nil {
		rel = p.Runtime.Release
	}
	var pl jvmPlacement
	var implementor string
	if rel != nil {
		pl = placeJVM(c, rel)
		implementor = sanitizeJSTaintDisplay(strings.TrimSpace(rel.Implementor), jvmReleaseValueMax)
	}
	d := jvmDecision{verdict: jvmVerify, remedy: jvmRemedy(c, pl, p.Replaced)}
	vendor := jvmFindVendor(c, implementor)
	switch {
	case p.Replaced:
		d.reason = "runs a runtime replaced on disk since it started; restart it"
	case p.Unplaced != "":
		d.reason = p.Unplaced
	case rel == nil:
		d.reason = "the runtime's release file is missing or unreadable"
	case rel.OSArch != "" && jvmArchName(rel.OSArch) == "":
		d.reason = "the runtime architecture could not be verified"
	case !pl.placed:
		d.reason = "the runtime version cannot be read with confidence"
	case pl.line == nil:
		d.reason = fmt.Sprintf("Java %d is newer than CSM's data for this CVE", pl.feature)
	case pl.pre:
		d.reason = "the runtime is a pre-release build"
	case pl.line.Verify:
		d.reason = pl.line.Note
	case implementor == "":
		d.reason = "the runtime's release file names no vendor"
	case vendor == nil:
		d.reason = fmt.Sprintf("vendor %q is not in CSM's data for this CVE", implementor)
	case pl.line.Fixed != "" && !slices.Contains(vendor.Confirmed, pl.line.Feature):
		d.reason = fmt.Sprintf("%s has not confirmed which of its Java %d builds carry the fix", implementor, pl.line.Feature)
	case len(c.CPUFlags) > 0 && !cpuKnown:
		d.reason = "CSM could not read the CPU flags"
	case flags.Unknown != "":
		d.reason = flags.Unknown
	default:
		d.verdict, d.reason = jvmExposed, "no workaround flag"
	}
	return d
}

func jvmFindVendor(c *jvmCVE, implementor string) *jvmVendor {
	if implementor == "" {
		return nil
	}
	for i := range c.Vendors {
		if strings.EqualFold(strings.TrimSpace(c.Vendors[i].Implementor), implementor) {
			return &c.Vendors[i]
		}
	}
	return nil
}

func jvmRemedy(c *jvmCVE, pl jvmPlacement, replaced bool) string {
	var fixed []string
	lines := slices.Clone(c.Lines)
	slices.SortFunc(lines, func(a, b jvmCVELine) int { return a.Feature - b.Feature })
	for _, l := range lines {
		if l.Fixed != "" {
			fixed = append(fixed, l.Fixed)
		}
	}
	var s string
	switch {
	case replaced:
		s = "Restart each JVM listed after confirming that the installed runtime is a fixed build."
	case pl.line != nil && pl.line.Fixed != "":
		s = fmt.Sprintf("Update this runtime to %s or later, then restart each JVM.", pl.line.Fixed)
	case pl.line != nil && pl.line.Verify:
		s = "Update this runtime to its vendor's fixed build, then restart each JVM."
	case pl.line != nil:
		s = fmt.Sprintf("Java %d gets no fix. Move to Java %s or later, then restart each JVM.", pl.line.Feature, jvmJoinOr(fixed))
	default:
		s = fmt.Sprintf("Update this runtime to the fixed update of its Java release (%s), then restart each JVM.", jvmJoinOr(fixed))
	}
	if len(c.Workarounds) > 0 {
		texts := make([]string, 0, len(c.Workarounds))
		for _, w := range c.Workarounds {
			texts = append(texts, w.Text)
		}
		s += " Until then, start each JVM with " + jvmJoinOr(texts) + "."
	}
	return s
}

// jvmJoinOr renders "a, b or c".
func jvmJoinOr(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " or " + items[len(items)-1]
}
