package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
)

// java_runtime_exposure finds the JVMs running on the host and reports those
// whose runtime is exposed to a JVM CVE in jvm_cves.yaml. It reads /proc, the
// runtime's release file and /proc/cpuinfo; it never runs, starts or attaches
// to a JVM.

// jvmHostArch is the host architecture in the data's names.
var jvmHostArch = jvmArchName(runtime.GOARCH)

const (
	jvmReleaseLimit    = 64 << 10
	jvmMapsLimit       = 4 << 20
	jvmOptionsLimit    = 1 << 20
	jvmListedMax       = 20
	jvmDisplayHomeMax  = 256
	jvmDeletedSuffix   = " (deleted)"
	jvmReasonOutside   = "the JVM library lies outside its root directory"
	jvmReasonRootRead  = "the JVM's root directory could not be read"
	jvmReasonLibHome   = "the runtime home could not be found from the JVM's library path"
	jvmReasonMapsLarge = "the JVM's memory map is too large to read"
	jvmReasonMapsRead  = "the JVM's memory map could not be read"
	jvmReasonCmdLong   = "the JVM's command line is too long to read its options"
	jvmReasonEnvLarge  = "the JVM's environment is too large to read its options"
	jvmReasonOptsRead  = "the JVM's options could not be read"
)

var errMultipleJVMLibs = errors.New("multiple JVM libraries are mapped into the process")

type jvmHostCPU struct {
	known bool
	flags map[string]bool // the flags the CVEs name that every CPU has
}

// jvmRuntimeKey identifies one installation as a process sees it. Processes
// that share a root but see different mounts at the home differ in mount
// namespace, so they never share a release.
type jvmRuntimeKey struct {
	mnt      string
	dev, ino uint64
	home     string
}

type jvmScan struct {
	hostRoot os.FileInfo
	releases map[jvmRuntimeKey]*jvmRelease
	groups   map[string]*jvmGroup
}

type jvmGroup struct {
	cve         *jvmCVE
	verdict     jvmVerdict
	tenant      string
	display     string
	implementor string
	version     string
	replaced    bool
	remedy      string
	key         string
	members     []jvmMember
}

type jvmMember struct {
	pid     int
	user    string
	ownRoot bool
	reason  string
}

// CheckJavaRuntimeExposure reports running JVMs exposed to a known JVM CVE.
func CheckJavaRuntimeExposure(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	if incompleteCollectorFrom(ctx) == nil {
		ctx, _ = withIncompleteCheckCollector(ctx)
	}
	cves, err := loadJVMCVEs(jvmCVEData)
	if err != nil {
		markCheckIncomplete(ctx, "java_runtime_exposure")
		return nil
	}
	cves = slices.DeleteFunc(cves, func(c jvmCVE) bool { return !slices.Contains(c.Arch, jvmHostArch) })
	if len(cves) == 0 {
		return nil
	}
	cpu := readJVMHostCPU(cves)
	cves = slices.DeleteFunc(cves, func(c jvmCVE) bool {
		return cpu.known && slices.ContainsFunc(c.CPUFlags, func(f string) bool { return !cpu.flags[f] })
	})
	if len(cves) == 0 {
		return nil
	}
	entries, err := osFS.ReadDir("/proc")
	if err != nil {
		markCheckIncomplete(ctx, "java_runtime_exposure")
		return nil
	}
	scan := &jvmScan{releases: map[jvmRuntimeKey]*jvmRelease{}, groups: map[string]*jvmGroup{}}
	if info, statErr := osFS.Stat("/"); statErr == nil {
		scan.hostRoot = info
	}
	for _, e := range entries {
		if ctx.Err() != nil {
			markCheckIncomplete(ctx, "java_runtime_exposure")
			return nil
		}
		pid, convErr := strconv.Atoi(e.Name())
		if convErr != nil || pid <= 0 {
			continue
		}
		scan.inspectPID(ctx, pid, cves, cpu)
	}
	return scan.findings()
}

// Keep all reads tied to one process even when its numeric PID is reused.
func (s *jvmScan) inspectPID(ctx context.Context, pid int, cves []jvmCVE, cpu jvmHostCPU) {
	dir := "/proc/" + strconv.Itoa(pid)
	if _, live := osFS.(realOS); live {
		// Most processes need only this readlink. Recheck a candidate once
		// its proc directory is pinned before trusting its identity.
		if readJVMCandidate(ctx, dir) == "" {
			return
		}
		file, err := osFS.Open(dir)
		if err != nil {
			if !jvmVanished(err) {
				markCheckIncomplete(ctx, "java_runtime_exposure")
			}
			return
		}
		defer file.Close()
		dir = fmt.Sprintf("/proc/self/fd/%d", file.Fd())
	}
	p := s.inspect(ctx, pid, dir)
	if p == nil {
		return
	}
	var opts jvmOptions
	optionsRead := false
	for i := range cves {
		c := &cves[i]
		if jvmRuntimeRulesOut(c, p) {
			continue
		}
		if p.libMapped && !optionsRead {
			var alive bool
			opts, alive = readJVMOptions(dir, p)
			if !alive {
				return
			}
			optionsRead = true
		}
		if d := evaluateJVM(c, p, cpu.known, jvmEffectiveFlags(opts, c.Workarounds)); d.verdict != jvmNone {
			s.add(c, d, p)
		}
	}
}

// readJVMHostCPU reads every flags line of /proc/cpuinfo. The CPU is known
// only when all of them agree on every flag the CVEs name.
func readJVMHostCPU(cves []jvmCVE) jvmHostCPU {
	named := map[string]bool{}
	for _, c := range cves {
		for _, f := range c.CPUFlags {
			named[f] = true
		}
	}
	data, err := osFS.ReadFile("/proc/cpuinfo")
	if err != nil {
		return jvmHostCPU{}
	}
	var cpu jvmHostCPU
	inProcessor, haveFlags := false, false
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "processor":
			if inProcessor && !haveFlags {
				return jvmHostCPU{}
			}
			inProcessor, haveFlags = true, false
			continue
		case "flags":
			if inProcessor && haveFlags {
				return jvmHostCPU{}
			}
			haveFlags = true
		default:
			continue
		}
		if strings.TrimSpace(value) == "" {
			return jvmHostCPU{}
		}
		have := map[string]bool{}
		for _, f := range strings.Fields(value) {
			if named[f] {
				have[f] = true
			}
		}
		if cpu.known && !maps.Equal(have, cpu.flags) {
			return jvmHostCPU{}
		}
		cpu.known, cpu.flags = true, have
	}
	if inProcessor && !haveFlags {
		return jvmHostCPU{}
	}
	return cpu
}

// jvmVanished reports a read that failed because the process exited.
func jvmVanished(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

func readJVMCandidate(ctx context.Context, dir string) string {
	exe, err := osFS.Readlink(dir + "/exe")
	if err != nil {
		if !jvmVanished(err) {
			markCheckIncomplete(ctx, "java_runtime_exposure")
		}
		return ""
	}
	switch filepath.Base(strings.TrimSuffix(exe, jvmDeletedSuffix)) {
	case "java", "jsvc":
		return exe
	}
	return ""
}

// HotSpot may ignore environment options for a privileged invocation. Accept
// them only when the process has matching real and effective users and groups.
func jvmMatchingCredentials(status []byte) bool {
	var uid, gid bool
	for line := range bytes.Lines(status) {
		key, value, ok := bytes.Cut(line, []byte{':'})
		if !ok || string(key) != "Uid" && string(key) != "Gid" {
			continue
		}
		ids := bytes.Fields(value)
		if len(ids) != 4 || !bytes.Equal(ids[0], ids[1]) {
			return false
		}
		if string(key) == "Uid" {
			uid = true
		} else {
			gid = true
		}
	}
	return uid && gid
}

// inspect discovers one process. It returns nil for anything that is not a
// JVM or has exited; every other failure leaves a reason on the record.
func (s *jvmScan) inspect(ctx context.Context, pid int, dir string) *jvmProcess {
	exe := readJVMCandidate(ctx, dir)
	if exe == "" {
		return nil
	}
	exe, exeDeleted := strings.CutSuffix(exe, jvmDeletedSuffix)
	launcher := filepath.Base(exe)
	// jsvc is packaged apart from the runtime, so only its libjvm mapping can
	// show that the runtime was replaced.
	p := &jvmProcess{PID: pid, UID: -1, Launcher: launcher, Display: exe}
	if status, statusErr := osFS.ReadFile(dir + "/status"); statusErr == nil {
		p.matchingCredentials = jvmMatchingCredentials(status)
		if uid, ok := processStatusUID(status); ok {
			p.UID = uid
		}
	} else if jvmVanished(statusErr) {
		return nil
	}
	lib, deleted, truncated, err := readJVMLibJVM(dir)
	switch {
	case jvmVanished(err):
		return nil
	case errors.Is(err, errMultipleJVMLibs):
		p.Unplaced = errMultipleJVMLibs.Error()
		return p
	case err != nil:
		p.Unplaced = jvmReasonMapsRead
		return p
	case truncated:
		p.Unplaced = jvmReasonMapsLarge
		return p
	case lib == "":
		return nil
	}
	p.libMapped = true
	p.Replaced = deleted
	// Procfs renders both a newline and a literal backslash-012 this way.
	if strings.Contains(lib, `\012`) {
		p.Unplaced = jvmReasonLibHome
		return p
	}
	root, err := osFS.Readlink(dir + "/root")
	if err != nil {
		if jvmVanished(err) {
			return nil
		}
		p.Unplaced = jvmReasonRootRead
		return p
	}
	p.OwnRoot = root != "/"
	libIn := lib
	if p.OwnRoot {
		rest, ok := strings.CutPrefix(lib, root)
		if !ok || !strings.HasPrefix(rest, "/") || strings.HasSuffix(root, jvmDeletedSuffix) {
			p.Unplaced = jvmReasonOutside
			return p
		}
		libIn = rest
	}
	home, java8, ok := jvmHomeFromLibJVM(libIn)
	if !ok {
		p.Unplaced = jvmReasonLibHome
		return p
	}
	if launcher == "java" && exeDeleted {
		mappedHome := filepath.Join(root, home)
		launcherHome := filepath.Dir(filepath.Dir(exe))
		p.Replaced = deleted || mappedHome == launcherHome || java8 && mappedHome == filepath.Join(launcherHome, "jre")
	}
	mnt, mntErr := osFS.Readlink(dir + "/ns/mnt")
	if mntErr != nil && jvmVanished(mntErr) {
		return nil
	}
	rootInfo, statErr := osFS.Stat(dir + "/root")
	if statErr != nil && jvmVanished(statErr) {
		return nil
	}
	var key *jvmRuntimeKey
	if statErr == nil {
		p.OwnRoot = p.OwnRoot || s.hostRoot != nil && !sameFileIdentity(rootInfo, s.hostRoot)
		if id, idOK := selfWriteIdentityFromFileInfo(rootInfo); idOK && mntErr == nil {
			key = &jvmRuntimeKey{mnt: mnt, dev: id.Device, ino: id.Inode}
		}
	}

	p.Runtime = &jvmRuntime{Home: home, Release: s.release(dir, key, home, java8)}
	p.Display = home
	return p
}

// release reads the runtime's release file through the process's own root.
// Only parsed files are cached: a failed read may be a process exiting, and
// caching it would turn another JVM on that runtime into a false Warning.
func (s *jvmScan) release(dir string, key *jvmRuntimeKey, home string, java8 bool) *jvmRelease {
	candidates := []string{home}
	if java8 && filepath.Base(home) == "jre" {
		candidates = append(candidates, filepath.Dir(home))
	}
	for _, h := range candidates {
		var k jvmRuntimeKey
		if key != nil {
			k = *key
			k.home = h
			if rel, ok := s.releases[k]; ok {
				return rel
			}
		}
		data, err := readJVMRelease(dir, h)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || len(data) > jvmReleaseLimit {
			return nil
		}
		rel := parseJavaRelease(data)
		if key != nil {
			s.releases[k] = &rel
		}
		return &rel
	}
	return nil
}

// The process controls its installation path. Resolve every component below
// its root so a changed parent symlink cannot select a host release file.
func readJVMRelease(dir, home string) ([]byte, error) {
	path := filepath.Join(home, "release")
	if _, live := osFS.(realOS); !live {
		return osFS.ReadFile(dir + "/root" + path)
	}
	root, err := safepath.OpenDir(dir + "/root")
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	parent, err := root.Walk(filepath.Dir(strings.TrimPrefix(path, "/")))
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	f, err := parent.OpenFile("release", os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNonRegularFile
	}
	return io.ReadAll(io.LimitReader(f, jvmReleaseLimit+1))
}

// A data-only mapping of libjvm does not establish a running JVM. More
// than one executable library leaves the active runtime ambiguous.
func readJVMLibJVM(dir string) (path string, deleted, truncated bool, err error) {
	data, truncated, err := readRegularFileHead(dir+"/maps", jvmMapsLimit)
	if err != nil || truncated {
		return "", false, truncated, err
	}
	for line := range bytes.Lines(data) {
		i := bytes.IndexByte(line, '/')
		if i < 0 {
			continue
		}
		mapped, gone := bytes.CutSuffix(bytes.TrimSuffix(line[i:], []byte{'\n'}), []byte(jvmDeletedSuffix))
		if !bytes.HasSuffix(mapped, []byte("/libjvm.so")) {
			continue
		}
		fields := bytes.Fields(line[:i])
		if len(fields) != 5 || len(fields[1]) != 4 || fields[1][2] != 'x' {
			continue
		}
		if path != "" && (path != string(mapped) || deleted != gone) {
			return "", false, false, errMultipleJVMLibs
		}
		path, deleted = string(mapped), gone
	}
	return path, deleted, false, nil
}

// jvmHomeFromLibJVM derives the runtime home from <home>/lib/<variant>/libjvm.so
// (Java 9 and later) or <home>/lib/<arch>/<variant>/libjvm.so (Java 8).
func jvmHomeFromLibJVM(path string) (home string, java8, ok bool) {
	lib := filepath.Dir(filepath.Dir(path))
	if filepath.Base(lib) == "lib" {
		return filepath.Dir(lib), false, true
	}
	if lib = filepath.Dir(lib); filepath.Base(lib) == "lib" {
		return filepath.Dir(lib), true, true
	}
	return "", false, false
}

// readJVMOptions reads the command line and the three Java option variables.
// It reports false when the process exited; an exiting process reads an empty
// command line, and judging it would miss a flag that sat there.
func readJVMOptions(dir string, p *jvmProcess) (jvmOptions, bool) {
	var argv []string
	var argvUnknown string
	cmdline, truncated, err := readRegularFileHead(dir+"/cmdline", jvmOptionsLimit)
	switch {
	case err != nil && jvmVanished(err), err == nil && len(cmdline) == 0:
		return jvmOptions{}, false
	case err != nil:
		argvUnknown = jvmReasonOptsRead
	default:
		if truncated {
			argvUnknown = jvmReasonCmdLong
			cmdline = cmdline[:bytes.LastIndexByte(cmdline, 0)+1]
		}
		argv = strings.Split(strings.TrimSuffix(string(cmdline), "\x00"), "\x00")
	}
	var env jvmOptionEnv
	f, err := openTenantRegularFile(dir + "/environ")
	if err == nil {
		defer f.Close()
		var empty bool
		env, empty, err = readJVMOptionEnv(f)
		if empty {
			// A live process can have an empty environment. Its command line
			// disappears as well when the kernel drops the process memory.
			head, _, cmdErr := readRegularFileHead(dir+"/cmdline", 1)
			if jvmVanished(cmdErr) || cmdErr == nil && len(head) == 0 {
				return jvmOptions{}, false
			}
			if cmdErr != nil {
				env.Unknown = jvmReasonOptsRead
			}
		}
	}
	if jvmVanished(err) {
		return jvmOptions{}, false
	}
	if err != nil {
		env.Unknown = jvmReasonOptsRead
	}
	if !p.matchingCredentials && (env.ToolOptions != "" || env.Options != "" || p.Launcher == "java" && env.JDKOptions != "") {
		env = jvmOptionEnv{Unknown: "process privileges may have prevented JVM environment options from taking effect"}
	}
	return jvmTokeniseOptions(p.Launcher, argv, argvUnknown, env), true
}

// add files one JVM under its runtime and account. The identity has no PID,
// so a restart with the same runtime and flags keeps it and any dismissal.
func (s *jvmScan) add(c *jvmCVE, d jvmDecision, p *jvmProcess) {
	var implementor, version string
	if p.Runtime != nil && p.Runtime.Release != nil {
		rel := p.Runtime.Release
		implementor, version = rel.Implementor, rel.RuntimeVersion
		if version == "" {
			version = rel.JavaVersion
		}
	}
	user, tenant := "?", ""
	if p.UID >= 0 {
		if name, _ := processIdentityForUID(p.UID); name != "" {
			user, tenant = name, HostingAccountForUser(name)
		}
	}
	verdict := "verify"
	if d.verdict == jvmExposed {
		verdict = "exposed"
	}
	fields := []string{c.ID, verdict, tenant, p.Display, implementor, version, strconv.FormatBool(p.Replaced)}
	for i, f := range fields {
		fields[i] = strconv.Quote(f) // keeps fields apart and the key valid UTF-8
	}
	key := strings.Join(fields, "|")
	g := s.groups[key]
	if g == nil {
		g = &jvmGroup{cve: c, verdict: d.verdict, tenant: tenant, display: p.Display, implementor: implementor,
			version: version, replaced: p.Replaced, remedy: d.remedy, key: key}
		s.groups[key] = g
	}
	g.members = append(g.members, jvmMember{pid: p.PID, user: user, ownRoot: p.OwnRoot, reason: d.reason})
}

func (s *jvmScan) findings() []alert.Finding {
	if len(s.groups) == 0 {
		return nil
	}
	groups := slices.Collect(maps.Values(s.groups))
	slices.SortFunc(groups, func(a, b *jvmGroup) int {
		return strings.Compare(a.tenant+"\x00"+a.display+"\x00"+a.key, b.tenant+"\x00"+b.display+"\x00"+b.key)
	})
	now := time.Now()
	out := make([]alert.Finding, 0, len(groups))
	for _, g := range groups {
		out = append(out, g.finding(now))
	}
	return out
}

func (g *jvmGroup) finding(now time.Time) alert.Finding {
	label := g.cve.ID + " (" + g.cve.Name + ")"
	implementor := sanitizeJSTaintDisplay(g.implementor, jvmReleaseValueMax)
	if implementor == "" {
		implementor = "unknown vendor"
	}
	version := sanitizeJSTaintDisplay(g.version, jvmReleaseValueMax)
	if version == "" {
		version = "unknown version"
	}
	home := sanitizeJSTaintDisplay(g.display, jvmDisplayHomeMax)
	severity := alert.Warning
	var message string
	switch {
	case g.verdict == jvmExposed:
		severity = alert.High
		message = fmt.Sprintf("Java runtime exposed to %s: %s %s at %s", label, implementor, version, home)
	case g.replaced:
		message = fmt.Sprintf("Verify Java runtime against %s: %s at %s, replaced on disk since the JVM started (now %s)", label, implementor, home, version)
	default:
		message = fmt.Sprintf("Verify Java runtime against %s: %s %s at %s", label, implementor, version, home)
	}

	slices.SortFunc(g.members, func(a, b jvmMember) int { return a.pid - b.pid })
	var b strings.Builder
	b.WriteString(g.cve.Summary + "\nJVMs:\n")
	for i, m := range g.members {
		if i == jvmListedMax {
			fmt.Fprintf(&b, "- and %d more JVMs\n", len(g.members)-jvmListedMax)
			break
		}
		where := ""
		if m.ownRoot {
			where = ", in a container or CageFS"
		}
		fmt.Fprintf(&b, "- pid %d, user %s%s: %s\n", m.pid, sanitizeJSTaintDisplay(m.user, jvmReleaseValueMax), where, m.reason)
	}
	b.WriteString("Fix: " + g.remedy + "\n")
	if slices.ContainsFunc(g.members, func(m jvmMember) bool { return m.ownRoot }) {
		b.WriteString("Paths are as each process sees them inside its own root.\n")
	}
	b.WriteString("Reference: " + g.cve.Reference)

	return alert.Finding{
		Severity:  severity,
		Check:     "java_runtime_exposure",
		Message:   message,
		Details:   b.String(),
		Timestamp: now,
		TenantID:  g.tenant,
		DedupKey:  g.key,
	}
}
