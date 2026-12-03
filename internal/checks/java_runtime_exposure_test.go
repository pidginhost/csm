package checks

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

const (
	jvmTestHostMnt  = "mnt:[4026531840]"
	jvmTestHostIno  = 2
	jvmTestCPUFlags = "fpu vme de pse tsc msr bmi1 avx2 bmi2 avx512f avx512dq avx512bw avx512vl avx512vbmi avx512_vbmi2"
	jvmTestTemurin  = "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"17.0.13\"\nJAVA_RUNTIME_VERSION=\"17.0.13+11\"\n"
	jvmTestPasswd   = "root:x:0:0:root:/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\n"
)

// jvmTestStat is a FileInfo whose identity is its inode; Dev stays 0 so the
// fixture builds on every platform.
type jvmTestStat struct{ ino uint64 }

func (s jvmTestStat) Name() string       { return "root" }
func (s jvmTestStat) Size() int64        { return 0 }
func (s jvmTestStat) Mode() os.FileMode  { return os.ModeDir | 0o555 }
func (s jvmTestStat) ModTime() time.Time { return time.Time{} }
func (s jvmTestStat) IsDir() bool        { return true }
func (s jvmTestStat) Sys() any           { return &syscall.Stat_t{Ino: s.ino} }

type jvmTestProc struct {
	pid        int
	exe        string // readlink target, " (deleted)" included
	root       string // root link; "/" when empty
	rootErr    error
	mnt        string // ns/mnt link; the host namespace when empty
	mntErr     error
	rootIno    uint64 // inode of /proc/<pid>/root; the host root when 0
	uid        int
	statusErr  error
	cmdline    string // NUL-separated; "<exe>\x00Main" when empty
	cmdlineErr error
	emptyCmd   bool // reads as zero bytes, like a zombie
	environ    string
	environErr error
	maps       string
	fs         string // which file view /proc/<pid>/root shows; "host" when empty
}

// jvmTestHost is a fake /proc. Every path any call asks for is recorded.
type jvmTestHost struct {
	procs      []*jvmTestProc
	order      []int // ReadDir order of PIDs; procs order when nil
	views      map[string]map[string]string
	cpuinfo    string
	readDirErr error
	onReadDir  func()

	mu    sync.Mutex
	paths []string
}

func newJVMTestHost(t *testing.T) *jvmTestHost {
	t.Helper()
	h := &jvmTestHost{
		views:   map[string]map[string]string{"host": {}},
		cpuinfo: "processor\t: 0\nflags\t\t: " + jvmTestCPUFlags + "\n\nprocessor\t: 1\nflags\t\t: " + jvmTestCPUFlags + "\n",
	}
	prevArch := jvmHostArch
	jvmHostArch = "x86_64"
	t.Cleanup(func() { jvmHostArch = prevArch })
	withMockPasswd(t, jvmTestPasswd)
	t.Cleanup(SetHostingAccountLookupForTest(func(name string) string {
		if name == "alice" || name == "bob" {
			return name
		}
		return ""
	}))
	envFixture := filepath.Join(t.TempDir(), "environ")
	fs := &mockOS{readDir: h.readDir, readlink: h.readlink, readFile: h.readFile, stat: h.stat}
	fs.open = func(name string) (*os.File, error) {
		if !strings.HasSuffix(name, "/environ") {
			return nil, os.ErrNotExist
		}
		data, err := fs.readFile(name)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(envFixture, data, 0600); err != nil {
			t.Fatal(err)
		}
		return os.Open(envFixture)
	}
	withMockOS(t, fs)
	return h
}

func (h *jvmTestHost) file(view, path, content string) {
	if h.views[view] == nil {
		h.views[view] = map[string]string{}
	}
	h.views[view][path] = content
}

func (h *jvmTestHost) add(p *jvmTestProc) *jvmTestProc {
	h.procs = append(h.procs, p)
	return p
}

func (h *jvmTestHost) record(path string) {
	h.mu.Lock()
	h.paths = append(h.paths, path)
	h.mu.Unlock()
}

func (h *jvmTestHost) requested() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.paths)
}

func (h *jvmTestHost) count(match func(string) bool) int {
	n := 0
	for _, p := range h.requested() {
		if match(p) {
			n++
		}
	}
	return n
}

func (h *jvmTestHost) proc(path string) (*jvmTestProc, string) {
	rest, ok := strings.CutPrefix(path, "/proc/")
	if !ok {
		return nil, ""
	}
	pidText, sub, _ := strings.Cut(rest, "/")
	pid, err := strconv.Atoi(pidText)
	if err != nil {
		return nil, ""
	}
	for _, p := range h.procs {
		if p.pid == pid {
			return p, sub
		}
	}
	return nil, ""
}

func (h *jvmTestHost) readDir(name string) ([]os.DirEntry, error) {
	h.record(name)
	if name != "/proc" {
		return nil, os.ErrNotExist
	}
	if h.readDirErr != nil {
		return nil, h.readDirErr
	}
	if h.onReadDir != nil {
		h.onReadDir()
	}
	order := h.order
	if order == nil {
		for _, p := range h.procs {
			order = append(order, p.pid)
		}
	}
	entries := []os.DirEntry{dirEntry("self", true), dirEntry("sys", true)}
	for _, pid := range order {
		entries = append(entries, dirEntry(strconv.Itoa(pid), true))
	}
	return entries, nil
}

func (h *jvmTestHost) readlink(name string) (string, error) {
	h.record(name)
	p, sub := h.proc(name)
	if p == nil {
		return "", os.ErrNotExist
	}
	switch sub {
	case "exe":
		return p.exe, nil
	case "root":
		if p.rootErr != nil {
			return "", p.rootErr
		}
		if p.root == "" {
			return "/", nil
		}
		return p.root, nil
	case "ns/mnt":
		if p.mntErr != nil {
			return "", p.mntErr
		}
		if p.mnt == "" {
			return jvmTestHostMnt, nil
		}
		return p.mnt, nil
	}
	return "", os.ErrNotExist
}

func (h *jvmTestHost) stat(name string) (os.FileInfo, error) {
	h.record(name)
	if name == "/" {
		return jvmTestStat{ino: jvmTestHostIno}, nil
	}
	p, sub := h.proc(name)
	if p == nil || sub != "root" {
		return nil, os.ErrNotExist
	}
	if p.rootIno == 0 {
		return jvmTestStat{ino: jvmTestHostIno}, nil
	}
	return jvmTestStat{ino: p.rootIno}, nil
}

func (h *jvmTestHost) readFile(name string) ([]byte, error) {
	h.record(name)
	if name == "/proc/cpuinfo" {
		return []byte(h.cpuinfo), nil
	}
	p, sub := h.proc(name)
	if p == nil {
		return nil, os.ErrNotExist
	}
	switch {
	case sub == "status":
		if p.statusErr != nil {
			return nil, p.statusErr
		}
		return []byte("Name:\tjava\nUid:\t" + strconv.Itoa(p.uid) + "\t" + strconv.Itoa(p.uid) + "\t0\t0\nGid:\t1001\t1001\t1001\t1001\n"), nil
	case sub == "cmdline":
		switch {
		case p.cmdlineErr != nil:
			return nil, p.cmdlineErr
		case p.emptyCmd:
			return nil, nil
		case p.cmdline == "":
			return []byte(strings.TrimSuffix(p.exe, " (deleted)") + "\x00Main\x00"), nil
		}
		return []byte(p.cmdline), nil
	case sub == "environ":
		if p.environErr != nil {
			return nil, p.environErr
		}
		return []byte(p.environ), nil
	case sub == "maps":
		if p.maps == "" && strings.HasSuffix(strings.TrimSuffix(p.exe, jvmDeletedSuffix), "/bin/java") {
			home := filepath.Dir(filepath.Dir(strings.TrimSuffix(p.exe, jvmDeletedSuffix)))
			return []byte(jvmMapsLine(home + "/lib/server/libjvm.so")), nil
		}
		return []byte(p.maps), nil
	case strings.HasPrefix(sub, "root/"):
		view := p.fs
		if view == "" {
			view = "host"
		}
		if content, ok := h.views[view][strings.TrimPrefix(sub, "root")]; ok {
			return []byte(content), nil
		}
	}
	return nil, os.ErrNotExist
}

func jvmScanFindings(t *testing.T) []alert.Finding {
	t.Helper()
	return CheckJavaRuntimeExposure(context.Background(), nil, nil)
}

func jvmMapsLine(path string) string {
	return "7f1c2a000000-7f1c2b000000 r-xp 00000000 08:01 1234567                    " + strings.ReplaceAll(path, "\n", `\012`) + "\n"
}

func TestJavaRuntimeExposure_ARM64ReadsNothing(t *testing.T) {
	h := newJVMTestHost(t)
	jvmHostArch = "aarch64"
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001})
	if got := jvmScanFindings(t); got != nil {
		t.Fatalf("findings on ARM64: %+v", got)
	}
	if paths := h.requested(); len(paths) != 0 {
		t.Fatalf("ARM64 host read %v", paths)
	}
}

func TestJavaRuntimeExposure_MissingCPUFlagStopsEarly(t *testing.T) {
	h := newJVMTestHost(t)
	h.cpuinfo = "flags\t\t: " + strings.ReplaceAll(jvmTestCPUFlags, "avx512vbmi ", "") + "\n"
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001})
	if got := jvmScanFindings(t); got != nil {
		t.Fatalf("findings without VBMI: %+v", got)
	}
	if n := h.count(func(p string) bool { return p == "/proc" }); n != 0 {
		t.Fatal("walked /proc on a CPU without a required flag")
	}
}

func TestJavaRuntimeExposure_ExposedTemurin(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001})
	got := jvmScanFindings(t)
	if len(got) != 1 {
		t.Fatalf("findings = %+v, want one", got)
	}
	f := got[0]
	if f.Severity != alert.High || f.Check != "java_runtime_exposure" || f.TenantID != "alice" {
		t.Fatalf("finding %+v", f)
	}
	if want := "Java runtime exposed to CVE-2026-114938 (Java4Shell): Eclipse Adoptium 17.0.13+11 at /opt/jdk-17"; f.Message != want {
		t.Fatalf("Message = %q, want %q", f.Message, want)
	}
	for _, want := range []string{
		"pid 4242, user alice: no workaround flag",
		"Fix: Update this runtime to 17.0.21.1 or later, then restart each JVM. Until then, start each JVM with -XX:-UseBASE64Intrinsics or -XX:UseAVX=2.",
		"Reference: https://openjdk.org/groups/vulnerability/advisories/2026-11-17",
	} {
		if !strings.Contains(f.Details, want) {
			t.Errorf("Details lack %q:\n%s", want, f.Details)
		}
	}
	if strings.Contains(f.Details, "own root") || f.PID != 0 {
		t.Errorf("host JVM rendered as own root or carries a PID: %+v", f)
	}
}

func TestJavaRuntimeExposure_WarningText(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/usr/lib/jvm/zulu17/release", "IMPLEMENTOR=\"Azul Systems, Inc.\"\nJAVA_VERSION=\"17.0.21\"\n")
	h.add(&jvmTestProc{pid: 4242, exe: "/usr/lib/jvm/zulu17/bin/java", uid: 1001})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].Severity != alert.Warning {
		t.Fatalf("findings = %+v, want one Warning", got)
	}
	if want := "Verify Java runtime against CVE-2026-114938 (Java4Shell): Azul Systems, Inc. 17.0.21 at /usr/lib/jvm/zulu17"; got[0].Message != want {
		t.Fatalf("Message = %q, want %q", got[0].Message, want)
	}
	if !strings.Contains(got[0].Details, "Azul Systems, Inc. has not confirmed which of its Java 17 builds carry the fix") {
		t.Fatalf("Details:\n%s", got[0].Details)
	}
}

func TestJavaRuntimeExposure_GroupsJVMsPerRuntimeAndTenant(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4300, exe: "/opt/jdk-17/bin/java", uid: 1001})
	h.add(&jvmTestProc{pid: 4250, exe: "/opt/jdk-17/bin/java", uid: 1002})
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001})
	got := jvmScanFindings(t)
	if len(got) != 2 || got[0].TenantID != "alice" || got[1].TenantID != "bob" {
		t.Fatalf("findings = %+v, want alice then bob", got)
	}
	alice := got[0].Details
	if !strings.Contains(alice, "- pid 4242, user alice") || !strings.Contains(alice, "- pid 4300, user alice") ||
		strings.Index(alice, "pid 4242") > strings.Index(alice, "pid 4300") || strings.Contains(alice, "4250") {
		t.Fatalf("alice Details:\n%s", alice)
	}
	if !strings.Contains(got[1].Details, "- pid 4250, user bob") || strings.Contains(got[1].Details, "alice") {
		t.Fatalf("bob Details:\n%s", got[1].Details)
	}
}

func TestJavaRuntimeExposure_RootJVMHasNoTenant(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 0})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].TenantID != "" || !strings.Contains(got[0].Details, "pid 4242, user root:") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestJavaRuntimeExposure_DedupKeyIgnoresPID(t *testing.T) {
	scan := func(pid int, release string) alert.Finding {
		h := newJVMTestHost(t)
		h.file("host", "/opt/jdk-17/release", release)
		h.add(&jvmTestProc{pid: pid, exe: "/opt/jdk-17/bin/java", uid: 1001})
		got := jvmScanFindings(t)
		if len(got) != 1 {
			t.Fatalf("findings = %+v", got)
		}
		return got[0]
	}
	a, b := scan(4242, jvmTestTemurin), scan(5555, jvmTestTemurin)
	if a.DedupKey == "" || a.Key() != b.Key() || a.Fingerprint() != b.Fingerprint() {
		t.Fatalf("identity changed with the PID: %q vs %q", a.Key(), b.Key())
	}
	// The same runtime once a Warning (CPU unknown) and once High: a new alert.
	h := newJVMTestHost(t)
	h.cpuinfo = ""
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "CPU flags") {
		t.Fatalf("findings with unreadable cpuinfo = %+v", got)
	}
	if got[0].Key() == a.Key() {
		t.Fatal("Warning and High share an identity")
	}
}

func TestJavaRuntimeExposure_ReleaseReadOncePerRuntime(t *testing.T) {
	releaseReads := func(h *jvmTestHost, suffix string) int {
		return h.count(func(p string) bool { return strings.HasSuffix(p, suffix) })
	}
	t.Run("one namespace", func(t *testing.T) {
		h := newJVMTestHost(t)
		h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
		for _, pid := range []int{4242, 4243, 4244} {
			h.add(&jvmTestProc{pid: pid, exe: "/opt/jdk-17/bin/java", uid: 1001})
		}
		if got := jvmScanFindings(t); len(got) != 1 {
			t.Fatalf("findings = %+v", got)
		}
		if n := releaseReads(h, "/opt/jdk-17/release"); n != 1 {
			t.Fatalf("release read %d times, want 1", n)
		}
	})
	t.Run("different root inodes", func(t *testing.T) {
		h := newJVMTestHost(t)
		h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
		h.file("box", "/opt/jdk-17/release", "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"17.0.19\"\n")
		h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001})
		h.add(&jvmTestProc{pid: 4243, exe: "/opt/jdk-17/bin/java", uid: 1001, rootIno: 77, fs: "box"})
		got := jvmScanFindings(t)
		if n := releaseReads(h, "/opt/jdk-17/release"); n != 2 {
			t.Fatalf("release read %d times, want 2", n)
		}
		if len(got) != 2 || !strings.Contains(got[0].Message+got[1].Message, "17.0.13+11") || !strings.Contains(got[0].Message+got[1].Message, "17.0.19") {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("same root, different mount namespaces", func(t *testing.T) {
		h := newJVMTestHost(t)
		h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
		h.file("bound", "/opt/jdk-17/release", "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"17.0.19\"\n")
		h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001})
		h.add(&jvmTestProc{pid: 4243, exe: "/opt/jdk-17/bin/java", uid: 1001, mnt: "mnt:[4026532001]", fs: "bound"})
		got := jvmScanFindings(t)
		if n := releaseReads(h, "/opt/jdk-17/release"); n != 2 {
			t.Fatalf("release read %d times, want 2", n)
		}
		if len(got) != 2 {
			t.Fatalf("findings = %+v", got)
		}
		for _, f := range got {
			pid4243 := strings.Contains(f.Details, "pid 4243")
			if pid4243 != strings.Contains(f.Message, "17.0.19") {
				t.Errorf("JVM got the other namespace's version: %q / %q", f.Message, f.Details)
			}
		}
	})
	t.Run("mount namespace unreadable", func(t *testing.T) {
		h := newJVMTestHost(t)
		h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
		h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001, mntErr: syscall.EACCES})
		h.add(&jvmTestProc{pid: 4243, exe: "/opt/jdk-17/bin/java", uid: 1001, mntErr: syscall.EACCES})
		if got := jvmScanFindings(t); len(got) != 1 || len(strings.Split(got[0].Details, "- pid")) != 3 {
			t.Fatalf("findings = %+v", got)
		}
		if n := releaseReads(h, "/opt/jdk-17/release"); n != 2 {
			t.Fatalf("release read %d times, want one per process", n)
		}
	})
}

func TestJavaRuntimeExposure_ContainerPathsUseProcRoot(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("box", "/opt/java/openjdk/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/java/openjdk/bin/java", uid: 1001, rootIno: 77, fs: "box", mnt: "mnt:[4026532001]"})
	got := jvmScanFindings(t)
	if len(got) != 1 {
		t.Fatalf("findings = %+v", got)
	}
	if n := h.count(func(p string) bool { return p == "/proc/4242/root/opt/java/openjdk/release" }); n != 1 {
		t.Fatalf("release not read through the process root: %v", h.requested())
	}
	if !strings.Contains(got[0].Details, "pid 4242, user alice, in a container or CageFS: no workaround flag") ||
		!strings.Contains(got[0].Details, "Paths are as each process sees them inside its own root.") {
		t.Fatalf("Details:\n%s", got[0].Details)
	}
}

func TestJavaRuntimeExposure_ChrootPrefixStripped(t *testing.T) {
	h := newJVMTestHost(t)
	const cage = "/usr/share/cagefs-skeleton"
	h.file("cage", "/opt/jdk-17/release", jvmTestTemurin)
	h.file("cage", "/usr/lib/jvm/java-17/release", "IMPLEMENTOR=\"Debian\"\nJAVA_VERSION=\"17.0.19\"\n")
	h.add(&jvmTestProc{pid: 4242, exe: cage + "/opt/jdk-17/bin/java", uid: 1001, root: cage, rootIno: 88, fs: "cage"})
	h.add(&jvmTestProc{pid: 4243, exe: cage + "/usr/bin/jsvc", uid: 1002, root: cage, rootIno: 88, fs: "cage",
		maps: jvmMapsLine(cage + "/usr/lib/jvm/java-17/lib/server/libjvm.so")})
	h.add(&jvmTestProc{pid: 4244, exe: "/usr/lib/jvm/java-17/bin/java", uid: 1001, root: "/home/virtfs/alice", rootIno: 89})
	got := jvmScanFindings(t)
	for _, p := range h.requested() {
		if strings.HasSuffix(p, "/release") && (strings.Contains(p, "cagefs-skeleton") || strings.HasPrefix(p, "/proc/4244/")) {
			t.Errorf("release requested at %s", p)
		}
	}
	if h.count(func(p string) bool { return p == "/proc/4242/root/opt/jdk-17/release" }) != 1 {
		t.Fatalf("caged release not read: %v", h.requested())
	}
	var messages []string
	for _, f := range got {
		messages = append(messages, f.Message)
	}
	joined := strings.Join(messages, "\n")
	for _, want := range []string{
		"Java runtime exposed to CVE-2026-114938 (Java4Shell): Eclipse Adoptium 17.0.13+11 at /opt/jdk-17",
		"Debian 17.0.19 at /usr/lib/jvm/java-17\n",
		"unknown vendor unknown version at /usr/lib/jvm/java-17/bin/java",
	} {
		if !strings.Contains(joined+"\n", want) {
			t.Errorf("no finding %q in:\n%s", want, joined)
		}
	}
	for _, f := range got {
		if strings.Contains(f.Details, "pid 4244") && (f.Severity != alert.Warning || !strings.Contains(f.Details, "outside its root directory")) {
			t.Errorf("jailed JVM outside its root: %+v", f)
		}
	}
}

func TestJavaRuntimeExposure_NonCandidatesCostOneReadlink(t *testing.T) {
	h := newJVMTestHost(t)
	for i := range 50 {
		exe := []string{"/usr/sbin/httpd", "/usr/bin/php", "/usr/bin/javac", "/opt/app/java-server", "/usr/bin/jsvc2"}[i%5]
		h.add(&jvmTestProc{pid: 5000 + i, exe: exe, uid: 1001})
	}
	if got := jvmScanFindings(t); got != nil {
		t.Fatalf("findings = %+v", got)
	}
	for _, p := range h.requested() {
		if strings.HasPrefix(p, "/proc/5") && !strings.HasSuffix(p, "/exe") {
			t.Errorf("non-candidate read %s", p)
		}
	}
}

func TestJavaRuntimeExposure_UnaffectedJVMEnvironNotRead(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-11/release", "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"11.0.20\"\n")
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-11/bin/java", uid: 1001, environ: "JAVA_TOOL_OPTIONS=-Xmx1g\x00"})
	if got := jvmScanFindings(t); got != nil {
		t.Fatalf("findings = %+v", got)
	}
	for _, p := range h.requested() {
		if strings.HasSuffix(p, "/environ") || strings.HasSuffix(p, "/cmdline") {
			t.Fatalf("read %s for an unaffected runtime", p)
		}
	}
}

func TestJavaRuntimeExposure_JsvcViaMaps(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/usr/lib/jvm/java-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/usr/bin/jsvc", uid: 0, maps: jvmMapsLine("/usr/lib/x86_64-linux-gnu/libc.so.6")})
	h.add(&jvmTestProc{pid: 4243, exe: "/usr/bin/jsvc", uid: 1001,
		cmdline: "jsvc\x00-user\x00alice\x00org.example.Daemon\x00",
		maps:    jvmMapsLine("/usr/lib/x86_64-linux-gnu/libc.so.6") + jvmMapsLine("/usr/lib/jvm/java-17/lib/server/libjvm.so")})
	got := jvmScanFindings(t)
	if len(got) != 1 || !strings.HasSuffix(got[0].Message, "at /usr/lib/jvm/java-17") || !strings.Contains(got[0].Details, "pid 4243") || strings.Contains(got[0].Details, "4242") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestJavaRuntimeExposure_JsvcJava8Layout(t *testing.T) {
	h := newJVMTestHost(t)
	h.add(&jvmTestProc{pid: 4242, exe: "/usr/bin/jsvc", uid: 1001, maps: jvmMapsLine("/usr/lib/jvm/j8/jre/lib/amd64/server/libjvm.so")})
	if got := jvmScanFindings(t); len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "release file") {
		t.Fatalf("unidentified Java 8 build: %+v", got)
	}
	// The JRE home also looks one level up for a JDK release file.
	if h.count(func(p string) bool { return p == "/proc/4242/root/usr/lib/jvm/j8/release" }) != 1 {
		t.Fatalf("JDK release not tried: %v", h.requested())
	}
}

func TestJavaRuntimeExposure_NamedJavaButNotJVM(t *testing.T) {
	h := newJVMTestHost(t)
	h.add(&jvmTestProc{pid: 4242, exe: "/home/alice/bin/java", uid: 1001, maps: jvmMapsLine("/home/alice/bin/java")})
	if got := jvmScanFindings(t); got != nil {
		t.Fatalf("findings = %+v", got)
	}
}

func TestJavaRuntimeExposure_LauncherWithOtherLibjvm(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/launcher/bin/java", uid: 1001, maps: jvmMapsLine("/opt/jdk-17/lib/server/libjvm.so")})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].Severity != alert.High || !strings.HasSuffix(got[0].Message, "at /opt/jdk-17") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestJavaRuntimeExposure_ReplacedRuntime(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/usr/lib/jvm/java-17-openjdk-amd64/release", "IMPLEMENTOR=\"Debian\"\nJAVA_VERSION=\"17.0.21.1\"\nJAVA_RUNTIME_VERSION=\"17.0.21.1+2-Debian-1\"\n")
	h.add(&jvmTestProc{pid: 4242, exe: "/usr/lib/jvm/java-17-openjdk-amd64/bin/java (deleted)", uid: 1001})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].Severity != alert.Warning {
		t.Fatalf("findings = %+v", got)
	}
	if want := "Verify Java runtime against CVE-2026-114938 (Java4Shell): Debian at /usr/lib/jvm/java-17-openjdk-amd64, replaced on disk since the JVM started (now 17.0.21.1+2-Debian-1)"; got[0].Message != want {
		t.Fatalf("Message = %q, want %q", got[0].Message, want)
	}
	if !strings.Contains(got[0].Details, "restart it") || !strings.Contains(got[0].Details, "Fix: Restart each JVM listed") {
		t.Fatalf("Details:\n%s", got[0].Details)
	}
}

func TestJavaRuntimeExposure_ReplacedIsPerProcess(t *testing.T) {
	for _, order := range [][]int{{10234, 9876}, {9876, 10234}} {
		t.Run(strconv.Itoa(order[0])+"-first", func(t *testing.T) {
			h := newJVMTestHost(t)
			h.file("host", "/usr/lib/jvm/java-17-openjdk-amd64/release", "IMPLEMENTOR=\"Debian\"\nJAVA_VERSION=\"17.0.21.1\"\nJAVA_RUNTIME_VERSION=\"17.0.21.1+2-Debian-1\"\n")
			h.add(&jvmTestProc{pid: 9876, exe: "/usr/lib/jvm/java-17-openjdk-amd64/bin/java (deleted)", uid: 1001})
			h.add(&jvmTestProc{pid: 10234, exe: "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", uid: 1001})
			h.order = order
			got := jvmScanFindings(t)
			if len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "pid 9876") ||
				!strings.Contains(got[0].Details, "restart") || strings.Contains(got[0].Details, "10234") {
				t.Fatalf("findings = %+v", got)
			}
			if n := h.count(func(p string) bool { return strings.HasSuffix(p, "/java-17-openjdk-amd64/release") }); n != 1 {
				t.Fatalf("release read %d times, want 1", n)
			}
		})
	}
}

func TestJavaRuntimeExposure_ReplacedJsvcMapping(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/usr/lib/jvm/java-17/release", "IMPLEMENTOR=\"Debian\"\nJAVA_VERSION=\"17.0.21.1\"\n")
	h.add(&jvmTestProc{pid: 4242, exe: "/usr/bin/jsvc", uid: 1001, maps: jvmMapsLine("/usr/lib/jvm/java-17/lib/server/libjvm.so (deleted)")})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "restart it") {
		t.Fatalf("findings = %+v", got)
	}
}

// jsvc comes from its own package, so updating it leaves the runtime alone:
// only the libjvm mapping says whether the runtime was replaced.
func TestJavaRuntimeExposure_ReplacedJsvcBinaryKeepsRuntime(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    []alert.Severity
	}{
		{version: "17.0.21.1", want: nil},
		{version: "17.0.13", want: []alert.Severity{alert.High}},
	} {
		t.Run(tc.version, func(t *testing.T) {
			h := newJVMTestHost(t)
			h.file("host", "/usr/lib/jvm/java-17-openjdk-amd64/release", "IMPLEMENTOR=\"Debian\"\nJAVA_VERSION=\""+tc.version+"\"\n")
			h.add(&jvmTestProc{pid: 4242, exe: "/usr/bin/jsvc (deleted)", uid: 1001,
				maps: jvmMapsLine("/usr/lib/jvm/java-17-openjdk-amd64/lib/server/libjvm.so")})
			got := jvmScanFindings(t)
			var sev []alert.Severity
			for _, f := range got {
				sev = append(sev, f.Severity)
			}
			if !slices.Equal(sev, tc.want) || len(got) == 1 && strings.Contains(got[0].Details, "restart it") {
				t.Fatalf("findings = %+v", got)
			}
		})
	}
}

func TestJavaRuntimeExposure_JRELayoutReleaseFallback(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk8/release", "JAVA_VERSION=\"1.8.0_511\"\nFULL_VERSION=\"1.8.0_511-perf-b33\"\n")
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk8/jre/bin/java", uid: 1001, maps: jvmMapsLine("/opt/jdk8/jre/lib/amd64/server/libjvm.so")})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "Performance Pack") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestJavaRuntimeExposure_ProcessVanishes(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4001, exe: "/opt/jdk-17/bin/java", uid: 1001, statusErr: syscall.ESRCH})
	h.add(&jvmTestProc{pid: 4002, exe: "/opt/jdk-17/bin/java", uid: 1001, environErr: os.ErrNotExist})
	h.add(&jvmTestProc{pid: 4003, exe: "/opt/jdk-17/bin/java", uid: 1001, rootErr: os.ErrNotExist})
	h.add(&jvmTestProc{pid: 4004, exe: "/opt/jdk-17/bin/java", uid: 1001, emptyCmd: true})
	h.add(&jvmTestProc{pid: 4005, exe: "/opt/jdk-17/bin/java", uid: 1001})
	ctx, _ := withIncompleteCheckCollector(context.Background())
	got := CheckJavaRuntimeExposure(ctx, nil, nil)
	if len(got) != 1 || !strings.Contains(got[0].Details, "pid 4005") {
		t.Fatalf("findings = %+v", got)
	}
	for _, pid := range []string{"4001", "4002", "4003", "4004"} {
		if strings.Contains(got[0].Details, "pid "+pid) {
			t.Errorf("vanished JVM %s listed", pid)
		}
	}
	if checkMarkedIncomplete(ctx, "java_runtime_exposure") {
		t.Fatal("exiting processes marked the scan incomplete")
	}
}

func TestJavaRuntimeExposure_ProcUnreadableKeepsFindings(t *testing.T) {
	h := newJVMTestHost(t)
	h.readDirErr = syscall.EACCES
	ctx, _ := withIncompleteCheckCollector(context.Background())
	if got := CheckJavaRuntimeExposure(ctx, nil, nil); got != nil {
		t.Fatalf("findings = %+v", got)
	}
	if !checkMarkedIncomplete(ctx, "java_runtime_exposure") {
		t.Fatal("unreadable /proc not marked incomplete")
	}
}

func TestJavaRuntimeExposure_CanceledContext(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001})
	h.add(&jvmTestProc{pid: 4243, exe: "/opt/jdk-17/bin/java", uid: 1001})
	parent, _ := withIncompleteCheckCollector(context.Background())
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	exeReads := 0
	inner := osFS.(*mockOS).readlink
	osFS.(*mockOS).readlink = func(name string) (string, error) {
		if strings.HasSuffix(name, "/exe") {
			if exeReads++; exeReads == 1 {
				defer cancel()
			}
		}
		return inner(name)
	}
	if got := CheckJavaRuntimeExposure(ctx, nil, nil); got != nil {
		t.Fatalf("findings after cancel = %+v", got)
	}
	if exeReads != 1 || !checkMarkedIncomplete(parent, "java_runtime_exposure") {
		t.Fatalf("exe reads %d, incomplete %v", exeReads, checkMarkedIncomplete(parent, "java_runtime_exposure"))
	}
}

func TestJavaRuntimeExposure_EnvironSecretsNeverLeave(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001,
		environ: "JDK_JAVA_OPTIONS=\x00_JAVA_OPTIONS=\x00JAVA_TOOL_OPTIONS=-Dapm.license=synthetic-secret-value -XX:UseBASE64Intrinsics=false\x00DB_PASSWORD=synthetic-secret-value\x00" +
			"AWS_SECRET_ACCESS_KEY=synthetic-secret-value\x00",
		cmdline: "/opt/jdk-17/bin/java\x00-Ddb.password=synthetic-secret-value\x00-jar\x00app.jar\x00"})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].Severity != alert.Warning {
		t.Fatalf("findings = %+v", got)
	}
	if !strings.Contains(got[0].Details, "pid 4242, user alice: "+jvmReasonFlagForm+"\n") {
		t.Fatalf("reason is not the parser's fixed text:\n%s", got[0].Details)
	}
	blob, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"synthetic-secret-value", "apm.license", "db.password", "DB_PASSWORD", "AWS_SECRET", "JAVA_TOOL_OPTIONS", "UseBASE64Intrinsics=false"} {
		if strings.Contains(string(blob), leak) {
			t.Errorf("finding JSON carries %q: %s", leak, blob)
		}
	}
}

func TestJavaRuntimeExposure_DedupKeySurvivesJSON(t *testing.T) {
	scan := func(home, implementor string) alert.Finding {
		h := newJVMTestHost(t)
		h.file("host", home+"/release", "IMPLEMENTOR=\""+implementor+"\"\nJAVA_VERSION=\"17.0.13\"\n")
		h.add(&jvmTestProc{pid: 4242, exe: home + "/bin/java", uid: 1001})
		got := jvmScanFindings(t)
		if len(got) != 1 {
			t.Fatalf("findings = %+v", got)
		}
		return got[0]
	}
	f := scan("/opt/a|b\xff", "Eclipse Adoptium")
	blob, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var back alert.Finding
	if err := json.Unmarshal(blob, &back); err != nil {
		t.Fatal(err)
	}
	if back.Key() != f.Key() || back.Fingerprint() != f.Fingerprint() {
		t.Fatalf("identity changed through JSON: %q vs %q", f.Key(), back.Key())
	}
	if scan("/opt/a|b", "X").Key() == scan("/opt/a", "b|X").Key() {
		t.Fatal("a | inside a field collides with the separator")
	}
}

func TestJavaRuntimeExposure_UntrustedTextSanitised(t *testing.T) {
	h := newJVMTestHost(t)
	home := "/opt/jdk\n17\x1b[31m"
	h.file("host", home+"/release", "IMPLEMENTOR=\"Acme\x1b[31m\"\nJAVA_VERSION=\"17.0.13\"\n")
	h.add(&jvmTestProc{pid: 4242, exe: home + "/bin/java", uid: 1001})
	got := jvmScanFindings(t)
	if len(got) != 1 {
		t.Fatalf("findings = %+v", got)
	}
	if strings.ContainsAny(got[0].Message, "\n\x1b") {
		t.Fatalf("control bytes in Message %q", got[0].Message)
	}
	for _, line := range strings.Split(got[0].Details, "\n") {
		if strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			t.Fatalf("control bytes in Details line %q", line)
		}
	}
}

func TestJavaRuntimeExposure_ManyJVMsCapped(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	for i := range 25 {
		h.add(&jvmTestProc{pid: 4000 + i, exe: "/opt/jdk-17/bin/java", uid: 1001})
	}
	got := jvmScanFindings(t)
	if len(got) != 1 {
		t.Fatalf("findings = %+v", got)
	}
	if n := strings.Count(got[0].Details, "\n- pid "); n != 20 || !strings.Contains(got[0].Details, "\n- and 5 more JVMs\n") ||
		!strings.Contains(got[0].Details, "pid 4019,") || strings.Contains(got[0].Details, "pid 4020,") {
		t.Fatalf("%d JVM lines:\n%s", n, got[0].Details)
	}
}

func TestJavaRuntimeExposure_TruncatedReads(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001,
		cmdline: "/opt/jdk-17/bin/java\x00-XX:-UseBASE64Intrinsics\x00" + strings.Repeat("-Dpad=x\x00", (1<<20)/8+1)})
	h.add(&jvmTestProc{pid: 4243, exe: "/usr/bin/jsvc", uid: 1002,
		maps: strings.Repeat(jvmMapsLine("/usr/lib/x86_64-linux-gnu/libc.so.6"), (4<<20)/100+1) + jvmMapsLine("/usr/lib/jvm/java-17/lib/server/libjvm.so")})
	got := jvmScanFindings(t)
	if len(got) != 2 {
		t.Fatalf("findings = %+v", got)
	}
	for _, f := range got {
		switch {
		case strings.Contains(f.Details, "pid 4242"):
			if f.Severity != alert.Warning || !strings.Contains(f.Details, "options") {
				t.Errorf("truncated command line: %+v", f)
			}
		case strings.Contains(f.Details, "pid 4243"):
			if slices.Contains(h.requested(), "/proc/4243/environ") {
				t.Fatal("read the environment before confirming a JVM mapping")
			}
			if f.Severity != alert.Warning || !strings.Contains(f.Details, "memory map") {
				t.Errorf("truncated maps: %+v", f)
			}
		default:
			t.Errorf("unexpected finding %+v", f)
		}
	}
}

func TestJavaRuntimeExposure_UnreadableOptionsWarn(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001, environErr: syscall.EACCES,
		cmdline: "/opt/jdk-17/bin/java\x00-XX:-UseBASE64Intrinsics\x00Main\x00"})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "options could not be read") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestJavaRuntimeExposure_WorkaroundSilences(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001, cmdline: "/opt/jdk-17/bin/java\x00-XX:-UseBASE64Intrinsics\x00-jar\x00app.jar\x00"})
	h.add(&jvmTestProc{pid: 4243, exe: "/opt/jdk-17/bin/java", uid: 1001, environ: "JAVA_TOOL_OPTIONS=-XX:UseAVX=2\x00"})
	h.add(&jvmTestProc{pid: 4244, exe: "/opt/jdk-17/bin/java", environ: "JAVA_TOOL_OPTIONS=\x00JDK_JAVA_OPTIONS=\x00_JAVA_OPTIONS=-XX:UseAVX=2\x00OTHER=value\x00"})
	// _JAVA_OPTIONS is applied last. Later unrelated entries cannot
	// change its first occurrence or override its setting.
	h.add(&jvmTestProc{pid: 4245, exe: "/opt/jdk-17/bin/java", environ: "_JAVA_OPTIONS=-XX:UseAVX=2\x00OTHER=value\x00"})
	if got := jvmScanFindings(t); got != nil {
		t.Fatalf("findings with workarounds = %+v", got)
	}
}

func TestJavaRuntimeExposure_StatusUnreadableShowsUnknownUser(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
	h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", statusErr: errors.New("permission denied")})
	got := jvmScanFindings(t)
	if len(got) != 1 || got[0].TenantID != "" || !strings.Contains(got[0].Details, "pid 4242, user ?:") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestJVMScanEvidence(t *testing.T) {
	const home = "/opt/jdk"
	const exe = home + "/bin/java"
	const fixed = "IMPLEMENTOR=Debian\nJAVA_VERSION=17.0.21.1\n"
	for _, tc := range []struct {
		name   string
		proc   jvmTestProc
		cpu    string
		want   alert.Severity
		reason string
	}{
		{"mapped runtime overrides launcher release", jvmTestProc{exe: "/opt/other/bin/java", maps: jvmMapsLine(home + "/lib/server/libjvm.so")}, "", alert.High, "at /opt/jdk"},
		{"deleted external launcher", jvmTestProc{exe: "/opt/other/bin/java (deleted)", maps: jvmMapsLine(home + "/lib/server/libjvm.so")}, "", alert.High, "at /opt/jdk"},
		{"mapping without execute permission", jvmTestProc{exe: exe, maps: strings.Replace(jvmMapsLine(home+"/lib/server/libjvm.so"), "r-xp", "r--p", 1)}, "", 0, ""},
		{"deleted Java 8 library without release", jvmTestProc{exe: "/usr/bin/jsvc", maps: jvmMapsLine("/opt/legacy/jre/lib/amd64/server/libjvm.so (deleted)")}, "", alert.Warning, "replaced"},
		{"modern runtime named jre", jvmTestProc{exe: "/opt/other/jre/bin/java", maps: jvmMapsLine("/opt/other/jre/lib/server/libjvm.so")}, "", alert.Warning, "release file"},
		{"ambiguous mapped path", jvmTestProc{exe: exe, maps: jvmMapsLine("/opt/line\nfeed/lib/server/libjvm.so")}, "", alert.Warning, "library path"},
		{"two loaded runtimes", jvmTestProc{exe: exe, maps: jvmMapsLine(home+"/lib/server/libjvm.so") + jvmMapsLine("/opt/other/lib/server/libjvm.so")}, "", alert.Warning, "multiple"},
		{"deleted library with live launcher", jvmTestProc{exe: exe, maps: jvmMapsLine(home + "/lib/server/libjvm.so (deleted)")}, "", alert.Warning, "replaced"},
		{"non JVM with unreadable root", jvmTestProc{exe: "/usr/bin/jsvc", rootErr: os.ErrPermission, maps: jvmMapsLine("/lib/libc.so")}, "", 0, ""},
		{"non JVM outside root", jvmTestProc{exe: exe, root: "/box", maps: jvmMapsLine("/lib/libc.so")}, "", 0, ""},
		{"disagreeing CPU flags", jvmTestProc{exe: exe}, "flags: " + jvmTestCPUFlags + "\nflags: bmi2\n", alert.Warning, "CPU flags"},
		{"processor with missing flags", jvmTestProc{exe: exe}, "processor: 0\nflags: " + jvmTestCPUFlags + "\n\nprocessor: 1\n", alert.Warning, "CPU flags"},
		{"duplicate report hides missing processor", jvmTestProc{exe: exe}, "processor: 0\nflags: " + jvmTestCPUFlags + "\nflags: " + jvmTestCPUFlags + "\nprocessor: 1\n", alert.Warning, "CPU flags"},
		{"empty flags", jvmTestProc{exe: exe}, "processor: 0\nflags:\n", alert.Warning, "CPU flags"},
		{"truncated app arguments", jvmTestProc{exe: exe, cmdline: "java\x00Main\x00" + strings.Repeat("x", jvmOptionsLimit)}, "", alert.High, "no workaround"},
		{"truncated main name", jvmTestProc{exe: exe, cmdline: "java\x00" + strings.Repeat("x", jvmOptionsLimit)}, "", alert.Warning, "command line"},
		{"other variables before the options", jvmTestProc{exe: exe, environ: "PATH=/bin\x00LANG=C\x00_JAVA_OPTIONS=-Xmx1g\x00"}, "", alert.High, ""},
		{"truncated environment", jvmTestProc{exe: exe, cmdline: "java\x00-XX:UseAVX=2\x00Main\x00", environ: "JDK_JAVA_OPTIONS=" + strings.Repeat(" ", jvmOptionsLimit)}, "", alert.Warning, "environment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newJVMTestHost(t)
			h.file("host", home+"/release", jvmTestTemurin)
			h.file("host", "/opt/other/release", fixed)
			tc.proc.pid = 1234
			h.add(&tc.proc)
			if tc.cpu != "" {
				h.cpuinfo = tc.cpu
			}
			got := jvmScanFindings(t)
			if tc.want == 0 && tc.reason == "" {
				if len(got) != 0 || slices.Contains(h.requested(), "/proc/1234/environ") {
					t.Fatal("inspected options or reported a non-JVM")
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tc.want || !strings.Contains(got[0].Message+got[0].Details, tc.reason) {
				t.Fatalf("got %+v, want %v containing %q", got, tc.want, tc.reason)
			}
		})
	}
}

func TestJVMScanExitAfterCmdline(t *testing.T) {
	h := newJVMTestHost(t)
	h.file("host", "/opt/jdk/release", jvmTestTemurin)
	p := h.add(&jvmTestProc{pid: 42, exe: "/opt/jdk/bin/java"})
	fs := osFS.(*mockOS)
	read := fs.readFile
	fs.readFile = func(path string) ([]byte, error) {
		if strings.HasSuffix(path, "/environ") {
			p.emptyCmd = true
		}
		return read(path)
	}
	if got := jvmScanFindings(t); len(got) != 0 {
		t.Fatalf("exited JVM reported: %+v", got)
	}
}

func TestJVMReleaseConfinedToProcessRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	if err := os.MkdirAll(filepath.Join(base, "outside"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "outside", "release"), []byte(jvmTestTemurin), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside", filepath.Join(root, "jdk")); err != nil {
		t.Fatal(err)
	}
	if rel := (&jvmScan{}).release(base, nil, "/jdk", false); rel != nil {
		t.Fatal("read release outside the process root")
	}
	if err := os.WriteFile(filepath.Join(root, "metadata"), []byte(jvmTestTemurin), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("metadata", filepath.Join(root, "release")); err != nil {
		t.Fatal(err)
	}
	if rel := (&jvmScan{}).release(base, nil, "/", false); rel != nil {
		t.Fatal("followed the final release symlink")
	}
	if err := os.Mkdir(filepath.Join(root, "valid"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "valid", "release"), []byte(jvmTestTemurin), 0600); err != nil {
		t.Fatal(err)
	}
	if rel := (&jvmScan{}).release(base, nil, "/valid", false); rel == nil || rel.JavaVersion != "17.0.13" {
		t.Fatal("could not read regular confined release")
	}
}

func TestJavaRuntimeExposureUnreadableExeRetainsFindings(t *testing.T) {
	h := newJVMTestHost(t)
	h.add(&jvmTestProc{pid: 91, exe: "/opt/jdk/bin/java"})
	fs := osFS.(*mockOS)
	orig := fs.readlink
	fs.readlink = func(path string) (string, error) {
		if path == "/proc/91/exe" {
			return "", os.ErrPermission
		}
		return orig(path)
	}
	ctx, _ := withIncompleteCheckCollector(context.Background())
	got := CheckJavaRuntimeExposure(ctx, nil, nil)
	if len(got) != 0 || !checkMarkedIncomplete(ctx, "java_runtime_exposure") {
		t.Fatal("unreadable processes must preserve prior findings")
	}
}

func TestJVMPrivilegedEnvironmentNeedsVerification(t *testing.T) {
	for name, ids := range map[string]string{
		"setuid":        "Uid:\t1001 0 0 0\nGid:\t1001 1001 1001 1001\n",
		"setgid":        "Uid:\t1001 1001 1001 1001\nGid:\t1001 0 0 0\n",
		"missing group": "Uid:\t1001 1001 1001 1001\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := newJVMTestHost(t)
			h.file("host", "/opt/jdk/release", jvmTestTemurin)
			h.add(&jvmTestProc{pid: 42, exe: "/opt/jdk/bin/java", environ: "_JAVA_OPTIONS=-XX:UseAVX=2\x00"})
			fs := osFS.(*mockOS)
			read := fs.readFile
			fs.readFile = func(path string) ([]byte, error) {
				if path == "/proc/42/status" {
					return []byte(ids), nil
				}
				return read(path)
			}
			got := jvmScanFindings(t)
			if len(got) != 1 || got[0].Severity != alert.Warning || !strings.Contains(got[0].Details, "privileges") {
				t.Fatalf("unverified privileged environment: %+v", got)
			}
		})
	}
}

// Real environments start with PATH, HOME or LANG. The Java option variables
// that follow must still be read, or every JVM degrades to a Warning.
func TestJavaRuntimeExposure_OptionsAfterOtherVariables(t *testing.T) {
	cases := []struct {
		name, environ string
		want          []alert.Severity
	}{
		{"workaround after other variables", "PATH=/usr/bin\x00LANG=C.UTF-8\x00JAVA_TOOL_OPTIONS=-XX:-UseBASE64Intrinsics\x00DB_PASSWORD=synthetic-secret-value\x00", nil},
		{"no workaround behind other variables", "PATH=/usr/bin\x00HOME=/home/alice\x00", []alert.Severity{alert.High}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newJVMTestHost(t)
			h.file("host", "/opt/jdk-17/release", jvmTestTemurin)
			h.add(&jvmTestProc{pid: 4242, exe: "/opt/jdk-17/bin/java", uid: 1001, environ: tc.environ})
			got := jvmScanFindings(t)
			if len(got) != len(tc.want) {
				t.Fatalf("findings = %+v, want severities %v", got, tc.want)
			}
			for i, f := range got {
				if f.Severity != tc.want[i] {
					t.Fatalf("finding %d severity %v, want %v: %+v", i, f.Severity, tc.want[i], f)
				}
				if strings.Contains(f.Details, "synthetic-secret-value") {
					t.Fatalf("environment value leaked: %s", f.Details)
				}
			}
		})
	}
}
