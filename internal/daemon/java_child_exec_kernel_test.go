//go:build linux && bpf && kernelintegration

package daemon

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

// A program named java that starts a shell is judged live: the exec monitor
// queues the shell, the worker identifies its Java parent and reports a
// Warning for the shell. A root JVM is judged the same way. Where the worker
// cannot see the kernel's PIDs, as in a container, the kernel records the Java parent
// and its launch path with separate exec events.
func TestKernelExecMonitorReportsShellStartedByJava(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("the exec monitor kernel test runs as root")
	}
	for _, tc := range []struct {
		name string
		cred *syscall.Credential
		key  string
	}{
		{"ordinary user", &syscall.Credential{Uid: 1001, Gid: 1001}, "uid:1001:shell"},
		{"root", nil, "uid:0:shell"},
	} {
		t.Run(tc.name, func(t *testing.T) { reportsShellStartedByJava(t, tc.cred, tc.key) })
	}
}

func reportsShellStartedByJava(t *testing.T, cred *syscall.Credential, key string) {
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// The non-root child must execute the named file. Its exec event is
	// also the parent identity when the worker cannot read its /proc entry.
	for _, path := range []string{filepath.Dir(dir), dir} {
		if err = os.Chmod(path, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	jvm := filepath.Join(dir, "java")
	if err = os.WriteFile(jvm, shell, 0o755); err != nil {
		t.Fatal(err)
	}

	parentEvents, _ := execEventsUnder(t, dir)
	alertCh := make(chan alert.Finding, 500)
	backend, err := startExecBPF(context.Background(), alertCh, &config.Config{})
	if err != nil {
		t.Fatalf("start exec monitor: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		backend.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// The final builtin keeps the parent from replacing itself with sleep.
	runCtx, runCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer runCancel()
	child := exec.CommandContext(runCtx, jvm, "-c", "sh -c true; sleep 2; exit 0")
	child.Env = []string{"PATH=/usr/bin:/bin"}
	child.Dir = "/"
	child.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	parent := child.Process.Pid
	waitErr := make(chan error, 1)
	go func() { waitErr <- child.Wait() }()

	deadline := time.After(10 * time.Second)
	for {
		select {
		case f := <-alertCh:
			if f.Check != checks.JavaSpawnedShellCheck || !strings.Contains(f.Details, ", exe: "+jvm+",") {
				continue
			}
			if f.Severity != alert.Warning || f.DedupKey != key {
				t.Fatalf("finding %s key %q, want a Warning keyed %s", f.Severity, f.DedupKey, key)
			}
			if f.Process == nil || f.Process.PPID <= 1 {
				t.Fatalf("finding lacks the Java parent: %+v", f.Process)
			}
			// A container can see a different PID for this process than the
			// host tracepoint. In that case verify the kernel PID against the
			// independent exec record for this test's unique executable.
			if cred == nil {
				cache, _ := ProcessCtx()
				for _, pid := range []int{f.Process.PPID, f.PID} {
					if _, ok := cache.Get(pid); ok {
						t.Fatalf("root Java exec PID %d entered the shared process cache", pid)
					}
				}
			}
			select {
			case ev := <-parentEvents:
				if ev.Filename != jvm || int(ev.PID) != f.Process.PPID {
					t.Fatalf("parent exec %+v does not identify JVM PID %d", ev, f.Process.PPID)
				}
			case <-deadline:
				t.Fatal("missing independent JVM start")
			}
			if !strings.Contains(f.Details, "Java process: PID "+strconv.Itoa(f.Process.PPID)+", exe: "+jvm) {
				t.Fatalf("details do not name the java parent %d at %s:\n%s", parent, jvm, f.Details)
			}
			program, _, _ := strings.Cut(strings.TrimPrefix(f.Message, "Java process started a shell: "), " (PID ")
			if f.PID == f.Process.PPID || f.PID <= 1 || filepath.Base(program) != "sh" || !strings.HasSuffix(f.Message, "(PID "+strconv.Itoa(f.PID)+")") {
				t.Fatalf("finding PID %d message %q, want the inner sh", f.PID, f.Message)
			}
			if err := <-waitErr; err != nil {
				t.Fatalf("java copy: %v", err)
			}
			return
		case <-deadline:
			t.Fatal("no java_spawned_shell finding for a shell started by a process named java")
		}
	}
}

// The monitor attaches after the JVM starts and drains its records only
// after the JVM and shell exit. Neither /proc nor a previous JVM record
// can supply the parent identity.
func TestKernelJavaChildAfterUnobservedParentExits(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("kernel test requires root")
	}
	dir := t.TempDir()
	jvm, sh := filepath.Join(dir, "java"), filepath.Join(dir, "sh")
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{jvm, sh} {
		if err := os.WriteFile(path, shell, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, jvm, "-c", `read ready; "$1" -c true; exit $?`, jvm, sh)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	findings := make(chan alert.Finding, 64)
	backend, err := startExecBPF(ctx, findings, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ready:
		case <-ctx.Done():
		}
		backend.Run(ctx)
	}()
	defer func() { cancel(); <-done }()
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	close(ready)
	for {
		select {
		case f := <-findings:
			if f.Check != checks.JavaSpawnedShellCheck || !strings.Contains(f.Message, sh+" (PID ") {
				continue
			}
			if f.DedupKey != "uid:0:shell" || f.Severity != alert.Warning || !strings.Contains(f.Details, ", exe: java,") {
				t.Fatalf("unexpected root shell finding: %+v", f)
			}
			return
		case <-ctx.Done():
			t.Fatal("missing root shell finding after JVM exit")
		}
	}
}

// execEventsUnder loads the exec program and forwards each decoded event for
// an executable below dir, in the order the ring delivered them.
func execEventsUnder(t *testing.T, dir string) (<-chan ExecEvent, *execBPF) {
	t.Helper()
	backend, err := startExecBPF(context.Background(), make(chan alert.Finding, 1), &config.Config{})
	if err != nil {
		t.Fatalf("start exec monitor: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopReader := backend.reader.Start(ctx)
	events := make(chan ExecEvent, 64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for work := range backend.reader.Events() {
			work.Process(func(ev ExecEvent) {
				if !strings.HasPrefix(ev.Filename, dir+"/") {
					return
				}
				select {
				case events <- ev:
				case <-ctx.Done():
				}
			})
		}
	}()
	// The reader closes its output once cancelled, so the consumer stops
	// before the producer is detached and the reader joined.
	t.Cleanup(func() {
		cancel()
		<-done
		_ = backend.link.Close()
		stopReader()
		_ = backend.objs.Close()
	})
	return events, backend
}

// Root starts are dropped in the kernel unless the started executable or the
// parent's is named exactly java, so a root JVM's start and its shell reach
// userspace while other root starts cost nothing there.
func TestKernelExecMonitorPassesRootStartsOnlyFromJava(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("the exec monitor kernel test runs as root")
	}
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	events, backend := execEventsUnder(t, dir)

	// Each parent is a root copy of the shell under the given name, started by
	// this test, and its child a second copy named sh beside it. A symlink
	// named java would not do: the kernel names the executable it resolved.
	start := func(parentName string) (string, string) {
		t.Helper()
		sub := filepath.Join(dir, "root exec "+parentName)
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		parent, child := filepath.Join(sub, parentName), filepath.Join(sub, "sh")
		for _, path := range []string{parent, child} {
			if err := os.WriteFile(path, shell, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		// The final builtin keeps the parent from replacing itself with the child.
		cmd := exec.CommandContext(ctx, parent, "-c", `"$1" -c true; exit $?`, parent, child)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		cmd.Dir = "/"
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", parentName, err, out)
		}
		return parent, child
	}
	dropped := map[string]bool{}
	for _, name := range []string{"javac", "jav", "notjava"} {
		parent, child := start(name)
		dropped[parent], dropped[child] = true, true
	}
	// The ring delivers in reservation order, so an event from an earlier
	// parent arrives before the java parent's.
	jvm, shellChild := start("java")
	pending := map[string]bool{jvm: true, shellChild: true}

	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev := <-events:
			if dropped[ev.Filename] {
				t.Fatalf("root start with no java executable reached userspace: %+v", ev)
			}
			if !pending[ev.Filename] {
				continue
			}
			delete(pending, ev.Filename)
			if ev.UID != 0 || ev.PID <= 1 || ev.PPID <= 1 {
				t.Fatalf("event %+v, want a root start", ev)
			}
			if ev.Filename == jvm {
				if ev.Comm != "java" || ev.JavaParent || !ev.RootJVMStart || ev.RootJVM.leaderStart == 0 {
					t.Fatalf("unexpected root JVM start: %+v", ev)
				}
			} else if ev.Comm != "sh" || ev.ParentComm != "java" || !ev.JavaParent || ev.RootJVMStart || ev.ParentJVM.leaderStart == 0 {
				t.Fatalf("unexpected root shell start: %+v", ev)
			}
			if len(pending) > 0 {
				continue
			}
			// A lost event would leave the dropped starts unproven.
			for row, status := range backend.reader.QueueStatuses(time.Now()) {
				if status.DroppedTotal != 0 {
					t.Fatalf("exec %s queue lost %d events", row, status.DroppedTotal)
				}
			}
			return
		case <-deadline:
			t.Fatalf("no exec event for the root starts %v", pending)
		}
	}
}
