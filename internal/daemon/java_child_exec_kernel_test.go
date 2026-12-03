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
// cannot see the kernel's PIDs, as in a container, only the recorded start of
// the JVM identifies it.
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
			if f.Process.PPID != parent {
				cache, _ := ProcessCtx()
				entry, ok := cache.Get(f.Process.PPID)
				if !ok || entry.Exe != jvm {
					t.Fatalf("kernel parent %d did not execute %s", f.Process.PPID, jvm)
				}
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
		sub := filepath.Join(dir, parentName)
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
		cmd := exec.CommandContext(ctx, parent, "-c", child+" -c true; exit 0")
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
			if (ev.Filename == jvm && ev.Comm != "java") || (ev.Filename == shellChild && (ev.Comm != "sh" || ev.ParentComm != "java")) {
				t.Fatalf("event %+v, want the java start or its sh", ev)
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
