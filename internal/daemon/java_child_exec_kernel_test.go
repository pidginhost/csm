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
// Warning for the shell.
func TestKernelExecMonitorReportsShellStartedByJava(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("the exec monitor kernel test runs as root")
	}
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
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1001, Gid: 1001}}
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
			if f.Severity != alert.Warning || f.DedupKey != "uid:1001:shell" {
				t.Fatalf("finding %s key %q, want a Warning keyed uid:1001:shell", f.Severity, f.DedupKey)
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

// Root starts are dropped in the kernel unless the parent's executable is
// named exactly java, so a root JVM's shell reaches userspace while other
// root starts cost nothing there.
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

	// Each parent is a root copy of the shell under the given name, and its
	// child a second copy named sh beside it. A symlink named java would not
	// do: the kernel names the executable it resolved.
	start := func(parentName string) string {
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
		return child
	}
	dropped := map[string]bool{}
	for _, name := range []string{"javac", "jav", "notjava"} {
		dropped[start(name)] = true
	}
	// The ring delivers in reservation order, so an event from an earlier
	// parent arrives before the java parent's.
	passed := start("java")

	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev := <-events:
			if dropped[ev.Filename] {
				t.Fatalf("root start from a parent not named java reached userspace: %+v", ev)
			}
			if ev.Filename != passed {
				continue
			}
			if ev.UID != 0 || ev.Comm != "sh" || ev.ParentComm != "java" || ev.PID <= 1 || ev.PPID <= 1 {
				t.Fatalf("event %+v, want a root sh with a java parent", ev)
			}
			// A lost event would leave the dropped parents unproven.
			for row, status := range backend.reader.QueueStatuses(time.Now()) {
				if status.DroppedTotal != 0 {
					t.Fatalf("exec %s queue lost %d events", row, status.DroppedTotal)
				}
			}
			return
		case <-deadline:
			t.Fatal("no exec event for a root shell started by a root process named java")
		}
	}
}
