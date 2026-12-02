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
		if err := os.Chmod(path, 0o711); err != nil {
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
