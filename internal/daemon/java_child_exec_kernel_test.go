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
// queues the shell, the worker finds a java parent in /proc and reports a
// Warning for the shell.
func TestKernelExecMonitorReportsShellStartedByJava(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("the exec monitor kernel test runs as root")
	}
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	jvm := filepath.Join(t.TempDir(), "java")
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

	// uid 1001 cannot traverse the root-owned temp directories, so the copy
	// runs through an inherited descriptor; /proc still resolves its
	// executable to the file named java. The first command forks a shell; the
	// sleep keeps the parent alive, and the trailing builtin stops the shell
	// from replacing itself with sleep before the worker reads /proc.
	file, err := os.Open(jvm)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	runCtx, runCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer runCancel()
	child := exec.CommandContext(runCtx, "/proc/self/fd/3", "-c", "sh -c true; sleep 2; exit 0")
	child.ExtraFiles = []*os.File{file}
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
			if f.Check != checks.JavaSpawnedShellCheck {
				continue
			}
			if f.Severity != alert.Warning || f.DedupKey != "uid:1001:shell" {
				t.Fatalf("finding %s key %q, want a Warning keyed uid:1001:shell", f.Severity, f.DedupKey)
			}
			if !strings.Contains(f.Details, "Java process: PID "+strconv.Itoa(parent)+", exe: "+jvm) {
				t.Fatalf("details do not name the java parent %d at %s:\n%s", parent, jvm, f.Details)
			}
			program, _, _ := strings.Cut(strings.TrimPrefix(f.Message, "Java process started a shell: "), " (PID ")
			if f.PID == parent || f.PID <= 1 || filepath.Base(program) != "sh" || !strings.HasSuffix(f.Message, "(PID "+strconv.Itoa(f.PID)+")") {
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
