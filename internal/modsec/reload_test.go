package modsec

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func childPID(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	return pid
}

// running treats a zombie as gone: whoever adopts it may reap it late.
func running(pid int) bool {
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	return err == nil && !strings.Contains(string(stat), ") Z ")
}

func TestReloadTimeoutStopsHungChild(t *testing.T) {
	previous := reloadTimeout
	reloadTimeout = 300 * time.Millisecond
	t.Cleanup(func() { reloadTimeout = previous })
	pidFile := filepath.Join(t.TempDir(), "pid")

	start := time.Now()
	_, err := Reload("sleep 20 & echo $! > " + pidFile + "; wait; true")
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("Reload returned after %v, want about %v", elapsed, reloadTimeout)
	}
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("err = %v, want a timeout", err)
	}
	pid := childPID(t, pidFile)
	for deadline := time.Now().Add(5 * time.Second); running(pid); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the hung child outlived the timeout")
		}
	}
}

// A command that succeeds may leave a server behind that inherited its output.
func TestReloadSuccessLeavesServerRunning(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	start := time.Now()
	output, err := Reload("sleep 20 & echo $! > " + pidFile + "; echo started")
	if err != nil || output != "started\n" {
		t.Errorf("Reload = %q, %v; want success", output, err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("Reload returned after %v", elapsed)
	}
	if !running(childPID(t, pidFile)) {
		t.Error("the server the command started was stopped")
	}
}

func TestReloadSuccess(t *testing.T) {
	output, err := Reload("echo reload-ok")
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if output != "reload-ok\n" {
		t.Errorf("output = %q, want %q", output, "reload-ok\n")
	}
}

func TestReloadFailure(t *testing.T) {
	_, err := Reload("false") // exits with code 1
	if err == nil {
		t.Error("expected error for failing command")
	}
}

func TestReloadEmptyCommand(t *testing.T) {
	_, err := Reload("")
	if err == nil {
		t.Error("expected error for empty command")
	}
}
