package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// kernelRunnerCleanup runs the cleanup with a Docker that records its calls
// and exits with status, and a Go build cache holding cacheMiB.
func kernelRunnerCleanup(t *testing.T, status string, cacheMiB int, args ...string) (calls, cache string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	fake := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALLS\"\nexit " + status + "\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	cache = filepath.Join(dir, "cache", "csm-linux", "go-build")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "entry"), make([]byte, cacheMiB<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{"kernel-runner-cleanup.sh"}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CALLS="+log,
		"XDG_CACHE_HOME="+filepath.Join(dir, "cache"), "KERNEL_GO_CACHE_MAX_MB=2")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cleanup failed the job: %v\n%s", err, out)
	}
	data, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data), cache
}

func TestKernelRunnerCleanup(t *testing.T) {
	const image = "csm-kernel:42"
	const removed = "image rm " + image + "\nbuilder prune --force --all --max-used-space 10gb\n"
	if calls, _ := kernelRunnerCleanup(t, "0", 1, image); calls != removed {
		t.Errorf("small cache: docker calls =\n%s\nwant\n%s", calls, removed)
	}
	calls, cache := kernelRunnerCleanup(t, "0", 4, image)
	// The image runs the clean, so it has to go last.
	if want := "run --rm -v " + cache + ":/gocache -e GOCACHE=/gocache " + image + " go clean -cache\n" + removed; calls != want {
		t.Errorf("large cache: docker calls =\n%s\nwant\n%s", calls, want)
	}
	// A failing step neither fails the job nor stops the next one.
	if calls, _ := kernelRunnerCleanup(t, "1", 4, image); strings.Count(calls, "\n") != 3 {
		t.Errorf("failing docker: calls =\n%s\nwant all three", calls)
	}
	// Any other name could be an image the runner still needs.
	for _, args := range [][]string{nil, {""}, {"csm-kernel:"}, {"registry.example/builder:1"}} {
		if calls, _ := kernelRunnerCleanup(t, "0", 4, args...); calls != "" {
			t.Errorf("arguments %q: docker calls =\n%s\nwant none", args, calls)
		}
	}
}
