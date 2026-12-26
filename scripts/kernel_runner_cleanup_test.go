package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	kernelImage  = "csm-kernel:42"
	kernelID     = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	kernelLookup = "image ls --quiet --no-trunc --filter label=csm.kernel.job=42 " + kernelImage + "\n"
	kernelRemove = "image rm --no-prune " + kernelID + "\n"
	kernelPrune  = "builder prune --force --all --max-used-space 10gb\n"
)

// A failed lookup can still produce output, which must never authorize removal.
func kernelRunnerCleanup(t *testing.T, cacheMiB int, env []string, args ...string) (calls, run string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	const fake = `#!/bin/sh
printf '%s\n' "$*" >> "$CALLS"
case "$1 $2" in
  "image ls") printf '%s\n' "$IMAGE_ID"; exit "$LOOKUP_STATUS" ;;
  "run --rm")
    case "$*" in
      *" du -sm /gocache") printf '4\t/gocache\n'; exit "$DU_STATUS" ;;
    esac ;;
esac
exit "$STATUS"
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(dir, ".cache", "csm-linux", "go-build")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	// Directory blocks and filesystem compression can change the measured
	// size. Model du at the limit and with an unreadable subdirectory.
	const du = `#!/bin/sh
[ "$1" = -sm ] && [ "$2" = "$CACHE" ] || exit 2
if [ "$HOST_DU_FAIL" = 1 ]; then
  printf '1\t%s\n' "$2"
  exit 1
fi
printf '%s\t%s\n' "$CACHE_MIB" "$2"
`
	if err := os.WriteFile(filepath.Join(dir, "du"), []byte(du), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{"kernel-runner-cleanup.sh"}, args...)...)
	cmd.Env = append([]string{"PATH=" + dir, "CALLS=" + log, "CACHE=" + cache, "CACHE_MIB=" + strconv.Itoa(cacheMiB),
		"CI_JOB_ID=42", "IMAGE_ID=" + kernelID, "LOOKUP_STATUS=0", "STATUS=0", "DU_STATUS=0",
		"HOME=" + dir, "XDG_CACHE_HOME=" + filepath.Join(dir, ".cache"), "KERNEL_GO_CACHE_MAX_MB=2"}, env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cleanup failed the job: %v\n%s", err, out)
	}
	data, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data), "run --rm --pull=never -v " + cache + ":/gocache -e GOCACHE=/gocache " + kernelID + " "
}

func TestKernelRunnerCleanup(t *testing.T) {
	const removed = kernelRemove + kernelPrune
	for _, size := range []int{1, 2} {
		if calls, _ := kernelRunnerCleanup(t, size, nil, kernelImage); calls != kernelLookup+removed {
			t.Errorf("%d MiB cache: docker calls =\n%s\nwant\n%s", size, calls, kernelLookup+removed)
		}
	}
	for _, env := range [][]string{nil, {"STATUS=1"}, {"HOME="}, {"KERNEL_GO_CACHE_MAX_MB=08"}} {
		calls, run := kernelRunnerCleanup(t, 9, env, kernelImage)
		if want := kernelLookup + run + "go clean -cache\n" + removed; calls != want {
			t.Errorf("large cache %q: docker calls =\n%s\nwant\n%s", env, calls, want)
		}
	}
	for _, env := range [][]string{{"KERNEL_GO_CACHE_MAX_MB=oops"}, {"KERNEL_GO_CACHE_MAX_MB=1+1"}, {"XDG_CACHE_HOME=", "HOME="}, {"XDG_CACHE_HOME=relative"}} {
		if calls, _ := kernelRunnerCleanup(t, 4, env, kernelImage); calls != kernelLookup+removed {
			t.Errorf("invalid cache settings %q: docker calls =\n%s\nwant\n%s", env, calls, kernelLookup+removed)
		}
	}
}

func TestKernelRunnerCleanupDefaults(t *testing.T) {
	for _, size := range []int{20000, 20001} {
		calls, run := kernelRunnerCleanup(t, size, []string{"XDG_CACHE_HOME=", "KERNEL_GO_CACHE_MAX_MB="}, kernelImage)
		want := kernelLookup
		if size > 20000 {
			want += run + "go clean -cache\n"
		}
		want += kernelRemove + kernelPrune
		if calls != want {
			t.Errorf("default cache, %d MiB: docker calls =\n%s\nwant\n%s", size, calls, want)
		}
	}
}

func TestKernelRunnerCleanupRootOwnedCache(t *testing.T) {
	for _, status := range []string{"0", "1"} {
		calls, run := kernelRunnerCleanup(t, 4, []string{"HOST_DU_FAIL=1", "DU_STATUS=" + status}, kernelImage)
		want := kernelLookup + run + "du -sm /gocache\n"
		if status == "0" {
			want += run + "go clean -cache\n"
		}
		want += kernelRemove + kernelPrune
		if calls != want {
			t.Errorf("container du status %s: docker calls =\n%s\nwant\n%s", status, calls, want)
		}
	}
}

func TestKernelRunnerCleanupRequiresJobImage(t *testing.T) {
	for _, job := range []string{"", "43"} {
		if calls, _ := kernelRunnerCleanup(t, 4, []string{"CI_JOB_ID=" + job}, kernelImage); calls != "" {
			t.Errorf("job %q cannot clean %s, got\n%s", job, kernelImage, calls)
		}
	}
	for _, args := range [][]string{nil, {""}, {"csm-kernel:"}, {"registry.example/builder:1"}, {"csm-kernel:43"}, {"csm-kernel:latest"}, {kernelImage, "extra"}} {
		if calls, _ := kernelRunnerCleanup(t, 0, nil, args...); calls != "" {
			t.Errorf("arguments %q: docker calls =\n%s\nwant none", args, calls)
		}
	}
	for _, job := range []string{"", "latest", "1/other", "42:3", "0"} {
		if calls, _ := kernelRunnerCleanup(t, 0, []string{"CI_JOB_ID=" + job}, "csm-kernel:"+job); calls != "" {
			t.Errorf("job %q: docker calls =\n%s\nwant none", job, calls)
		}
	}
	for _, env := range []string{"IMAGE_ID=", "IMAGE_ID=other:latest", "IMAGE_ID=" + strings.Repeat(kernelID+"\n", 2), "LOOKUP_STATUS=1"} {
		if calls, _ := kernelRunnerCleanup(t, 4, []string{env}, kernelImage); calls != kernelLookup+kernelPrune {
			t.Errorf("unverified image %q: docker calls =\n%s\nwant only lookup and cache maintenance", env, calls)
		}
	}
}
